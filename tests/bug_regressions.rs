//! Regression tests for latent bugs found by audit (red first, then fix).
use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, Mutex, Semaphore};
use tower::ServiceExt;

use pushup::daemon::api::{build_router, AppState, FuzzTaskTracker};
use pushup::daemon::auth::{b64_decode, b64_encode, AuthState};
use pushup::export::{BodyMode, ExportConfig, ExportSource, ParquetExporter};
use pushup::fuzzer::{ReplayClient, GLOBAL_FUZZER_CONCURRENCY};
use pushup::proxy::ca::PushupCa;
use pushup::proxy::handler::{is_in_scope, InterceptDecision};
use pushup::proxy::{start_proxy_server, PersistenceConfig, ProxyConfig, PushupHttpHandler};
use pushup::storage::gc::current_time_ms;
use pushup::storage::{CaptureMode, CaptureRecord, CaptureState, ScopeRule, StorageEngine};

fn seed_capture(engine: &StorageEngine, error_text: Option<&str>) {
    let ok = engine.ingest().try_send_capture(
        CaptureRecord {
            ts_ms: current_time_ms(),
            protocol: "HTTP/1.1".to_owned(),
            host: "example.com".to_owned(),
            method: "GET".to_owned(),
            path: "/boom".to_owned(),
            status: None,
            latency_ms: 3,
            req_headers_json: "[]".to_owned(),
            resp_headers_json: None,
            req_blob_hash: None,
            resp_blob_hash: None,
            req_size_bytes: 0,
            resp_size_bytes: 0,
            is_truncated: false,
            capture_state: CaptureState::Failed,
            error_text: error_text.map(str::to_owned),
        },
        None,
        None,
        None,
        None,
        256,
    );
    assert!(ok);
}

#[tokio::test]
async fn export_preserves_proxy_error_text() {
    let dir = tempfile::tempdir().unwrap();
    let engine = StorageEngine::open(dir.path()).unwrap();
    seed_capture(&engine, Some("BOOM_UNIQUE_ERROR"));
    engine.ingest().flush().await.unwrap();

    let out = dir.path().join("out.parquet");
    ParquetExporter::export(
        &engine,
        &out,
        &ExportConfig {
            source: ExportSource::Proxy,
            body_mode: BodyMode::HashOnly,
            redact_headers: vec![],
            strict: false,
        },
    )
    .unwrap();

    let file = std::fs::File::open(&out).unwrap();
    let builder =
        parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder::try_new(file).unwrap();
    let reader = builder.build().unwrap();
    let mut found = false;
    for batch in reader {
        let batch = batch.unwrap();
        let col = batch
            .column_by_name("error_text")
            .unwrap()
            .as_any()
            .downcast_ref::<arrow::array::LargeStringArray>()
            .unwrap();
        for v in col.iter().flatten() {
            if v == "BOOM_UNIQUE_ERROR" {
                found = true;
            }
        }
    }
    assert!(found, "exported proxy row must carry error_text");

    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(format!("{}.manifest.json", out.display())).unwrap())
            .unwrap();
    assert_eq!(
        manifest["row_groups_flushed"].as_u64().unwrap(),
        1,
        "final row group flushed by writer.close() must be counted"
    );
}

#[tokio::test]
async fn strict_export_fails_on_unreadable_body_and_preserves_existing_output() {
    let dir = tempfile::tempdir().unwrap();
    let engine = StorageEngine::open(dir.path()).unwrap();
    seed_capture(&engine, None);
    engine.ingest().flush().await.unwrap();
    {
        let conn = rusqlite::Connection::open(engine.db_path()).unwrap();
        conn.execute(
            "UPDATE requests SET resp_blob_hash = ?1",
            rusqlite::params!["00".repeat(32)],
        )
        .unwrap();
    }
    let out = dir.path().join("strict.parquet");
    let cfg = |strict: bool| ExportConfig {
        source: ExportSource::Proxy,
        body_mode: BodyMode::Preview,
        redact_headers: vec![],
        strict,
    };
    let stats = ParquetExporter::export(&engine, &out, &cfg(false)).unwrap();
    assert_eq!(stats.bodies_unreadable, 1);
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(format!("{}.manifest.json", out.display())).unwrap())
            .unwrap();
    assert_eq!(manifest["bodies_unreadable"], 1);

    std::fs::write(&out, b"sentinel").unwrap();
    let res = ParquetExporter::export(&engine, &out, &cfg(true));
    assert!(res.is_err(), "strict export must fail on unreadable body");
    assert_eq!(std::fs::read(&out).unwrap(), b"sentinel");
}

#[tokio::test]
async fn export_fails_loudly_on_corrupt_row_instead_of_dropping_it() {
    let dir = tempfile::tempdir().unwrap();
    let engine = StorageEngine::open(dir.path()).unwrap();
    // latency_ms is INTEGER-affinity; non-numeric text stays TEXT and fails i64 conversion.
    let conn = rusqlite::Connection::open(engine.db_path()).unwrap();
    conn.execute(
        "INSERT INTO requests (ts_ms, protocol, host, method, path, status, latency_ms,
         req_headers_json, is_truncated, capture_state)
         VALUES (1, 'HTTP/1.1', 'a.com', 'GET', '/', 200, 'notanint', '[]', 0, 'complete')",
        [],
    )
    .unwrap();
    drop(conn);

    let out = dir.path().join("out.parquet");
    let res = ParquetExporter::export(
        &engine,
        &out,
        &ExportConfig {
            source: ExportSource::Proxy,
            body_mode: BodyMode::HashOnly,
            redact_headers: vec![],
            strict: false,
        },
    );
    assert!(res.is_err(), "corrupt row must fail export, not be dropped");
}

#[tokio::test]
async fn load_scope_rules_propagates_corrupt_rows() {
    let dir = tempfile::tempdir().unwrap();
    let engine = StorageEngine::open(dir.path()).unwrap();
    let conn = rusqlite::Connection::open(engine.db_path()).unwrap();
    conn.execute(
        "INSERT INTO scope_rules (pattern, is_regex, include, enabled) VALUES ('x', 'abc', 1, 1)",
        [],
    )
    .unwrap();
    drop(conn);
    let res = engine.load_scope_rules();
    assert!(res.is_err(), "corrupt scope row must error, not be dropped");
}

#[tokio::test]
async fn handler_startup_rejects_corrupt_scope_rules() {
    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(StorageEngine::open(dir.path()).unwrap());
    let conn = rusqlite::Connection::open(storage.db_path()).unwrap();
    conn.execute(
        "INSERT INTO scope_rules (pattern, is_regex, include, enabled) VALUES ('x', 'abc', 1, 1)",
        [],
    )
    .unwrap();
    drop(conn);
    let (ws_tx, _) = broadcast::channel(4);
    let res = PushupHttpHandler::new_with_persistence(
        ProxyConfig {
            proxy_port: 18080,
            ui_port: 18081,
            insecure_upstream_tls: false,
            allow_remote: false,
            allow_loopback_upstream: false,
            instance_id: "test".to_owned(),
        },
        storage,
        ws_tx,
        PersistenceConfig::for_mode(CaptureMode::Balanced),
    );
    assert!(
        res.is_err(),
        "startup must not silently fall back to empty (capture-all) scope"
    );
}

#[test]
fn scope_invalid_exclude_regex_fails_closed() {
    let rules = vec![ScopeRule {
        id: 1,
        pattern: "[unclosed".to_owned(),
        is_regex: true,
        include: false,
        enabled: true,
    }];
    assert!(
        !is_in_scope(&rules, "example.com", "/anything"),
        "invalid exclude regex must fail closed (block), not silently never match"
    );
}

#[test]
fn b64_decode_rejects_mid_string_padding() {
    for bad in ["QQ==QQ==", "QQ=Q", "QUJDRA==QUJD", "====", "QQ==\nQQ=="] {
        assert!(b64_decode(bad).is_err(), "{bad:?} must be rejected");
    }
    // Valid forms still decode.
    assert_eq!(b64_decode("QQ==").unwrap(), b"A");
    assert_eq!(b64_decode("QUI=").unwrap(), b"AB");
    assert_eq!(b64_decode("QUJD").unwrap(), b"ABC");
}

#[tokio::test]
async fn ws_tickets_are_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let (auth, _code) = AuthState::init(dir.path(), 8081).unwrap();
    let mut tickets = Vec::new();
    for _ in 0..80 {
        tickets.push(auth.issue_ws_ticket().await.unwrap());
    }
    assert!(
        !auth.consume_ws_ticket(&tickets[0]).await,
        "oldest ticket must be evicted once the outstanding-ticket cap is exceeded"
    );
    assert!(
        auth.consume_ws_ticket(tickets.last().unwrap()).await,
        "newest ticket must remain valid"
    );
}

#[cfg(unix)]
#[test]
fn secret_files_tighten_preexisting_loose_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    // Pre-existing loose auth.token: init rewrites it; mode must become 0600.
    let token_path = dir.path().join("auth.token");
    std::fs::write(&token_path, "old-token").unwrap();
    std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let _ = AuthState::init(dir.path(), 8081).unwrap();
    let mode = std::fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "auth.token must be tightened to 0600");

    // Pre-existing loose ca.key without ca.crt triggers key regeneration; mode must become 0600.
    let key_path = dir.path().join("ca.key");
    std::fs::write(&key_path, "old-key").unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let _ = PushupCa::load_or_create(dir.path()).unwrap();
    let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "ca.key must be tightened to 0600");
}

async fn make_app(
    dir: &std::path::Path,
) -> (
    Router,
    String,
    String,
    Arc<Mutex<HashMap<i64, tokio::sync::watch::Sender<bool>>>>,
) {
    let (ws_tx, _) = broadcast::channel(16);
    let storage = Arc::new(StorageEngine::open_with_ws(dir, Some(ws_tx.clone())).unwrap());
    let (auth, code) = AuthState::init(dir, 8081).unwrap();
    let handler = PushupHttpHandler::new(
        ProxyConfig {
            proxy_port: 18080,
            ui_port: 8081,
            insecure_upstream_tls: false,
            allow_remote: false,
            allow_loopback_upstream: false,
            instance_id: "test-inst".to_owned(),
        },
        storage.clone(),
        ws_tx.clone(),
    );
    let fuzz_cancels: Arc<Mutex<HashMap<i64, tokio::sync::watch::Sender<bool>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let app = build_router(AppState {
        auth,
        storage,
        proxy_handler: handler,
        replay_client: ReplayClient::new(false),
        insecure: false,
        global_fuzz_sem: Arc::new(Semaphore::new(GLOBAL_FUZZER_CONCURRENCY)),
        fuzz_cancels: fuzz_cancels.clone(),
        fuzz_pauses: Arc::new(Mutex::new(HashMap::new())),
        fuzz_tracker: FuzzTaskTracker::default(),
        ws_tx,
    });
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/session")
                .header(header::HOST, "127.0.0.1:8081")
                .header(header::ORIGIN, "http://127.0.0.1:8081")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(format!(r#"{{"code":"{code}"}}"#)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let set_cookie = res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let cookie = set_cookie.split(';').next().unwrap().to_owned();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let csrf = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["csrf_token"]
        .as_str()
        .unwrap()
        .to_owned();
    (app, cookie, csrf, fuzz_cancels)
}

#[tokio::test]
async fn put_scope_rejects_invalid_regex() {
    let dir = tempfile::tempdir().unwrap();
    let (app, cookie, csrf, _cancels) = make_app(dir.path()).await;
    let res = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/scope")
                .header(header::HOST, "127.0.0.1:8081")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"[{"id":1,"pattern":"[unclosed","is_regex":true,"include":false,"enabled":true}]"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn fuzzer_cancel_unknown_run_is_404() {
    let dir = tempfile::tempdir().unwrap();
    let (app, cookie, csrf, _cancels) = make_app(dir.path()).await;
    let res = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/fuzzer/runs/999999/cancel")
                .header(header::HOST, "127.0.0.1:8081")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn replay_scope_checks_query_and_relative_targets() {
    let dir = tempfile::tempdir().unwrap();
    let (app, cookie, csrf, _cancels) = make_app(dir.path()).await;
    // Scope: include loopback host, exclude the exact path+query.
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/scope")
                .header(header::HOST, "127.0.0.1:8081")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"[{"id":1,"pattern":"127.0.0.1","is_regex":false,"include":true,"enabled":true},{"id":2,"pattern":"/admin?debug=1","is_regex":false,"include":false,"enabled":true}]"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);

    for raw in [
        "GET http://127.0.0.1:59999/admin?debug=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        "GET admin?debug=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    ] {
        let body = serde_json::json!({
            "raw_request_b64": b64_encode(raw.as_bytes()),
            "target_url": "http://127.0.0.1:59999/admin?debug=1",
        })
        .to_string();
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/replay")
                    .header(header::HOST, "127.0.0.1:8081")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::FORBIDDEN,
            "out-of-scope replay target must be blocked for raw: {raw:?}"
        );
    }
}

#[test]
fn open_rejects_newer_schema_version() {
    let dir = tempfile::tempdir().unwrap();
    let conn = rusqlite::Connection::open(dir.path().join("pushup.db")).unwrap();
    conn.execute_batch("PRAGMA user_version = 99;").unwrap();
    drop(conn);
    let res = StorageEngine::open(dir.path());
    assert!(res.is_err(), "opening a newer-schema DB must fail loudly");
}

#[test]
fn open_rejects_fk_violations_after_migration_003() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("pushup.db");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(include_str!("../src/storage/migrations/001_init.sql"))
            .unwrap();
        conn.execute_batch(include_str!("../src/storage/migrations/002_v1_0_2.sql"))
            .unwrap();
        conn.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
        conn.execute(
            "INSERT INTO fuzz_attempts (run_id, ts_ms, payload_json, status, resp_len, latency_ms)
             VALUES (9999, 1, '[]', 200, 0, 1)",
            [],
        )
        .unwrap();
    }
    let res = StorageEngine::open(dir.path());
    assert!(
        res.is_err(),
        "FK violations surviving migration 003 must fail open loudly"
    );
    // And every subsequent open must keep failing (not just the migrating one).
    let res2 = StorageEngine::open(dir.path());
    assert!(
        res2.is_err(),
        "FK violations must be rejected on every open, not only the migrating one"
    );
}

#[tokio::test]
async fn capture_ack_ok_despite_fts_index_failure() {
    let dir = tempfile::tempdir().unwrap();
    let engine = StorageEngine::open(dir.path()).unwrap();
    {
        let conn = rusqlite::Connection::open(engine.db_path()).unwrap();
        conn.execute_batch("DROP TABLE requests_fts;").unwrap();
    }
    // Drive through the same blocking path the persistence workers use.
    let record2 = CaptureRecord {
        ts_ms: current_time_ms(),
        protocol: "HTTP/1.1".to_owned(),
        host: "example.com".to_owned(),
        method: "GET".to_owned(),
        path: "/fts-fail".to_owned(),
        status: Some(200),
        latency_ms: 1,
        req_headers_json: "[]".to_owned(),
        resp_headers_json: None,
        req_blob_hash: None,
        resp_blob_hash: None,
        req_size_bytes: 0,
        resp_size_bytes: 0,
        is_truncated: false,
        capture_state: CaptureState::Complete,
        error_text: None,
    };
    let engine_arc = std::sync::Arc::new(engine);
    let ack = tokio::task::spawn_blocking(move || {
        engine_arc
            .ingest()
            .send_capture_ack_blocking(record2, None, None, None, None, 256)
    })
    .await
    .unwrap();
    assert!(
        ack.is_ok(),
        "requests row commits even if secondary FTS index insert fails: {ack:?}"
    );
}

#[tokio::test]
async fn shutdown_drains_fts_indexing() {
    let dir = tempfile::tempdir().unwrap();
    let engine = StorageEngine::open(dir.path()).unwrap();
    let (hash, _) = engine
        .cas()
        .store_bytes(b"body containing uniqueword12345 here")
        .unwrap();
    let ok = engine.ingest().try_send_capture(
        CaptureRecord {
            ts_ms: current_time_ms(),
            protocol: "HTTP/1.1".to_owned(),
            host: "example.com".to_owned(),
            method: "GET".to_owned(),
            path: "/fts-drain".to_owned(),
            status: Some(200),
            latency_ms: 1,
            req_headers_json: "[]".to_owned(),
            resp_headers_json: None,
            req_blob_hash: None,
            resp_blob_hash: Some(hash),
            req_size_bytes: 0,
            resp_size_bytes: 36,
            is_truncated: false,
            capture_state: CaptureState::Complete,
            error_text: None,
        },
        None,
        None,
        Some("text/plain".to_owned()),
        None,
        256,
    );
    assert!(ok);
    // No sleep/flush grace period: shutdown itself must drain FTS indexing.
    engine.shutdown().await.unwrap();

    let engine2 = StorageEngine::open(dir.path()).unwrap();
    let count: i64 = engine2
        .with_reader(0, |c| {
            c.query_row(
                "SELECT COUNT(*) FROM blobs_fts WHERE blobs_fts MATCH 'uniqueword12345'",
                [],
                |r| r.get(0),
            )
        })
        .unwrap();
    assert_eq!(count, 1, "FTS index entry must survive immediate shutdown");
    engine2.shutdown().await.unwrap();
}

#[tokio::test]
async fn history_host_filter_is_literal_not_wildcard() {
    let dir = tempfile::tempdir().unwrap();
    let (app, cookie, _csrf, _cancels) = make_app(dir.path()).await;
    // Seed one capture through the app's storage is not accessible here;
    // instead open the same DB and insert via a fresh engine-less connection
    // is unsafe (WAL ok). Use the API-visible storage by seeding via sqlite.
    {
        let conn = rusqlite::Connection::open(dir.path().join("pushup.db")).unwrap();
        conn.execute(
            "INSERT INTO requests (ts_ms, protocol, host, method, path, status, latency_ms,
             req_headers_json, is_truncated, capture_state)
             VALUES (1, 'HTTP/1.1', 'example.com', 'GET', '/', 200, 1, '[]', 0, 'complete')",
            [],
        )
        .unwrap();
    }
    let res = app
        .oneshot(
            Request::builder()
                .uri("/api/history?host=%25")
                .header(header::HOST, "127.0.0.1:8081")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        json["items"].as_array().unwrap().len(),
        0,
        "host filter '%' must be literal, not a LIKE wildcard: {json}"
    );
}

#[tokio::test]
async fn history_detail_corrupt_row_is_500_not_404() {
    let dir = tempfile::tempdir().unwrap();
    let (app, cookie, _csrf, _cancels) = make_app(dir.path()).await;
    let id = {
        let conn = rusqlite::Connection::open(dir.path().join("pushup.db")).unwrap();
        conn.execute(
            "INSERT INTO requests (ts_ms, protocol, host, method, path, status, latency_ms,
             req_headers_json, is_truncated, capture_state)
             VALUES (1, 'HTTP/1.1', 'a.com', 'GET', '/', 200, 'abc', '[]', 0, 'complete')",
            [],
        )
        .unwrap();
        conn.last_insert_rowid()
    };
    let res = app
        .oneshot(
            Request::builder()
                .uri(format!("/api/history/{id}"))
                .header(header::HOST, "127.0.0.1:8081")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "corrupt row must surface as 500, not be masked as 404"
    );
}

#[tokio::test]
async fn persistence_shutdown_retry_after_timeout_still_errors() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use pushup::proxy::persistence::{PersistenceJob, PersistencePipeline};
    use pushup::proxy::tee_body::{TeeBody, TeeCompletion, TeeMetrics};
    use std::sync::Mutex as StdMutex;

    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(StorageEngine::open(dir.path()).unwrap());
    let metrics = Arc::new(TeeMetrics::default());
    let pipeline = PersistencePipeline::new(
        PersistenceConfig::default(),
        storage.clone(),
        metrics.clone(),
    )
    .unwrap();

    // Occupy a worker with a large incompressible body so a zero-timeout
    // shutdown deterministically expires while the worker is still busy.
    let mut data = vec![0u8; 10 * 1024 * 1024];
    let mut x: u64 = 0x1234_5678_9abc_def0;
    for b in &mut data {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = (x >> 32) as u8;
    }
    let slot: Arc<StdMutex<Option<TeeCompletion>>> = Arc::new(StdMutex::new(None));
    let slot_cb = slot.clone();
    let tee = TeeBody::new_with_limit(
        Full::new(Bytes::from(data)).map_err(|never| match never {}),
        Arc::new(Semaphore::new(16 * 1024 * 1024)),
        metrics.clone(),
        16 * 1024 * 1024,
        move |comp| {
            *slot_cb.lock().unwrap() = Some(comp);
        },
    );
    let _ = tee.collect().await.unwrap();
    let resp_comp = slot.lock().unwrap().take().unwrap();
    assert!(pipeline.try_submit(PersistenceJob {
        req_comp: None,
        resp_comp,
        ts_ms: current_time_ms(),
        latency_ms: 1,
        protocol: "HTTP/1.1".to_owned(),
        host: "example.com".to_owned(),
        method: "GET".to_owned(),
        path: "/slow".to_owned(),
        status: Some(200),
        req_headers_json: "[]".to_owned(),
        resp_headers_json: None,
        req_mime: None,
        req_encoding: None,
        resp_mime: None,
        resp_encoding: None,
    }));

    let first = pipeline.shutdown(std::time::Duration::ZERO).await;
    assert!(
        first.is_err(),
        "zero-timeout shutdown must time out: {first:?}"
    );
    let second = pipeline.shutdown(std::time::Duration::from_secs(5)).await;
    assert!(
        second.is_err(),
        "retry after a timed-out shutdown must not report success while workers may still run"
    );
    storage.shutdown().await.unwrap();
}

#[tokio::test]
async fn intercept_edited_request_is_revalidated_against_loop_target() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_router =
        axum::Router::new().route("/hello", axum::routing::get(|| async { "hello_marker" }));
    tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream_router).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let (ws_tx, _) = broadcast::channel(64);
    let storage = Arc::new(StorageEngine::open_with_ws(dir.path(), Some(ws_tx.clone())).unwrap());
    let (_, _, ca) = PushupCa::load_or_create(dir.path()).unwrap();
    let proxy_addr = free_addr();
    let handler = PushupHttpHandler::new(
        ProxyConfig {
            proxy_port: proxy_addr.port(),
            ui_port: 18081,
            insecure_upstream_tls: false,
            allow_remote: false,
            allow_loopback_upstream: true,
            instance_id: "edit-revalidate-test".to_owned(),
        },
        storage.clone(),
        ws_tx,
    );
    *handler.intercept.intercept_requests.write().await = true;
    let handler_for_proxy = handler.clone();
    tokio::spawn(async move {
        let _ = start_proxy_server(proxy_addr, ca, handler_for_proxy).await;
    });

    let client = tokio::spawn(async move {
        let mut stream = loop {
            match TcpStream::connect(proxy_addr).await {
                Ok(s) => break s,
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(15)).await,
            }
        };
        stream
            .write_all(
                format!(
                    "GET http://{upstream_addr}/hello HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    });

    let mut pending_id = None;
    for _ in 0..100 {
        let pending = handler.intercept.list_pending().await;
        if let Some(p) = pending.first() {
            pending_id = Some(p.id.clone());
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let pending_id = pending_id.expect("request intercept should pause");
    let edited = format!(
        "GET http://127.0.0.1:{}/loop HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        proxy_addr.port(),
        proxy_addr.port()
    );
    assert!(
        handler
            .intercept
            .resolve(
                &pending_id,
                InterceptDecision::Forward {
                    modified_raw: Some(edited.into_bytes()),
                },
            )
            .await
    );
    let resp = client.await.unwrap();
    assert!(
        resp.contains("502"),
        "edited request targeting own proxy port must be blocked locally with 502, got: {resp}"
    );
}

#[tokio::test]
async fn readonly_open_creates_nothing_and_rejects_old_schema() {
    let dir = tempfile::tempdir().unwrap();
    // Fresh dir: must error and create neither DB nor cas tree.
    assert!(StorageEngine::open_readonly(dir.path()).is_err());
    assert!(!dir.path().join("pushup.db").exists());
    assert!(!dir.path().join("cas").exists());

    // Initialized dir: readonly open works.
    {
        let engine = StorageEngine::open(dir.path()).unwrap();
        engine.shutdown().await.unwrap();
    }
    let ro = StorageEngine::open_readonly(dir.path()).unwrap();
    let n: i64 = ro
        .with_reader(0, |c| {
            c.query_row("SELECT COUNT(*) FROM requests", [], |r| r.get(0))
        })
        .unwrap();
    assert_eq!(n, 0);
    ro.shutdown().await.unwrap();

    // Old schema version: rejected without migrating (version unchanged).
    {
        let conn = rusqlite::Connection::open(dir.path().join("pushup.db")).unwrap();
        conn.execute_batch("PRAGMA user_version = 4;").unwrap();
    }
    assert!(StorageEngine::open_readonly(dir.path()).is_err());
    let conn = rusqlite::Connection::open(dir.path().join("pushup.db")).unwrap();
    let v: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, 4, "readonly open must not migrate");
}

#[test]
fn fresh_database_uses_wal_journal_mode() {
    let dir = tempfile::tempdir().unwrap();
    let engine = StorageEngine::open(dir.path()).unwrap();
    let mode: String = engine
        .with_reader(0, |c| c.query_row("PRAGMA journal_mode", [], |r| r.get(0)))
        .unwrap();
    assert_eq!(mode, "wal", "fresh DB must be in WAL mode");
}

#[tokio::test]
async fn replay_scope_pathless_target_url_checked_as_root_path() {
    let dir = tempfile::tempdir().unwrap();
    let (app, cookie, csrf, _cancels) = make_app(dir.path()).await;
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/scope")
                .header(header::HOST, "127.0.0.1:8081")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"[{"id":1,"pattern":"127.0.0.1","is_regex":false,"include":true,"enabled":true},{"id":2,"pattern":"127.0.0.1/","is_regex":false,"include":false,"enabled":true}]"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);

    let body = serde_json::json!({
        "raw_request_b64": b64_encode(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
        "target_url": "http://127.0.0.1:59999",
    })
    .to_string();
    let res = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/replay")
                .header(header::HOST, "127.0.0.1:8081")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::FORBIDDEN,
        "path-less target_url must be scope-checked as host + \"/\""
    );
}

fn free_addr() -> std::net::SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

async fn request_count(storage: &StorageEngine) -> i64 {
    storage
        .with_reader(0, |c| {
            c.query_row("SELECT COUNT(*) FROM requests", [], |r| r.get(0))
        })
        .unwrap()
}

#[tokio::test]
async fn connect_tunnel_does_not_leave_failed_capture() {
    let dir = tempfile::tempdir().unwrap();
    let (ws_tx, _) = broadcast::channel(64);
    let storage = Arc::new(StorageEngine::open_with_ws(dir.path(), Some(ws_tx.clone())).unwrap());
    let (_, _, ca) = PushupCa::load_or_create(dir.path()).unwrap();
    let proxy_addr = free_addr();
    let closed_port = free_addr().port();
    let handler = PushupHttpHandler::new(
        ProxyConfig {
            proxy_port: proxy_addr.port(),
            ui_port: 18081,
            insecure_upstream_tls: false,
            allow_remote: false,
            allow_loopback_upstream: true,
            instance_id: "connect-test".to_owned(),
        },
        storage.clone(),
        ws_tx,
    );
    tokio::spawn(async move {
        let _ = start_proxy_server(proxy_addr, ca, handler).await;
    });

    let mut stream = loop {
        match TcpStream::connect(proxy_addr).await {
            Ok(s) => break s,
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(15)).await,
        }
    };
    stream
        .write_all(
            format!(
                "CONNECT 127.0.0.1:{closed_port} HTTP/1.1\r\nHost: 127.0.0.1:{closed_port}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut buf = vec![0u8; 1024];
    let n = tokio::time::timeout(std::time::Duration::from_secs(3), stream.read(&mut buf))
        .await
        .expect("tunnel response timed out")
        .unwrap();
    let resp = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(resp.contains("200"), "expected tunnel 200, got: {resp}");
    drop(stream);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    storage.ingest().flush().await.unwrap();
    assert_eq!(
        request_count(&storage).await,
        0,
        "a bare CONNECT tunnel must not leave a spurious failed capture"
    );
}

#[tokio::test]
async fn dropped_response_intercept_still_records_capture() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_router =
        axum::Router::new().route("/hello", axum::routing::get(|| async { "hello_marker" }));
    tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream_router).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let (ws_tx, _) = broadcast::channel(64);
    let storage = Arc::new(StorageEngine::open_with_ws(dir.path(), Some(ws_tx.clone())).unwrap());
    let (_, _, ca) = PushupCa::load_or_create(dir.path()).unwrap();
    let proxy_addr = free_addr();
    let handler = PushupHttpHandler::new(
        ProxyConfig {
            proxy_port: proxy_addr.port(),
            ui_port: 18081,
            insecure_upstream_tls: false,
            allow_remote: false,
            allow_loopback_upstream: true,
            instance_id: "resp-intercept-test".to_owned(),
        },
        storage.clone(),
        ws_tx,
    );
    *handler.intercept.intercept_responses.write().await = true;
    let handler_for_proxy = handler.clone();
    tokio::spawn(async move {
        let _ = start_proxy_server(proxy_addr, ca, handler_for_proxy).await;
    });

    let client = tokio::spawn(async move {
        let mut stream = loop {
            match TcpStream::connect(proxy_addr).await {
                Ok(s) => break s,
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(15)).await,
            }
        };
        stream
            .write_all(
                format!(
                    "GET http://{upstream_addr}/hello HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    });

    let mut pending_id = None;
    for _ in 0..100 {
        let pending = handler.intercept.list_pending().await;
        if let Some(p) = pending.first() {
            pending_id = Some(p.id.clone());
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let pending_id = pending_id.expect("response intercept should pause");
    assert!(
        handler
            .intercept
            .resolve(&pending_id, InterceptDecision::Drop)
            .await
    );
    let resp = client.await.unwrap();
    assert!(resp.contains("502"), "expected 502 after drop, got: {resp}");

    let mut count = 0;
    for _ in 0..40 {
        storage.ingest().flush().await.unwrap();
        count = request_count(&storage).await;
        if count > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(
        count, 1,
        "dropped response intercept must still record a capture"
    );
    let state: String = storage
        .with_reader(0, |c| {
            c.query_row(
                "SELECT capture_state FROM requests ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
        })
        .unwrap();
    assert_eq!(state, "failed");
}

#[tokio::test]
async fn persistence_pipeline_gauges_return_to_zero_after_drain() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use pushup::proxy::persistence::{PersistenceJob, PersistencePipeline};
    use pushup::proxy::tee_body::{TeeBody, TeeCompletion, TeeMetrics};
    use std::sync::atomic::Ordering;
    use std::sync::Mutex as StdMutex;

    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(StorageEngine::open(dir.path()).unwrap());
    let metrics = Arc::new(TeeMetrics::default());
    let mut cfg = PersistenceConfig::for_mode(CaptureMode::Balanced);
    cfg.worker_count = 4;
    cfg.queue_capacity = 64;
    let pipeline = PersistencePipeline::new(cfg, storage.clone(), metrics.clone()).unwrap();

    for i in 0..50 {
        let make_comp = |metrics: Arc<TeeMetrics>| {
            let slot: Arc<StdMutex<Option<TeeCompletion>>> = Arc::new(StdMutex::new(None));
            let slot_cb = slot.clone();
            let tee = TeeBody::new_with_limit(
                Full::new(Bytes::from(vec![b'x'; 512])).map_err(|never| match never {}),
                Arc::new(Semaphore::new(16 * 1024 * 1024)),
                metrics,
                1024 * 1024,
                move |comp| {
                    *slot_cb.lock().unwrap() = Some(comp);
                },
            );
            let (tee, slot) = (tee, slot);
            (tee, slot)
        };
        let (req_tee, req_slot) = make_comp(metrics.clone());
        let _ = req_tee.collect().await.unwrap();
        let req_comp = req_slot.lock().unwrap().take();
        let (resp_tee, resp_slot) = make_comp(metrics.clone());
        let _ = resp_tee.collect().await.unwrap();
        let resp_comp = resp_slot.lock().unwrap().take().unwrap();
        assert!(pipeline.try_submit(PersistenceJob {
            req_comp,
            resp_comp,
            ts_ms: current_time_ms(),
            latency_ms: 1,
            protocol: "HTTP/1.1".to_owned(),
            host: "example.com".to_owned(),
            method: "GET".to_owned(),
            path: format!("/stability-{i}"),
            status: Some(200),
            req_headers_json: "[]".to_owned(),
            resp_headers_json: None,
            req_mime: None,
            req_encoding: None,
            resp_mime: None,
            resp_encoding: None,
        }));
    }

    pipeline
        .shutdown(std::time::Duration::from_secs(10))
        .await
        .unwrap();
    storage.ingest().flush().await.unwrap();

    assert_eq!(metrics.persistence_queue_depth.load(Ordering::Relaxed), 0);
    assert_eq!(metrics.capture_memory_bytes.load(Ordering::Relaxed), 0);
    assert_eq!(
        metrics.persistence_workers_active.load(Ordering::Relaxed),
        0
    );
    assert_eq!(metrics.captures_completed.load(Ordering::Relaxed), 50);
    assert_eq!(metrics.database_commit_errors.load(Ordering::Relaxed), 0);
    assert_eq!(request_count(&storage).await, 50);
    storage.shutdown().await.unwrap();
}

#[test]
fn mcp_stdio_protocol_smoke() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::Duration;

    let dir = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_pushup"))
        .args(["mcp", "--data-dir"])
        .arg(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line in reader.lines() {
            match line {
                Ok(l) => {
                    if tx.send(l).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    for req in [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"ping","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"history_search","arguments":{}}}"#,
    ] {
        writeln!(stdin, "{req}").unwrap();
    }
    stdin.flush().unwrap();

    let read_json = |rx: &mpsc::Receiver<String>| -> serde_json::Value {
        let line = rx
            .recv_timeout(Duration::from_secs(15))
            .expect("timed out waiting for MCP response");
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("bad MCP json {line}: {e}"))
    };
    let init = read_json(&rx);
    assert_eq!(init["id"], 1);
    assert!(init["result"]["protocolVersion"].is_string());

    let tools = read_json(&rx);
    assert_eq!(tools["id"], 2);
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names.contains(&"history_search"), "tools: {names:?}");
    assert!(
        !names.contains(&"replay_send"),
        "replay_send must be absent without --allow-active: {names:?}"
    );

    let ping = read_json(&rx);
    assert_eq!(ping["id"], 3);
    assert!(ping["result"].is_object());

    let search = read_json(&rx);
    assert_eq!(search["id"], 4);
    assert_eq!(search["result"]["isError"], false, "search: {search}");

    drop(stdin);
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn startup_with_occupied_proxy_port_exits_instead_of_hanging() {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_port = occupied.local_addr().unwrap().port();
    let ui_port = free_addr().port();

    let mut child = Command::new(env!("CARGO_BIN_EXE_pushup"))
        .args([
            "start",
            "--proxy-port",
            &occupied_port.to_string(),
            "--ui-port",
            &ui_port.to_string(),
            "--data-dir",
        ])
        .arg(dir.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match child.try_wait().unwrap() {
            Some(status) => {
                assert!(!status.success(), "occupied proxy port must fail startup");
                break;
            }
            None => {
                assert!(
                    Instant::now() < deadline,
                    "startup hung instead of exiting on bind failure"
                );
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

#[tokio::test]
async fn delete_fuzzer_run_with_live_task_returns_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let (app, cookie, csrf, cancels) = make_app(dir.path()).await;
    let (tx, _rx) = tokio::sync::watch::channel(false);
    cancels.lock().await.insert(4242, tx);

    let res = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/fuzzer/runs/4242")
                .header(header::HOST, "127.0.0.1:8081")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::CONFLICT,
        "deleting a run whose task is still alive must conflict, not delete under it"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mcp_private_targets_flag_gates_loopback_replay() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::Duration;

    // Local upstream the MCP replay will target.
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_router =
        axum::Router::new().route("/hello", axum::routing::get(|| async { "hello_marker" }));
    tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream_router).await;
    });

    let run_case = |extra_args: &[&str]| -> serde_json::Value {
        let dir = tempfile::tempdir().unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_pushup"));
        cmd.arg("mcp")
            .args(extra_args)
            .args(["--data-dir"])
            .arg(dir.path());
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel::<String>();
        std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                match line {
                    Ok(l) => {
                        if tx.send(l).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        let raw =
            b64_encode(format!("GET /hello HTTP/1.1\r\nHost: {upstream_addr}\r\n\r\n").as_bytes());
        let target = format!("http://{upstream_addr}/hello");
        writeln!(
            stdin,
            "{}",
            serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "replay_send", "arguments": {"target_url": target, "raw_request_b64": raw}}
            })
        )
        .unwrap();
        stdin.flush().unwrap();
        let line = rx
            .recv_timeout(Duration::from_secs(15))
            .expect("timed out waiting for MCP replay response");
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        drop(stdin);
        let _ = child.kill();
        let _ = child.wait();
        v
    };

    let blocked = run_case(&["--allow-active"]);
    assert_eq!(
        blocked["result"]["isError"], true,
        "blocked case: {blocked}"
    );

    let allowed = run_case(&["--allow-active", "--allow-private-targets"]);
    assert_eq!(
        allowed["result"]["isError"], false,
        "allowed case: {allowed}"
    );
    let text = allowed["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(text.contains("hello_marker"), "allowed replay body: {text}");
}

#[test]
fn stale_data_lock_is_reclaimed_after_kill() {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let proxy_port = free_addr().port().to_string();
    let ui_port = free_addr().port().to_string();
    let ui_addr: std::net::SocketAddr = format!("127.0.0.1:{ui_port}").parse().unwrap();

    let spawn_daemon = |dir: &std::path::Path| {
        Command::new(env!("CARGO_BIN_EXE_pushup"))
            .args([
                "start",
                "--proxy-port",
                &proxy_port,
                "--ui-port",
                &ui_port,
                "--data-dir",
            ])
            .arg(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    };
    let wait_ui = |addr: std::net::SocketAddr| {
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if std::net::TcpStream::connect(addr).is_ok() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    };

    let mut first = spawn_daemon(dir.path());
    assert!(wait_ui(ui_addr), "first daemon did not come up");
    first.kill().unwrap(); // SIGKILL: lock file remains behind
    let _ = first.wait();
    assert!(dir.path().join("pushup.lock").exists());

    let mut second = spawn_daemon(dir.path());
    let restarted = wait_ui(ui_addr);
    let _ = second.kill();
    let _ = second.wait();
    assert!(
        restarted,
        "restart after kill -9 must reclaim the stale lock, not refuse to start"
    );
}

#[tokio::test]
async fn fuzzer_admission_and_attempt_budget_are_enforced() {
    let dir = tempfile::tempdir().unwrap();
    let (app, cookie, csrf, cancels) = make_app(dir.path()).await;
    let tpl = "GET /?a=§1§&b=§2§ HTTP/1.1\r\nHost: x\r\n\r\n";
    let mk_body = |lists: Vec<Vec<String>>| {
        serde_json::json!({
            "name": "budget", "template_req_id": null,
            "raw_request_b64": b64_encode(tpl.as_bytes()),
            "target_url": "http://127.0.0.1:59999", "mode": "cluster_bomb",
            "wordlists": lists, "concurrency": 2,
        })
        .to_string()
    };
    // 1001 x 1000 = 1,001,000 planned attempts > 1,000,000 budget.
    let big = vec![
        (0..1001).map(|i| format!("a{i}")).collect::<Vec<_>>(),
        (0..1000).map(|i| format!("b{i}")).collect::<Vec<_>>(),
    ];
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/fuzzer/runs")
                .header(header::HOST, "127.0.0.1:8081")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(mk_body(big)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    // Fill the active-run registry: admission must refuse new runs.
    {
        let mut map = cancels.lock().await;
        for id in 9000..9000 + pushup::fuzzer::MAX_ACTIVE_FUZZ_RUNS as i64 {
            let (tx, _rx) = tokio::sync::watch::channel(false);
            map.insert(id, tx);
        }
    }
    let small = vec![vec!["only".to_owned()], vec!["one".to_owned()]];
    let res = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/fuzzer/runs")
                .header(header::HOST, "127.0.0.1:8081")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(mk_body(small)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
}
