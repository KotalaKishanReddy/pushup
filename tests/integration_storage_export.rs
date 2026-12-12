use std::fs::File;

use parquet::file::reader::{FileReader, SerializedFileReader};
use pushup::export::{BodyMode, ExportConfig, ExportSource, ParquetExporter};
use pushup::fuzzer::{substitute_markers_and_recalc_length, AttackMode, PayloadIter};
use pushup::storage::{
    CaptureRecord, CaptureState, MatchReplaceRule, MatchReplaceTarget, ScopeRule, StorageEngine,
};

#[tokio::test]
async fn end_to_end_fts5_search_and_parquet_export() {
    let dir = tempfile::tempdir().unwrap();
    let engine = StorageEngine::open(dir.path()).unwrap();

    let body = br#"{"finding":"sql_injection_marker"}"#;
    let (h, _) = engine.cas().store_bytes(body).unwrap();
    let now = pushup::storage::gc::current_time_ms();

    engine.ingest().try_send_capture(
        CaptureRecord {
            ts_ms: now,
            protocol: "HTTP/2".to_owned(),
            host: "target.local".to_owned(),
            method: "POST".to_owned(),
            path: "/api/login".to_owned(),
            status: Some(500),
            latency_ms: 19,
            req_headers_json: r#"{"content-type":"application/json"}"#.to_owned(),
            resp_headers_json: Some(r#"{"content-type":"application/json"}"#.to_owned()),
            req_blob_hash: Some(h.clone()),
            resp_blob_hash: Some(h),
            req_size_bytes: body.len(),
            resp_size_bytes: body.len(),
            is_truncated: false,
            capture_state: CaptureState::Complete,
            error_text: None,
        },
        Some("application/json".to_owned()),
        None,
        Some("application/json".to_owned()),
        None,
        512,
    );
    let mut matched = 0i64;
    for _ in 0..40 {
        engine.ingest().flush().await.unwrap();
        matched = engine
            .with_reader(0, |c| {
                c.query_row(
                    "SELECT COUNT(*) FROM blobs_fts WHERE blobs_fts MATCH 'sql_injection_marker'",
                    [],
                    |r| r.get(0),
                )
            })
            .unwrap();
        if matched == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert_eq!(matched, 1);

    let out_parquet = dir.path().join("capture.parquet");
    let stats = ParquetExporter::export(
        &engine,
        &out_parquet,
        &ExportConfig {
            source: ExportSource::All,
            body_mode: BodyMode::Preview,
            redact_headers: vec![],
            strict: false,
        },
    )
    .unwrap();
    assert_eq!(stats.rows_exported, 1);

    let reader = SerializedFileReader::new(File::open(&out_parquet).unwrap()).unwrap();
    assert_eq!(reader.metadata().file_metadata().num_rows(), 1);
    let schema = reader.metadata().file_metadata().schema_descr();
    assert!(
        (0..schema.num_columns()).any(|i| schema.column(i).name() == "capture_state"),
        "Parquet export must include capture_state column"
    );
}

#[tokio::test]
async fn scope_and_match_replace_persist_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    {
        let engine = StorageEngine::open(dir.path()).unwrap();
        engine
            .ingest()
            .replace_scope_rules(vec![ScopeRule {
                id: 1,
                include: true,
                pattern: "*.example.com".to_owned(),
                is_regex: false,
                enabled: true,
            }])
            .await
            .unwrap();
        engine
            .ingest()
            .replace_match_replace_rules(vec![MatchReplaceRule {
                id: 1,
                priority: 1,
                target: MatchReplaceTarget::RespBody,
                pattern: "old".to_owned(),
                replacement: "new".to_owned(),
                is_regex: false,
                enabled: true,
            }])
            .await
            .unwrap();
    }

    let reopened = StorageEngine::open(dir.path()).unwrap();
    let scopes = reopened.load_scope_rules().unwrap();
    let mrs = reopened.load_match_replace_rules().unwrap();
    assert_eq!(scopes.len(), 1);
    assert_eq!(scopes[0].pattern, "*.example.com");
    assert_eq!(mrs.len(), 1);
    assert_eq!(mrs[0].replacement, "new");
}

#[tokio::test]
async fn cas_read_bytes_capped_bounds_preview_memory() {
    let dir = tempfile::tempdir().unwrap();
    let engine = StorageEngine::open(dir.path()).unwrap();
    let big = vec![b'A'; 512 * 1024];
    let (hash, _) = engine.cas().store_bytes(&big).unwrap();
    let preview = engine.cas().read_bytes_capped(&hash, 256 * 1024).unwrap();
    assert_eq!(preview.len(), 256 * 1024);
}

#[test]
fn lazy_sniper_defaults_and_binary_substitution() {
    let defaults = vec![b"10".to_vec(), b"20".to_vec()];
    let wordlists = vec![vec![b"a".to_vec(), b"b".to_vec()]];
    let iter = PayloadIter::with_lens(AttackMode::Sniper, &wordlists, defaults.len());
    let combos: Vec<Vec<Vec<u8>>> = iter
        .map(|idx| {
            pushup::fuzzer::resolve_payload_refs(AttackMode::Sniper, &idx, &defaults, &wordlists)
                .iter()
                .map(|b| b.to_vec())
                .collect()
        })
        .collect();
    assert_eq!(
        combos,
        vec![
            vec![b"a".to_vec(), b"20".to_vec()],
            vec![b"b".to_vec(), b"20".to_vec()],
            vec![b"10".to_vec(), b"a".to_vec()],
            vec![b"10".to_vec(), b"b".to_vec()],
        ]
    );

    // Binary template with non-UTF-8 bytes preserves exact bytes outside markers
    let mut tpl = b"POST /bin HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n\r\n\xff\xfe".to_vec();
    tpl.extend_from_slice("§1§".as_bytes());
    let out = substitute_markers_and_recalc_length(&tpl, &[b"HELLO".to_vec()]);
    assert!(
        out.starts_with(b"POST /bin HTTP/1.1\r\nHost: x\r\nContent-Length: 7\r\n\r\n\xff\xfeHELLO")
    );

    // Pitchfork with fewer wordlists than markers returns None without panicking
    let mut pitch = PayloadIter::new(
        AttackMode::Pitchfork,
        vec![vec![b"only_one".to_vec()]],
        vec![b"1".to_vec(), b"2".to_vec()],
    );
    assert!(pitch.next().is_none());
}

#[tokio::test]
async fn scope_savepoint_rolls_back_on_duplicate_primary_key() {
    let dir = tempfile::tempdir().unwrap();
    let engine = StorageEngine::open(dir.path()).unwrap();
    engine
        .ingest()
        .replace_scope_rules(vec![ScopeRule {
            id: 1,
            include: true,
            pattern: "keep.example.com".to_owned(),
            is_regex: false,
            enabled: true,
        }])
        .await
        .unwrap();

    // Duplicate id=1 triggers UNIQUE constraint failure; savepoint must roll back DELETE
    let err = engine
        .ingest()
        .replace_scope_rules(vec![
            ScopeRule {
                id: 1,
                include: true,
                pattern: "a".to_owned(),
                is_regex: false,
                enabled: true,
            },
            ScopeRule {
                id: 1,
                include: true,
                pattern: "b".to_owned(),
                is_regex: false,
                enabled: true,
            },
        ])
        .await;
    assert!(err.is_err());

    let rules = engine.load_scope_rules().unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].pattern, "keep.example.com");
}

#[tokio::test]
async fn replay_client_enforces_total_deadline_on_trickling_server() {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc")
                .await;
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    });

    let client = pushup::fuzzer::ReplayClient::new(false);
    let url = format!("http://{addr}/slow");
    let raw = format!("GET /slow HTTP/1.1\r\nHost: {addr}\r\n\r\n");
    let res = client
        .send_raw_capped(
            &url,
            raw.as_bytes(),
            1024 * 1024,
            std::time::Duration::from_millis(150),
        )
        .await;
    assert!(res.is_err());
}

#[tokio::test]
async fn fuzz_batch_ack_propagates_fk_failure() {
    let dir = tempfile::tempdir().unwrap();
    let engine = StorageEngine::open(dir.path()).unwrap();
    let bad_attempt = pushup::storage::FuzzAttemptRecord {
        run_id: 999_999, // Non-existent fuzz_runs.id violates FK
        ts_ms: pushup::storage::gc::current_time_ms(),
        payload_json: r#"["a"]"#.to_owned(),
        status: Some(200),
        resp_len: 2,
        latency_ms: 1,
        resp_blob_hash: None,
        error_text: None,
    };
    let res = engine.ingest().send_fuzz_batch_ack(vec![bad_attempt]).await;
    assert!(res.is_err(), "expected FK error from durable ack");
}

#[tokio::test]
async fn migration_v1_to_v2_backfills_truncated_capture_state() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("pushup.db");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(include_str!("../src/storage/migrations/001_init.sql"))
            .unwrap();
        conn.execute(
            "INSERT INTO requests (ts_ms, protocol, host, method, path, status, latency_ms, req_headers_json, is_truncated)
             VALUES (1, 'HTTP/1.1', 'a.com', 'GET', '/', 200, 1, '{}', 1)",
            [],
        )
        .unwrap();
    }

    let engine = StorageEngine::open(dir.path()).unwrap();
    let (ver, state): (i64, String) = engine
        .with_reader(0, |c| {
            let ver: i64 = c.query_row("PRAGMA user_version", [], |r| r.get(0))?;
            let state: String =
                c.query_row("SELECT capture_state FROM requests WHERE id = 1", [], |r| {
                    r.get(0)
                })?;
            Ok((ver, state))
        })
        .unwrap();
    assert_eq!(ver, 5);
    assert_eq!(state, "truncated");
}

#[tokio::test]
async fn migration_v2_to_v3_allows_completed_with_errors_preserving_fk() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("pushup.db");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(include_str!("../src/storage/migrations/001_init.sql"))
            .unwrap();
        conn.execute_batch(include_str!("../src/storage/migrations/002_v1_0_2.sql"))
            .unwrap();
        conn.execute(
            "INSERT INTO fuzz_runs (id, name, target_url, created_at_ms, status)
             VALUES (1, 'old', 'http://127.0.0.1', 1, 'completed')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO fuzz_attempts (run_id, ts_ms, payload_json, status, resp_len, latency_ms)
             VALUES (1, 1, '[]', 200, 0, 1)",
            [],
        )
        .unwrap();
    }

    let engine = StorageEngine::open(dir.path()).unwrap();
    let ver: i64 = engine
        .with_reader(0, |c| c.query_row("PRAGMA user_version", [], |r| r.get(0)))
        .unwrap();
    assert_eq!(ver, 5);

    let fuzzer = pushup::fuzzer::FuzzerEngine::new(
        std::sync::Arc::new(engine),
        false,
        None,
        std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
    );
    let run_id = fuzzer
        .create_run("err-run", "http://127.0.0.1", None)
        .unwrap();
    fuzzer
        .update_run_status(run_id, pushup::storage::FuzzRunStatus::CompletedWithErrors)
        .unwrap();
}

#[tokio::test]
async fn storage_shutdown_flushes_and_joins_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let engine = StorageEngine::open(dir.path()).unwrap();
    engine.shutdown().await.unwrap();
}

#[tokio::test]
async fn gc_preserves_blob_refreshed_within_grace_window() {
    let dir = tempfile::tempdir().unwrap();
    let engine = StorageEngine::open(dir.path()).unwrap();
    let (hash, _) = engine.cas().store_bytes(b"refresh_me").unwrap();
    let path = engine.cas().blob_path(&hash).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(120))
        .unwrap();

    // Re-storing refreshes mtime; even if blobs row is old, file is preserved within 60s grace
    engine.cas().store_bytes(b"refresh_me").unwrap();
    let now = pushup::storage::gc::current_time_ms();
    let conn = rusqlite::Connection::open(engine.db_path()).unwrap();
    conn.execute(
        "INSERT INTO blobs (hash, size_bytes, created_at_ms) VALUES (?1, 10, ?2)",
        rusqlite::params![hash, now - 120_000],
    )
    .unwrap();

    let stats = engine.run_gc(now).unwrap();
    assert_eq!(stats.cas_files_removed, 0);
    assert!(path.exists());
}

#[tokio::test]
async fn parquet_export_redacts_headers_and_writes_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let engine = StorageEngine::open(dir.path()).unwrap();
    let now = pushup::storage::gc::current_time_ms();
    assert!(engine.ingest().try_send_capture(
        CaptureRecord {
            ts_ms: now,
            protocol: "HTTP/1.1".to_owned(),
            host: "example.com".to_owned(),
            method: "GET".to_owned(),
            path: "/secret".to_owned(),
            status: Some(200),
            latency_ms: 4,
            req_headers_json: r#"[["authorization","Bearer secret123"],["x-ok","keep"]]"#
                .to_owned(),
            resp_headers_json: Some(r#"[["set-cookie","sid=abc"]]"#.to_owned()),
            req_blob_hash: None,
            resp_blob_hash: None,
            req_size_bytes: 0,
            resp_size_bytes: 0,
            is_truncated: false,
            capture_state: CaptureState::Complete,
            error_text: None,
        },
        None,
        None,
        None,
        None,
        512,
    ));
    engine.ingest().flush().await.unwrap();

    let out = dir.path().join("redacted.parquet");
    let cfg = ExportConfig {
        source: ExportSource::Proxy,
        body_mode: BodyMode::HashOnly,
        redact_headers: vec!["authorization".to_owned(), "set-cookie".to_owned()],
        strict: false,
    };
    let stats = ParquetExporter::export(&engine, &out, &cfg).unwrap();
    assert_eq!(stats.rows_exported, 1);

    let reader = SerializedFileReader::new(File::open(&out).unwrap()).unwrap();
    let row = reader.get_row_iter(None).unwrap().next().unwrap().unwrap();
    let row_str = format!("{row:?}");
    assert!(!row_str.contains("secret123"));
    assert!(!row_str.contains("sid=abc"));
    assert!(row_str.contains("[REDACTED]"));
    assert!(row_str.contains("keep"));

    let manifest_path = dir.path().join("redacted.parquet.manifest.json");
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    assert_eq!(manifest["schema_version"], "3");
    assert_eq!(manifest["rows_exported"], 1);
    assert!(manifest["parquet_blake3"].as_str().unwrap().len() == 64);
}

#[tokio::test]
async fn crash_recovery_marks_running_fuzz_runs_failed_and_cas_verify_blob() {
    let dir = tempfile::tempdir().unwrap();
    let hash = {
        let engine = StorageEngine::open(dir.path()).unwrap();
        let (h, _) = engine.cas().store_bytes(b"verify_integrity").unwrap();
        assert!(engine.cas().verify_blob(&h).unwrap());

        let conn = rusqlite::Connection::open(engine.db_path()).unwrap();
        conn.execute(
            "INSERT INTO fuzz_runs (name, target_url, created_at_ms, status)
             VALUES ('crashed', 'http://127.0.0.1', 1, 'running')",
            [],
        )
        .unwrap();
        h
    };

    // Corrupt blob and reopen storage
    let blob_path = pushup::storage::cas::CasStore::open(dir.path())
        .unwrap()
        .blob_path(&hash)
        .unwrap();
    std::fs::write(&blob_path, b"corrupted").unwrap();

    let reopened = StorageEngine::open(dir.path()).unwrap();
    let status: String = reopened
        .with_reader(0, |c| {
            c.query_row(
                "SELECT status FROM fuzz_runs WHERE name = 'crashed'",
                [],
                |r| r.get(0),
            )
        })
        .unwrap();
    assert_eq!(status, "failed");
    assert!(!reopened.cas().verify_blob(&hash).unwrap());
}
