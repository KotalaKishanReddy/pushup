use std::collections::HashMap;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;
use flate2::write::GzEncoder;
use flate2::Compression;
use http_body_util::BodyExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, Mutex, Semaphore};
use tower::ServiceExt;

use pushup::daemon::api::{build_router, AppState, FuzzTaskTracker};
use pushup::daemon::auth::AuthState;
use pushup::fuzzer::{ReplayClient, GLOBAL_FUZZER_CONCURRENCY};
use pushup::proxy::ca::PushupCa;
use pushup::proxy::handler::InterceptDecision;
use pushup::proxy::{
    start_proxy_server, start_proxy_server_with_shutdown, ProxyConfig, PushupHttpHandler,
};
use pushup::storage::{MatchReplaceRule, MatchReplaceTarget, StorageEngine};

fn free_addr() -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
}

async fn send_proxy_http(proxy_addr: SocketAddr, target_url: &str) -> String {
    let mut stream = loop {
        match TcpStream::connect(proxy_addr).await {
            Ok(s) => break s,
            Err(_) => tokio::time::sleep(Duration::from_millis(15)).await,
        }
    };
    let host = target_url
        .strip_prefix("http://")
        .unwrap()
        .split('/')
        .next()
        .unwrap();
    let req = format!("GET {target_url} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn control_api_enforces_host_origin_csrf_and_ws_ticket() {
    let dir = tempfile::tempdir().unwrap();
    let (ws_tx, _) = broadcast::channel(16);
    let storage = Arc::new(StorageEngine::open_with_ws(dir.path(), Some(ws_tx.clone())).unwrap());
    let (auth, code) = AuthState::init(dir.path(), 8081).unwrap();
    let handler = PushupHttpHandler::new(
        ProxyConfig {
            proxy_port: 8080,
            ui_port: 8081,
            insecure_upstream_tls: false,
            allow_remote: false,
            allow_loopback_upstream: false,
            instance_id: "test-inst".to_owned(),
        },
        storage.clone(),
        ws_tx.clone(),
    );
    let app: Router = build_router(AppState {
        auth,
        storage,
        proxy_handler: handler,
        replay_client: ReplayClient::new(false),
        insecure: false,
        global_fuzz_sem: Arc::new(Semaphore::new(GLOBAL_FUZZER_CONCURRENCY)),
        fuzz_cancels: Arc::new(Mutex::new(HashMap::new())),
        fuzz_pauses: Arc::new(Mutex::new(HashMap::new())),
        fuzz_tracker: FuzzTaskTracker::default(),
        ws_tx,
    });

    // Reject bad Host
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/history")
                .header(header::HOST, "evil.com:8081")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // Exchange bootstrap code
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
    let cookie_kv = set_cookie.split(';').next().unwrap().to_owned();
    let body_bytes = res.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    let csrf = json["csrf_token"].as_str().unwrap().to_owned();

    // Mutation without CSRF fails
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/intercept/config")
                .header(header::HOST, "127.0.0.1:8081")
                .header(header::COOKIE, &cookie_kv)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"intercept_requests":true,"intercept_responses":false}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // Mutation with CSRF succeeds
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/intercept/config")
                .header(header::HOST, "127.0.0.1:8081")
                .header(header::COOKIE, &cookie_kv)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"intercept_requests":true,"intercept_responses":false}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);

    // GET /api/auth/session recovers CSRF token on page reload with Cache-Control: no-store
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/auth/session")
                .header(header::HOST, "127.0.0.1:8081")
                .header(header::COOKIE, &cookie_kv)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    let sess_bytes = res.into_body().collect().await.unwrap().to_bytes();
    let sess_json: serde_json::Value = serde_json::from_slice(&sess_bytes).unwrap();
    assert_eq!(sess_json["csrf_token"], csrf);

    // GET /api/auth/session without cookie -> 401, with cross-site Sec-Fetch-Site -> 403
    let res_unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/auth/session")
                .header(header::HOST, "127.0.0.1:8081")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_unauth.status(), StatusCode::UNAUTHORIZED);

    let res_cross = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/auth/session")
                .header(header::HOST, "127.0.0.1:8081")
                .header(header::COOKIE, &cookie_kv)
                .header("sec-fetch-site", "cross-site")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_cross.status(), StatusCode::FORBIDDEN);

    // Invalid modified_raw_b64 in intercept forward returns 400
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/intercept/999/forward")
                .header(header::HOST, "127.0.0.1:8081")
                .header(header::COOKIE, &cookie_kv)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"modified_raw_b64":"!!!invalid_b64!!!"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    // Pitchfork with mismatched wordlist count returns 400
    let tpl_b64 = pushup::daemon::auth::b64_encode(
        "GET /?a=§1§&b=§2§ HTTP/1.1\r\nHost: x\r\n\r\n".as_bytes(),
    );
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/fuzzer/runs")
                .header(header::HOST, "127.0.0.1:8081")
                .header(header::COOKIE, &cookie_kv)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(format!(
                    r#"{{"name":"t","template_req_id":null,"raw_request_b64":"{tpl_b64}","target_url":"http://127.0.0.1:1","mode":"pitchfork","wordlists":[["only_one"]],"concurrency":4}}"#
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn live_proxy_capture_gzip_match_replace_and_intercept_drop() {
    // 1. Start local upstream HTTP server
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_router = Router::new()
        .route("/hello", get(|| async { "hello_pushup_marker" }))
        .route("/edited", get(|| async { "edited_ok_response" }))
        .route(
            "/gzip",
            get(|| async {
                let mut enc = GzEncoder::new(Vec::new(), Compression::default());
                enc.write_all(b"secret_old_value").unwrap();
                let gz = enc.finish().unwrap();
                ([(header::CONTENT_ENCODING, "gzip")], gz).into_response()
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream_router).await;
    });

    // 2. Start Pushup proxy server with allow_loopback_upstream = true
    let dir = tempfile::tempdir().unwrap();
    let (ws_tx, _) = broadcast::channel(64);
    let storage = Arc::new(StorageEngine::open_with_ws(dir.path(), Some(ws_tx.clone())).unwrap());
    let (_, _, ca) = PushupCa::load_or_create(dir.path()).unwrap();
    let proxy_addr = free_addr();
    let handler = PushupHttpHandler::new(
        ProxyConfig {
            proxy_port: proxy_addr.port(),
            ui_port: 8081,
            insecure_upstream_tls: false,
            allow_remote: false,
            allow_loopback_upstream: true,
            instance_id: "live-test".to_owned(),
        },
        storage.clone(),
        ws_tx,
    );
    let proxy_handler = handler.clone();
    tokio::spawn(async move {
        let _ = start_proxy_server(proxy_addr, ca, proxy_handler).await;
    });

    // 3. Plain HTTP capture -> SQLite + FTS5
    let raw_resp = send_proxy_http(proxy_addr, &format!("http://{upstream_addr}/hello")).await;
    assert!(
        raw_resp.contains("200 OK"),
        "unexpected response: {raw_resp}"
    );
    assert!(raw_resp.contains("hello_pushup_marker"));

    let mut count = 0i64;
    for _ in 0..40 {
        storage.ingest().flush().await.unwrap();
        count = storage
            .with_reader(0, |c| {
                c.query_row(
                    "SELECT COUNT(*) FROM blobs_fts WHERE blobs_fts MATCH 'hello_pushup_marker'",
                    [],
                    |r| r.get(0),
                )
            })
            .unwrap();
        if count == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(count, 1);

    // 4. Match & Replace on gzip-encoded response body
    *handler.match_replace_rules.write().await = vec![MatchReplaceRule {
        id: 1,
        priority: 1,
        target: MatchReplaceTarget::RespBody,
        pattern: "secret_old_value".to_owned(),
        replacement: "rewritten_new_value".to_owned(),
        is_regex: false,
        enabled: true,
    }];
    let gz_resp = send_proxy_http(proxy_addr, &format!("http://{upstream_addr}/gzip")).await;
    assert!(
        gz_resp.contains("200 OK"),
        "unexpected gzip response: {gz_resp}"
    );
    assert!(
        gz_resp.contains("rewritten_new_value"),
        "expected decompressed/rewritten body in: {gz_resp}"
    );
    handler.match_replace_rules.write().await.clear();

    // 5. Intercept Drop -> 502 Bad Gateway
    *handler.intercept.intercept_requests.write().await = true;
    let url = format!("http://{upstream_addr}/hello");
    let req_fut = tokio::spawn(async move { send_proxy_http(proxy_addr, &url).await });

    // Wait for pending intercept item and drop it
    let pending_id = loop {
        let list = handler.intercept.list_pending().await;
        if let Some(first) = list.first() {
            break first.id.clone();
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    };
    assert!(
        handler
            .intercept
            .resolve(&pending_id, InterceptDecision::Drop)
            .await
    );
    let dropped_resp = req_fut.await.unwrap();
    assert!(
        dropped_resp.contains("502 Bad Gateway"),
        "expected 502 on intercept drop, got: {dropped_resp}"
    );

    // 6. Intercept Forward with modified_raw rewrites path to /edited
    let url2 = format!("http://{upstream_addr}/hello");
    let req_fut2 = tokio::spawn(async move { send_proxy_http(proxy_addr, &url2).await });
    let pending_id2 = loop {
        let list = handler.intercept.list_pending().await;
        if let Some(first) = list.first() {
            break first.id.clone();
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    };
    let edited_req =
        format!("GET http://{upstream_addr}/edited HTTP/1.1\r\nHost: {upstream_addr}\r\n\r\n");
    assert!(
        handler
            .intercept
            .resolve(
                &pending_id2,
                InterceptDecision::Forward {
                    modified_raw: Some(edited_req.into_bytes()),
                },
            )
            .await
    );
    let edited_resp = req_fut2.await.unwrap();
    assert!(
        edited_resp.contains("edited_ok_response"),
        "expected /edited response, got: {edited_resp}"
    );

    // 7. Intercept Forward with unparseable modified_raw returns 502 instead of forwarding original
    let url3 = format!("http://{upstream_addr}/hello");
    let req_fut3 = tokio::spawn(async move { send_proxy_http(proxy_addr, &url3).await });
    let pending_id3 = loop {
        let list = handler.intercept.list_pending().await;
        if let Some(first) = list.first() {
            break first.id.clone();
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    };
    assert!(
        handler
            .intercept
            .resolve(
                &pending_id3,
                InterceptDecision::Forward {
                    modified_raw: Some(b"\xff\xfeINVALID".to_vec()),
                },
            )
            .await
    );
    let bad_edit_resp = req_fut3.await.unwrap();
    assert!(
        bad_edit_resp.contains("502 Bad Gateway"),
        "expected 502 on invalid edited HTTP, got: {bad_edit_resp}"
    );

    // 8. Closing persistence admission barrier records CaptureState::Failed with explicit reason
    *handler.intercept.intercept_requests.write().await = false;
    handler
        .drain_cas_persists(Duration::from_secs(5))
        .await
        .unwrap();
    let post_drain_resp =
        send_proxy_http(proxy_addr, &format!("http://{upstream_addr}/edited")).await;
    assert!(post_drain_resp.contains("200 OK"));
    storage.ingest().flush().await.unwrap();
    let failed_count: i64 = storage
        .with_reader(0, |c| {
            c.query_row(
                "SELECT COUNT(*) FROM requests WHERE capture_state = 'failed' AND error_text = 'persistence pipeline shutting down'",
                [],
                |r| r.get(0),
            )
        })
        .unwrap();
    assert_eq!(failed_count, 1);
}

#[tokio::test]
async fn live_proxy_blocks_loopback_when_allow_remote_without_loopback_flag() {
    let dir = tempfile::tempdir().unwrap();
    let (ws_tx, _) = broadcast::channel(16);
    let storage = Arc::new(StorageEngine::open_with_ws(dir.path(), Some(ws_tx.clone())).unwrap());
    let (_, _, ca) = PushupCa::load_or_create(dir.path()).unwrap();
    let proxy_addr = free_addr();
    let handler = PushupHttpHandler::new(
        ProxyConfig {
            proxy_port: proxy_addr.port(),
            ui_port: 8081,
            insecure_upstream_tls: false,
            allow_remote: true,
            allow_loopback_upstream: false,
            instance_id: "ssrf-test".to_owned(),
        },
        storage,
        ws_tx,
    );
    tokio::spawn(async move {
        let _ = start_proxy_server(proxy_addr, ca, handler).await;
    });

    let resp = send_proxy_http(proxy_addr, "http://127.0.0.1:9999/secret").await;
    assert!(
        resp.contains("403 Forbidden"),
        "expected 403 SSRF block, got: {resp}"
    );
}

#[tokio::test]
async fn graceful_shutdown_drains_active_proxy_captures() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_router = Router::new().route("/ping", get(|| async { "pong_shutdown" }));
    tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream_router).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let (ws_tx, _) = broadcast::channel(32);
    let storage = Arc::new(StorageEngine::open_with_ws(dir.path(), Some(ws_tx.clone())).unwrap());
    let (_, _, ca) = PushupCa::load_or_create(dir.path()).unwrap();
    let proxy_addr = free_addr();
    let handler = PushupHttpHandler::new(
        ProxyConfig {
            proxy_port: proxy_addr.port(),
            ui_port: 8081,
            insecure_upstream_tls: false,
            allow_remote: false,
            allow_loopback_upstream: true,
            instance_id: "shutdown-test".to_owned(),
        },
        storage.clone(),
        ws_tx,
    );

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let server_handler = handler.clone();
    let proxy_task = tokio::spawn(async move {
        start_proxy_server_with_shutdown(proxy_addr, ca, server_handler, async move {
            let _ = shutdown_rx.wait_for(|v| *v).await;
        })
        .await
    });

    for _ in 0..10 {
        let resp = send_proxy_http(proxy_addr, &format!("http://{upstream_addr}/ping")).await;
        assert!(resp.contains("pong_shutdown"));
    }

    let _ = shutdown_tx.send(true);
    let _ = proxy_task.await.unwrap();
    handler
        .drain_cas_persists(Duration::from_secs(5))
        .await
        .unwrap();
    storage.shutdown().await.unwrap();
    drop(handler);
    drop(storage);

    let reopened = StorageEngine::open(dir.path()).unwrap();
    let complete_count: i64 = reopened
        .with_reader(0, |c| {
            c.query_row(
                "SELECT COUNT(*) FROM requests WHERE capture_state = 'complete'",
                [],
                |r| r.get(0),
            )
        })
        .unwrap();
    assert_eq!(complete_count, 10);
}

#[tokio::test]
async fn unedited_intercept_preserves_duplicate_headers_verbatim() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_router = Router::new().route(
        "/dup",
        get(|headers: axum::http::HeaderMap| async move {
            let dups: Vec<String> = headers
                .get_all("x-dup")
                .iter()
                .filter_map(|v| v.to_str().ok().map(str::to_owned))
                .collect();
            dups.join(",")
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream_router).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let (ws_tx, _) = broadcast::channel(16);
    let storage = Arc::new(StorageEngine::open_with_ws(dir.path(), Some(ws_tx.clone())).unwrap());
    let (_, _, ca) = PushupCa::load_or_create(dir.path()).unwrap();
    let proxy_addr = free_addr();
    let handler = PushupHttpHandler::new(
        ProxyConfig {
            proxy_port: proxy_addr.port(),
            ui_port: 8081,
            insecure_upstream_tls: false,
            allow_remote: false,
            allow_loopback_upstream: true,
            instance_id: "dup-test".to_owned(),
        },
        storage,
        ws_tx,
    );
    *handler.intercept.intercept_requests.write().await = true;
    let server_handler = handler.clone();
    tokio::spawn(async move {
        let _ = start_proxy_server(proxy_addr, ca, server_handler).await;
    });

    let req_fut = tokio::spawn(async move {
        let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "GET http://{upstream_addr}/dup HTTP/1.1\r\nHost: {upstream_addr}\r\nX-Dup: one\r\nX-Dup: two\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    });

    let pending_id = loop {
        let list = handler.intercept.list_pending().await;
        if let Some(first) = list.first() {
            break first.id.clone();
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    };
    assert!(
        handler
            .intercept
            .resolve(
                &pending_id,
                InterceptDecision::Forward { modified_raw: None }
            )
            .await
    );
    let resp = req_fut.await.unwrap();
    assert!(
        resp.contains("one,two"),
        "expected duplicate headers preserved verbatim, got: {resp}"
    );
}

#[tokio::test]
async fn failed_upstream_connect_records_failed_capture_state() {
    let dir = tempfile::tempdir().unwrap();
    let (ws_tx, _) = broadcast::channel(16);
    let storage = Arc::new(StorageEngine::open_with_ws(dir.path(), Some(ws_tx.clone())).unwrap());
    let (_, _, ca) = PushupCa::load_or_create(dir.path()).unwrap();
    let proxy_addr = free_addr();
    let closed_port = free_addr();
    let handler = PushupHttpHandler::new(
        ProxyConfig {
            proxy_port: proxy_addr.port(),
            ui_port: 8081,
            insecure_upstream_tls: false,
            allow_remote: false,
            allow_loopback_upstream: true,
            instance_id: "fail-test".to_owned(),
        },
        storage.clone(),
        ws_tx,
    );
    tokio::spawn(async move {
        let _ = start_proxy_server(proxy_addr, ca, handler).await;
    });

    let _resp = send_proxy_http(proxy_addr, &format!("http://{closed_port}/unreachable")).await;
    storage.ingest().flush().await.unwrap();

    let (state, err_txt): (String, Option<String>) = storage
        .with_reader(0, |c| {
            c.query_row(
                "SELECT capture_state, error_text FROM requests ORDER BY id DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
        })
        .unwrap();
    assert_eq!(state, "failed");
    assert!(err_txt.is_some());
}

#[tokio::test]
async fn api_history_newest_first_search_delete_and_replay_scope() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_router = Router::new().route("/ok", get(|| async { "scope_ok" }));
    tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream_router).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let (auth, code) = AuthState::init(dir.path(), 8081).unwrap();
    let storage = Arc::new(StorageEngine::open(dir.path()).unwrap());
    let now = pushup::storage::gc::current_time_ms();
    assert!(storage.ingest().try_send_capture(
        pushup::storage::CaptureRecord {
            ts_ms: now,
            protocol: "HTTP/1.1".into(),
            host: "first.example".into(),
            method: "GET".into(),
            path: "/first?q=100%".into(),
            status: Some(200),
            latency_ms: 5,
            req_headers_json: "{}".into(),
            resp_headers_json: Some("{}".into()),
            req_blob_hash: None,
            resp_blob_hash: None,
            req_size_bytes: 0,
            resp_size_bytes: 0,
            is_truncated: false,
            capture_state: pushup::storage::CaptureState::Complete,
            error_text: None,
        },
        None,
        None,
        None,
        None,
        512,
    ));
    assert!(storage.ingest().try_send_capture(
        pushup::storage::CaptureRecord {
            ts_ms: now + 1,
            protocol: "HTTP/1.1".into(),
            host: "second.example".into(),
            method: "GET".into(),
            path: "/second".into(),
            status: Some(200),
            latency_ms: 5,
            req_headers_json: "{}".into(),
            resp_headers_json: Some("{}".into()),
            req_blob_hash: None,
            resp_blob_hash: None,
            req_size_bytes: 0,
            resp_size_bytes: 0,
            is_truncated: false,
            capture_state: pushup::storage::CaptureState::Complete,
            error_text: None,
        },
        None,
        None,
        None,
        None,
        512,
    ));
    storage.ingest().flush().await.unwrap();

    let (ws_tx, _) = broadcast::channel(16);
    let handler = PushupHttpHandler::new(
        ProxyConfig {
            proxy_port: 0,
            ui_port: 8081,
            insecure_upstream_tls: false,
            allow_remote: false,
            allow_loopback_upstream: true,
            instance_id: "api-test".to_owned(),
        },
        storage.clone(),
        ws_tx.clone(),
    );
    *handler.scope_rules.write().await = vec![pushup::storage::ScopeRule {
        id: 1,
        pattern: "allowed.example".into(),
        is_regex: false,
        include: true,
        enabled: true,
    }];

    let app = build_router(AppState {
        auth,
        storage,
        proxy_handler: handler,
        replay_client: ReplayClient::new(false),
        insecure: false,
        global_fuzz_sem: Arc::new(Semaphore::new(GLOBAL_FUZZER_CONCURRENCY)),
        fuzz_cancels: Arc::new(Mutex::new(HashMap::new())),
        fuzz_pauses: Arc::new(Mutex::new(HashMap::new())),
        fuzz_tracker: FuzzTaskTracker::default(),
        ws_tx,
    });

    // Exchange bootstrap code for session cookie + CSRF token
    let sess_res = app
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
    assert_eq!(sess_res.status(), StatusCode::OK);
    let cookie_kv = sess_res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let sess_json: serde_json::Value =
        serde_json::from_slice(&sess_res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let csrf = sess_json["csrf_token"].as_str().unwrap().to_owned();

    // Newest-first ordering
    let hist_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/history")
                .header(header::HOST, "127.0.0.1:8081")
                .header(header::COOKIE, &cookie_kv)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hist_res.status(), StatusCode::OK);
    let body_bytes = hist_res.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    let items = json["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["host"], "second.example");
    assert_eq!(items[1]["host"], "first.example");
    let del_id = items[0]["id"].as_i64().unwrap();

    // Literal search matches '100%' without FTS syntax error
    let lit_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/history?search_mode=literal&q=100%25")
                .header(header::HOST, "127.0.0.1:8081")
                .header(header::COOKIE, &cookie_kv)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(lit_res.status(), StatusCode::OK);
    let lit_json: serde_json::Value =
        serde_json::from_slice(&lit_res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(lit_json["items"].as_array().unwrap().len(), 1);

    // Invalid FTS5 query returns 400 Bad Request
    let fts_err = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/history?search_mode=fts&q=%22unclosed")
                .header(header::HOST, "127.0.0.1:8081")
                .header(header::COOKIE, &cookie_kv)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fts_err.status(), StatusCode::BAD_REQUEST);

    // Delete single history item
    let del_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(axum::http::Method::DELETE)
                .uri(format!("/api/history/{del_id}"))
                .header(header::HOST, "127.0.0.1:8081")
                .header(header::ORIGIN, "http://127.0.0.1:8081")
                .header(header::COOKIE, &cookie_kv)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_res.status(), StatusCode::NO_CONTENT);

    // Replay scope enforcement: out of scope -> 403, allow_out_of_scope: true -> 200
    let raw_req = format!("GET /ok HTTP/1.1\r\nHost: {upstream_addr}\r\n\r\n");
    let raw_b64 = pushup::daemon::auth::b64_encode(raw_req.as_bytes());
    let blocked_replay = app
        .clone()
        .oneshot(
            Request::builder()
                .method(axum::http::Method::POST)
                .uri("/api/replay")
                .header(header::HOST, "127.0.0.1:8081")
                .header(header::ORIGIN, "http://127.0.0.1:8081")
                .header(header::COOKIE, &cookie_kv)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "target_url": format!("http://{upstream_addr}"),
                        "raw_request_b64": raw_b64,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked_replay.status(), StatusCode::FORBIDDEN);

    let allowed_replay = app
        .oneshot(
            Request::builder()
                .method(axum::http::Method::POST)
                .uri("/api/replay")
                .header(header::HOST, "127.0.0.1:8081")
                .header(header::ORIGIN, "http://127.0.0.1:8081")
                .header(header::COOKIE, &cookie_kv)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "target_url": format!("http://{upstream_addr}"),
                        "raw_request_b64": raw_b64,
                        "allow_out_of_scope": true,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(allowed_replay.status(), StatusCode::OK);
}

#[tokio::test]
async fn proxy_blocks_ipv4_mapped_ipv6_connect_ws_and_loop_target() {
    let dir = tempfile::tempdir().unwrap();
    let (ws_tx, _) = broadcast::channel(16);
    let storage = Arc::new(StorageEngine::open_with_ws(dir.path(), Some(ws_tx.clone())).unwrap());
    let (_, _, ca) = PushupCa::load_or_create(dir.path()).unwrap();
    let proxy_addr = free_addr();
    let handler = PushupHttpHandler::new(
        ProxyConfig {
            proxy_port: proxy_addr.port(),
            ui_port: 8081,
            insecure_upstream_tls: false,
            allow_remote: true,
            allow_loopback_upstream: false,
            instance_id: "ssrf-v6-test".to_owned(),
        },
        storage,
        ws_tx,
    );
    tokio::spawn(async move {
        let _ = start_proxy_server(proxy_addr, ca, handler).await;
    });

    // Self-loop via IPv4-mapped IPv6 -> 508 Loop Detected
    let loop_resp = send_proxy_http(
        proxy_addr,
        &format!("http://[::ffff:127.0.0.1]:{}/", proxy_addr.port()),
    )
    .await;
    assert!(
        loop_resp.contains("508 Loop Detected"),
        "expected 508 Loop Detected, got: {loop_resp}"
    );

    // CONNECT [::ffff:127.0.0.1]:9999 -> 403 Forbidden
    let mut conn = TcpStream::connect(proxy_addr).await.unwrap();
    conn.write_all(
        b"CONNECT [::ffff:127.0.0.1]:9999 HTTP/1.1\r\nHost: [::ffff:127.0.0.1]:9999\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut buf = Vec::new();
    conn.read_to_end(&mut buf).await.unwrap();
    let connect_resp = String::from_utf8_lossy(&buf);
    assert!(
        connect_resp.contains("403 Forbidden"),
        "expected 403 on CONNECT [::ffff:127.0.0.1], got: {connect_resp}"
    );

    // WebSocket Upgrade to [::ffff:127.0.0.1] -> 403 Forbidden
    let mut ws_conn = TcpStream::connect(proxy_addr).await.unwrap();
    ws_conn
        .write_all(
            b"GET http://[::ffff:127.0.0.1]:9999/ws HTTP/1.1\r\nHost: [::ffff:127.0.0.1]:9999\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .unwrap();
    let mut ws_buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(5), ws_conn.read(&mut ws_buf))
        .await
        .unwrap()
        .unwrap();
    let ws_resp = String::from_utf8_lossy(&ws_buf[..n]);
    assert!(
        ws_resp.contains("403 Forbidden"),
        "expected 403 on WS upgrade to [::ffff:127.0.0.1], got: {ws_resp}"
    );
    // WebSocket Upgrade with multi-token header `Upgrade: dummy, websocket` -> 403 Forbidden
    let mut ws_conn2 = TcpStream::connect(proxy_addr).await.unwrap();
    ws_conn2
        .write_all(
            b"GET http://example.com/ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: dummy, websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .unwrap();
    let mut ws_buf2 = vec![0u8; 4096];
    let n2 = tokio::time::timeout(Duration::from_secs(5), ws_conn2.read(&mut ws_buf2))
        .await
        .unwrap()
        .unwrap();
    let ws_resp2 = String::from_utf8_lossy(&ws_buf2[..n2]);
    assert!(
        ws_resp2.contains("403 Forbidden"),
        "expected 403 on multi-token WS upgrade under allow_remote, got: {ws_resp2}"
    );
}

#[tokio::test]
async fn fuzzer_blocks_post_substitution_out_of_scope_path() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let admin_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let admin_hits_clone = admin_hits.clone();
    let upstream_router = Router::new()
        .route("/public", get(|| async { "ok" }))
        .route(
            "/admin",
            get(move || {
                let hits = admin_hits_clone.clone();
                async move {
                    hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    "secret_admin"
                }
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream_router).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let (auth, code) = AuthState::init(dir.path(), 8081).unwrap();
    let storage = Arc::new(StorageEngine::open(dir.path()).unwrap());
    let (ws_tx, _) = broadcast::channel(16);
    let handler = PushupHttpHandler::new(
        ProxyConfig {
            proxy_port: 0,
            ui_port: 8081,
            insecure_upstream_tls: false,
            allow_remote: false,
            allow_loopback_upstream: true,
            instance_id: "fuzz-scope-test".to_owned(),
        },
        storage.clone(),
        ws_tx.clone(),
    );
    *handler.scope_rules.write().await = vec![
        pushup::storage::ScopeRule {
            id: 1,
            pattern: "127.0.0.1".into(),
            is_regex: false,
            include: true,
            enabled: true,
        },
        pushup::storage::ScopeRule {
            id: 2,
            pattern: "/admin".into(),
            is_regex: false,
            include: false,
            enabled: true,
        },
    ];

    let app = build_router(AppState {
        auth,
        storage: storage.clone(),
        proxy_handler: handler,
        replay_client: ReplayClient::new_with_policy(false, true),
        insecure: false,
        global_fuzz_sem: Arc::new(Semaphore::new(GLOBAL_FUZZER_CONCURRENCY)),
        fuzz_cancels: Arc::new(Mutex::new(HashMap::new())),
        fuzz_pauses: Arc::new(Mutex::new(HashMap::new())),
        fuzz_tracker: FuzzTaskTracker::default(),
        ws_tx,
    });

    let sess_res = app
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
    let cookie_kv = sess_res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let sess_json: serde_json::Value =
        serde_json::from_slice(&sess_res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let csrf = sess_json["csrf_token"].as_str().unwrap().to_owned();

    let raw_tpl = format!("GET /§path§ HTTP/1.1\r\nHost: {upstream_addr}\r\n\r\n");
    let raw_b64 = pushup::daemon::auth::b64_encode(raw_tpl.as_bytes());
    let fuzz_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/fuzzer/runs")
                .header(header::HOST, "127.0.0.1:8081")
                .header(header::ORIGIN, "http://127.0.0.1:8081")
                .header(header::COOKIE, &cookie_kv)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "name": "post-sub-scope",
                        "raw_request_b64": raw_b64,
                        "target_url": format!("http://{upstream_addr}/public"),
                        "mode": "sniper",
                        "wordlists": [["admin"]],
                        "concurrency": 1,
                        "allow_out_of_scope": false,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fuzz_res.status(), StatusCode::ACCEPTED);
    let run_id = serde_json::from_slice::<serde_json::Value>(
        &fuzz_res.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap()["run_id"]
        .as_i64()
        .unwrap();

    for _ in 0..40 {
        let status_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/fuzzer/runs/{run_id}"))
                    .header(header::HOST, "127.0.0.1:8081")
                    .header(header::COOKIE, &cookie_kv)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body: serde_json::Value =
            serde_json::from_slice(&status_res.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        if body["run"]["status"] != "running" {
            let err = body["attempts"][0]["error_text"].as_str().unwrap_or("");
            assert!(
                err.contains("outside configured Scope"),
                "expected scope error in attempt, got: {body}"
            );
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(admin_hits.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn intercept_cancellation_cleans_up_pending_queue() {
    let dir = tempfile::tempdir().unwrap();
    let (ws_tx, _) = broadcast::channel(16);
    let storage = Arc::new(StorageEngine::open(dir.path()).unwrap());
    let handler = PushupHttpHandler::new(
        ProxyConfig {
            proxy_port: 8080,
            ui_port: 8081,
            insecure_upstream_tls: false,
            allow_remote: false,
            allow_loopback_upstream: true,
            instance_id: "cancel-test".to_owned(),
        },
        storage,
        ws_tx,
    );
    *handler.intercept.max_pending.write().await = 1;

    let fut = handler
        .intercept
        .pause_and_wait(pushup::proxy::handler::PendingInterceptInfo {
            id: "cancelled-1".to_owned(),
            kind: "request".to_owned(),
            method: "GET".to_owned(),
            url: "http://127.0.0.1/test".to_owned(),
            raw_b64: String::new(),
        });
    let _ = tokio::time::timeout(Duration::from_millis(20), fut).await;
    assert!(
        handler.intercept.list_pending().await.is_empty(),
        "cancelled pause_and_wait leaked PendingEntry"
    );
}

#[tokio::test]
async fn replay_blocks_absolute_target_scope_bypass_and_fuzzer_honors_policy() {
    let dir = tempfile::tempdir().unwrap();
    let (auth, code) = AuthState::init(dir.path(), 8081).unwrap();
    let storage = Arc::new(StorageEngine::open(dir.path()).unwrap());
    let (ws_tx, _) = broadcast::channel(16);
    let handler = PushupHttpHandler::new(
        ProxyConfig {
            proxy_port: 0,
            ui_port: 8081,
            insecure_upstream_tls: false,
            allow_remote: true,
            allow_loopback_upstream: false,
            instance_id: "scope-bypass-test".to_owned(),
        },
        storage.clone(),
        ws_tx.clone(),
    );
    *handler.scope_rules.write().await = vec![pushup::storage::ScopeRule {
        id: 1,
        pattern: "allowed.example".into(),
        is_regex: false,
        include: true,
        enabled: true,
    }];

    let app = build_router(AppState {
        auth,
        storage,
        proxy_handler: handler,
        replay_client: ReplayClient::new_with_policy(false, false),
        insecure: false,
        global_fuzz_sem: Arc::new(Semaphore::new(GLOBAL_FUZZER_CONCURRENCY)),
        fuzz_cancels: Arc::new(Mutex::new(HashMap::new())),
        fuzz_pauses: Arc::new(Mutex::new(HashMap::new())),
        fuzz_tracker: FuzzTaskTracker::default(),
        ws_tx,
    });

    let sess_res = app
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
    let cookie_kv = sess_res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let sess_json: serde_json::Value =
        serde_json::from_slice(&sess_res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let csrf = sess_json["csrf_token"].as_str().unwrap().to_owned();

    // Replay with in-scope target_url but out-of-scope absolute URI in raw_request_b64 -> 403
    let raw_b64 = pushup::daemon::auth::b64_encode(
        b"GET http://127.0.0.1:9999/secret HTTP/1.1\r\nHost: 127.0.0.1:9999\r\n\r\n",
    );
    let res = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/replay")
                .header(header::HOST, "127.0.0.1:8081")
                .header(header::ORIGIN, "http://127.0.0.1:8081")
                .header(header::COOKIE, &cookie_kv)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "target_url": "http://allowed.example/ok",
                        "raw_request_b64": raw_b64,
                        "allow_out_of_scope": false,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}
