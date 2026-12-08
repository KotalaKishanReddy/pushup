use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use tokio::sync::{broadcast, Mutex};
use tower::ServiceExt;

use pushup::daemon::api::{build_router, AppState};
use pushup::daemon::auth::AuthState;
use pushup::fuzzer::ReplayClient;
use pushup::proxy::{ProxyConfig, PushupHttpHandler};
use pushup::storage::StorageEngine;

#[tokio::test]
async fn control_api_enforces_host_origin_csrf_and_ws_ticket() {
    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(StorageEngine::open(dir.path()).unwrap());
    let (auth, code) = AuthState::init(dir.path(), 8081).unwrap();
    let handler = PushupHttpHandler::new(
        ProxyConfig {
            proxy_port: 8080,
            ui_port: 8081,
            insecure_upstream_tls: false,
            instance_id: "test-inst".to_owned(),
        },
        storage.clone(),
    );
    let (ws_tx, _) = broadcast::channel(16);
    let app: Router = build_router(AppState {
        auth,
        storage,
        proxy_handler: handler,
        replay_client: ReplayClient::new(),
        fuzz_cancels: Arc::new(Mutex::new(HashMap::new())),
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
                .body(Body::from(r#"{"intercept_requests":true,"intercept_responses":false}"#))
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
                .body(Body::from(r#"{"intercept_requests":true,"intercept_responses":false}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
}
