use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use rusqlite::params;
use rust_embed::Embed;
use serde::Deserialize;
use tokio::sync::{broadcast, watch, Mutex, Notify, Semaphore};

use crate::fuzzer::{
    extract_marker_defaults, planned_attempts, AttackMode, FuzzJobSpec, FuzzerEngine, ReplayClient,
    MAX_ACTIVE_FUZZ_RUNS, MAX_FUZZ_ATTEMPTS_PER_RUN, MAX_WORDLIST_ENTRIES,
};
use crate::proxy::handler::{is_in_scope, InterceptDecision, InterceptState};
use crate::proxy::PushupHttpHandler;
use crate::storage::{
    CaptureState, CaptureSummary, FuzzAttemptRecord, MatchReplaceRule, ScopeRule, StorageEngine,
};

use super::auth::{b64_decode, b64_encode, AuthState, SESSION_COOKIE_NAME};

#[derive(Embed)]
#[folder = "ui/"]
struct UiAssets;

#[derive(Clone, Default)]
pub struct FuzzTaskTracker {
    active: Arc<AtomicUsize>,
    done: Arc<Notify>,
}

impl FuzzTaskTracker {
    fn enter(&self) -> FuzzTaskGuard {
        self.active.fetch_add(1, Ordering::SeqCst);
        FuzzTaskGuard {
            active: self.active.clone(),
            done: self.done.clone(),
        }
    }

    pub async fn wait_idle(&self, timeout: Duration) -> Result<(), String> {
        tokio::time::timeout(timeout, async {
            loop {
                let notified = self.done.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.active.load(Ordering::SeqCst) == 0 {
                    break;
                }
                notified.await;
            }
        })
        .await
        .map_err(|_| "timed out waiting for active fuzzer tasks".to_owned())
    }
}

struct FuzzTaskGuard {
    active: Arc<AtomicUsize>,
    done: Arc<Notify>,
}

impl Drop for FuzzTaskGuard {
    fn drop(&mut self) {
        if self.active.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.done.notify_waiters();
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub auth: AuthState,
    pub storage: Arc<StorageEngine>,
    pub proxy_handler: PushupHttpHandler,
    pub replay_client: ReplayClient,
    pub insecure: bool,
    pub global_fuzz_sem: Arc<Semaphore>,
    pub fuzz_cancels: Arc<Mutex<HashMap<i64, watch::Sender<bool>>>>,
    pub fuzz_pauses: Arc<Mutex<HashMap<i64, watch::Sender<bool>>>>,
    pub fuzz_tracker: FuzzTaskTracker,
    pub ws_tx: broadcast::Sender<String>,
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route(
            "/api/auth/session",
            get(get_auth_session).post(post_auth_session),
        )
        .route("/api/auth/ws-ticket", post(post_ws_ticket))
        .route("/api/history", get(get_history).delete(delete_history))
        .route(
            "/api/history/{id}",
            get(get_history_detail).delete(delete_history_item),
        )
        .route("/api/replay", post(post_replay))
        .route("/api/fuzzer/runs", post(post_fuzzer_run))
        .route(
            "/api/fuzzer/runs/{id}",
            get(get_fuzzer_run).delete(delete_fuzzer_run),
        )
        .route("/api/fuzzer/runs/{id}/cancel", post(post_fuzzer_cancel))
        .route("/api/fuzzer/runs/{id}/pause", post(post_fuzzer_pause))
        .route("/api/fuzzer/runs/{id}/resume", post(post_fuzzer_resume))
        .route("/api/scope", get(get_scope).put(put_scope))
        .route(
            "/api/match-replace",
            get(get_match_replace).put(put_match_replace),
        )
        .route("/api/intercept", get(get_intercept))
        .route("/api/intercept/config", put(put_intercept_config))
        .route("/api/intercept/{id}/forward", post(post_intercept_forward))
        .route("/api/intercept/{id}/drop", post(post_intercept_drop))
        .route("/api/metrics", get(get_metrics))
        .route("/api/ws", get(get_ws))
        .fallback(serve_static)
        .with_state(state)
}

#[derive(Deserialize)]
struct BootstrapReq {
    code: String,
}

async fn get_auth_session(State(st): State<AppState>, headers: HeaderMap) -> Response {
    match st.auth.session_csrf(&headers).await {
        Ok(csrf_token) => (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store")],
            Json(serde_json::json!({ "csrf_token": csrf_token })),
        )
            .into_response(),
        Err(StatusCode::UNAUTHORIZED) => (
            StatusCode::UNAUTHORIZED,
            [(header::CACHE_CONTROL, "no-store")],
            Json(serde_json::json!({ "error": "session expired or missing" })),
        )
            .into_response(),
        Err(code) => code.into_response(),
    }
}

async fn post_auth_session(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<BootstrapReq>,
) -> Response {
    if !st.auth.validate_host_and_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some((session_id, csrf_token)) = st.auth.exchange_bootstrap(&body.code).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let cookie = format!(
        "{SESSION_COOKIE_NAME}={session_id}; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400"
    );
    (
        StatusCode::OK,
        [(header::SET_COOKIE, cookie)],
        Json(serde_json::json!({ "csrf_token": csrf_token })),
    )
        .into_response()
}

async fn post_ws_ticket(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(code) = st.auth.authorize(&Method::POST, &headers).await {
        return code.into_response();
    }
    match st.auth.issue_ws_ticket().await {
        Some(ticket) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ticket": ticket })),
        )
            .into_response(),
        None => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Deserialize)]
struct HistoryQuery {
    limit: Option<i64>,
    cursor: Option<i64>,
    host: Option<String>,
    status: Option<i32>,
    q: Option<String>,
    search_mode: Option<String>,
}

fn escape_like_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            c => out.push(c),
        }
    }
    format!("%{out}%")
}

async fn get_history(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HistoryQuery>,
) -> Response {
    if let Err(code) = st.auth.authorize(&Method::GET, &headers).await {
        return code.into_response();
    }
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let cursor = q.cursor.unwrap_or(0);
    let host_filter = q.host.unwrap_or_default();
    let search_q = q.q.unwrap_or_default();
    let is_fts = q
        .search_mode
        .as_deref()
        .is_some_and(|m| m.eq_ignore_ascii_case("fts"));

    // Probe the MATCH expression alone first: a failure here is user syntax
    // (400), while failures in the main query below are server errors (500).
    if is_fts && !search_q.trim().is_empty() {
        let probe = st.storage.with_reader(0, |conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM requests_fts WHERE requests_fts MATCH ?1",
                params![search_q],
                |r| r.get::<_, i64>(0),
            )
        });
        if let Err(e) = probe {
            let msg = e.to_string();
            if msg.to_ascii_lowercase().contains("no such table") {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": format!("FTS5 search error: {e}") })),
            )
                .into_response();
        }
    }

    let res = st.storage.with_reader(0, |conn| {
        let mut items = Vec::new();
        let sql = if search_q.trim().is_empty() {
            "SELECT id, ts_ms, protocol, host, method, path, status, latency_ms, is_truncated, capture_state, error_text
             FROM requests
             WHERE id < COALESCE(NULLIF(?1, 0), 9223372036854775807)
               AND (?2 = '' OR host LIKE '%' || ?2 || '%' ESCAPE '\\')
               AND (?3 IS NULL OR status = ?3)
             ORDER BY id DESC LIMIT ?4"
        } else if is_fts {
            "SELECT r.id, r.ts_ms, r.protocol, r.host, r.method, r.path, r.status, r.latency_ms, r.is_truncated, r.capture_state, r.error_text
             FROM requests r
             WHERE r.id < COALESCE(NULLIF(?1, 0), 9223372036854775807)
               AND (?2 = '' OR r.host LIKE '%' || ?2 || '%' ESCAPE '\\')
               AND (?3 IS NULL OR r.status = ?3)
               AND (
                   r.id IN (SELECT rowid FROM requests_fts WHERE requests_fts MATCH ?5)
                   OR r.resp_blob_hash IN (SELECT blob_hash FROM blobs_fts WHERE blobs_fts MATCH ?5)
               )
             ORDER BY r.id DESC LIMIT ?4"
        } else {
            "SELECT r.id, r.ts_ms, r.protocol, r.host, r.method, r.path, r.status, r.latency_ms, r.is_truncated, r.capture_state, r.error_text
             FROM requests r
             WHERE r.id < COALESCE(NULLIF(?1, 0), 9223372036854775807)
               AND (?2 = '' OR r.host LIKE '%' || ?2 || '%' ESCAPE '\\')
               AND (?3 IS NULL OR r.status = ?3)
               AND (
                   r.host LIKE ?5 ESCAPE '\\'
                   OR r.path LIKE ?5 ESCAPE '\\'
                   OR r.req_headers_json LIKE ?5 ESCAPE '\\'
                   OR COALESCE(r.resp_headers_json, '') LIKE ?5 ESCAPE '\\'
               )
             ORDER BY r.id DESC LIMIT ?4"
        };

        let mut stmt = conn.prepare(sql)?;
        let mapper = |r: &rusqlite::Row| -> rusqlite::Result<CaptureSummary> {
            let state_str: String = r.get(9)?;
            Ok(CaptureSummary {
                id: r.get(0)?,
                ts_ms: r.get(1)?,
                protocol: r.get(2)?,
                host: r.get(3)?,
                method: r.get(4)?,
                path: r.get(5)?,
                status: r.get(6)?,
                latency_ms: r.get(7)?,
                is_truncated: r.get::<_, i64>(8)? != 0,
                capture_state: CaptureState::from_db(&state_str),
                error_text: r.get(10)?,
            })
        };

        let host_pat = escape_like_literal(&host_filter);
        let rows = if search_q.trim().is_empty() {
            stmt.query_map(params![cursor, host_pat, q.status, limit], mapper)?
        } else if is_fts {
            stmt.query_map(params![cursor, host_pat, q.status, limit, search_q], mapper)?
        } else {
            let pat = escape_like_literal(&search_q);
            stmt.query_map(params![cursor, host_pat, q.status, limit, pat], mapper)?
        };
        for row in rows {
            items.push(row?);
        }
        Ok(items)
    });

    match res {
        Ok(items) => {
            let next_cursor = items.last().map(|i| i.id);
            Json(serde_json::json!({ "items": items, "next_cursor": next_cursor })).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn delete_history_item(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    if let Err(code) = st.auth.authorize(&Method::DELETE, &headers).await {
        return code.into_response();
    }
    let Ok(mut conn) = rusqlite::Connection::open(st.storage.db_path()) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let _ = crate::storage::configure_connection_for_mode(&conn, st.storage.capture_mode());
    let Ok(tx) = conn.transaction() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    if tx
        .execute("DELETE FROM requests_fts WHERE rowid = ?1", params![id])
        .is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let deleted = match tx.execute("DELETE FROM requests WHERE id = ?1", params![id]) {
        Ok(n) => n,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if tx.commit().is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    if deleted > 0 {
        StatusCode::NO_CONTENT.into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn delete_history(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(code) = st.auth.authorize(&Method::DELETE, &headers).await {
        return code.into_response();
    }
    let Ok(mut conn) = rusqlite::Connection::open(st.storage.db_path()) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let _ = crate::storage::configure_connection_for_mode(&conn, st.storage.capture_mode());
    let Ok(tx) = conn.transaction() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    if tx.execute("DELETE FROM requests_fts", []).is_err()
        || tx.execute("DELETE FROM requests", []).is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    if tx.commit().is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn get_history_detail(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    if let Err(code) = st.auth.authorize(&Method::GET, &headers).await {
        return code.into_response();
    }
    let row = st.storage.with_reader(0, |conn| {
        conn.query_row(
            "SELECT id, ts_ms, protocol, host, method, path, status, latency_ms,
                    req_headers_json, resp_headers_json, req_blob_hash, resp_blob_hash, is_truncated, capture_state, error_text
             FROM requests WHERE id = ?1",
            params![id],
            |r| {
                let state_str: String = r.get(13)?;
                Ok((
                    serde_json::json!({
                        "id": r.get::<_, i64>(0)?,
                        "ts_ms": r.get::<_, i64>(1)?,
                        "protocol": r.get::<_, String>(2)?,
                        "host": r.get::<_, String>(3)?,
                        "method": r.get::<_, String>(4)?,
                        "path": r.get::<_, String>(5)?,
                        "status": r.get::<_, Option<i32>>(6)?,
                        "latency_ms": r.get::<_, i64>(7)?,
                        "req_headers_json": r.get::<_, String>(8)?,
                        "resp_headers_json": r.get::<_, Option<String>>(9)?,
                        "is_truncated": r.get::<_, i64>(12)? != 0,
                        "capture_state": CaptureState::from_db(&state_str),
                        "error_text": r.get::<_, Option<String>>(14)?,
                    }),
                    r.get::<_, Option<String>>(10)?,
                    r.get::<_, Option<String>>(11)?,
                ))
            },
        )
    });

    let (record, req_hash, resp_hash) = match row {
        Ok(v) => v,
        Err(rusqlite::Error::QueryReturnedNoRows) => return StatusCode::NOT_FOUND.into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    // CAS decompression + base64 of up to 10 MiB bodies must not block
    // async workers; run on the blocking pool.
    let cas = st.storage.cas().clone();
    let (req_body_b64, resp_body_b64) = tokio::task::spawn_blocking(move || {
        let req = req_hash
            .and_then(|h| cas.read_bytes(&h).ok())
            .map(|b| b64_encode(&b));
        let resp = resp_hash
            .and_then(|h| cas.read_bytes(&h).ok())
            .map(|b| b64_encode(&b));
        (req, resp)
    })
    .await
    .unwrap_or((None, None));

    Json(serde_json::json!({
        "record": record,
        "req_body_b64": req_body_b64,
        "resp_body_b64": resp_body_b64,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct ReplayReq {
    raw_request_b64: String,
    target_url: String,
    #[serde(default)]
    allow_out_of_scope: bool,
}

async fn check_active_scope(
    st: &AppState,
    target_url: &str,
    raw_request: &[u8],
    allow_out_of_scope: bool,
) -> Result<(), Response> {
    if allow_out_of_scope {
        return Ok(());
    }
    let rules = st.proxy_handler.scope_rules.read().await;
    validate_request_scope(&rules, target_url, raw_request)
}

/// Validates `target_url` and the raw request-target against explicit scope
/// rules (path-and-query aware, matching proxy capture scope). Shared by the
/// HTTP API and the MCP server.
pub(crate) fn validate_request_scope(
    rules: &[ScopeRule],
    target_url: &str,
    raw_request: &[u8],
) -> Result<(), Response> {
    if rules.is_empty() {
        return Ok(());
    }
    let uri: hyper::Uri = target_url.parse().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "invalid target_url" })),
        )
            .into_response()
    })?;
    let host = uri.host().unwrap_or("");
    let path = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or_else(|| uri.path());
    if !is_in_scope(rules, host, path) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "target is outside configured Scope (pass allow_out_of_scope: true to override)"
            })),
        )
            .into_response());
    }
    if let Ok(parsed) = crate::proxy::handler::parse_raw_http_request(raw_request, false) {
        let is_abs = parsed
            .target
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
            || parsed
                .target
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case("https://"));
        if is_abs {
            let eff_uri: hyper::Uri = parsed.target.parse().map_err(|_| {
                (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "error": "absolute-form request target is outside configured Scope"
                    })),
                )
                    .into_response()
            })?;
            let eff_host = eff_uri.host().unwrap_or("");
            let eff_path = eff_uri
                .path_and_query()
                .map(|pq| pq.as_str())
                .unwrap_or_else(|| eff_uri.path());
            if !is_in_scope(rules, eff_host, eff_path) {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "error": "request-target URI is outside configured Scope (pass allow_out_of_scope: true to override)"
                    })),
                )
                    .into_response());
            }
            if let Some(hh) = crate::proxy::handler::raw_host_header_only(&parsed.headers) {
                if !is_in_scope(rules, &hh, eff_path) {
                    return Err((
                        StatusCode::FORBIDDEN,
                        Json(serde_json::json!({
                            "error": "Host header is outside configured Scope (pass allow_out_of_scope: true to override)"
                        })),
                    )
                        .into_response());
                }
            }
        } else {
            let eff_path = if parsed.target.starts_with('/') {
                parsed.target.clone()
            } else {
                format!("/{}", parsed.target)
            };
            if !is_in_scope(rules, host, &eff_path) {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "error": "request-target path is outside configured Scope (pass allow_out_of_scope: true to override)"
                    })),
                )
                    .into_response());
            }
            if let Some(hh) = crate::proxy::handler::raw_host_header_only(&parsed.headers) {
                if !is_in_scope(rules, &hh, &eff_path) {
                    return Err((
                        StatusCode::FORBIDDEN,
                        Json(serde_json::json!({
                            "error": "Host header is outside configured Scope (pass allow_out_of_scope: true to override)"
                        })),
                    )
                        .into_response());
                }
            }
        }
    }
    Ok(())
}

async fn post_replay(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ReplayReq>,
) -> Response {
    if let Err(code) = st.auth.authorize(&Method::POST, &headers).await {
        return code.into_response();
    }
    let Ok(raw) = b64_decode(&body.raw_request_b64) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if let Err(resp) =
        check_active_scope(&st, &body.target_url, &raw, body.allow_out_of_scope).await
    {
        return resp;
    }
    match st.replay_client.send_raw(&body.target_url, &raw).await {
        Ok(resp) => Json(serde_json::json!({
            "status": resp.status,
            "latency_ms": resp.latency_ms,
            "headers": resp.headers,
            "body_b64": b64_encode(&resp.body),
        }))
        .into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct FuzzerRunReq {
    name: String,
    template_req_id: Option<i64>,
    raw_request_b64: String,
    target_url: String,
    mode: AttackMode,
    wordlists: Vec<Vec<String>>,
    concurrency: usize,
    #[serde(default)]
    rate_limit_rps: Option<u32>,
    #[serde(default)]
    allow_out_of_scope: bool,
}

async fn post_fuzzer_run(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<FuzzerRunReq>,
) -> Response {
    if let Err(code) = st.auth.authorize(&Method::POST, &headers).await {
        return code.into_response();
    }
    let Ok(raw) = b64_decode(&body.raw_request_b64) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "invalid raw_request_b64" })),
        )
            .into_response();
    };
    if let Err(resp) =
        check_active_scope(&st, &body.target_url, &raw, body.allow_out_of_scope).await
    {
        return resp;
    }
    if body
        .wordlists
        .iter()
        .any(|w| w.len() > MAX_WORDLIST_ENTRIES)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": format!("wordlist exceeds maximum of {MAX_WORDLIST_ENTRIES} entries")
            })),
        )
            .into_response();
    }
    let num_markers = extract_marker_defaults(&raw).len();
    if num_markers == 0 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "template must contain at least one §...§ marker" })),
        )
            .into_response();
    }
    let invalid_lists = match body.mode {
        AttackMode::Sniper => body.wordlists.is_empty() || body.wordlists[0].is_empty(),
        AttackMode::Pitchfork | AttackMode::ClusterBomb => {
            body.wordlists.len() != num_markers || body.wordlists.iter().any(Vec::is_empty)
        }
    };
    if invalid_lists {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": format!(
                    "mode {:?} requires non-empty wordlist(s) matching {num_markers} marker(s)",
                    body.mode
                )
            })),
        )
            .into_response();
    }
    // Global admission: bound concurrently active runs and total work per run.
    if st.fuzz_cancels.lock().await.len() >= MAX_ACTIVE_FUZZ_RUNS {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({
                "error": format!("too many active fuzz runs (max {MAX_ACTIVE_FUZZ_RUNS})")
            })),
        )
            .into_response();
    }
    let wordlist_lens: Vec<usize> = body.wordlists.iter().map(Vec::len).collect();
    let planned = planned_attempts(body.mode, &wordlist_lens, num_markers);
    if planned > MAX_FUZZ_ATTEMPTS_PER_RUN {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": format!("planned attempts {planned} exceeds maximum of {MAX_FUZZ_ATTEMPTS_PER_RUN}")
            })),
        )
            .into_response();
    }
    let engine = FuzzerEngine::new_with_policy(
        st.storage.clone(),
        st.insecure,
        st.replay_client.allow_private_and_loopback(),
        Some(st.ws_tx.clone()),
        st.global_fuzz_sem.clone(),
    );
    let Ok(run_id) = engine.create_run(&body.name, &body.target_url, body.template_req_id) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };

    let (cancel_tx, cancel_rx) = watch::channel(false);
    let (pause_tx, pause_rx) = watch::channel(false);
    st.fuzz_cancels.lock().await.insert(run_id, cancel_tx);
    st.fuzz_pauses.lock().await.insert(run_id, pause_tx);
    let target_url = body.target_url;
    let mode = body.mode;
    let wordlists = body.wordlists;
    let concurrency = body.concurrency;
    let rate_limit_rps = body.rate_limit_rps;
    let cancels = st.fuzz_cancels.clone();
    let pauses = st.fuzz_pauses.clone();
    let _task_guard = st.fuzz_tracker.enter();

    let scope_rules = Arc::new(st.proxy_handler.scope_rules.read().await.clone());
    let allow_out_of_scope = body.allow_out_of_scope;

    tokio::spawn(async move {
        let _guard = _task_guard;
        engine
            .execute_run(FuzzJobSpec {
                run_id,
                target_url,
                template: raw,
                mode,
                wordlists,
                concurrency,
                rate_limit_rps,
                cancel_rx,
                pause_rx,
                scope_rules,
                allow_out_of_scope,
            })
            .await;
        cancels.lock().await.remove(&run_id);
        pauses.lock().await.remove(&run_id);
    });

    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({ "run_id": run_id })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct RunQuery {
    limit: Option<i64>,
    cursor: Option<i64>,
}

async fn get_fuzzer_run(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Query(q): Query<RunQuery>,
) -> Response {
    if let Err(code) = st.auth.authorize(&Method::GET, &headers).await {
        return code.into_response();
    }
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let cursor = q.cursor.unwrap_or(0);

    let res = st.storage.with_reader(1, |conn| {
        let run = conn.query_row(
            "SELECT id, name, target_url, template_req_id, created_at_ms, status FROM fuzz_runs WHERE id = ?1",
            params![id],
            |r| {
                Ok(serde_json::json!({
                    "id": r.get::<_, i64>(0)?,
                    "name": r.get::<_, String>(1)?,
                    "target_url": r.get::<_, String>(2)?,
                    "template_req_id": r.get::<_, Option<i64>>(3)?,
                    "created_at_ms": r.get::<_, i64>(4)?,
                    "status": r.get::<_, String>(5)?,
                }))
            },
        )?;
        let mut stmt = conn.prepare(
            "SELECT id, run_id, ts_ms, payload_json, status, resp_len, latency_ms, resp_blob_hash, error_text
             FROM fuzz_attempts WHERE run_id = ?1 AND id > ?2 ORDER BY id ASC LIMIT ?3",
        )?;
        let mut attempts = Vec::new();
        let mut last_attempt_id = None;
        let rows = stmt.query_map(params![id, cursor, limit], |r| {
            let aid: i64 = r.get(0)?;
            Ok((
                aid,
                FuzzAttemptRecord {
                    run_id: r.get(1)?,
                    ts_ms: r.get(2)?,
                    payload_json: r.get(3)?,
                    status: r.get(4)?,
                    resp_len: r.get::<_, i64>(5)? as usize,
                    latency_ms: r.get(6)?,
                    resp_blob_hash: r.get(7)?,
                    error_text: r.get(8)?,
                },
            ))
        })?;
        for row in rows {
            let (aid, rec) = row?;
            last_attempt_id = Some(aid);
            attempts.push(rec);
        }
        Ok((run, attempts, last_attempt_id))
    });

    match res {
        Ok((run, attempts, next_cursor)) => Json(
            serde_json::json!({ "run": run, "attempts": attempts, "next_cursor": next_cursor }),
        )
        .into_response(),
        Err(rusqlite::Error::QueryReturnedNoRows) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn post_fuzzer_cancel(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    if let Err(code) = st.auth.authorize(&Method::POST, &headers).await {
        return code.into_response();
    }
    if let Some(tx) = st.fuzz_cancels.lock().await.get(&id) {
        let _ = tx.send(true);
        StatusCode::NO_CONTENT.into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn post_fuzzer_pause(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    if let Err(code) = st.auth.authorize(&Method::POST, &headers).await {
        return code.into_response();
    }
    if let Some(tx) = st.fuzz_pauses.lock().await.get(&id) {
        let _ = tx.send(true);
        StatusCode::NO_CONTENT.into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn post_fuzzer_resume(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    if let Err(code) = st.auth.authorize(&Method::POST, &headers).await {
        return code.into_response();
    }
    if let Some(tx) = st.fuzz_pauses.lock().await.get(&id) {
        let _ = tx.send(false);
        StatusCode::NO_CONTENT.into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn delete_fuzzer_run(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    if let Err(code) = st.auth.authorize(&Method::DELETE, &headers).await {
        return code.into_response();
    }
    // Clone the sender out of the map first: holding the map guard across
    // the wait loop below would self-deadlock on re-locking it.
    let cancel_tx = st.fuzz_cancels.lock().await.get(&id).cloned();
    if let Some(tx) = cancel_tx {
        let _ = tx.send(true);
        // Wait (bounded) for the task to finish so it cannot flush batches
        // or update status against rows we are about to delete. If it is
        // still alive after the bound, refuse rather than delete under it
        // (a zombie task could flush attempts for a recycled run id).
        let mut waited = 0;
        while st.fuzz_cancels.lock().await.contains_key(&id) && waited < 200 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            waited += 1;
        }
        if st.fuzz_cancels.lock().await.contains_key(&id) {
            return StatusCode::CONFLICT.into_response();
        }
    }
    let Ok(mut conn) = rusqlite::Connection::open(st.storage.db_path()) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let _ = crate::storage::configure_connection_for_mode(&conn, st.storage.capture_mode());
    let Ok(tx) = conn.transaction() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    if tx
        .execute("DELETE FROM fuzz_attempts WHERE run_id = ?1", params![id])
        .is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let deleted = match tx.execute("DELETE FROM fuzz_runs WHERE id = ?1", params![id]) {
        Ok(n) => n,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if tx.commit().is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    if deleted > 0 {
        StatusCode::NO_CONTENT.into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn get_scope(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(code) = st.auth.authorize(&Method::GET, &headers).await {
        return code.into_response();
    }
    let rules = st.proxy_handler.scope_rules.read().await.clone();
    Json(rules).into_response()
}

async fn put_scope(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(rules): Json<Vec<ScopeRule>>,
) -> Response {
    if let Err(code) = st.auth.authorize(&Method::PUT, &headers).await {
        return code.into_response();
    }
    for r in &rules {
        if r.is_regex && r.enabled {
            if let Err(e) = regex::Regex::new(&r.pattern) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": format!("invalid regex in rule {}: {e}", r.id)
                    })),
                )
                    .into_response();
            }
        }
    }
    // Hold the write lock across persist+assign so concurrent PUTs cannot
    // land in memory in the opposite order to the DB.
    let mut guard = st.proxy_handler.scope_rules.write().await;
    if let Err(e) = st.storage.ingest().replace_scope_rules(rules.clone()).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response();
    }
    *guard = rules;
    StatusCode::NO_CONTENT.into_response()
}

async fn get_match_replace(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(code) = st.auth.authorize(&Method::GET, &headers).await {
        return code.into_response();
    }
    let rules = st.proxy_handler.match_replace_rules.read().await.clone();
    Json(rules).into_response()
}

async fn put_match_replace(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(rules): Json<Vec<MatchReplaceRule>>,
) -> Response {
    if let Err(code) = st.auth.authorize(&Method::PUT, &headers).await {
        return code.into_response();
    }
    for r in &rules {
        if r.is_regex {
            if let Err(e) = regex::bytes::Regex::new(&r.pattern) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": format!("invalid regex in rule {}: {e}", r.id)
                    })),
                )
                    .into_response();
            }
        }
    }
    let mut guard = st.proxy_handler.match_replace_rules.write().await;
    if let Err(e) = st
        .storage
        .ingest()
        .replace_match_replace_rules(rules.clone())
        .await
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        )
            .into_response();
    }
    *guard = rules;
    StatusCode::NO_CONTENT.into_response()
}

async fn get_intercept(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(code) = st.auth.authorize(&Method::GET, &headers).await {
        return code.into_response();
    }
    let intercept: &InterceptState = &st.proxy_handler.intercept;
    let req_on = *intercept.intercept_requests.read().await;
    let resp_on = *intercept.intercept_responses.read().await;
    let pending: Vec<serde_json::Value> = intercept
        .list_pending()
        .await
        .into_iter()
        .map(|p| {
            serde_json::json!({
                "id": p.id,
                "kind": p.kind,
                "method": p.method,
                "url": p.url,
                "raw_b64": p.raw_b64,
            })
        })
        .collect();
    Json(serde_json::json!({
        "intercept_requests": req_on,
        "intercept_responses": resp_on,
        "max_pending": *intercept.max_pending.read().await,
        "timeout_secs": *intercept.timeout_secs.read().await,
        "overflow_action": *intercept.overflow_action.read().await,
        "pending": pending,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct InterceptConfigReq {
    intercept_requests: bool,
    intercept_responses: bool,
    #[serde(default)]
    max_pending: Option<usize>,
    #[serde(default)]
    timeout_secs: Option<u64>,
    #[serde(default)]
    overflow_action: Option<String>,
}

async fn put_intercept_config(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(cfg): Json<InterceptConfigReq>,
) -> Response {
    if let Err(code) = st.auth.authorize(&Method::PUT, &headers).await {
        return code.into_response();
    }
    *st.proxy_handler.intercept.intercept_requests.write().await = cfg.intercept_requests;
    *st.proxy_handler.intercept.intercept_responses.write().await = cfg.intercept_responses;
    if let Some(mp) = cfg.max_pending {
        *st.proxy_handler.intercept.max_pending.write().await = mp.clamp(1, 1024);
    }
    if let Some(ts) = cfg.timeout_secs {
        *st.proxy_handler.intercept.timeout_secs.write().await = ts.clamp(1, 3600);
    }
    if let Some(act) = cfg.overflow_action {
        let norm = if act.eq_ignore_ascii_case("reject") {
            "reject".to_owned()
        } else {
            "drop".to_owned()
        };
        *st.proxy_handler.intercept.overflow_action.write().await = norm;
    }
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Deserialize)]
struct InterceptForwardReq {
    modified_raw_b64: Option<String>,
}

async fn post_intercept_forward(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<InterceptForwardReq>,
) -> Response {
    if let Err(code) = st.auth.authorize(&Method::POST, &headers).await {
        return code.into_response();
    }
    let modified_raw = match body.modified_raw_b64 {
        Some(s) => match b64_decode(&s) {
            Ok(bytes) => Some(bytes),
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": "invalid modified_raw_b64" })),
                )
                    .into_response();
            }
        },
        None => None,
    };
    if st
        .proxy_handler
        .intercept
        .resolve(&id, InterceptDecision::Forward { modified_raw })
        .await
    {
        StatusCode::NO_CONTENT.into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn post_intercept_drop(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(code) = st.auth.authorize(&Method::POST, &headers).await {
        return code.into_response();
    }
    if st
        .proxy_handler
        .intercept
        .resolve(&id, InterceptDecision::Drop)
        .await
    {
        StatusCode::NO_CONTENT.into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn get_metrics(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(code) = st.auth.authorize(&Method::GET, &headers).await {
        return code.into_response();
    }
    let db_size_bytes = std::fs::metadata(st.storage.db_path())
        .map(|m| m.len())
        .unwrap_or(0)
        + std::fs::metadata(format!("{}-wal", st.storage.db_path().display()))
            .map(|m| m.len())
            .unwrap_or(0);
    let tm = &st.proxy_handler.tee_metrics;
    let im = st.storage.ingest().metrics();
    Json(serde_json::json!({
        // Legacy fields preserved for backwards compatibility
        "tee_drops": tm.tee_drops.load(Ordering::Relaxed),
        "cas_queue_drops": tm.cas_queue_drops.load(Ordering::Relaxed),
        "tee_truncations": tm.tee_truncations.load(Ordering::Relaxed),
        "ingest_drops": im.ingest_drops.load(Ordering::Relaxed),
        "ingest_commit_errors": im.ingest_commit_errors.load(Ordering::Relaxed),
        "fts_shed_count": im.fts_shed_count.load(Ordering::Relaxed),
        "db_size_bytes": db_size_bytes,

        // Granular capture & persistence metrics (R05)
        "captures_started": tm.captures_started.load(Ordering::Relaxed),
        "captures_accepted": tm.captures_accepted.load(Ordering::Relaxed),
        "captures_completed": tm.captures_completed.load(Ordering::Relaxed),
        "captures_dropped": tm.captures_dropped.load(Ordering::Relaxed),
        "captures_failed": tm.captures_failed.load(Ordering::Relaxed),
        "captures_truncated": tm.captures_truncated.load(Ordering::Relaxed),
        "capture_memory_rejections": tm.capture_memory_rejections.load(Ordering::Relaxed),
        "persistence_queue_rejections": tm.persistence_queue_rejections.load(Ordering::Relaxed),
        "stream_aborts": tm.stream_aborts.load(Ordering::Relaxed),
        "persistence_queue_depth": tm.persistence_queue_depth.load(Ordering::Relaxed),
        "persistence_queue_high_watermark": tm.persistence_queue_high_watermark.load(Ordering::Relaxed),
        "persistence_workers_active": tm.persistence_workers_active.load(Ordering::Relaxed),
        "cas_write_errors": tm.cas_write_errors.load(Ordering::Relaxed),
        "cas_compression_errors": tm.cas_compression_errors.load(Ordering::Relaxed),
        "database_commit_errors": tm.database_commit_errors.load(Ordering::Relaxed),
        "worker_panics": tm.worker_panics.load(Ordering::Relaxed),
        "persistence_duration_ms_total": tm.persistence_duration_ms_total.load(Ordering::Relaxed),
        "database_commit_duration_ms_total": tm.database_commit_duration_ms_total.load(Ordering::Relaxed),
        "shutdown_drain_duration_ms": tm.shutdown_drain_duration_ms.load(Ordering::Relaxed),
        "capture_memory_bytes": tm.capture_memory_bytes.load(Ordering::Relaxed),
        "capture_memory_high_watermark": tm.capture_memory_high_watermark.load(Ordering::Relaxed),
        "ingest_queued_bytes": im.queued_bytes.load(Ordering::Relaxed),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct WsQuery {
    ticket: String,
}

async fn get_ws(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<WsQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    if !st.auth.validate_host_and_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if !st.auth.consume_ws_ticket(&q.ticket).await {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let mut rx = st.ws_tx.subscribe();
    ws.on_upgrade(move |mut socket: WebSocket| async move {
        loop {
            match rx.recv().await {
                Ok(msg) => {
                    if socket.send(Message::Text(msg.into())).await.is_err() {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    // Slow client missed events: tell it to resync instead
                    // of silently disconnecting.
                    let resync = r#"{"type":"resync"}"#.to_owned();
                    if socket.send(Message::Text(resync.into())).await.is_err() {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    })
}

async fn serve_static(uri: axum::http::Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let key = if path.is_empty() { "index.html" } else { path };
    let Some(file) = UiAssets::get(key) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mime = if key.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if key.ends_with(".js") {
        "application/javascript; charset=utf-8"
    } else if key.ends_with(".css") {
        "text/css; charset=utf-8"
    } else {
        "application/octet-stream"
    };
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, mime),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'self'; script-src 'self'",
            ),
        ],
        file.data.into_owned(),
    )
        .into_response()
}
