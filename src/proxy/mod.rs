pub mod ca;
pub mod handler;
pub mod persistence;
pub mod tee_body;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use hudsucker::{HttpContext, HttpHandler, RequestOrResponse};
use hyper::{HeaderMap, Request, Response, StatusCode};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::connect::HttpConnector;
use tokio::sync::{broadcast, RwLock, Semaphore};

use crate::daemon::auth::{b64_encode, random_hex};
use crate::storage::gc::current_time_ms;
use crate::storage::{
    CaptureRecord, CaptureState, MatchReplaceRule, MatchReplaceTarget, ScopeRule, StorageEngine,
};

use self::ca::PushupCa;
use self::handler::{
    apply_body_rules, apply_header_rules, build_tls_client_config,
    bytes_and_trailers_to_hudsucker_body, enforce_ssrf_connect_ws_policy, is_in_scope,
    is_loop_target, is_loopback_or_link_local, parse_edited_request, parse_edited_response,
    serialize_request_wire, serialize_response_wire, strip_hop_by_hop_headers,
    try_buffer_body_capped, ChainedBody, InterceptDecision, InterceptState, MatchReplaceBudget,
    PendingInterceptInfo, PolicyResolver, MATCH_REPLACE_MAX_BODY_BYTES,
};
pub use self::persistence::{PersistenceConfig, CAS_PERSIST_CONCURRENCY, CAS_PERSIST_WORKERS};
use self::persistence::{PersistenceJob, PersistencePipeline};
use self::tee_body::{TeeBody, TeeCompletion, TeeMetrics};

/// Proxy server configuration.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub proxy_port: u16,
    pub ui_port: u16,
    pub insecure_upstream_tls: bool,
    pub allow_remote: bool,
    pub allow_loopback_upstream: bool,
    pub instance_id: String,
}

struct InFlightInner {
    started_at: Instant,
    ts_ms: i64,
    protocol: String,
    host: String,
    method: String,
    path: String,
    req_headers_json: String,
    req_mime: Option<String>,
    req_encoding: Option<String>,
    req_body: Arc<Mutex<Option<TeeCompletion>>>,
    storage: Arc<StorageEngine>,
    tee_metrics: Arc<TeeMetrics>,
}

struct InFlightGuard {
    inner: Mutex<Option<InFlightInner>>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if let Some(mut inner) = self.inner.lock().unwrap().take() {
            let req_comp = inner.req_body.lock().unwrap().take();
            drop(req_comp);
            inner
                .tee_metrics
                .stream_aborts
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            inner
                .tee_metrics
                .captures_failed
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let record = CaptureRecord {
                ts_ms: inner.ts_ms,
                protocol: std::mem::take(&mut inner.protocol),
                host: std::mem::take(&mut inner.host),
                method: std::mem::take(&mut inner.method),
                path: std::mem::take(&mut inner.path),
                status: None,
                latency_ms: inner.started_at.elapsed().as_millis() as i64,
                req_headers_json: std::mem::take(&mut inner.req_headers_json),
                resp_headers_json: None,
                req_blob_hash: None,
                resp_blob_hash: None,
                req_size_bytes: 0,
                resp_size_bytes: 0,
                is_truncated: false,
                capture_state: CaptureState::Failed,
                error_text: Some("upstream transport error or aborted".to_owned()),
            };
            if !inner.storage.ingest().try_send_capture(
                record,
                inner.req_mime.take(),
                inner.req_encoding.take(),
                None,
                None,
                256,
            ) {
                inner
                    .tee_metrics
                    .database_commit_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }
}

/// Records a terminal `failed` capture for a response-intercept outcome
/// (drop / invalid edit / overflow) that returns a synthetic response without
/// going through the TeeBody persistence pipeline.
fn record_failed_intercept_capture(
    storage: &StorageEngine,
    req_info: &InFlightInner,
    status_code: i32,
    reason: &str,
    resp_headers_json: Option<String>,
) {
    let req_comp = req_info.req_body.lock().unwrap().take();
    drop(req_comp);
    req_info
        .tee_metrics
        .captures_failed
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let record = CaptureRecord {
        ts_ms: req_info.ts_ms,
        protocol: req_info.protocol.clone(),
        host: req_info.host.clone(),
        method: req_info.method.clone(),
        path: req_info.path.clone(),
        status: Some(status_code),
        latency_ms: req_info.started_at.elapsed().as_millis() as i64,
        req_headers_json: req_info.req_headers_json.clone(),
        resp_headers_json,
        req_blob_hash: None,
        resp_blob_hash: None,
        req_size_bytes: 0,
        resp_size_bytes: 0,
        is_truncated: false,
        capture_state: CaptureState::Failed,
        error_text: Some(reason.to_owned()),
    };
    if !storage.ingest().try_send_capture(
        record,
        req_info.req_mime.clone(),
        req_info.req_encoding.clone(),
        None,
        None,
        256,
    ) {
        req_info
            .tee_metrics
            .database_commit_errors
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Records a terminal `failed` capture for a request-intercept outcome
/// (drop / invalid edit / overflow). Request intercept runs before the
/// TeeBody guard exists, so without this the outcome leaves no audit trail.
fn record_failed_request_intercept(
    storage: &StorageEngine,
    metrics: &TeeMetrics,
    parts: &hyper::http::request::Parts,
    status_code: i32,
    reason: &str,
) {
    metrics
        .captures_started
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    metrics
        .captures_failed
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let record = CaptureRecord {
        ts_ms: current_time_ms(),
        protocol: format!("{:?}", parts.version),
        host: parts.uri.host().unwrap_or("").to_owned(),
        method: parts.method.as_str().to_owned(),
        path: parts
            .uri
            .path_and_query()
            .map(|pq| pq.as_str().to_owned())
            .unwrap_or_else(|| "/".to_owned()),
        status: Some(status_code),
        latency_ms: 0,
        req_headers_json: headers_to_json(&parts.headers),
        resp_headers_json: None,
        req_blob_hash: None,
        resp_blob_hash: None,
        req_size_bytes: 0,
        resp_size_bytes: 0,
        is_truncated: false,
        capture_state: CaptureState::Failed,
        error_text: Some(reason.to_owned()),
    };
    let req_mime = header_str(&parts.headers, hyper::header::CONTENT_TYPE);
    let req_encoding = header_str(&parts.headers, hyper::header::CONTENT_ENCODING);
    if !storage
        .ingest()
        .try_send_capture(record, req_mime, req_encoding, None, None, 256)
    {
        metrics
            .database_commit_errors
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Live `hudsucker::HttpHandler` wiring `Scope`, `Match & Replace`, `Intercept`, `TeeBody`,
/// and `StorageEngine` capture ingestion.
#[derive(Clone)]
pub struct PushupHttpHandler {
    pub config: ProxyConfig,
    pub storage: Arc<StorageEngine>,
    pub scope_rules: Arc<RwLock<Vec<ScopeRule>>>,
    pub match_replace_rules: Arc<RwLock<Vec<MatchReplaceRule>>>,
    pub intercept: InterceptState,
    pub tee_semaphore: Arc<Semaphore>,
    pub persistence: Arc<PersistencePipeline>,
    pub tee_metrics: Arc<TeeMetrics>,
    pub mr_budget: MatchReplaceBudget,
    pub ws_tx: broadcast::Sender<String>,
    in_flight: Option<Arc<InFlightGuard>>,
}

impl PushupHttpHandler {
    pub fn new(
        config: ProxyConfig,
        storage: Arc<StorageEngine>,
        ws_tx: broadcast::Sender<String>,
    ) -> Self {
        Self::new_with_persistence(config, storage, ws_tx, PersistenceConfig::default())
            .expect("default persistence config is valid")
    }

    pub fn new_with_persistence(
        config: ProxyConfig,
        storage: Arc<StorageEngine>,
        ws_tx: broadcast::Sender<String>,
        persistence_config: PersistenceConfig,
    ) -> Result<Self, String> {
        persistence_config.validate()?;
        let initial_scope = storage
            .load_scope_rules()
            .map_err(|e| format!("failed to load scope rules: {e}"))?;
        let initial_mr = storage
            .load_match_replace_rules()
            .map_err(|e| format!("failed to load match-replace rules: {e}"))?;
        let tee_metrics = Arc::new(TeeMetrics::default());
        let tee_semaphore = Arc::new(Semaphore::new(
            persistence_config.global_capture_budget_bytes,
        ));
        let persistence = Arc::new(PersistencePipeline::new(
            persistence_config,
            storage.clone(),
            tee_metrics.clone(),
        )?);
        Ok(Self {
            config,
            storage,
            scope_rules: Arc::new(RwLock::new(initial_scope)),
            match_replace_rules: Arc::new(RwLock::new(initial_mr)),
            intercept: InterceptState::default(),
            tee_semaphore,
            persistence,
            tee_metrics,
            mr_budget: MatchReplaceBudget::default(),
            ws_tx,
            in_flight: None,
        })
    }

    /// Closes the persistence admission barrier and waits up to `timeout` for all accepted
    /// capture jobs to finish CAS storage and SQLite commit. Idempotent.
    pub async fn drain_cas_persists(&self, timeout: std::time::Duration) -> Result<(), String> {
        self.persistence.shutdown(timeout).await
    }
}

fn headers_to_json(headers: &HeaderMap) -> String {
    let map: Vec<(&str, String)> = headers
        .iter()
        .map(|(k, v)| {
            (
                k.as_str(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    serde_json::to_string(&map).unwrap_or_else(|_| "[]".to_owned())
}

fn header_str(headers: &HeaderMap, name: hyper::header::HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned)
}

impl HttpHandler for PushupHttpHandler {
    async fn handle_request(
        &mut self,
        _ctx: &HttpContext,
        mut req: Request<hudsucker::Body>,
    ) -> RequestOrResponse {
        if is_loop_target(
            req.uri(),
            req.headers(),
            self.config.proxy_port,
            self.config.ui_port,
            &self.config.instance_id,
        ) {
            return Response::builder()
                .status(StatusCode::LOOP_DETECTED)
                .body(hudsucker::Body::empty())
                .unwrap()
                .into();
        }

        if enforce_ssrf_connect_ws_policy(
            &mut req,
            self.config.allow_remote,
            self.config.allow_loopback_upstream,
        )
        .await
        {
            return Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(hudsucker::Body::empty())
                .unwrap()
                .into();
        }

        // CONNECT tunnels and WS upgrades never reach handle_response in
        // hudsucker (they branch to tunnel/upgrade handling), so installing
        // an InFlightGuard here would only drop a spurious `failed` capture
        // when the tunnel ends. Inner decrypted requests are captured
        // separately when they arrive.
        let header_has_token = |name: hyper::header::HeaderName, token: &str| {
            req.headers().get_all(name).iter().any(|hv| {
                hv.to_str().ok().is_some_and(|s| {
                    s.split(',')
                        .any(|tok| tok.trim().eq_ignore_ascii_case(token))
                })
            })
        };
        // Mirror hyper_tungstenite::is_upgrade_request: both the Upgrade
        // token and a Connection: Upgrade token must be present, so a plain
        // request merely carrying `Upgrade: websocket` is still captured.
        let is_ws_upgrade = header_has_token(hyper::header::UPGRADE, "websocket")
            && header_has_token(hyper::header::CONNECTION, "upgrade");
        if *req.method() == hyper::Method::CONNECT || is_ws_upgrade {
            self.in_flight = None;
            return req.into();
        }

        // Strip proxy credentials and hop-by-hop headers before forwarding
        // (unedited path; edited path strips again with Content-Length
        // recalculation). Content-Length is preserved here because the
        // original body framing is forwarded unchanged.
        {
            let stripped: HeaderMap = strip_hop_by_hop_headers(
                req.headers()
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                false,
            )
            .into_iter()
            .collect();
            *req.headers_mut() = stripped;
        }

        let host = req
            .uri()
            .host()
            .map(ToOwned::to_owned)
            .or_else(|| {
                req.headers()
                    .get(hyper::header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned)
            })
            .unwrap_or_default();
        let path = req
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str().to_owned())
            .unwrap_or_else(|| "/".to_owned());

        // Strip x-pushup-hop for non-loopback upstreams; attach only when targeting loopback.
        let hop_host = crate::proxy::handler::extract_host_only(req.uri(), req.headers())
            .map(|(h, _)| h)
            .unwrap_or_else(|| host.to_ascii_lowercase());
        if is_loopback_or_link_local(&hop_host) {
            if let Ok(hv) = hyper::header::HeaderValue::from_str(&self.config.instance_id) {
                req.headers_mut().insert("x-pushup-hop", hv);
            }
        } else {
            req.headers_mut().remove("x-pushup-hop");
        }

        let in_scope = {
            let rules = self.scope_rules.read().await;
            is_in_scope(&rules, &host, &path)
        };
        if !in_scope {
            self.in_flight = None;
            return req.into();
        }

        // 1. Match & Replace (headers + <= 1 MB body via ChainedBody, releasing permit before Intercept)
        let mr_rules = self.match_replace_rules.read().await.clone();
        apply_header_rules(req.headers_mut(), &mr_rules, MatchReplaceTarget::ReqHeader);
        let has_req_body_rules = mr_rules
            .iter()
            .any(|r| r.enabled && r.target == MatchReplaceTarget::ReqBody);
        if has_req_body_rules {
            if let Ok(_permit) = self
                .mr_budget
                .0
                .clone()
                .try_acquire_many_owned(MATCH_REPLACE_MAX_BODY_BYTES as u32)
            {
                let (mut parts, body) = req.into_parts();
                req = match try_buffer_body_capped(body, MATCH_REPLACE_MAX_BODY_BYTES).await {
                    Ok((buf, trailers)) => {
                        let out = apply_body_rules(
                            &mut parts.headers,
                            &buf,
                            &mr_rules,
                            MatchReplaceTarget::ReqBody,
                        )
                        .unwrap_or(buf);
                        Request::from_parts(
                            parts,
                            bytes_and_trailers_to_hudsucker_body(out, trailers),
                        )
                    }
                    Err(boxed) => Request::from_parts(
                        parts,
                        ChainedBody::from_frames_with_error(boxed.0, boxed.1, boxed.2),
                    ),
                };
            }
        }

        // 2. Intercept (if enabled)
        if *self.intercept.intercept_requests.read().await {
            let (parts, body) = req.into_parts();
            req = match try_buffer_body_capped(body, MATCH_REPLACE_MAX_BODY_BYTES).await {
                Ok((buf, trailers)) => {
                    let wire =
                        serialize_request_wire(&parts.method, &parts.uri, &parts.headers, &buf);
                    let raw_b64 = b64_encode(&wire);
                    drop(wire);
                    let id = random_hex(16).unwrap_or_else(|_| "req".to_owned());
                    let url = format!("{host}{path}");
                    let _ = self.ws_tx.send(
                        serde_json::json!({
                            "type": "intercept_pending",
                            "data": { "id": id, "kind": "request", "method": parts.method.as_str(), "url": url }
                        })
                        .to_string(),
                    );
                    let decision = self
                        .intercept
                        .pause_and_wait_weighted(
                            PendingInterceptInfo {
                                id,
                                kind: "request".to_owned(),
                                method: parts.method.as_str().to_owned(),
                                url,
                                raw_b64,
                            },
                            buf.len(),
                        )
                        .await;
                    match decision {
                        Ok(InterceptDecision::Drop) => {
                            record_failed_request_intercept(
                                &self.storage,
                                &self.tee_metrics,
                                &parts,
                                StatusCode::BAD_GATEWAY.as_u16() as i32,
                                "request intercept dropped by operator",
                            );
                            self.in_flight = None;
                            return Response::builder()
                                .status(StatusCode::BAD_GATEWAY)
                                .body(hudsucker::Body::empty())
                                .unwrap()
                                .into();
                        }
                        Ok(InterceptDecision::Forward {
                            modified_raw: Some(edited),
                        }) => match parse_edited_request(&edited, &parts.uri, parts.version) {
                            Ok((mut new_req, _)) => {
                                // Re-validate the edited target: loop guard,
                                // SSRF policy, and scope were checked against
                                // the ORIGINAL uri before intercept paused it.
                                let blocked = is_loop_target(
                                    new_req.uri(),
                                    new_req.headers(),
                                    self.config.proxy_port,
                                    self.config.ui_port,
                                    &self.config.instance_id,
                                ) || enforce_ssrf_connect_ws_policy(
                                    &mut new_req,
                                    self.config.allow_remote,
                                    self.config.allow_loopback_upstream,
                                )
                                .await;
                                let scope_blocked = if blocked {
                                    false
                                } else {
                                    let ehost = new_req
                                        .uri()
                                        .host()
                                        .map(ToOwned::to_owned)
                                        .unwrap_or_default();
                                    let epath = new_req
                                        .uri()
                                        .path_and_query()
                                        .map(|pq| pq.as_str().to_owned())
                                        .unwrap_or_else(|| "/".to_owned());
                                    let rules = self.scope_rules.read().await;
                                    !is_in_scope(&rules, &ehost, &epath)
                                };
                                if blocked || scope_blocked {
                                    record_failed_request_intercept(
                                        &self.storage,
                                        &self.tee_metrics,
                                        &parts,
                                        StatusCode::BAD_GATEWAY.as_u16() as i32,
                                        "edited HTTP request blocked by policy",
                                    );
                                    self.in_flight = None;
                                    return Response::builder()
                                        .status(StatusCode::BAD_GATEWAY)
                                        .body(hudsucker::Body::from(
                                            "Edited HTTP request blocked by policy",
                                        ))
                                        .unwrap()
                                        .into();
                                }
                                new_req
                            }
                            Err(err) => {
                                record_failed_request_intercept(
                                    &self.storage,
                                    &self.tee_metrics,
                                    &parts,
                                    StatusCode::BAD_GATEWAY.as_u16() as i32,
                                    &format!("Invalid edited HTTP request: {err}"),
                                );
                                self.in_flight = None;
                                return Response::builder()
                                    .status(StatusCode::BAD_GATEWAY)
                                    .body(hudsucker::Body::from(format!(
                                        "Invalid edited HTTP request: {err}"
                                    )))
                                    .unwrap()
                                    .into();
                            }
                        },
                        Ok(InterceptDecision::Forward { modified_raw: None }) => {
                            Request::from_parts(
                                parts,
                                bytes_and_trailers_to_hudsucker_body(buf, trailers),
                            )
                        }
                        Err(reason) => {
                            let _ = self.ws_tx.send(
                                serde_json::json!({
                                    "type": "intercept_overflow",
                                    "data": { "reason": reason }
                                })
                                .to_string(),
                            );
                            let action = self.intercept.overflow_action.read().await.clone();
                            let code = if action == "reject" {
                                StatusCode::SERVICE_UNAVAILABLE
                            } else {
                                StatusCode::BAD_GATEWAY
                            };
                            record_failed_request_intercept(
                                &self.storage,
                                &self.tee_metrics,
                                &parts,
                                code.as_u16() as i32,
                                &format!("request intercept overflow/timeout: {reason}"),
                            );
                            self.in_flight = None;
                            return Response::builder()
                                .status(code)
                                .body(hudsucker::Body::from(reason))
                                .unwrap()
                                .into();
                        }
                    }
                }
                Err(boxed) => Request::from_parts(
                    parts,
                    ChainedBody::from_frames_with_error(boxed.0, boxed.1, boxed.2),
                ),
            };
        }

        // 3. TeeBody
        self.tee_metrics
            .captures_started
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let req_slot = Arc::new(Mutex::new(None));
        let req_slot_cb = req_slot.clone();
        self.in_flight = Some(Arc::new(InFlightGuard {
            inner: Mutex::new(Some(InFlightInner {
                started_at: Instant::now(),
                ts_ms: current_time_ms(),
                protocol: format!("{:?}", req.version()),
                host: req.uri().host().map(ToOwned::to_owned).unwrap_or(host),
                method: req.method().as_str().to_owned(),
                path: req
                    .uri()
                    .path_and_query()
                    .map(|pq| pq.as_str().to_owned())
                    .unwrap_or(path),
                req_headers_json: headers_to_json(req.headers()),
                req_mime: header_str(req.headers(), hyper::header::CONTENT_TYPE),
                req_encoding: header_str(req.headers(), hyper::header::CONTENT_ENCODING),
                req_body: req_slot,
                storage: self.storage.clone(),
                tee_metrics: self.tee_metrics.clone(),
            })),
        }));

        let sem = self.tee_semaphore.clone();
        let metrics = self.tee_metrics.clone();
        let max_wire = self.persistence.config().max_wire_capture_bytes;
        let (parts, body) = req.into_parts();
        let tee = TeeBody::new_with_limit(body, sem, metrics, max_wire, move |comp| {
            *req_slot_cb.lock().unwrap() = Some(comp);
        });
        Request::from_parts(parts, tee.into_hudsucker_body()).into()
    }

    async fn handle_response(
        &mut self,
        _ctx: &HttpContext,
        mut res: Response<hudsucker::Body>,
    ) -> Response<hudsucker::Body> {
        let Some(guard) = self.in_flight.take() else {
            return res;
        };
        let Some(req_info) = guard.inner.lock().unwrap().take() else {
            return res;
        };

        // 1. Match & Replace (headers + <= 1 MB body via ChainedBody)
        let mr_rules = self.match_replace_rules.read().await.clone();
        apply_header_rules(res.headers_mut(), &mr_rules, MatchReplaceTarget::RespHeader);
        let has_resp_body_rules = mr_rules
            .iter()
            .any(|r| r.enabled && r.target == MatchReplaceTarget::RespBody);
        if has_resp_body_rules {
            if let Ok(_permit) = self
                .mr_budget
                .0
                .clone()
                .try_acquire_many_owned(MATCH_REPLACE_MAX_BODY_BYTES as u32)
            {
                let (mut parts, body) = res.into_parts();
                res = match try_buffer_body_capped(body, MATCH_REPLACE_MAX_BODY_BYTES).await {
                    Ok((buf, trailers)) => {
                        let out = apply_body_rules(
                            &mut parts.headers,
                            &buf,
                            &mr_rules,
                            MatchReplaceTarget::RespBody,
                        )
                        .unwrap_or(buf);
                        Response::from_parts(
                            parts,
                            bytes_and_trailers_to_hudsucker_body(out, trailers),
                        )
                    }
                    Err(boxed) => Response::from_parts(
                        parts,
                        ChainedBody::from_frames_with_error(boxed.0, boxed.1, boxed.2),
                    ),
                };
            }
        }

        // 2. Intercept (if enabled)
        if *self.intercept.intercept_responses.read().await {
            let (parts, body) = res.into_parts();
            res = match try_buffer_body_capped(body, MATCH_REPLACE_MAX_BODY_BYTES).await {
                Ok((buf, trailers)) => {
                    let wire = serialize_response_wire(parts.status, &parts.headers, &buf);
                    let raw_b64 = b64_encode(&wire);
                    drop(wire);
                    let id = random_hex(16).unwrap_or_else(|_| "resp".to_owned());
                    let url = format!("{}{}", req_info.host, req_info.path);
                    let _ = self.ws_tx.send(
                        serde_json::json!({
                            "type": "intercept_pending",
                            "data": { "id": id, "kind": "response", "method": req_info.method, "url": url }
                        })
                        .to_string(),
                    );
                    let decision = self
                        .intercept
                        .pause_and_wait_weighted(
                            PendingInterceptInfo {
                                id,
                                kind: "response".to_owned(),
                                method: req_info.method.clone(),
                                url,
                                raw_b64,
                            },
                            buf.len(),
                        )
                        .await;
                    match decision {
                        Ok(InterceptDecision::Drop) => {
                            record_failed_intercept_capture(
                                &self.storage,
                                &req_info,
                                StatusCode::BAD_GATEWAY.as_u16() as i32,
                                "response intercept dropped by operator",
                                Some(headers_to_json(&parts.headers)),
                            );
                            return Response::builder()
                                .status(StatusCode::BAD_GATEWAY)
                                .body(hudsucker::Body::empty())
                                .unwrap();
                        }
                        Ok(InterceptDecision::Forward {
                            modified_raw: Some(edited),
                        }) => match parse_edited_response(
                            &edited,
                            parts.version,
                            &hyper::Method::from_bytes(req_info.method.as_bytes())
                                .unwrap_or(hyper::Method::GET),
                        ) {
                            Ok((new_res, _)) => new_res,
                            Err(err) => {
                                record_failed_intercept_capture(
                                    &self.storage,
                                    &req_info,
                                    StatusCode::BAD_GATEWAY.as_u16() as i32,
                                    &format!("Invalid edited HTTP response: {err}"),
                                    Some(headers_to_json(&parts.headers)),
                                );
                                return Response::builder()
                                    .status(StatusCode::BAD_GATEWAY)
                                    .body(hudsucker::Body::from(format!(
                                        "Invalid edited HTTP response: {err}"
                                    )))
                                    .unwrap();
                            }
                        },
                        Ok(InterceptDecision::Forward { modified_raw: None }) => {
                            Response::from_parts(
                                parts,
                                bytes_and_trailers_to_hudsucker_body(buf, trailers),
                            )
                        }
                        Err(reason) => {
                            let _ = self.ws_tx.send(
                                serde_json::json!({
                                    "type": "intercept_overflow",
                                    "data": { "reason": reason }
                                })
                                .to_string(),
                            );
                            let action = self.intercept.overflow_action.read().await.clone();
                            let code = if action == "reject" {
                                StatusCode::SERVICE_UNAVAILABLE
                            } else {
                                StatusCode::BAD_GATEWAY
                            };
                            record_failed_intercept_capture(
                                &self.storage,
                                &req_info,
                                code.as_u16() as i32,
                                &format!("response intercept overflow/timeout: {reason}"),
                                Some(headers_to_json(&parts.headers)),
                            );
                            return Response::builder()
                                .status(code)
                                .body(hudsucker::Body::from(reason))
                                .unwrap();
                        }
                    }
                }
                Err(boxed) => Response::from_parts(
                    parts,
                    ChainedBody::from_frames_with_error(boxed.0, boxed.1, boxed.2),
                ),
            };
        }

        // 3. TeeBody + bounded persistence pipeline (zero per-request task spawning)
        self.persistence.wait_capacity_if_durable().await;
        let status = Some(res.status().as_u16() as i32);
        let resp_headers_json = Some(headers_to_json(res.headers()));
        let resp_mime = header_str(res.headers(), hyper::header::CONTENT_TYPE);
        let resp_encoding = header_str(res.headers(), hyper::header::CONTENT_ENCODING);

        let sem = self.tee_semaphore.clone();
        let persistence = self.persistence.clone();
        let metrics = self.tee_metrics.clone();
        let max_wire = self.persistence.config().max_wire_capture_bytes;
        let (parts, body) = res.into_parts();
        let tee = TeeBody::new_with_limit(body, sem, metrics, max_wire, move |resp_comp| {
            let req_comp = req_info.req_body.lock().unwrap().take();
            let latency_ms = req_info.started_at.elapsed().as_millis() as i64;
            persistence.try_submit(PersistenceJob {
                req_comp,
                resp_comp,
                ts_ms: req_info.ts_ms,
                latency_ms,
                protocol: req_info.protocol,
                host: req_info.host,
                method: req_info.method,
                path: req_info.path,
                status,
                req_headers_json: req_info.req_headers_json,
                resp_headers_json,
                req_mime: req_info.req_mime,
                req_encoding: req_info.req_encoding,
                resp_mime,
                resp_encoding,
            });
        });
        Response::from_parts(parts, tee.into_hudsucker_body())
    }
}

/// Starts the MITM proxy server on the configured `SocketAddr`.
pub async fn start_proxy_server(
    addr: SocketAddr,
    ca: PushupCa,
    handler: PushupHttpHandler,
) -> Result<(), hudsucker::Error> {
    start_proxy_server_with_shutdown(addr, ca, handler, std::future::pending()).await
}

/// Starts the MITM proxy server with an explicit graceful-shutdown future.
pub async fn start_proxy_server_with_shutdown<F>(
    addr: SocketAddr,
    ca: PushupCa,
    handler: PushupHttpHandler,
    shutdown: F,
) -> Result<(), hudsucker::Error>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let tls_cfg = build_tls_client_config(handler.config.insecure_upstream_tls);
    let allow_private = handler.config.allow_loopback_upstream || !handler.config.allow_remote;
    let mut http_conn = HttpConnector::new_with_resolver(PolicyResolver {
        allow_private_and_loopback: allow_private,
    });
    http_conn.enforce_http(false);
    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(tls_cfg)
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .wrap_connector(http_conn);

    let proxy = hudsucker::Proxy::builder()
        .with_addr(addr)
        .with_ca(ca)
        .with_http_connector(connector)
        .with_http_handler(handler)
        .with_graceful_shutdown(shutdown)
        .build()
        .expect("valid proxy config");
    proxy.start().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_to_json_preserves_non_utf8_values_lossily() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-binary",
            hyper::header::HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap(),
        );
        let json = headers_to_json(&headers);
        assert!(
            json.contains('\u{fffd}'),
            "non-UTF-8 header value must be lossy-preserved, not blanked: {json}"
        );
    }
}
