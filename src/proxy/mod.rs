pub mod ca;
pub mod handler;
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
use crate::storage::{CaptureRecord, CaptureState, MatchReplaceRule, MatchReplaceTarget, ScopeRule, StorageEngine};

use self::ca::PushupCa;
use self::handler::{
    apply_body_rules, apply_header_rules, build_tls_client_config,
    bytes_and_trailers_to_hudsucker_body, enforce_ssrf_connect_ws_policy, is_in_scope,
    is_loop_target, is_loopback_or_link_local, parse_edited_request, parse_edited_response,
    serialize_request_wire, serialize_response_wire,
    try_buffer_body_capped, ChainedBody, InterceptDecision, InterceptState, MatchReplaceBudget,
    PendingInterceptInfo, PolicyResolver, MATCH_REPLACE_MAX_BODY_BYTES,
};
use self::tee_body::{CapturedPayload, TeeBody, TeeCompletion, TeeMetrics, GLOBAL_CAPTURE_BUDGET_BYTES};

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
}

struct InFlightGuard {
    inner: Mutex<Option<InFlightInner>>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if let Some(mut inner) = self.inner.lock().unwrap().take() {
            let req_comp = inner.req_body.lock().unwrap().take();
            drop(req_comp);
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
            inner.storage.ingest().try_send_capture(
                record,
                inner.req_mime.take(),
                inner.req_encoding.take(),
                None,
                None,
                256,
            );
        }
    }
}

/// Maximum queued CAS persistence jobs awaiting worker execution.
pub const CAS_PERSIST_CONCURRENCY: usize = 4096;
/// Maximum concurrent `spawn_blocking` CAS persistence workers.
pub const CAS_PERSIST_WORKERS: usize = 16;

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
    pub cas_persist_sem: Arc<Semaphore>,
    cas_worker_sem: Arc<Semaphore>,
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
        let initial_scope = storage.load_scope_rules().unwrap_or_default();
        let initial_mr = storage.load_match_replace_rules().unwrap_or_default();
        Self {
            config,
            storage,
            scope_rules: Arc::new(RwLock::new(initial_scope)),
            match_replace_rules: Arc::new(RwLock::new(initial_mr)),
            intercept: InterceptState::default(),
            tee_semaphore: Arc::new(Semaphore::new(GLOBAL_CAPTURE_BUDGET_BYTES)),
            cas_persist_sem: Arc::new(Semaphore::new(CAS_PERSIST_CONCURRENCY)),
            cas_worker_sem: Arc::new(Semaphore::new(CAS_PERSIST_WORKERS)),
            tee_metrics: Arc::new(TeeMetrics::default()),
            mr_budget: MatchReplaceBudget::default(),
            ws_tx,
            in_flight: None,
        }
    }

    /// Waits up to `timeout` for all in-flight `spawn_blocking` CAS persistence tasks to finish.
    pub async fn drain_cas_persists(&self, timeout: std::time::Duration) -> Result<(), String> {
        let _permits = tokio::time::timeout(
            timeout,
            self.cas_persist_sem
                .acquire_many(CAS_PERSIST_CONCURRENCY as u32),
        )
        .await
        .map_err(|_| "timed out draining CAS persistence tasks".to_owned())?
        .map_err(|_| "CAS persistence semaphore closed".to_owned())?;
        Ok(())
    }
}

fn headers_to_json(headers: &HeaderMap) -> String {
    let map: Vec<(&str, &str)> = headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.to_str().unwrap_or("")))
        .collect();
    serde_json::to_string(&map).unwrap_or_else(|_| "[]".to_owned())
}

fn header_str(headers: &HeaderMap, name: hyper::header::HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned)
}

fn persist_completion_blocking(
    storage: &StorageEngine,
    comp: Option<TeeCompletion>,
) -> (Option<String>, bool, usize, bool, bool) {
    let Some(c) = comp else {
        return (None, false, 0, true, false);
    };
    if c.stream_error {
        return (None, c.is_truncated, 0, false, true);
    }
    match c.payload {
        CapturedPayload::Inline(bytes) => {
            if bytes.is_empty() {
                (None, c.is_truncated, 0, false, false)
            } else {
                let len = bytes.len();
                match storage.cas().store_bytes(&bytes) {
                    Ok((h, _)) => (Some(h), c.is_truncated, len, false, false),
                    Err(_) => (None, c.is_truncated, len, false, true),
                }
            }
        }
        CapturedPayload::Dropped => (None, c.is_truncated, 0, true, false),
    }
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
        apply_header_rules(
            req.headers_mut(),
            &mr_rules,
            MatchReplaceTarget::ReqHeader,
        );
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
                        Request::from_parts(parts, bytes_and_trailers_to_hudsucker_body(out, trailers))
                    }
                    Err((frames, tail)) => {
                        Request::from_parts(parts, ChainedBody::from_frames(frames, Some(tail)))
                    }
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
                        .pause_and_wait(PendingInterceptInfo {
                            id,
                            kind: "request".to_owned(),
                            method: parts.method.as_str().to_owned(),
                            url,
                            raw_b64: b64_encode(&wire),
                        })
                        .await;
                    match decision {
                        Ok(InterceptDecision::Drop) => {
                            self.in_flight = None;
                            return Response::builder()
                                .status(StatusCode::BAD_GATEWAY)
                                .body(hudsucker::Body::empty())
                                .unwrap()
                                .into();
                        }
                        Ok(InterceptDecision::Forward {
                            modified_raw: Some(edited),
                        }) => {
                            match parse_edited_request(&edited, &parts.uri, parts.version) {
                                Ok((new_req, _)) => new_req,
                                Err(err) => {
                                    self.in_flight = None;
                                    return Response::builder()
                                        .status(StatusCode::BAD_GATEWAY)
                                        .body(hudsucker::Body::from(format!(
                                            "Invalid edited HTTP request: {err}"
                                        )))
                                        .unwrap()
                                        .into();
                                }
                            }
                        }
                        Ok(InterceptDecision::Forward { modified_raw: None }) => Request::from_parts(
                            parts,
                            bytes_and_trailers_to_hudsucker_body(buf, trailers),
                        ),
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
                            self.in_flight = None;
                            return Response::builder()
                                .status(code)
                                .body(hudsucker::Body::from(reason))
                                .unwrap()
                                .into();
                        }
                    }
                }
                Err((frames, tail)) => {
                    Request::from_parts(parts, ChainedBody::from_frames(frames, Some(tail)))
                }
            };
        }

        // 3. TeeBody
        let req_slot = Arc::new(Mutex::new(None));
        let req_slot_cb = req_slot.clone();
        self.in_flight = Some(Arc::new(InFlightGuard {
            inner: Mutex::new(Some(InFlightInner {
                started_at: Instant::now(),
                ts_ms: current_time_ms(),
                protocol: format!("{:?}", req.version()),
                host: req
                    .uri()
                    .host()
                    .map(ToOwned::to_owned)
                    .unwrap_or(host),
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
            })),
        }));

        let sem = self.tee_semaphore.clone();
        let metrics = self.tee_metrics.clone();
        let (parts, body) = req.into_parts();
        let tee = TeeBody::new(body, sem, metrics, move |comp| {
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
        apply_header_rules(
            res.headers_mut(),
            &mr_rules,
            MatchReplaceTarget::RespHeader,
        );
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
                        Response::from_parts(parts, bytes_and_trailers_to_hudsucker_body(out, trailers))
                    }
                    Err((frames, tail)) => {
                        Response::from_parts(parts, ChainedBody::from_frames(frames, Some(tail)))
                    }
                };
            }
        }

        // 2. Intercept (if enabled)
        if *self.intercept.intercept_responses.read().await {
            let (parts, body) = res.into_parts();
            res = match try_buffer_body_capped(body, MATCH_REPLACE_MAX_BODY_BYTES).await {
                Ok((buf, trailers)) => {
                    let wire = serialize_response_wire(parts.status, &parts.headers, &buf);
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
                        .pause_and_wait(PendingInterceptInfo {
                            id,
                            kind: "response".to_owned(),
                            method: req_info.method.clone(),
                            url,
                            raw_b64: b64_encode(&wire),
                        })
                        .await;
                    match decision {
                        Ok(InterceptDecision::Drop) => {
                            return Response::builder()
                                .status(StatusCode::BAD_GATEWAY)
                                .body(hudsucker::Body::empty())
                                .unwrap();
                        }
                        Ok(InterceptDecision::Forward {
                            modified_raw: Some(edited),
                        }) => {
                            match parse_edited_response(&edited, parts.version) {
                                Ok((new_res, _)) => new_res,
                                Err(err) => {
                                    return Response::builder()
                                        .status(StatusCode::BAD_GATEWAY)
                                        .body(hudsucker::Body::from(format!(
                                            "Invalid edited HTTP response: {err}"
                                        )))
                                        .unwrap();
                                }
                            }
                        }
                        Ok(InterceptDecision::Forward { modified_raw: None }) => Response::from_parts(
                            parts,
                            bytes_and_trailers_to_hudsucker_body(buf, trailers),
                        ),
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
                            return Response::builder()
                                .status(code)
                                .body(hudsucker::Body::from(reason))
                                .unwrap();
                        }
                    }
                }
                Err((frames, tail)) => {
                    Response::from_parts(parts, ChainedBody::from_frames(frames, Some(tail)))
                }
            };
        }

        // 3. TeeBody + offloaded spawn_blocking CAS compression
        let status = Some(res.status().as_u16() as i32);
        let resp_headers_json = Some(headers_to_json(res.headers()));
        let resp_mime = header_str(res.headers(), hyper::header::CONTENT_TYPE);
        let resp_encoding = header_str(res.headers(), hyper::header::CONTENT_ENCODING);

        let storage = self.storage.clone();
        let sem = self.tee_semaphore.clone();
        let cas_sem = self.cas_persist_sem.clone();
        let cas_worker_sem = self.cas_worker_sem.clone();
        let metrics = self.tee_metrics.clone();
        let metrics_bg = self.tee_metrics.clone();
        let (parts, body) = res.into_parts();
        let tee = TeeBody::new(body, sem, metrics, move |resp_comp| {
            let req_comp = req_info.req_body.lock().unwrap().take();
            let latency_ms = req_info.started_at.elapsed().as_millis() as i64;
            let Ok(_cas_permit) = cas_sem.try_acquire_owned() else {
                drop(req_comp);
                drop(resp_comp);
                metrics_bg
                    .cas_queue_drops
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let record = CaptureRecord {
                    ts_ms: req_info.ts_ms,
                    protocol: req_info.protocol.clone(),
                    host: req_info.host.clone(),
                    method: req_info.method.clone(),
                    path: req_info.path.clone(),
                    status,
                    latency_ms,
                    req_headers_json: req_info.req_headers_json.clone(),
                    resp_headers_json,
                    req_blob_hash: None,
                    resp_blob_hash: None,
                    req_size_bytes: 0,
                    resp_size_bytes: 0,
                    is_truncated: false,
                    capture_state: CaptureState::Dropped,
                    error_text: None,
                };
                storage.ingest().try_send_capture(
                    record,
                    req_info.req_mime.clone(),
                    req_info.req_encoding.clone(),
                    resp_mime,
                    resp_encoding,
                    256,
                );
                return;
            };
            let storage_bg = storage.clone();
            let req_headers_json = req_info.req_headers_json.clone();
            let protocol = req_info.protocol.clone();
            let host = req_info.host.clone();
            let method = req_info.method.clone();
            let path = req_info.path.clone();
            let req_mime = req_info.req_mime.clone();
            let req_encoding = req_info.req_encoding.clone();
            let ts_ms = req_info.ts_ms;
            let cas_worker_sem_bg = cas_worker_sem.clone();
            tokio::spawn(async move {
                let Ok(_worker_permit) = cas_worker_sem_bg.acquire_owned().await else {
                    drop(_cas_permit);
                    return;
                };
                let _ = tokio::task::spawn_blocking(move || {
                    let _cas_guard = _cas_permit;
                    let _worker_guard = _worker_permit;
                    let (req_hash, req_trunc, req_len, req_dropped, req_failed) =
                        persist_completion_blocking(&storage_bg, req_comp);
                    let (resp_hash, resp_trunc, resp_len, resp_dropped, resp_failed) =
                        persist_completion_blocking(&storage_bg, Some(resp_comp));

                    let capture_state = if req_failed || resp_failed {
                        CaptureState::Failed
                    } else if req_dropped || resp_dropped {
                        CaptureState::Dropped
                    } else if req_trunc || resp_trunc {
                        CaptureState::Truncated
                    } else {
                        CaptureState::Complete
                    };

                    let record = CaptureRecord {
                        ts_ms,
                        protocol,
                        host,
                        method,
                        path,
                        status,
                        latency_ms,
                        req_headers_json,
                        resp_headers_json,
                        req_blob_hash: req_hash,
                        resp_blob_hash: resp_hash,
                        req_size_bytes: req_len,
                        resp_size_bytes: resp_len,
                        is_truncated: req_trunc || resp_trunc,
                        capture_state,
                        error_text: None,
                    };
                    storage_bg.ingest().try_send_capture(
                        record,
                        req_mime,
                        req_encoding,
                        resp_mime,
                        resp_encoding,
                        req_len + resp_len + 256,
                    );
                })
                .await;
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
    let allow_private =
        handler.config.allow_loopback_upstream || !handler.config.allow_remote;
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
