pub mod ca;
pub mod handler;
pub mod tee_body;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use hudsucker::{HttpContext, HttpHandler, RequestOrResponse};
use hyper::{HeaderMap, Request, Response, StatusCode};
use tokio::sync::{RwLock, Semaphore};

use crate::storage::gc::current_time_ms;
use crate::storage::{CaptureRecord, MatchReplaceRule, ScopeRule, StorageEngine};

use self::ca::PushupCa;
use self::handler::{is_in_scope, is_loop_target, InterceptState, MatchReplaceBudget};
use self::tee_body::{CapturedPayload, TeeBody, TeeCompletion, TeeMetrics, GLOBAL_CAPTURE_BUDGET_BYTES};

/// Proxy server configuration.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub proxy_port: u16,
    pub ui_port: u16,
    pub insecure_upstream_tls: bool,
    pub instance_id: String,
}

#[derive(Clone)]
struct InFlightRequest {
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
}

/// Live `hudsucker::HttpHandler` wiring `Scope`, `Intercept`, `Match & Replace`, `TeeBody`,
/// and `StorageEngine` capture ingestion.
#[derive(Clone)]
pub struct PushupHttpHandler {
    pub config: ProxyConfig,
    pub storage: Arc<StorageEngine>,
    pub scope_rules: Arc<RwLock<Vec<ScopeRule>>>,
    pub match_replace_rules: Arc<RwLock<Vec<MatchReplaceRule>>>,
    pub intercept: InterceptState,
    pub tee_semaphore: Arc<Semaphore>,
    pub tee_metrics: Arc<TeeMetrics>,
    pub mr_budget: MatchReplaceBudget,
    in_flight: Option<InFlightRequest>,
}

impl PushupHttpHandler {
    pub fn new(config: ProxyConfig, storage: Arc<StorageEngine>) -> Self {
        Self {
            config,
            storage,
            scope_rules: Arc::new(RwLock::new(Vec::new())),
            match_replace_rules: Arc::new(RwLock::new(Vec::new())),
            intercept: InterceptState::default(),
            tee_semaphore: Arc::new(Semaphore::new(GLOBAL_CAPTURE_BUDGET_BYTES)),
            tee_metrics: Arc::new(TeeMetrics::default()),
            mr_budget: MatchReplaceBudget::default(),
            in_flight: None,
        }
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

fn persist_completion(
    storage: &StorageEngine,
    comp: Option<TeeCompletion>,
) -> (Option<String>, bool, usize) {
    let Some(c) = comp else {
        return (None, false, 0);
    };
    match c.payload {
        CapturedPayload::Inline(bytes) => {
            if bytes.is_empty() {
                (None, c.is_truncated, 0)
            } else {
                let len = bytes.len();
                let hash = storage.cas().store_bytes(&bytes).ok().map(|(h, _)| h);
                (hash, c.is_truncated, len)
            }
        }
        CapturedPayload::SpilledZst {
            tmp_path,
            blake3_hex,
            uncompressed_len,
        } => {
            if storage.cas().promote_temp_zst(&tmp_path, &blake3_hex).is_ok() {
                (Some(blake3_hex), c.is_truncated, uncompressed_len)
            } else {
                (None, c.is_truncated, 0)
            }
        }
        CapturedPayload::Dropped => (None, c.is_truncated, 0),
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

        let in_scope = {
            let rules = self.scope_rules.read().await;
            is_in_scope(&rules, &host, &path)
        };
        if !in_scope {
            self.in_flight = None;
            return req.into();
        }

        if let Ok(hv) = hyper::header::HeaderValue::from_str(&self.config.instance_id) {
            req.headers_mut().insert("x-pushup-hop", hv);
        }

        let mr_rules = self.match_replace_rules.read().await.clone();
        handler::apply_header_rules(
            req.headers_mut(),
            &mr_rules,
            crate::storage::MatchReplaceTarget::ReqHeader,
        );

        let req_slot = Arc::new(Mutex::new(None));
        let req_slot_cb = req_slot.clone();
        self.in_flight = Some(InFlightRequest {
            started_at: Instant::now(),
            ts_ms: current_time_ms(),
            protocol: format!("{:?}", req.version()),
            host,
            method: req.method().as_str().to_owned(),
            path,
            req_headers_json: headers_to_json(req.headers()),
            req_mime: header_str(req.headers(), hyper::header::CONTENT_TYPE),
            req_encoding: header_str(req.headers(), hyper::header::CONTENT_ENCODING),
            req_body: req_slot,
        });

        let cas_tmp = self.storage.cas().tmp_dir().to_path_buf();
        let sem = self.tee_semaphore.clone();
        let metrics = self.tee_metrics.clone();
        let (parts, body) = req.into_parts();
        let tee = TeeBody::new(body, cas_tmp, sem, metrics, move |comp| {
            *req_slot_cb.lock().unwrap() = Some(comp);
        });
        Request::from_parts(parts, tee.into_hudsucker_body()).into()
    }

    async fn handle_response(
        &mut self,
        _ctx: &HttpContext,
        mut res: Response<hudsucker::Body>,
    ) -> Response<hudsucker::Body> {
        let Some(req_info) = self.in_flight.take() else {
            return res;
        };

        let mr_rules = self.match_replace_rules.read().await.clone();
        handler::apply_header_rules(
            res.headers_mut(),
            &mr_rules,
            crate::storage::MatchReplaceTarget::RespHeader,
        );

        let status = Some(res.status().as_u16() as i32);
        let resp_headers_json = Some(headers_to_json(res.headers()));
        let resp_mime = header_str(res.headers(), hyper::header::CONTENT_TYPE);
        let resp_encoding = header_str(res.headers(), hyper::header::CONTENT_ENCODING);

        let storage = self.storage.clone();
        let cas_tmp = storage.cas().tmp_dir().to_path_buf();
        let sem = self.tee_semaphore.clone();
        let metrics = self.tee_metrics.clone();
        let (parts, body) = res.into_parts();
        let tee = TeeBody::new(body, cas_tmp, sem, metrics, move |resp_comp| {
            let req_comp = req_info.req_body.lock().unwrap().take();
            let (req_hash, req_trunc, req_len) = persist_completion(&storage, req_comp);
            let (resp_hash, resp_trunc, resp_len) = persist_completion(&storage, Some(resp_comp));

            let record = CaptureRecord {
                ts_ms: req_info.ts_ms,
                protocol: req_info.protocol,
                host: req_info.host,
                method: req_info.method,
                path: req_info.path,
                status,
                latency_ms: req_info.started_at.elapsed().as_millis() as i64,
                req_headers_json: req_info.req_headers_json,
                resp_headers_json,
                req_blob_hash: req_hash,
                resp_blob_hash: resp_hash,
                is_truncated: req_trunc || resp_trunc,
            };
            storage.ingest().try_send_capture(
                record,
                req_info.req_mime,
                req_info.req_encoding,
                resp_mime,
                resp_encoding,
                req_len + resp_len + 256,
            );
        });
        Response::from_parts(parts, tee.into_hudsucker_body())
    }
}

/// Starts the MITM proxy server on `127.0.0.1:<proxy_port>`.
pub async fn start_proxy_server(
    addr: SocketAddr,
    ca: PushupCa,
    handler: PushupHttpHandler,
) -> Result<(), hudsucker::Error> {
    let proxy = hudsucker::Proxy::builder()
        .with_addr(addr)
        .with_ca(ca)
        .with_rustls_connector(hudsucker::rustls::crypto::aws_lc_rs::default_provider())
        .with_http_handler(handler)
        .build()
        .expect("valid proxy config");
    proxy.start().await
}
