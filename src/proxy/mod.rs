pub mod ca;
pub mod handler;
pub mod tee_body;

use std::net::SocketAddr;
use std::sync::Arc;

use hudsucker::{HttpContext, HttpHandler, RequestOrResponse};
use hyper::{Request, Response, StatusCode};
use tokio::sync::{RwLock, Semaphore};

use crate::storage::{MatchReplaceRule, ScopeRule, StorageEngine};

use self::ca::PushupCa;
use self::handler::{
    is_in_scope, is_loop_target, InterceptState, MatchReplaceBudget,
};
use self::tee_body::{TeeBody, TeeMetrics, GLOBAL_CAPTURE_BUDGET_BYTES};

/// Proxy server configuration.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub proxy_port: u16,
    pub ui_port: u16,
    pub insecure_upstream_tls: bool,
    pub instance_id: String,
}

/// Live `hudsucker::HttpHandler` wiring `Scope`, `Intercept`, `Match & Replace`, and `TeeBody`.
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
        }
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

        let host = req.uri().host().unwrap_or("").to_owned();
        let path = req.uri().path().to_owned();
        let in_scope = {
            let rules = self.scope_rules.read().await;
            is_in_scope(&rules, &host, &path)
        };
        if !in_scope {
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

        let cas_tmp = self.storage.cas().tmp_dir().to_path_buf();
        let sem = self.tee_semaphore.clone();
        let metrics = self.tee_metrics.clone();
        let (parts, body) = req.into_parts();
        let tee = TeeBody::new(body, cas_tmp, sem, metrics, |_comp| {
            // Completed request payload ready for storage correlation.
        });
        Request::from_parts(parts, tee.into_hudsucker_body()).into()
    }

    async fn handle_response(
        &mut self,
        _ctx: &HttpContext,
        res: Response<hudsucker::Body>,
    ) -> Response<hudsucker::Body> {
        let cas_tmp = self.storage.cas().tmp_dir().to_path_buf();
        let sem = self.tee_semaphore.clone();
        let metrics = self.tee_metrics.clone();
        let (parts, body) = res.into_parts();
        let tee = TeeBody::new(body, cas_tmp, sem, metrics, |_comp| {
            // Completed response payload ready for storage correlation.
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
