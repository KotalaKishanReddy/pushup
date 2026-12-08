use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use brotli::Decompressor as BrotliDecoder;
use bytes::Bytes;
use flate2::read::GzDecoder;
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hudsucker::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use hudsucker::rustls::crypto::aws_lc_rs;
use hudsucker::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use hudsucker::rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use hyper::{HeaderMap, Method, Request, Response, StatusCode, Uri, Version};
use hyper_rustls::ConfigBuilderExt;
use regex::Regex;
use tokio::sync::{oneshot, Mutex, RwLock, Semaphore};

use crate::storage::{MatchReplaceRule, MatchReplaceTarget, ScopeRule};

/// Dedicated global semaphore for `Match & Replace` body buffers (4 MiB).
pub const MATCH_REPLACE_BUDGET_BYTES: usize = 4 * 1024 * 1024;
/// Maximum single body size rewritten by `Match & Replace` or paused by `Intercept` (1 MiB).
pub const MATCH_REPLACE_MAX_BODY_BYTES: usize = 1024 * 1024;
/// Maximum pending items in the `Intercept` queue.
pub const INTERCEPT_QUEUE_CAP: usize = 64;
/// Timeout waiting for user `Intercept` decision before forwarding automatically.
pub const INTERCEPT_TIMEOUT: Duration = Duration::from_secs(60);

/// `ServerCertVerifier` used only when `--insecure` is explicitly passed.
#[derive(Debug)]
struct NoCertificateVerification;

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, hudsucker::rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, hudsucker::rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, hudsucker::rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Builds a shared `rustls::ClientConfig` enforcing webpki roots by default or skipping
/// certificate validation when `insecure == true`.
pub fn build_tls_client_config(insecure: bool) -> ClientConfig {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("valid TLS protocol versions");
    if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
            .with_no_client_auth()
    } else {
        builder.with_webpki_roots().with_no_client_auth()
    }
}

/// Body wrapper that replays buffered `Frame<Bytes>` (and optional trailing `hudsucker::Body`)
/// without dropping `Frame::Trailers`.
pub struct ChainedBody {
    prefix: VecDeque<Frame<Bytes>>,
    tail: Option<hudsucker::Body>,
}

impl ChainedBody {
    pub fn from_frames(frames: Vec<Frame<Bytes>>, tail: Option<hudsucker::Body>) -> hudsucker::Body {
        hudsucker::Body::from(BoxBody::new(Self {
            prefix: VecDeque::from(frames),
            tail,
        }))
    }
}

impl HttpBody for ChainedBody {
    type Data = Bytes;
    type Error = hudsucker::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(frame) = self.prefix.pop_front() {
            return Poll::Ready(Some(Ok(frame)));
        }
        match &mut self.tail {
            Some(tail) => Pin::new(tail).poll_frame(cx),
            None => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.prefix.is_empty() && self.tail.as_ref().is_none_or(|t| t.is_end_stream())
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

/// Reads up to `max_bytes` of `Frame::Data` from `body`.
/// Returns `Ok((data_bytes, trailers_frame))` if within cap, or `Err(buffered_frames)` if `> max_bytes`.
pub async fn try_buffer_body_capped(
    mut body: hudsucker::Body,
    max_bytes: usize,
) -> Result<(Vec<u8>, Option<HeaderMap>), (Vec<Frame<Bytes>>, hudsucker::Body)> {
    let mut frames: Vec<Frame<Bytes>> = Vec::new();
    let mut buf: Vec<u8> = Vec::new();
    let mut trailers: Option<HeaderMap> = None;

    while let Some(res) = body.frame().await {
        match res {
            Ok(frame) => {
                if let Some(data) = frame.data_ref() {
                    if buf.len() + data.len() > max_bytes {
                        frames.push(frame);
                        return Err((frames, body));
                    }
                    buf.extend_from_slice(data);
                    frames.push(frame);
                } else if let Some(t) = frame.trailers_ref() {
                    trailers = Some(t.clone());
                }
            }
            Err(_) => break,
        }
    }
    Ok((buf, trailers))
}

/// Checks whether a target `(host, path)` is in-scope given `scope_rules`.
/// Empty ruleset = everything in scope; `exclude` overrides `include`.
pub fn is_in_scope(rules: &[ScopeRule], host: &str, path: &str) -> bool {
    let enabled: Vec<&ScopeRule> = rules.iter().filter(|r| r.enabled).collect();
    if enabled.is_empty() {
        return true;
    }
    let target = format!("{host}{path}");
    let mut included = !enabled.iter().any(|r| r.include);

    for rule in &enabled {
        let matched = if rule.is_regex {
            Regex::new(&rule.pattern)
                .map(|re| re.is_match(&target))
                .unwrap_or(false)
        } else {
            target.contains(&rule.pattern)
        };
        if matched {
            if !rule.include {
                return false;
            }
            included = true;
        }
    }
    included
}

fn extract_host_only(uri: &Uri, headers: &HeaderMap) -> Option<(String, Option<u16>)> {
    let host_raw = uri
        .host()
        .or_else(|| headers.get(hyper::header::HOST).and_then(|v| v.to_str().ok()))?;
    let host_only = if host_raw.starts_with('[') {
        host_raw
            .trim_start_matches('[')
            .split(']')
            .next()
            .unwrap_or(host_raw)
            .to_ascii_lowercase()
    } else {
        host_raw
            .split(':')
            .next()
            .unwrap_or(host_raw)
            .to_ascii_lowercase()
    };
    let port = uri.port_u16().or_else(|| {
        headers
            .get(hyper::header::HOST)
            .and_then(|v| v.to_str().ok())
            .and_then(|h| h.rsplit_once(':'))
            .and_then(|(_, p)| p.parse::<u16>().ok())
    });
    Some((host_only, port))
}

/// Checks if a host string is loopback or link-local (`127.0.0.0/8`, `::1`, `localhost`, `169.254.0.0/16`).
pub fn is_loopback_or_link_local(host_only: &str) -> bool {
    if host_only == "localhost" || host_only == "0.0.0.0" {
        return true;
    }
    if let Ok(ip) = host_only.parse::<IpAddr>() {
        if ip.is_loopback() {
            return true;
        }
        if let IpAddr::V4(v4) = ip {
            return v4.octets()[0] == 169 && v4.octets()[1] == 254;
        }
    }
    false
}

/// Checks if a request targets the daemon's own loopback proxy/UI ports or carries our instance hop header.
pub fn is_loop_target(
    uri: &Uri,
    headers: &HeaderMap,
    proxy_port: u16,
    ui_port: u16,
    instance_id: &str,
) -> bool {
    if let Some(hop) = headers.get("x-pushup-hop").and_then(|v| v.to_str().ok()) {
        if hop == instance_id {
            return true;
        }
    }
    let Some((host_only, port)) = extract_host_only(uri, headers) else {
        return false;
    };
    is_loopback_or_link_local(&host_only) && matches!(port, Some(p) if p == proxy_port || p == ui_port)
}

/// Blocks forwarding to loopback/link-local addresses when `--allow-remote` is active unless permitted.
pub fn is_ssrf_blocked_upstream(
    uri: &Uri,
    headers: &HeaderMap,
    allow_remote: bool,
    allow_loopback_upstream: bool,
) -> bool {
    if !allow_remote || allow_loopback_upstream {
        return false;
    }
    let Some((host_only, _)) = extract_host_only(uri, headers) else {
        return false;
    };
    is_loopback_or_link_local(&host_only)
}

/// Applies ordered header `Match & Replace` rules.
pub fn apply_header_rules(
    headers: &mut HeaderMap,
    rules: &[MatchReplaceRule],
    target: MatchReplaceTarget,
) {
    let mut active: Vec<&MatchReplaceRule> = rules
        .iter()
        .filter(|r| r.enabled && r.target == target)
        .collect();
    active.sort_by_key(|r| r.priority);
    if active.is_empty() {
        return;
    }

    let mut rebuilt = HeaderMap::with_capacity(headers.len());
    for (name, val) in headers.iter() {
        let line = format!("{}: {}", name.as_str(), val.to_str().unwrap_or(""));
        let mut out = line;
        for rule in &active {
            if rule.is_regex {
                if let Ok(re) = Regex::new(&rule.pattern) {
                    out = re.replace_all(&out, rule.replacement.as_str()).into_owned();
                }
            } else {
                out = out.replace(&rule.pattern, &rule.replacement);
            }
        }
        if let Some((k, v)) = out.split_once(':') {
            if let (Ok(hn), Ok(hv)) = (
                hyper::header::HeaderName::from_bytes(k.trim().as_bytes()),
                hyper::header::HeaderValue::from_str(v.trim()),
            ) {
                rebuilt.append(hn, hv);
            }
        }
    }
    *headers = rebuilt;
}

/// Maximum rewritten body output size for `Match & Replace` (4 MiB).
pub const MATCH_REPLACE_MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// Bounded literal/regex replacement that aborts if output exceeds `max_bytes`.
pub fn try_replace_capped(
    input: &str,
    pattern: &str,
    replacement: &str,
    is_regex: bool,
    max_bytes: usize,
) -> Option<String> {
    if is_regex {
        let Ok(re) = Regex::new(pattern) else {
            return Some(input.to_owned());
        };
        let mut out = String::with_capacity(input.len().min(max_bytes));
        let mut last = 0usize;
        let mut exp = String::new();
        for caps in re.captures_iter(input) {
            let m = caps.get(0)?;
            let prefix_len = m.start() - last;
            if out.len().saturating_add(prefix_len) > max_bytes {
                return None;
            }
            out.push_str(&input[last..m.start()]);
            exp.clear();
            caps.expand(replacement, &mut exp);
            if out.len().saturating_add(exp.len()) > max_bytes {
                return None;
            }
            out.push_str(&exp);
            last = m.end();
        }
        let tail_len = input.len() - last;
        if out.len().saturating_add(tail_len) > max_bytes {
            return None;
        }
        out.push_str(&input[last..]);
        Some(out)
    } else {
        if pattern.is_empty() {
            return Some(input.to_owned());
        }
        let mut out = String::with_capacity(input.len().min(max_bytes));
        let mut last = 0usize;
        for (idx, _) in input.match_indices(pattern) {
            let prefix_len = idx - last;
            if out.len().saturating_add(prefix_len).saturating_add(replacement.len()) > max_bytes {
                return None;
            }
            out.push_str(&input[last..idx]);
            out.push_str(replacement);
            last = idx + pattern.len();
        }
        let tail_len = input.len() - last;
        if out.len().saturating_add(tail_len) > max_bytes {
            return None;
        }
        out.push_str(&input[last..]);
        Some(out)
    }
}

/// Applies ordered body `Match & Replace` rules on bodies `<= 1 MB`, decoding `gzip`/`br`/`zstd`
/// with a strict `1 MB` decompressed output cap and `4 MB` rewritten output cap.
pub fn apply_body_rules(
    headers: &mut HeaderMap,
    body: &[u8],
    rules: &[MatchReplaceRule],
    target: MatchReplaceTarget,
) -> Option<Vec<u8>> {
    if body.len() > MATCH_REPLACE_MAX_BODY_BYTES {
        return None;
    }
    let mut active: Vec<&MatchReplaceRule> = rules
        .iter()
        .filter(|r| r.enabled && r.target == target)
        .collect();
    active.sort_by_key(|r| r.priority);
    if active.is_empty() {
        return None;
    }

    let enc = headers
        .get(hyper::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    let decoded = match enc.as_str() {
        "" | "identity" => body.to_vec(),
        "gzip" | "x-gzip" => read_capped(GzDecoder::new(body), MATCH_REPLACE_MAX_BODY_BYTES)?,
        "br" => read_capped(BrotliDecoder::new(body, 4096), MATCH_REPLACE_MAX_BODY_BYTES)?,
        "zstd" => {
            let dec = zstd::stream::Decoder::new(body).ok()?;
            read_capped(dec, MATCH_REPLACE_MAX_BODY_BYTES)?
        }
        _ => return None,
    };

    let mut text = String::from_utf8_lossy(&decoded).into_owned();
    let orig = text.clone();
    for rule in active {
        text = try_replace_capped(
            &text,
            &rule.pattern,
            &rule.replacement,
            rule.is_regex,
            MATCH_REPLACE_MAX_OUTPUT_BYTES,
        )?;
    }
    if text == orig {
        return None;
    }

    let out = text.into_bytes();
    headers.remove(hyper::header::CONTENT_ENCODING);
    let is_chunked = headers
        .get(hyper::header::TRANSFER_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    if !is_chunked {
        if let Ok(len_val) = hyper::header::HeaderValue::from_str(&out.len().to_string()) {
            headers.insert(hyper::header::CONTENT_LENGTH, len_val);
        }
    }
    Some(out)
}

fn read_capped<R: Read>(reader: R, max_bytes: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut limited = reader.take((max_bytes + 1) as u64);
    limited.read_to_end(&mut out).ok()?;
    if out.len() > max_bytes {
        return None;
    }
    Some(out)
}

/// Serializes an HTTP request into raw wire bytes for `Intercept`.
pub fn serialize_request_wire(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
) -> Vec<u8> {
    let path = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    let mut out = format!("{} {} HTTP/1.1\r\n", method.as_str(), path).into_bytes();
    for (k, v) in headers {
        out.extend_from_slice(k.as_str().as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

/// Serializes an HTTP response into raw wire bytes for `Intercept`.
pub fn serialize_response_wire(status: StatusCode, headers: &HeaderMap, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {} {}\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or("")
    )
    .into_bytes();
    for (k, v) in headers {
        out.extend_from_slice(k.as_str().as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

/// Parses an edited raw HTTP request, preserving `orig_uri` scheme/authority, sanitizing
/// hop-by-hop headers, and recalculating `Content-Length`.
pub fn parse_edited_request(
    raw: &[u8],
    orig_uri: &Uri,
    version: Version,
) -> Option<(Request<hudsucker::Body>, Vec<u8>)> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p, p + 4))
        .or_else(|| {
            raw.windows(2)
                .position(|w| w == b"\n\n")
                .map(|p| (p, p + 2))
        })?;
    let head = std::str::from_utf8(&raw[..split.0]).ok()?;
    let body = raw[split.1..].to_vec();

    let mut lines = head.lines();
    let start = lines.next()?;
    let mut parts = start.split_whitespace();
    let method = Method::from_bytes(parts.next()?.as_bytes()).ok()?;
    let path_str = parts.next().unwrap_or("/");
    let new_uri: Uri = if path_str.starts_with("http://") || path_str.starts_with("https://") {
        path_str.parse().ok()?
    } else if let (Some(scheme), Some(auth)) = (orig_uri.scheme_str(), orig_uri.authority()) {
        format!("{scheme}://{auth}{path_str}").parse().ok()?
    } else {
        path_str.parse().ok()?
    };

    let mut builder = Request::builder().method(method).uri(new_uri).version(version);
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            if matches!(
                kl.as_str(),
                "content-length" | "transfer-encoding" | "connection"
            ) {
                continue;
            }
            builder = builder.header(k.trim(), v.trim());
        }
    }
    if !body.is_empty() {
        builder = builder.header(hyper::header::CONTENT_LENGTH, body.len().to_string());
    }
    let req = builder
        .body(bytes_to_hudsucker_body(body.clone()))
        .ok()?;
    Some((req, body))
}

/// Parses an edited raw HTTP response, sanitizing hop-by-hop headers and recalculating `Content-Length`.
pub fn parse_edited_response(
    raw: &[u8],
    version: Version,
) -> Option<(Response<hudsucker::Body>, Vec<u8>)> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p, p + 4))
        .or_else(|| {
            raw.windows(2)
                .position(|w| w == b"\n\n")
                .map(|p| (p, p + 2))
        })?;
    let head = std::str::from_utf8(&raw[..split.0]).ok()?;
    let body = raw[split.1..].to_vec();

    let mut lines = head.lines();
    let start = lines.next()?;
    let code: u16 = start.split_whitespace().nth(1)?.parse().ok()?;
    let status = StatusCode::from_u16(code).ok()?;

    let mut builder = Response::builder().status(status).version(version);
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            if matches!(
                kl.as_str(),
                "content-length" | "transfer-encoding" | "connection"
            ) {
                continue;
            }
            builder = builder.header(k.trim(), v.trim());
        }
    }
    builder = builder.header(hyper::header::CONTENT_LENGTH, body.len().to_string());
    let resp = builder
        .body(bytes_to_hudsucker_body(body.clone()))
        .ok()?;
    Some((resp, body))
}

/// Decision returned from the `Intercept` UI/API for a paused message.
#[derive(Debug, Clone)]
pub enum InterceptDecision {
    Forward { modified_raw: Option<Vec<u8>> },
    Drop,
}

#[derive(Debug, Clone)]
pub struct PendingInterceptInfo {
    pub id: String,
    pub kind: String,
    pub method: String,
    pub url: String,
    pub raw_b64: String,
}

struct PendingEntry {
    info: PendingInterceptInfo,
    tx: oneshot::Sender<InterceptDecision>,
}

/// Thread-safe `Intercept` configuration and bounded 64-item pending queue.
#[derive(Clone)]
pub struct InterceptState {
    pub intercept_requests: Arc<RwLock<bool>>,
    pub intercept_responses: Arc<RwLock<bool>>,
    pending: Arc<Mutex<HashMap<String, PendingEntry>>>,
}

impl Default for InterceptState {
    fn default() -> Self {
        Self {
            intercept_requests: Arc::new(RwLock::new(false)),
            intercept_responses: Arc::new(RwLock::new(false)),
            pending: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl InterceptState {
    pub async fn list_pending(&self) -> Vec<PendingInterceptInfo> {
        self.pending
            .lock()
            .await
            .values()
            .map(|e| e.info.clone())
            .collect()
    }

    pub async fn cancel_all_and_drop(&self) {
        let mut map = self.pending.lock().await;
        for (_, entry) in map.drain() {
            let _ = entry.tx.send(InterceptDecision::Drop);
        }
    }

    pub async fn resolve(&self, id: &str, decision: InterceptDecision) -> bool {
        if let Some(entry) = self.pending.lock().await.remove(id) {
            let _ = entry.tx.send(decision);
            true
        } else {
            false
        }
    }

    /// Enqueues an item up to `INTERCEPT_QUEUE_CAP`; defaults to `Forward` on queue full or `60 s` timeout.
    pub async fn pause_and_wait(&self, info: PendingInterceptInfo) -> InterceptDecision {
        let (tx, rx) = oneshot::channel();
        let id = info.id.clone();
        {
            let mut map = self.pending.lock().await;
            if map.len() >= INTERCEPT_QUEUE_CAP {
                return InterceptDecision::Forward { modified_raw: None };
            }
            map.insert(id.clone(), PendingEntry { info, tx });
        }
        match tokio::time::timeout(INTERCEPT_TIMEOUT, rx).await {
            Ok(Ok(dec)) => dec,
            _ => {
                self.pending.lock().await.remove(&id);
                InterceptDecision::Forward { modified_raw: None }
            }
        }
    }
}

/// Wraps an immutable byte buffer into a `hudsucker::Body`, optionally preserving trailing headers.
pub fn bytes_to_hudsucker_body(data: Vec<u8>) -> hudsucker::Body {
    hudsucker::Body::from(BoxBody::new(
        Full::new(Bytes::from(data)).map_err(|never| match never {}),
    ))
}

/// Wraps an immutable byte buffer + optional `Frame::Trailers` into `hudsucker::Body`.
pub fn bytes_and_trailers_to_hudsucker_body(
    data: Vec<u8>,
    trailers: Option<HeaderMap>,
) -> hudsucker::Body {
    let mut frames = vec![Frame::data(Bytes::from(data))];
    if let Some(t) = trailers {
        frames.push(Frame::trailers(t));
    }
    ChainedBody::from_frames(frames, None)
}

/// Shared semaphore wrapper enforcing the dedicated 4 MiB `Match & Replace` budget.
#[derive(Clone)]
pub struct MatchReplaceBudget(pub Arc<Semaphore>);

impl Default for MatchReplaceBudget {
    fn default() -> Self {
        Self(Arc::new(Semaphore::new(MATCH_REPLACE_BUDGET_BYTES)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    #[test]
    fn scope_exclude_overrides_include_and_empty_captures_all() {
        assert!(is_in_scope(&[], "example.com", "/anything"));

        let rules = vec![
            ScopeRule {
                id: 1,
                pattern: "example.com".to_owned(),
                is_regex: false,
                include: true,
                enabled: true,
            },
            ScopeRule {
                id: 2,
                pattern: "/static/".to_owned(),
                is_regex: false,
                include: false,
                enabled: true,
            },
        ];
        assert!(is_in_scope(&rules, "api.example.com", "/v1/users"));
        assert!(!is_in_scope(&rules, "api.example.com", "/static/app.js"));
        assert!(!is_in_scope(&rules, "other.com", "/"));
    }

    #[test]
    fn loop_guard_and_ssrf_guard_work() {
        let headers = HeaderMap::new();
        let uri_ui: Uri = "http://localhost:9091/api/history".parse().unwrap();
        assert!(is_loop_target(&uri_ui, &headers, 9090, 9091, "inst-1"));

        let uri_ipv6: Uri = "http://[::1]:9090/".parse().unwrap();
        assert!(is_loop_target(&uri_ipv6, &headers, 9090, 9091, "inst-1"));

        let uri_meta: Uri = "http://169.254.169.254/latest/meta-data".parse().unwrap();
        assert!(is_ssrf_blocked_upstream(&uri_meta, &headers, true, false));
        assert!(!is_ssrf_blocked_upstream(&uri_meta, &headers, false, false));
    }

    #[test]
    fn match_replace_decodes_gzip_updates_length_and_blocks_decompression_bombs() {
        let rules = vec![MatchReplaceRule {
            id: 1,
            priority: 1,
            target: MatchReplaceTarget::RespBody,
            pattern: "secret".to_owned(),
            replacement: "REDACTED".to_owned(),
            is_regex: false,
            enabled: true,
        }];

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(b"hello secret world").unwrap();
        let compressed = gz.finish().unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(hyper::header::CONTENT_ENCODING, "gzip".parse().unwrap());
        headers.insert(hyper::header::CONTENT_LENGTH, "99".parse().unwrap());

        let rewritten =
            apply_body_rules(&mut headers, &compressed, &rules, MatchReplaceTarget::RespBody)
                .unwrap();
        assert_eq!(rewritten, b"hello REDACTED world");
        assert!(headers.get(hyper::header::CONTENT_ENCODING).is_none());
        assert_eq!(
            headers.get(hyper::header::CONTENT_LENGTH).unwrap(),
            &rewritten.len().to_string()
        );

        let huge = vec![b'a'; MATCH_REPLACE_MAX_BODY_BYTES + 1];
        assert!(apply_body_rules(&mut headers, &huge, &rules, MatchReplaceTarget::RespBody).is_none());

        let mut bomb_gz = GzEncoder::new(Vec::new(), Compression::best());
        bomb_gz
            .write_all(&vec![b'a'; MATCH_REPLACE_MAX_BODY_BYTES + 4096])
            .unwrap();
        let bomb_compressed = bomb_gz.finish().unwrap();
        assert!(bomb_compressed.len() < MATCH_REPLACE_MAX_BODY_BYTES);
        let mut bomb_headers = HeaderMap::new();
        bomb_headers.insert(hyper::header::CONTENT_ENCODING, "gzip".parse().unwrap());
        assert!(apply_body_rules(
            &mut bomb_headers,
            &bomb_compressed,
            &rules,
            MatchReplaceTarget::RespBody
        )
        .is_none());
    }

    #[test]
    fn match_replace_aborts_on_output_expansion_cap() {
        let mut headers = HeaderMap::new();
        // 512 KiB of 'a' where each 'a' expands to 16 bytes => 8 MiB (> 4 MiB cap)
        let input = vec![b'a'; 512 * 1024];
        let rules = vec![MatchReplaceRule {
            id: 1,
            priority: 1,
            target: MatchReplaceTarget::RespBody,
            pattern: "a".to_owned(),
            replacement: "0123456789abcdef".to_owned(),
            is_regex: false,
            enabled: true,
        }];
        assert!(
            apply_body_rules(&mut headers, &input, &rules, MatchReplaceTarget::RespBody).is_none()
        );
    }
}
