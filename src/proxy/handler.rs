use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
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
use regex::bytes::Regex as BytesRegex;
use regex::Regex;
use tokio::sync::{oneshot, Mutex, OwnedSemaphorePermit, RwLock, Semaphore};

use crate::storage::{MatchReplaceRule, MatchReplaceTarget, ScopeRule};

/// Dedicated global semaphore for `Match & Replace` body buffers (4 MiB).
pub const MATCH_REPLACE_BUDGET_BYTES: usize = 4 * 1024 * 1024;
/// Maximum single body size rewritten by `Match & Replace` or paused by `Intercept` (1 MiB).
pub const MATCH_REPLACE_MAX_BODY_BYTES: usize = 1024 * 1024;
/// Maximum pending items in the `Intercept` queue.
pub const INTERCEPT_QUEUE_CAP: usize = 64;
/// Global byte budget for bodies held by pending intercepts (64 MiB).
pub const INTERCEPT_BUDGET_BYTES: usize = 64 * 1024 * 1024;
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
    error: Option<hudsucker::Error>,
}

impl ChainedBody {
    pub fn from_frames(
        frames: Vec<Frame<Bytes>>,
        tail: Option<hudsucker::Body>,
    ) -> hudsucker::Body {
        hudsucker::Body::from(BoxBody::new(Self {
            prefix: VecDeque::from(frames),
            tail,
            error: None,
        }))
    }

    /// Like [`ChainedBody::from_frames`], but surfaces `error` once the
    /// buffered frames drain, so a mid-body stream abort reaches downstream
    /// as an error instead of a clean truncated EOF.
    pub fn from_frames_with_error(
        frames: Vec<Frame<Bytes>>,
        tail: Option<hudsucker::Body>,
        error: Option<hudsucker::Error>,
    ) -> hudsucker::Body {
        hudsucker::Body::from(BoxBody::new(Self {
            prefix: VecDeque::from(frames),
            tail,
            error,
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
        if let Some(e) = self.error.take() {
            return Poll::Ready(Some(Err(e)));
        }
        match &mut self.tail {
            Some(tail) => Pin::new(tail).poll_frame(cx),
            None => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.prefix.is_empty()
            && self.error.is_none()
            && self.tail.as_ref().is_none_or(|t| t.is_end_stream())
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

/// Reads up to `max_bytes` of `Frame::Data` from `body`.
/// Returns `Ok((data_bytes, trailers_frame))` if within cap,
/// `Err(Box::new((frames, Some(body), None)))` if `> max_bytes` (live tail
/// to forward), or `Err(Box::new((frames, None, Some(error))))` on a
/// mid-body stream error.
pub async fn try_buffer_body_capped(
    mut body: hudsucker::Body,
    max_bytes: usize,
) -> Result<
    (Vec<u8>, Option<HeaderMap>),
    Box<(
        Vec<Frame<Bytes>>,
        Option<hudsucker::Body>,
        Option<hudsucker::Error>,
    )>,
> {
    let mut frames: Vec<Frame<Bytes>> = Vec::new();
    let mut buf: Vec<u8> = Vec::new();
    let mut trailers: Option<HeaderMap> = None;

    while let Some(res) = body.frame().await {
        match res {
            Ok(frame) => {
                if let Some(data) = frame.data_ref() {
                    if buf.len() + data.len() > max_bytes {
                        frames.push(frame);
                        return Err(Box::new((frames, Some(body), None)));
                    }
                    buf.extend_from_slice(data);
                    frames.push(frame);
                } else if let Some(t) = frame.trailers_ref() {
                    trailers = Some(t.clone());
                }
            }
            Err(e) => return Err(Box::new((frames, None, Some(e)))),
        }
    }
    Ok((buf, trailers))
}

/// Compiled-regex caches keyed by pattern text. Rule patterns come from the
/// authenticated operator (finite set), so unbounded-growth risk is minimal;
/// compilation happens once per distinct pattern instead of per request.
static SCOPE_RE_CACHE: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<Option<Regex>>>>,
> = std::sync::OnceLock::new();

fn compiled_scope_re(pattern: &str) -> std::sync::Arc<Option<Regex>> {
    let cache =
        SCOPE_RE_CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut guard = cache.lock().unwrap();
    if guard.len() >= 512 {
        guard.clear();
    }
    guard
        .entry(pattern.to_owned())
        .or_insert_with(|| std::sync::Arc::new(Regex::new(pattern).ok()))
        .clone()
}

static BYTES_RE_CACHE: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<Option<BytesRegex>>>>,
> = std::sync::OnceLock::new();

fn compiled_bytes_re(pattern: &str) -> std::sync::Arc<Option<BytesRegex>> {
    let cache =
        BYTES_RE_CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut guard = cache.lock().unwrap();
    if guard.len() >= 512 {
        guard.clear();
    }
    guard
        .entry(pattern.to_owned())
        .or_insert_with(|| std::sync::Arc::new(BytesRegex::new(pattern).ok()))
        .clone()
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
            match compiled_scope_re(&rule.pattern).as_ref() {
                Some(re) => re.is_match(&target),
                // Fail closed: a broken exclude must exclude (block capture),
                // a broken include simply never matches (already fail-closed).
                None => !rule.include,
            }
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

pub fn extract_host_only(uri: &Uri, headers: &HeaderMap) -> Option<(String, Option<u16>)> {
    let host_raw = uri.host().or_else(|| {
        headers
            .get(hyper::header::HOST)
            .and_then(|v| v.to_str().ok())
    })?;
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

/// Returns `true` if `ip` belongs to loopback, link-local, RFC1918/ULA private, CGNAT, multicast, or unspecified ranges.
pub fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            let is_cgnat = oct[0] == 100 && (oct[1] & 0xC0) == 64;
            v4.is_loopback()
                || v4.is_link_local()
                || v4.is_private()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || is_cgnat
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_disallowed_ip(IpAddr::V4(v4));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || v6.is_unique_local()
        }
    }
}

/// Connection-time DNS resolver enforcing `is_disallowed_ip` before `HttpConnector` dials.
#[derive(Clone, Debug)]
pub struct PolicyResolver {
    pub allow_private_and_loopback: bool,
}

impl tower_service::Service<hyper_util::client::legacy::connect::dns::Name> for PolicyResolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = std::io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: hyper_util::client::legacy::connect::dns::Name) -> Self::Future {
        let allow = self.allow_private_and_loopback;
        let host = name.as_str().to_owned();
        Box::pin(async move {
            if let Ok(ip) = host
                .trim_matches(|c| c == '[' || c == ']')
                .parse::<IpAddr>()
            {
                if !allow && is_disallowed_ip(ip) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("blocked disallowed destination IP: {ip}"),
                    ));
                }
                return Ok(vec![SocketAddr::new(ip, 0)].into_iter());
            }
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if addrs.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("DNS resolution returned no addresses for {host}"),
                ));
            }
            if !allow {
                for sa in &addrs {
                    if is_disallowed_ip(sa.ip()) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            format!("blocked disallowed resolved IP {} for {host}", sa.ip()),
                        ));
                    }
                }
            }
            Ok(addrs.into_iter())
        })
    }
}

/// Checks if a host string is loopback, unspecified, or link-local (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/8`, `localhost`, `0.0.0.0`, `169.254.0.0/16`).
pub fn is_loopback_or_link_local(host_only: &str) -> bool {
    let trimmed = host_only.trim_matches(|c| c == '[' || c == ']');
    if trimmed.eq_ignore_ascii_case("localhost") || trimmed == "0.0.0.0" {
        return true;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        let ip = match ip {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        if ip.is_loopback() || ip.is_unspecified() {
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
    is_loopback_or_link_local(&host_only)
        && matches!(port, Some(p) if p == proxy_port || p == ui_port)
}

/// Blocks forwarding to disallowed addresses when `--allow-remote` is active unless permitted.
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
    if is_loopback_or_link_local(&host_only) {
        return true;
    }
    let trimmed = host_only.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return is_disallowed_ip(ip);
    }
    false
}

/// Enforces outbound SSRF policy on `CONNECT` and WebSocket upgrade paths that bypass `HttpConnector`.
/// Returns `true` if the request must be blocked (`403 Forbidden`).
/// For `CONNECT` to DNS hostnames, pins the validated IP into `req.uri_mut()` to prevent DNS rebinding.
pub async fn enforce_ssrf_connect_ws_policy<B>(
    req: &mut hyper::Request<B>,
    allow_remote: bool,
    allow_loopback_upstream: bool,
) -> bool {
    if !allow_remote || allow_loopback_upstream {
        return false;
    }
    if is_ssrf_blocked_upstream(
        req.uri(),
        req.headers(),
        allow_remote,
        allow_loopback_upstream,
    ) {
        return true;
    }
    let is_ws = req
        .headers()
        .get_all(hyper::header::UPGRADE)
        .iter()
        .any(|hv| {
            hv.to_str().ok().is_some_and(|s| {
                s.split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("websocket"))
            })
        });
    if *req.method() == hyper::Method::CONNECT || is_ws {
        let Some((host_only, port_opt)) = extract_host_only(req.uri(), req.headers()) else {
            return true;
        };
        let trimmed = host_only.trim_matches(|c| c == '[' || c == ']').to_owned();
        if trimmed.parse::<IpAddr>().is_err() {
            if is_ws && *req.method() != hyper::Method::CONNECT {
                // Direct WS upgrades bypass HttpConnector and cannot be IP-pinned without breaking TLS SNI.
                return true;
            }
            let port = port_opt.unwrap_or(443);
            match tokio::net::lookup_host((trimmed.as_str(), port)).await {
                Ok(addrs) => {
                    let mut pinned: Option<std::net::SocketAddr> = None;
                    for sa in addrs {
                        if is_disallowed_ip(sa.ip()) {
                            return true;
                        }
                        if pinned.is_none() {
                            pinned = Some(sa);
                        }
                    }
                    let Some(sa) = pinned else {
                        return true;
                    };
                    let pinned_auth = match sa.ip() {
                        IpAddr::V4(v4) => format!("{v4}:{port}"),
                        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
                    };
                    if let Ok(pinned_uri) = pinned_auth.parse::<Uri>() {
                        *req.uri_mut() = pinned_uri;
                    } else {
                        return true;
                    }
                }
                Err(_) => return true,
            }
        }
    }
    false
}

/// Applies ordered header `Match & Replace` rules while preserving untouched headers and duplicates verbatim.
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
    let mut changed = false;
    for (name, val) in headers.iter() {
        let mut line = Vec::with_capacity(name.as_str().len() + 2 + val.as_bytes().len());
        line.extend_from_slice(name.as_str().as_bytes());
        line.extend_from_slice(b": ");
        line.extend_from_slice(val.as_bytes());

        let orig_line = line.clone();
        let mut rule_ok = true;
        for rule in &active {
            if let Some(updated) = try_replace_bytes_capped(
                &line,
                rule.pattern.as_bytes(),
                rule.replacement.as_bytes(),
                rule.is_regex,
                64 * 1024,
            ) {
                line = updated;
            } else {
                rule_ok = false;
                break;
            }
        }
        if !rule_ok || line == orig_line {
            rebuilt.append(name.clone(), val.clone());
            continue;
        }
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let k = std::str::from_utf8(&line[..colon]).unwrap_or("").trim();
            let v_slice = line[colon + 1..].trim_ascii();
            if let (Ok(hn), Ok(hv)) = (
                hyper::header::HeaderName::from_bytes(k.as_bytes()),
                hyper::header::HeaderValue::from_bytes(v_slice),
            ) {
                rebuilt.append(hn, hv);
                changed = true;
                continue;
            }
        }
        rebuilt.append(name.clone(), val.clone());
    }
    if changed {
        *headers = rebuilt;
    }
}

/// Maximum rewritten body output size for `Match & Replace` (4 MiB).
pub const MATCH_REPLACE_MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// Bounded binary-safe literal/regex replacement on `&[u8]` that aborts if output exceeds `max_bytes`.
pub fn try_replace_bytes_capped(
    input: &[u8],
    pattern: &[u8],
    replacement: &[u8],
    is_regex: bool,
    max_bytes: usize,
) -> Option<Vec<u8>> {
    if is_regex {
        let pat_str = std::str::from_utf8(pattern).ok()?;
        let compiled = compiled_bytes_re(pat_str);
        let Some(re) = compiled.as_ref() else {
            return Some(input.to_vec());
        };
        let mut out = Vec::with_capacity(input.len().min(max_bytes));
        let mut last = 0usize;
        let mut exp = Vec::new();
        for caps in re.captures_iter(input) {
            let m = caps.get(0)?;
            let prefix_len = m.start() - last;
            if out.len().saturating_add(prefix_len) > max_bytes {
                return None;
            }
            out.extend_from_slice(&input[last..m.start()]);
            exp.clear();
            caps.expand(replacement, &mut exp);
            if out.len().saturating_add(exp.len()) > max_bytes {
                return None;
            }
            out.extend_from_slice(&exp);
            last = m.end();
        }
        let tail_len = input.len() - last;
        if out.len().saturating_add(tail_len) > max_bytes {
            return None;
        }
        out.extend_from_slice(&input[last..]);
        Some(out)
    } else {
        if pattern.is_empty() {
            return Some(input.to_vec());
        }
        let mut out = Vec::with_capacity(input.len().min(max_bytes));
        let mut last = 0usize;
        while let Some(rel) = input[last..]
            .windows(pattern.len())
            .position(|w| w == pattern)
        {
            let idx = last + rel;
            let prefix_len = idx - last;
            if out
                .len()
                .saturating_add(prefix_len)
                .saturating_add(replacement.len())
                > max_bytes
            {
                return None;
            }
            out.extend_from_slice(&input[last..idx]);
            out.extend_from_slice(replacement);
            last = idx + pattern.len();
        }
        let tail_len = input.len() - last;
        if out.len().saturating_add(tail_len) > max_bytes {
            return None;
        }
        out.extend_from_slice(&input[last..]);
        Some(out)
    }
}

/// Applies ordered binary-safe body `Match & Replace` rules on bodies `<= 1 MB`, decoding `gzip`/`br`/`zstd`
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

    let mut out = decoded.clone();
    for rule in active {
        out = try_replace_bytes_capped(
            &out,
            rule.pattern.as_bytes(),
            rule.replacement.as_bytes(),
            rule.is_regex,
            MATCH_REPLACE_MAX_OUTPUT_BYTES,
        )?;
    }
    if out == decoded {
        return None;
    }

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
    } else {
        headers.remove(hyper::header::CONTENT_LENGTH);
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

/// Strictly parsed raw HTTP request wire components.
pub struct ParsedRawRequest {
    pub method: Method,
    pub target: String,
    pub version: Option<Version>,
    pub headers: Vec<(hyper::header::HeaderName, hyper::header::HeaderValue)>,
    pub body: Vec<u8>,
}

/// Strictly parses a raw HTTP/1.x wire request without silently defaulting method/path or dropping malformed headers.
pub fn parse_raw_http_request(
    raw: &[u8],
    require_separator: bool,
) -> Result<ParsedRawRequest, String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p, p + 4))
        .or_else(|| {
            raw.windows(2)
                .position(|w| w == b"\n\n")
                .map(|p| (p, p + 2))
        });

    let (head_bytes, body) = match split {
        Some((h_end, b_start)) => (&raw[..h_end], raw[b_start..].to_vec()),
        None if !require_separator => (raw, Vec::new()),
        None => return Err("missing HTTP header/body separator".to_owned()),
    };

    // Byte-based line splitting: header values may carry obs-text bytes.
    let mut lines = head_bytes
        .split(|b| *b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let start_bytes = lines
        .next()
        .filter(|l| !l.is_empty())
        .ok_or_else(|| "empty HTTP request line".to_owned())?;
    let start =
        std::str::from_utf8(start_bytes).map_err(|_| "non-UTF-8 HTTP request line".to_owned())?;
    if start.contains('\0') {
        return Err("NUL byte in request line".to_owned());
    }

    let mut parts = start.split(' ');
    let method_str = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing HTTP method".to_owned())?;
    let target = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing HTTP request target".to_owned())?
        .to_owned();
    let version = match parts.next() {
        Some(ver_str) => {
            if parts.next().is_some() {
                return Err("unexpected extra tokens in request line".to_owned());
            }
            let v = match ver_str {
                "HTTP/1.0" => Version::HTTP_10,
                "HTTP/1.1" => Version::HTTP_11,
                "HTTP/2" | "HTTP/2.0" => Version::HTTP_2,
                _ => return Err(format!("unsupported HTTP version: {ver_str}")),
            };
            Some(v)
        }
        None => None,
    };

    let method = Method::from_bytes(method_str.as_bytes())
        .map_err(|e| format!("invalid HTTP method: {e}"))?;

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            return Err(format!(
                "malformed header line missing colon: {}",
                String::from_utf8_lossy(line)
            ));
        };
        let k = line[..colon].trim_ascii();
        let v = line[colon + 1..].trim_ascii();
        let hn = hyper::header::HeaderName::from_bytes(k)
            .map_err(|e| format!("invalid header name '{}': {e}", String::from_utf8_lossy(k)))?;
        let hv = hyper::header::HeaderValue::from_bytes(v).map_err(|e| {
            format!(
                "invalid header value for '{}': {e}",
                String::from_utf8_lossy(k)
            )
        })?;
        headers.push((hn, hv));
    }

    Ok(ParsedRawRequest {
        method,
        target,
        version,
        headers,
        body,
    })
}

/// Drops hop-by-hop headers (including `Connection`-nominated fields and
/// proxy credentials) from an edited message before forwarding.
pub(crate) fn strip_hop_by_hop_headers(
    headers: Vec<(hyper::header::HeaderName, hyper::header::HeaderValue)>,
    strip_content_length: bool,
) -> Vec<(hyper::header::HeaderName, hyper::header::HeaderValue)> {
    const HOP: &[&str] = &[
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ];
    let mut nominated: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (name, value) in &headers {
        if name.as_str() == "connection" {
            if let Ok(s) = value.to_str() {
                for tok in s.split(',') {
                    nominated.insert(tok.trim().to_ascii_lowercase());
                }
            }
        }
    }
    headers
        .into_iter()
        .filter(|(n, _)| {
            let l = n.as_str();
            !(HOP.contains(&l)
                || nominated.contains(l)
                || (strip_content_length && l == "content-length"))
        })
        .collect()
}

/// Host header value (port stripped, lowercased) from a parsed raw request, if present.
pub(crate) fn raw_host_header_only(
    headers: &[(hyper::header::HeaderName, hyper::header::HeaderValue)],
) -> Option<String> {
    let v = headers
        .iter()
        .find(|(n, _)| n.as_str() == "host")?
        .1
        .to_str()
        .ok()?
        .trim();
    let host = if v.starts_with('[') {
        v.trim_start_matches('[').split(']').next().unwrap_or(v)
    } else {
        v.split(':').next().unwrap_or(v)
    };
    Some(host.to_ascii_lowercase())
}

/// Strictly parses an edited raw HTTP request, preserving `orig_uri` scheme/authority, sanitizing
/// hop-by-hop headers, and recalculating `Content-Length`.
pub fn parse_edited_request(
    raw: &[u8],
    orig_uri: &Uri,
    default_version: Version,
) -> Result<(Request<hudsucker::Body>, Vec<u8>), String> {
    let parsed = parse_raw_http_request(raw, true)?;
    let is_abs = parsed
        .target
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        || parsed
            .target
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"));
    let new_uri: Uri = if is_abs {
        parsed
            .target
            .parse()
            .map_err(|e| format!("invalid URI: {e}"))?
    } else if let (Some(scheme), Some(auth)) = (orig_uri.scheme_str(), orig_uri.authority()) {
        if parsed.target.starts_with('/') {
            format!("{scheme}://{auth}{}", parsed.target)
        } else {
            format!("{scheme}://{auth}/{}", parsed.target)
        }
        .parse()
        .map_err(|e| format!("invalid URI: {e}"))?
    } else {
        parsed
            .target
            .parse()
            .map_err(|e| format!("invalid URI: {e}"))?
    };

    let mut builder = Request::builder()
        .method(parsed.method)
        .uri(new_uri)
        .version(parsed.version.unwrap_or(default_version));
    for (hn, hv) in strip_hop_by_hop_headers(parsed.headers, true) {
        builder = builder.header(hn, hv);
    }
    if !parsed.body.is_empty() {
        builder = builder.header(hyper::header::CONTENT_LENGTH, parsed.body.len().to_string());
    }
    let req = builder
        .body(bytes_to_hudsucker_body(parsed.body.clone()))
        .map_err(|e| format!("failed to build request: {e}"))?;
    Ok((req, parsed.body))
}

/// Strictly parses an edited raw HTTP response, sanitizing hop-by-hop headers and recalculating `Content-Length`.
/// `request_method` enables HEAD semantics: the built response carries no
/// body bytes, but Content-Length reflects the edited body's length.
pub fn parse_edited_response(
    raw: &[u8],
    _default_version: Version,
    request_method: &Method,
) -> Result<(Response<hudsucker::Body>, Vec<u8>), String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p, p + 4))
        .or_else(|| {
            raw.windows(2)
                .position(|w| w == b"\n\n")
                .map(|p| (p, p + 2))
        })
        .ok_or_else(|| "missing HTTP response header/body separator".to_owned())?;
    let head_bytes = &raw[..split.0];
    let body = raw[split.1..].to_vec();

    let mut lines = head_bytes
        .split(|b| *b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let start_bytes = lines
        .next()
        .filter(|l| !l.is_empty())
        .ok_or_else(|| "empty HTTP status line".to_owned())?;
    let start =
        std::str::from_utf8(start_bytes).map_err(|_| "non-UTF-8 HTTP status line".to_owned())?;
    let mut status_parts = start.splitn(3, ' ');
    let ver_str = status_parts
        .next()
        .ok_or_else(|| "missing HTTP version".to_owned())?;
    let version = match ver_str {
        "HTTP/1.0" => Version::HTTP_10,
        "HTTP/1.1" => Version::HTTP_11,
        "HTTP/2" | "HTTP/2.0" => Version::HTTP_2,
        _ => return Err(format!("unsupported HTTP version: {ver_str}")),
    };
    let code_str = status_parts
        .next()
        .ok_or_else(|| "missing HTTP status code".to_owned())?;
    let code: u16 = code_str
        .parse()
        .map_err(|_| format!("invalid status code: {code_str}"))?;
    let status =
        StatusCode::from_u16(code).map_err(|_| format!("out-of-range status code: {code}"))?;

    let mut builder = Response::builder().status(status).version(version);
    let mut resp_headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            return Err(format!(
                "malformed response header line: {}",
                String::from_utf8_lossy(line)
            ));
        };
        let k = line[..colon].trim_ascii();
        let v = line[colon + 1..].trim_ascii();
        let hn = hyper::header::HeaderName::from_bytes(k)
            .map_err(|e| format!("invalid header name '{}': {e}", String::from_utf8_lossy(k)))?;
        let hv = hyper::header::HeaderValue::from_bytes(v).map_err(|e| {
            format!(
                "invalid header value for '{}': {e}",
                String::from_utf8_lossy(k)
            )
        })?;
        resp_headers.push((hn, hv));
    }
    for (hn, hv) in strip_hop_by_hop_headers(resp_headers, true) {
        builder = builder.header(hn, hv);
    }
    let status_forbids_body = status.is_informational()
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED;
    // 1xx/204/304 must not carry a Content-Length for the edited body.
    if !status_forbids_body {
        builder = builder.header(hyper::header::CONTENT_LENGTH, body.len().to_string());
    }
    // No body bytes on the wire for HEAD or no-body statuses (Content-Length
    // above still describes the hypothetical GET body for HEAD).
    let resp_body: Vec<u8> = if status_forbids_body || *request_method == Method::HEAD {
        Vec::new()
    } else {
        body.clone()
    };
    let resp = builder
        .body(bytes_to_hudsucker_body(resp_body))
        .map_err(|e| format!("failed to build response: {e}"))?;
    Ok((resp, body))
}

/// Decision returned from the `Intercept` UI/API for a paused message.
#[derive(Debug, Clone, PartialEq, Eq)]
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
    _permit: Option<OwnedSemaphorePermit>,
}

/// Thread-safe `Intercept` configuration and bounded 64-item pending queue.
#[derive(Clone)]
pub struct InterceptState {
    pub intercept_requests: Arc<RwLock<bool>>,
    pub intercept_responses: Arc<RwLock<bool>>,
    pub max_pending: Arc<RwLock<usize>>,
    pub timeout_secs: Arc<RwLock<u64>>,
    pub overflow_action: Arc<RwLock<String>>,
    pending: Arc<Mutex<HashMap<String, PendingEntry>>>,
    budget: Arc<Semaphore>,
}

impl Default for InterceptState {
    fn default() -> Self {
        Self {
            intercept_requests: Arc::new(RwLock::new(false)),
            intercept_responses: Arc::new(RwLock::new(false)),
            max_pending: Arc::new(RwLock::new(INTERCEPT_QUEUE_CAP)),
            timeout_secs: Arc::new(RwLock::new(INTERCEPT_TIMEOUT.as_secs())),
            overflow_action: Arc::new(RwLock::new("drop".to_owned())),
            pending: Arc::new(Mutex::new(HashMap::new())),
            budget: Arc::new(Semaphore::new(INTERCEPT_BUDGET_BYTES)),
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

    /// Enqueues an item up to `max_pending`; never silently auto-forwards on timeout or overflow.
    pub async fn pause_and_wait(
        &self,
        info: PendingInterceptInfo,
    ) -> Result<InterceptDecision, &'static str> {
        self.pause_and_wait_weighted(info, 0).await
    }

    /// Like `pause_and_wait`, but also charges `body_len` bytes against the
    /// global intercept byte budget for as long as the item is pending.
    pub async fn pause_and_wait_weighted(
        &self,
        info: PendingInterceptInfo,
        body_len: usize,
    ) -> Result<InterceptDecision, &'static str> {
        let permit = if body_len > 0 {
            match self
                .budget
                .clone()
                .try_acquire_many_owned(body_len.min(u32::MAX as usize) as u32)
            {
                Ok(p) => Some(p),
                Err(_) => return Err("intercept queue full"),
            }
        } else {
            None
        };
        let cap = (*self.max_pending.read().await).clamp(1, 1024);
        let timeout = Duration::from_secs((*self.timeout_secs.read().await).clamp(1, 3600));
        let (tx, rx) = oneshot::channel();
        let id = info.id.clone();
        {
            let mut map = self.pending.lock().await;
            if map.len() >= cap {
                return Err("intercept queue full");
            }
            map.insert(
                id.clone(),
                PendingEntry {
                    info,
                    tx,
                    _permit: permit,
                },
            );
        }
        let mut guard = PendingInterceptGuard {
            pending: Arc::clone(&self.pending),
            id: id.clone(),
            active: true,
        };
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(dec)) => {
                guard.active = false;
                Ok(dec)
            }
            Ok(Err(_)) => {
                self.pending.lock().await.remove(&id);
                guard.active = false;
                Err("intercept channel closed")
            }
            Err(_) => {
                self.pending.lock().await.remove(&id);
                guard.active = false;
                Err("intercept decision timed out")
            }
        }
    }
}

struct PendingInterceptGuard {
    pending: Arc<Mutex<HashMap<String, PendingEntry>>>,
    id: String,
    active: bool,
}

impl Drop for PendingInterceptGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if let Ok(mut map) = self.pending.try_lock() {
            map.remove(&self.id);
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let pending = Arc::clone(&self.pending);
            let id = self.id.clone();
            handle.spawn(async move {
                pending.lock().await.remove(&id);
            });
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

        let rewritten = apply_body_rules(
            &mut headers,
            &compressed,
            &rules,
            MatchReplaceTarget::RespBody,
        )
        .unwrap();
        assert_eq!(rewritten, b"hello REDACTED world");
        assert!(headers.get(hyper::header::CONTENT_ENCODING).is_none());
        assert_eq!(
            headers.get(hyper::header::CONTENT_LENGTH).unwrap(),
            &rewritten.len().to_string()
        );

        let huge = vec![b'a'; MATCH_REPLACE_MAX_BODY_BYTES + 1];
        assert!(
            apply_body_rules(&mut headers, &huge, &rules, MatchReplaceTarget::RespBody).is_none()
        );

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

    #[test]
    fn strict_http_parser_rejects_malformed_lines_and_preserves_duplicates() {
        assert!(parse_raw_http_request(b"GET\r\nHost: a\r\n\r\n", true).is_err());
        assert!(
            parse_raw_http_request(b"GET / HTTP/1.1\r\nBadHeaderNoColon\r\n\r\n", true).is_err()
        );
        let parsed = parse_raw_http_request(
            b"POST /x HTTP/1.1\r\nX-Dup: one\r\nX-Dup: two\r\n\r\nbody",
            true,
        )
        .unwrap();
        assert_eq!(parsed.headers.len(), 2);
        assert_eq!(parsed.body, b"body");
    }

    #[test]
    fn match_replace_preserves_binary_bytes_and_duplicate_headers() {
        let mut headers = HeaderMap::new();
        headers.append("x-dup", "keep1".parse().unwrap());
        headers.append("x-dup", "keep2".parse().unwrap());
        headers.insert("x-target", "old_val".parse().unwrap());

        let hdr_rules = vec![MatchReplaceRule {
            id: 1,
            priority: 1,
            target: MatchReplaceTarget::ReqHeader,
            pattern: "old_val".to_owned(),
            replacement: "new_val".to_owned(),
            is_regex: false,
            enabled: true,
        }];
        apply_header_rules(&mut headers, &hdr_rules, MatchReplaceTarget::ReqHeader);
        let dups: Vec<&str> = headers
            .get_all("x-dup")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(dups, vec!["keep1", "keep2"]);
        assert_eq!(headers.get("x-target").unwrap(), "new_val");

        let mut body_hdrs = HeaderMap::new();
        let bin_body = b"\xff\xfe\x00token=old\x80\x81";
        let body_rules = vec![MatchReplaceRule {
            id: 2,
            priority: 1,
            target: MatchReplaceTarget::RespBody,
            pattern: "token=old".to_owned(),
            replacement: "token=new".to_owned(),
            is_regex: false,
            enabled: true,
        }];
        let rewritten = apply_body_rules(
            &mut body_hdrs,
            bin_body,
            &body_rules,
            MatchReplaceTarget::RespBody,
        )
        .unwrap();
        assert_eq!(rewritten, b"\xff\xfe\x00token=new\x80\x81");
    }

    #[tokio::test]
    async fn try_buffer_stream_error_is_not_partial_success() {
        use http_body_util::StreamBody;
        let frames: Vec<Result<Frame<Bytes>, hudsucker::Error>> = vec![
            Ok(Frame::data(Bytes::from_static(b"part1"))),
            Err(hudsucker::Error::Unknown),
        ];
        let body = hudsucker::Body::from(BoxBody::new(StreamBody::new(
            hudsucker::futures::stream::iter(frames),
        )));
        let res = try_buffer_body_capped(body, 1024).await;
        assert!(
            res.is_err(),
            "mid-body stream error must not be returned as a complete buffered body"
        );
    }

    #[test]
    fn apply_body_rules_chunked_drops_stale_content_length() {
        let rules = vec![MatchReplaceRule {
            id: 1,
            priority: 1,
            target: MatchReplaceTarget::RespBody,
            pattern: "secret".to_owned(),
            replacement: "ok".to_owned(),
            is_regex: false,
            enabled: true,
        }];
        let mut headers = HeaderMap::new();
        headers.insert(hyper::header::TRANSFER_ENCODING, "chunked".parse().unwrap());
        headers.insert(hyper::header::CONTENT_LENGTH, "99".parse().unwrap());
        let out = apply_body_rules(
            &mut headers,
            b"hello secret world",
            &rules,
            MatchReplaceTarget::RespBody,
        )
        .unwrap();
        assert_eq!(out, b"hello ok world");
        assert!(
            headers.get(hyper::header::CONTENT_LENGTH).is_none(),
            "stale Content-Length must be dropped for chunked bodies"
        );
    }

    #[test]
    fn parse_edited_relative_and_uppercase_targets() {
        let orig: Uri = "http://example.com:8080/base".parse().unwrap();
        let (req, _) = parse_edited_request(
            b"GET foo/bar HTTP/1.1\r\nHost: example.com\r\n\r\n",
            &orig,
            Version::HTTP_11,
        )
        .unwrap();
        assert_eq!(req.uri().host(), Some("example.com"));
        assert_eq!(req.uri().path(), "/foo/bar");

        let (req, _) = parse_edited_request(
            b"GET HTTP://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n",
            &orig,
            Version::HTTP_11,
        )
        .unwrap();
        assert_eq!(req.uri().path(), "/x");
    }

    #[test]
    fn parse_edited_strips_hop_by_hop_and_proxy_credentials() {
        let orig: Uri = "http://example.com:8080/".parse().unwrap();
        let (req, _) = parse_edited_request(
            b"GET / HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: Basic SECRET\r\nProxy-Connection: keep-alive\r\nConnection: X-Foo\r\nX-Foo: bar\r\nKeep-Alive: timeout=5\r\n\r\n",
            &orig,
            Version::HTTP_11,
        )
        .unwrap();
        for banned in [
            "proxy-authorization",
            "proxy-connection",
            "x-foo",
            "keep-alive",
            "connection",
        ] {
            assert!(
                req.headers().get(banned).is_none(),
                "{banned} must be stripped from edited requests"
            );
        }
        assert!(req.headers().get("host").is_some());

        let (res, _) = parse_edited_response(
            b"HTTP/1.1 200 OK\r\nProxy-Connection: keep-alive\r\nConnection: X-Bar\r\nX-Bar: baz\r\nProxy-Authenticate: Basic realm=x\r\n\r\nbody",
            Version::HTTP_11,
            &Method::GET,
        )
        .unwrap();
        assert!(res.headers().get("proxy-connection").is_none());
        assert!(res.headers().get("x-bar").is_none());
        assert!(
            res.headers().get("proxy-authenticate").is_none(),
            "Proxy-Authenticate is hop-by-hop (RFC 9110) and must be stripped"
        );
    }

    #[tokio::test]
    async fn stream_error_propagates_through_chained_body() {
        use http_body_util::StreamBody;
        let frames: Vec<Result<Frame<Bytes>, hudsucker::Error>> = vec![
            Ok(Frame::data(Bytes::from_static(b"part1"))),
            Err(hudsucker::Error::Unknown),
        ];
        let body = hudsucker::Body::from(BoxBody::new(StreamBody::new(
            hudsucker::futures::stream::iter(frames),
        )));
        let res = try_buffer_body_capped(body, 1024).await;
        let (frames, tail, err) = match res {
            Err(v) => *v,
            Ok(_) => panic!("stream error must not be a complete buffered body"),
        };
        let chained = ChainedBody::from_frames_with_error(frames, tail, err);
        let collected = chained.collect().await;
        assert!(
            collected.is_err(),
            "downstream must see an abort, not a clean truncated EOF"
        );
    }

    #[test]
    fn parse_edited_response_no_content_length_for_204() {
        let (res, body) = parse_edited_response(
            b"HTTP/1.1 204 No Content\r\nX-A: b\r\n\r\nx",
            Version::HTTP_11,
            &Method::GET,
        )
        .unwrap();
        assert_eq!(body, b"x");
        assert!(
            res.headers().get(hyper::header::CONTENT_LENGTH).is_none(),
            "204 responses must not carry Content-Length"
        );
        let (res200, _) = parse_edited_response(
            b"HTTP/1.1 200 OK\r\nX-A: b\r\n\r\nhello",
            Version::HTTP_11,
            &Method::GET,
        )
        .unwrap();
        assert_eq!(
            res200.headers().get(hyper::header::CONTENT_LENGTH).unwrap(),
            "5"
        );
        // Opaque (obs-text) header values survive byte-based parsing.
        let (res_bin, _) = parse_edited_response(
            b"HTTP/1.1 200 OK\r\nX-Bin: \xff\xfe\r\n\r\nok",
            Version::HTTP_11,
            &Method::GET,
        )
        .unwrap();
        assert_eq!(
            res_bin.headers().get("x-bin").unwrap().as_bytes(),
            b"\xff\xfe"
        );
    }

    #[tokio::test]
    async fn intercept_budget_rejects_over_budget_pending() {
        let st = InterceptState::default();
        *st.timeout_secs.write().await = 60;
        let info = |id: &str| PendingInterceptInfo {
            id: id.to_owned(),
            kind: "request".to_owned(),
            method: "GET".to_owned(),
            url: "http://a".to_owned(),
            raw_b64: String::new(),
        };
        let half = INTERCEPT_BUDGET_BYTES / 2;
        let st1 = st.clone();
        let h1 = tokio::spawn(async move { st1.pause_and_wait_weighted(info("1"), half).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let st2 = st.clone();
        let h2 = tokio::spawn(async move { st2.pause_and_wait_weighted(info("2"), half).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(st.list_pending().await.len(), 2);
        let over = st.pause_and_wait_weighted(info("3"), 1).await;
        assert_eq!(over, Err("intercept queue full"));
        assert!(st.resolve("1", InterceptDecision::Drop).await);
        assert!(st.resolve("2", InterceptDecision::Drop).await);
        assert_eq!(h1.await.unwrap(), Ok(InterceptDecision::Drop));
        assert_eq!(h2.await.unwrap(), Ok(InterceptDecision::Drop));
    }

    #[tokio::test]
    async fn intercept_never_auto_forwards_on_overflow_or_timeout() {
        let st = InterceptState::default();
        *st.max_pending.write().await = 1;
        *st.timeout_secs.write().await = 1;

        let st_bg = st.clone();
        let h1 = tokio::spawn(async move {
            st_bg
                .pause_and_wait(PendingInterceptInfo {
                    id: "1".to_owned(),
                    kind: "request".to_owned(),
                    method: "GET".to_owned(),
                    url: "http://a".to_owned(),
                    raw_b64: String::new(),
                })
                .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let overflow = st
            .pause_and_wait(PendingInterceptInfo {
                id: "2".to_owned(),
                kind: "request".to_owned(),
                method: "GET".to_owned(),
                url: "http://b".to_owned(),
                raw_b64: String::new(),
            })
            .await;
        assert_eq!(overflow, Err("intercept queue full"));
        assert_eq!(h1.await.unwrap(), Err("intercept decision timed out"));
    }
}
