use std::collections::HashMap;
use std::io::Read;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use brotli::Decompressor as BrotliDecoder;
use bytes::Bytes;
use flate2::read::GzDecoder;
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hyper::{HeaderMap, Uri};
use regex::Regex;
use tokio::sync::{oneshot, Mutex, RwLock, Semaphore};

use crate::storage::{MatchReplaceRule, MatchReplaceTarget, ScopeRule};

/// Dedicated global semaphore for `Match & Replace` body buffers (4 MiB).
pub const MATCH_REPLACE_BUDGET_BYTES: usize = 4 * 1024 * 1024;
/// Maximum single body size rewritten by `Match & Replace` (1 MiB).
pub const MATCH_REPLACE_MAX_BODY_BYTES: usize = 1024 * 1024;
/// Maximum pending items in the `Intercept` queue.
pub const INTERCEPT_QUEUE_CAP: usize = 64;
/// Timeout waiting for user `Intercept` decision before forwarding automatically.
pub const INTERCEPT_TIMEOUT: Duration = Duration::from_secs(60);

/// Checks whether a target `(host, path)` is in-scope given `scope_rules`.
/// Empty ruleset = everything in scope; `exclude` overrides `include`.
pub fn is_in_scope(rules: &[ScopeRule], host: &str, path: &str) -> bool {
    let enabled: Vec<&ScopeRule> = rules.iter().filter(|r| r.enabled).collect();
    if enabled.is_empty() {
        return true;
    }
    let target = format!("{host}{path}");
    let mut included = false;
    let has_includes = enabled.iter().any(|r| r.include);
    if !has_includes {
        included = true;
    }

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
                return false; // Exclude overrides include
            }
            included = true;
        }
    }
    included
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

    let Some(host_raw) = uri
        .host()
        .or_else(|| headers.get(hyper::header::HOST).and_then(|v| v.to_str().ok()))
    else {
        return false;
    };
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

    let is_loopback_host = host_only == "localhost"
        || host_only == "0.0.0.0"
        || host_only
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);

    is_loopback_host && matches!(port, Some(p) if p == proxy_port || p == ui_port)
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

/// Applies ordered body `Match & Replace` rules on bodies `<= 1 MB`, decoding `gzip`/`br`/`zstd`
/// with a strict `1 MB` decompressed output cap and stripping `Content-Encoding` if rewritten.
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
        if rule.is_regex {
            if let Ok(re) = Regex::new(&rule.pattern) {
                text = re.replace_all(&text, rule.replacement.as_str()).into_owned();
            }
        } else {
            text = text.replace(&rule.pattern, &rule.replacement);
        }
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
        // Decompression bomb guard: abort and skip rewrite.
        return None;
    }
    Some(out)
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

/// Wraps an immutable byte buffer into a `hudsucker::Body` while preserving trailing headers if provided.
pub fn bytes_to_hudsucker_body(data: Vec<u8>) -> hudsucker::Body {
    hudsucker::Body::from(BoxBody::new(
        Full::new(Bytes::from(data)).map_err(|never| match never {}),
    ))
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
    fn loop_guard_catches_configured_ports_and_hop_header() {
        let headers = HeaderMap::new();
        let uri_ui: Uri = "http://localhost:9091/api/history".parse().unwrap();
        assert!(is_loop_target(&uri_ui, &headers, 9090, 9091, "inst-1"));

        let uri_ipv6: Uri = "http://[::1]:9090/".parse().unwrap();
        assert!(is_loop_target(&uri_ipv6, &headers, 9090, 9091, "inst-1"));

        let uri_ext: Uri = "https://example.com:443/".parse().unwrap();
        assert!(!is_loop_target(&uri_ext, &headers, 9090, 9091, "inst-1"));

        let mut hop_headers = HeaderMap::new();
        hop_headers.insert("x-pushup-hop", "inst-1".parse().unwrap());
        assert!(is_loop_target(
            &uri_ext,
            &hop_headers,
            9090,
            9091,
            "inst-1"
        ));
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

        // > 1 MB compressed input skips body rules
        let huge = vec![b'a'; MATCH_REPLACE_MAX_BODY_BYTES + 1];
        assert!(apply_body_rules(&mut headers, &huge, &rules, MatchReplaceTarget::RespBody).is_none());

        // Decompression bomb (>1 MB expanded from small gzip) aborts and skips rewrite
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
}
