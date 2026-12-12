use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hudsucker::rustls::crypto::aws_lc_rs;
use hyper::{Request, Uri};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, watch, Semaphore};
use tokio::task::JoinSet;

use crate::proxy::handler::{
    build_tls_client_config, is_disallowed_ip, parse_raw_http_request, PolicyResolver,
};
use crate::storage::{
    configure_connection_for_mode, FuzzAttemptRecord, FuzzRunStatus, StorageEngine,
};

/// Maximum idle connections per host in the fuzzer client pool.
pub const FUZZER_POOL_MAX_IDLE_PER_HOST: usize = 64;
/// Explicit HTTP/2 initial stream window size (1 MiB).
pub const FUZZER_H2_STREAM_WINDOW: u32 = 1024 * 1024;
/// Explicit HTTP/2 initial connection window size (2 MiB).
pub const FUZZER_H2_CONN_WINDOW: u32 = 2 * 1024 * 1024;
/// Application-wide maximum concurrent in-flight fuzzer requests across all runs.
pub const GLOBAL_FUZZER_CONCURRENCY: usize = 64;
/// Maximum concurrently active fuzz runs admitted by the API.
pub const MAX_ACTIVE_FUZZ_RUNS: usize = 8;
/// Maximum total attempts accepted for a single fuzz run.
pub const MAX_FUZZ_ATTEMPTS_PER_RUN: usize = 1_000_000;
/// Maximum wordlist entries accepted per list.
pub const MAX_WORDLIST_ENTRIES: usize = 100_000;
/// Per-request total deadline for replay and fuzzer calls.
pub const FUZZER_REQ_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum response body size buffered by `ReplayClient` for manual `/api/replay` (10 MiB).
pub const FUZZER_MAX_RESP_BYTES: usize = 10 * 1024 * 1024;
/// Maximum response body size buffered per fuzzer attempt (1 MiB -> 64 * 1 MiB = 64 MiB ceiling).
pub const FUZZER_FUZZ_MAX_RESP_BYTES: usize = 1024 * 1024;
/// Byte-size cap alongside 500-row count for `fuzz_attempts` batch flushes (16 MiB).
pub const FUZZER_BATCH_MAX_BYTES: usize = 16 * 1024 * 1024;

const MARKER_BYTES: &[u8] = "§".as_bytes(); // [0xC2, 0xA7]

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttackMode {
    /// Substitutes one marker position at a time while keeping other positions at their defaults.
    Sniper,
    /// Zips wordlists in parallel across marker positions.
    Pitchfork,
    /// Lazy Cartesian product across all marker positions and wordlists.
    ClusterBomb,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayResponse {
    pub status: u16,
    pub latency_ms: i64,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Extracts the default byte slices inside each `§default§` marker pair.
pub fn extract_marker_defaults(template: &[u8]) -> Vec<Vec<u8>> {
    let mut defaults = Vec::new();
    let mut rest = template;
    while let Some(start) = find_bytes(rest, MARKER_BYTES) {
        let after_start = &rest[start + MARKER_BYTES.len()..];
        if let Some(end) = find_bytes(after_start, MARKER_BYTES) {
            defaults.push(after_start[..end].to_vec());
            rest = &after_start[end + MARKER_BYTES.len()..];
        } else {
            break;
        }
    }
    defaults
}

/// Lazy payload-index iterator avoiding eager Cartesian-product
/// materialization and per-payload byte copies. Items are word indices:
/// Sniper yields `[marker_idx, word_idx]`; Pitchfork/ClusterBomb yield one
/// word index per marker. Resolve with [`resolve_payload_refs`].
pub struct PayloadIter {
    mode: AttackMode,
    lens: Vec<usize>,
    num_markers: usize,
    // Sniper state: (marker_idx, word_idx)
    sniper_pos: usize,
    sniper_word: usize,
    // Pitchfork state
    pitch_idx: usize,
    pitch_len: usize,
    // ClusterBomb odometer state
    cluster_indices: Vec<usize>,
    cluster_done: bool,
}

impl PayloadIter {
    pub fn new(mode: AttackMode, wordlists: Vec<Vec<Vec<u8>>>, defaults: Vec<Vec<u8>>) -> Self {
        Self::with_lens(mode, &wordlists, defaults.len())
    }

    pub fn with_lens(mode: AttackMode, wordlists: &[Vec<Vec<u8>>], num_markers: usize) -> Self {
        let lens: Vec<usize> = wordlists.iter().map(Vec::len).collect();
        let pitch_len = if num_markers == 0 || lens.len() < num_markers {
            0
        } else {
            lens.iter().take(num_markers).min().copied().unwrap_or(0)
        };
        let cluster_done =
            num_markers == 0 || (0..num_markers).any(|m| lens.get(m).is_none_or(|&l| l == 0));
        Self {
            mode,
            lens,
            num_markers,
            sniper_pos: 0,
            sniper_word: 0,
            pitch_idx: 0,
            pitch_len,
            cluster_indices: vec![0; num_markers],
            cluster_done,
        }
    }

    pub fn total_attempts(&self) -> usize {
        total_attempts_for(
            self.mode,
            &self.lens,
            self.num_markers,
            self.pitch_len,
            self.cluster_done,
        )
    }
}

impl Iterator for PayloadIter {
    type Item = Vec<usize>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.num_markers == 0 || self.lens.is_empty() {
            return None;
        }
        match self.mode {
            AttackMode::Sniper => {
                if self.lens[0] == 0 || self.sniper_pos >= self.num_markers {
                    return None;
                }
                let row = vec![self.sniper_pos, self.sniper_word];
                self.sniper_word += 1;
                if self.sniper_word >= self.lens[0] {
                    self.sniper_word = 0;
                    self.sniper_pos += 1;
                }
                Some(row)
            }
            AttackMode::Pitchfork => {
                if self.pitch_idx >= self.pitch_len {
                    return None;
                }
                let row = vec![self.pitch_idx; self.num_markers];
                self.pitch_idx += 1;
                Some(row)
            }
            AttackMode::ClusterBomb => {
                if self.cluster_done {
                    return None;
                }
                let row = self.cluster_indices.clone();

                // Advance odometer from right to left.
                let mut pos = self.num_markers;
                while pos > 0 {
                    pos -= 1;
                    self.cluster_indices[pos] += 1;
                    if self.cluster_indices[pos] < self.lens[pos] {
                        return Some(row);
                    }
                    self.cluster_indices[pos] = 0;
                }
                self.cluster_done = true;
                Some(row)
            }
        }
    }
}

/// Total attempts for a mode given wordlist lengths (0 when any required
/// list is missing/empty, matching `PayloadIter` semantics).
pub fn total_attempts_for(
    mode: AttackMode,
    lens: &[usize],
    num_markers: usize,
    pitch_len: usize,
    cluster_done: bool,
) -> usize {
    if num_markers == 0 || lens.is_empty() {
        return 0;
    }
    match mode {
        AttackMode::Sniper => num_markers.saturating_mul(lens[0]),
        AttackMode::Pitchfork => pitch_len,
        AttackMode::ClusterBomb => {
            if cluster_done {
                0
            } else {
                lens.iter()
                    .take(num_markers)
                    .fold(1usize, |acc, &l| acc.saturating_mul(l))
            }
        }
    }
}

/// Convenience total-attempts calculation from raw wordlist lengths.
pub fn planned_attempts(mode: AttackMode, lens: &[usize], num_markers: usize) -> usize {
    let pitch_len = if num_markers == 0 || lens.len() < num_markers {
        0
    } else {
        lens.iter().take(num_markers).min().copied().unwrap_or(0)
    };
    let cluster_done =
        num_markers == 0 || (0..num_markers).any(|m| lens.get(m).is_none_or(|&l| l == 0));
    total_attempts_for(mode, lens, num_markers, pitch_len, cluster_done)
}

/// Resolves iterator indices to borrowed payload bytes without copying the
/// unchanged defaults or unselected words.
pub fn resolve_payload_refs<'a>(
    mode: AttackMode,
    indices: &[usize],
    defaults: &'a [Vec<u8>],
    wordlists: &'a [Vec<Vec<u8>>],
) -> Vec<&'a [u8]> {
    match mode {
        AttackMode::Sniper => defaults
            .iter()
            .enumerate()
            .map(|(i, d)| {
                if i == indices[0] {
                    wordlists[0][indices[1]].as_slice()
                } else {
                    d.as_slice()
                }
            })
            .collect(),
        _ => indices
            .iter()
            .enumerate()
            .map(|(m, &wi)| wordlists[m][wi].as_slice())
            .collect(),
    }
}

/// Binary-safe `§...§` marker substitution with `Content-Length` recalculation.
pub fn substitute_markers_and_recalc_length(
    template: &[u8],
    payloads: &[impl AsRef<[u8]>],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(template.len());
    let mut rest = template;
    let mut idx = 0usize;
    while let Some(start) = find_bytes(rest, MARKER_BYTES) {
        out.extend_from_slice(&rest[..start]);
        let after_start = &rest[start + MARKER_BYTES.len()..];
        if let Some(end) = find_bytes(after_start, MARKER_BYTES) {
            if let Some(val) = payloads.get(idx) {
                out.extend_from_slice(val.as_ref());
            }
            idx += 1;
            rest = &after_start[end + MARKER_BYTES.len()..];
        } else {
            out.extend_from_slice(MARKER_BYTES);
            rest = after_start;
            break;
        }
    }
    out.extend_from_slice(rest);

    let (sep_idx, sep_len) = if let Some(p) = find_bytes(&out, b"\r\n\r\n") {
        (Some(p), 4)
    } else if let Some(p) = find_bytes(&out, b"\n\n") {
        (Some(p), 2)
    } else {
        (None, 0)
    };

    let Some(pos) = sep_idx else {
        return out;
    };
    let head = &out[..pos];
    let body = &out[pos + sep_len..];

    let mut rebuilt = Vec::with_capacity(out.len() + 32);
    let mut saw_cl = false;
    let line_sep = if sep_len == 4 {
        b"\r\n".as_slice()
    } else {
        b"\n".as_slice()
    };
    // Dual CL+TE framing is smuggling-prone: chunked templates drop CL.
    let head_lower = String::from_utf8_lossy(head).to_ascii_lowercase();
    let saw_te_chunked = head_lower
        .lines()
        .any(|l| l.trim_start().starts_with("transfer-encoding:") && l.contains("chunked"));

    let mut h_rest = head;
    let mut first = true;
    loop {
        let (line, next) = match find_bytes(h_rest, line_sep) {
            Some(p) => (&h_rest[..p], Some(&h_rest[p + line_sep.len()..])),
            None => (h_rest, None),
        };
        let cl_start = line
            .iter()
            .position(|b| *b != b' ' && *b != b'\t')
            .unwrap_or(line.len());
        let tline = &line[cl_start..];
        let is_cl = tline.len() >= 15 && tline[..15].eq_ignore_ascii_case(b"content-length:");
        if is_cl && saw_te_chunked {
            // Drop the CL line and its preceding separator entirely.
            match next {
                Some(n) => h_rest = n,
                None => break,
            }
            continue;
        }
        if !first {
            rebuilt.extend_from_slice(line_sep);
        }
        first = false;
        if is_cl {
            rebuilt.extend_from_slice(format!("Content-Length: {}", body.len()).as_bytes());
            saw_cl = true;
        } else {
            rebuilt.extend_from_slice(line);
        }
        match next {
            Some(n) => h_rest = n,
            None => break,
        }
    }
    if !saw_cl && !saw_te_chunked && !body.is_empty() {
        rebuilt.extend_from_slice(line_sep);
        rebuilt.extend_from_slice(format!("Content-Length: {}", body.len()).as_bytes());
    }
    rebuilt.extend_from_slice(&out[pos..pos + sep_len]);
    rebuilt.extend_from_slice(body);
    rebuilt
}

type HttpsClient = Client<hyper_rustls::HttpsConnector<HttpConnector<PolicyResolver>>, Full<Bytes>>;

/// Shared HTTP/1.1 + HTTP/2 client pool bypassing the MITM proxy listener.
#[derive(Clone)]
pub struct ReplayClient {
    client: HttpsClient,
    allow_private_and_loopback: bool,
}

impl ReplayClient {
    pub fn new(insecure: bool) -> Self {
        Self::new_with_policy(insecure, true)
    }

    pub fn allow_private_and_loopback(&self) -> bool {
        self.allow_private_and_loopback
    }

    pub fn new_with_policy(insecure: bool, allow_private_and_loopback: bool) -> Self {
        let _ = aws_lc_rs::default_provider().install_default();
        let tls_cfg = build_tls_client_config(insecure);
        let mut http_conn = HttpConnector::new_with_resolver(PolicyResolver {
            allow_private_and_loopback,
        });
        http_conn.enforce_http(false);
        let https = HttpsConnectorBuilder::new()
            .with_tls_config(tls_cfg)
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .wrap_connector(http_conn);
        let client = Client::builder(TokioExecutor::new())
            .pool_max_idle_per_host(FUZZER_POOL_MAX_IDLE_PER_HOST)
            .http2_initial_stream_window_size(FUZZER_H2_STREAM_WINDOW)
            .http2_initial_connection_window_size(FUZZER_H2_CONN_WINDOW)
            .build(https);
        Self {
            client,
            allow_private_and_loopback,
        }
    }

    /// Parses raw HTTP wire bytes (binary-safe) and sends them to `target_url` with a 30 s total
    /// deadline and 10 MB response cap.
    pub async fn send_raw(
        &self,
        target_url: &str,
        raw_request: &[u8],
    ) -> Result<ReplayResponse, String> {
        self.send_raw_capped(
            target_url,
            raw_request,
            FUZZER_MAX_RESP_BYTES,
            FUZZER_REQ_TIMEOUT,
        )
        .await
    }

    /// Strictly parses raw HTTP wire bytes and sends them with an explicit total deadline and response cap.
    pub async fn send_raw_capped(
        &self,
        target_url: &str,
        raw_request: &[u8],
        max_resp_bytes: usize,
        timeout: Duration,
    ) -> Result<ReplayResponse, String> {
        let parsed = parse_raw_http_request(raw_request, false)?;

        let base: Uri = target_url
            .parse()
            .map_err(|e: hyper::http::uri::InvalidUri| e.to_string())?;
        let is_abs = parsed
            .target
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
            || parsed
                .target
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case("https://"));
        let uri_str = if is_abs {
            let target_uri: Uri = parsed
                .target
                .parse()
                .map_err(|e: hyper::http::uri::InvalidUri| e.to_string())?;
            if target_uri.scheme_str() != base.scheme_str()
                || target_uri.authority().map(|a| a.as_str())
                    != base.authority().map(|a| a.as_str())
            {
                return Err(
                    "absolute-form request target authority differs from target_url".to_owned(),
                );
            }
            parsed.target.clone()
        } else {
            let scheme = base.scheme_str().unwrap_or("http");
            let auth = base.authority().map(|a| a.as_str()).unwrap_or("127.0.0.1");
            if !parsed.target.starts_with('/') {
                format!("{scheme}://{auth}/{}", parsed.target)
            } else {
                format!("{scheme}://{auth}{}", parsed.target)
            }
        };

        // IP-literal hosts bypass PolicyResolver entirely (hyper-util
        // HttpConnector try_parse fast-path), so enforce the policy here.
        if !self.allow_private_and_loopback {
            if let Ok(eff_uri) = uri_str.parse::<Uri>() {
                if let Some(ip) = eff_uri
                    .host()
                    .and_then(|h| h.parse::<std::net::IpAddr>().ok())
                {
                    if is_disallowed_ip(ip) {
                        return Err(format!("blocked disallowed destination IP: {ip}"));
                    }
                }
            }
        }

        let mut builder = Request::builder().method(parsed.method).uri(uri_str);
        if let Some(ver) = parsed.version {
            builder = builder.version(ver);
        }
        for (hn, hv) in parsed.headers {
            if hn.as_str() != "content-length" {
                builder = builder.header(hn, hv);
            }
        }

        let req = builder
            .body(Full::new(Bytes::from(parsed.body)))
            .map_err(|e| e.to_string())?;

        let start = Instant::now();
        let client = self.client.clone();
        tokio::time::timeout(timeout, async move {
            let resp = client.request(req).await.map_err(|e| e.to_string())?;
            let status = resp.status().as_u16();
            let headers = resp
                .headers()
                .iter()
                .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap_or("").to_owned()))
                .collect();

            let mut body_stream = resp.into_body();
            let mut collected = Vec::new();
            while let Some(res) = body_stream.frame().await {
                let frame = res.map_err(|e| e.to_string())?;
                if let Some(data) = frame.data_ref() {
                    if collected.len() + data.len() > max_resp_bytes {
                        return Err(format!("response exceeds {max_resp_bytes} byte cap"));
                    }
                    collected.extend_from_slice(data);
                }
            }
            let latency_ms = start.elapsed().as_millis() as i64;
            Ok(ReplayResponse {
                status,
                latency_ms,
                headers,
                body: collected,
            })
        })
        .await
        .map_err(|_| format!("request timed out after {}s", timeout.as_secs()))?
    }
}

/// Parameters describing a fuzzer execution job.
pub struct FuzzJobSpec {
    pub run_id: i64,
    pub target_url: String,
    pub template: Vec<u8>,
    pub mode: AttackMode,
    pub wordlists: Vec<Vec<String>>,
    pub concurrency: usize,
    pub rate_limit_rps: Option<u32>,
    pub cancel_rx: watch::Receiver<bool>,
    pub pause_rx: watch::Receiver<bool>,
    pub scope_rules: Arc<Vec<crate::storage::ScopeRule>>,
    pub allow_out_of_scope: bool,
}

/// Executes memory-bounded streaming fuzz runs via `JoinSet` + `PayloadIter`.
pub struct FuzzerEngine {
    client: ReplayClient,
    storage: Arc<StorageEngine>,
    ws_tx: Option<broadcast::Sender<String>>,
    global_sem: Arc<Semaphore>,
}

impl FuzzerEngine {
    pub fn new(
        storage: Arc<StorageEngine>,
        insecure: bool,
        ws_tx: Option<broadcast::Sender<String>>,
        global_sem: Arc<Semaphore>,
    ) -> Self {
        Self::new_with_policy(storage, insecure, true, ws_tx, global_sem)
    }

    pub fn new_with_policy(
        storage: Arc<StorageEngine>,
        insecure: bool,
        allow_private_and_loopback: bool,
        ws_tx: Option<broadcast::Sender<String>>,
        global_sem: Arc<Semaphore>,
    ) -> Self {
        Self {
            client: ReplayClient::new_with_policy(insecure, allow_private_and_loopback),
            storage,
            ws_tx,
            global_sem,
        }
    }

    /// Creates a `fuzz_runs` row and returns `run_id`.
    pub fn create_run(
        &self,
        name: &str,
        target_url: &str,
        template_req_id: Option<i64>,
    ) -> rusqlite::Result<i64> {
        let conn = Connection::open(self.storage.db_path())?;
        configure_connection_for_mode(&conn, self.storage.capture_mode())?;
        let now = crate::storage::gc::current_time_ms();
        conn.execute(
            "INSERT INTO fuzz_runs (name, target_url, template_req_id, created_at_ms, status)
             VALUES (?1, ?2, ?3, ?4, 'running')",
            params![name, target_url, template_req_id, now],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn update_run_status(&self, run_id: i64, status: FuzzRunStatus) -> rusqlite::Result<()> {
        let status_str = match status {
            FuzzRunStatus::Running => "running",
            FuzzRunStatus::Completed => "completed",
            FuzzRunStatus::CompletedWithErrors => "completed_with_errors",
            FuzzRunStatus::Failed => "failed",
            FuzzRunStatus::Cancelled => "cancelled",
        };
        let conn = Connection::open(self.storage.db_path())?;
        configure_connection_for_mode(&conn, self.storage.capture_mode())?;
        conn.execute(
            "UPDATE fuzz_runs SET status = ?1 WHERE id = ?2",
            params![status_str, run_id],
        )?;
        Ok(())
    }

    /// Streams payloads via `PayloadIter` into a bounded `JoinSet` and flushes `fuzz_attempts` batches.
    pub async fn execute_run(&self, mut spec: FuzzJobSpec) {
        let defaults = extract_marker_defaults(&spec.template);
        let wordlists_bytes: Vec<Vec<Vec<u8>>> = spec
            .wordlists
            .into_iter()
            .map(|wl| wl.into_iter().map(String::into_bytes).collect())
            .collect();
        let mut iter = PayloadIter::with_lens(spec.mode, &wordlists_bytes, defaults.len());
        let total = iter.total_attempts();

        let max_in_flight = spec.concurrency.clamp(1, GLOBAL_FUZZER_CONCURRENCY);
        let mut join_set: JoinSet<Option<FuzzAttemptRecord>> = JoinSet::new();
        let mut batch: Vec<FuzzAttemptRecord> = Vec::with_capacity(500);
        let mut batch_bytes = 0usize;
        let mut completed = 0usize;
        let mut persisted = 0usize;
        let mut attempt_errors = 0usize;
        let mut cancelled = *spec.cancel_rx.borrow();
        let mut persist_failed = false;

        loop {
            while !cancelled && join_set.len() < max_in_flight {
                while *spec.pause_rx.borrow() && !cancelled {
                    tokio::select! {
                        _ = spec.pause_rx.changed() => {}
                        _ = spec.cancel_rx.changed() => {
                            cancelled = true;
                        }
                    }
                }
                if cancelled {
                    break;
                }
                if let Some(rps) = spec.rate_limit_rps.filter(|&r| r > 0) {
                    let delay = Duration::from_secs_f64(1.0 / rps as f64);
                    tokio::select! {
                        _ = tokio::time::sleep(delay) => {}
                        _ = spec.cancel_rx.changed() => {
                            cancelled = true;
                            break;
                        }
                    }
                }
                let Some(payload_indices) = iter.next() else {
                    break;
                };
                let permit = tokio::select! {
                    p = self.global_sem.clone().acquire_owned() => p.unwrap(),
                    _ = spec.cancel_rx.changed() => {
                        cancelled = true;
                        break;
                    }
                };

                let client = self.client.clone();
                let cas = self.storage.cas().clone();
                let target = spec.target_url.clone();
                let payload_refs =
                    resolve_payload_refs(spec.mode, &payload_indices, &defaults, &wordlists_bytes);
                let raw = substitute_markers_and_recalc_length(&spec.template, &payload_refs);
                let run_id = spec.run_id;
                let scope_rules = spec.scope_rules.clone();
                let allow_out_of_scope = spec.allow_out_of_scope;
                let payload_strs: Vec<String> = payload_refs
                    .iter()
                    .map(|b| String::from_utf8_lossy(b).into_owned())
                    .collect();

                join_set.spawn(async move {
                    let _permit = permit;
                    let ts_ms = crate::storage::gc::current_time_ms();
                    let payload_json = serde_json::to_string(&payload_strs).unwrap_or_default();
                    if !allow_out_of_scope && !scope_rules.is_empty() {
                        let scope_err = match parse_raw_http_request(&raw, false) {
                            Ok(parsed) => {
                                let is_abs = parsed
                                    .target
                                    .get(..7)
                                    .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
                                    || parsed
                                        .target
                                        .get(..8)
                                        .is_some_and(|p| p.eq_ignore_ascii_case("https://"));
                                let host_hdr =
                                    crate::proxy::handler::raw_host_header_only(&parsed.headers);
                                if is_abs {
                                    match parsed.target.parse::<Uri>() {
                                        Ok(u)
                                            if crate::proxy::handler::is_in_scope(
                                                &scope_rules,
                                                u.host().unwrap_or(""),
                                                u.path_and_query()
                                                    .map(|pq| pq.as_str())
                                                    .unwrap_or_else(|| u.path()),
                                            ) && host_hdr.as_ref().is_none_or(|hh| {
                                                crate::proxy::handler::is_in_scope(
                                                    &scope_rules,
                                                    hh,
                                                    u.path_and_query()
                                                        .map(|pq| pq.as_str())
                                                        .unwrap_or_else(|| u.path()),
                                                )
                                            }) =>
                                        {
                                            None
                                        }
                                        _ => Some(
                                            "request-target URI is outside configured Scope"
                                                .to_owned(),
                                        ),
                                    }
                                } else {
                                    let host = target
                                        .parse::<Uri>()
                                        .ok()
                                        .and_then(|u| u.host().map(str::to_owned))
                                        .unwrap_or_default();
                                    let eff_path = if parsed.target.starts_with('/') {
                                        parsed.target.clone()
                                    } else {
                                        format!("/{}", parsed.target)
                                    };
                                    if crate::proxy::handler::is_in_scope(
                                        &scope_rules,
                                        &host,
                                        &eff_path,
                                    ) && host_hdr.as_ref().is_none_or(|hh| {
                                        crate::proxy::handler::is_in_scope(
                                            &scope_rules,
                                            hh,
                                            &eff_path,
                                        )
                                    }) {
                                        None
                                    } else {
                                        Some(
                                            "request-target path is outside configured Scope"
                                                .to_owned(),
                                        )
                                    }
                                }
                            }
                            Err(e) => Some(e),
                        };
                        if let Some(err) = scope_err {
                            return Some(FuzzAttemptRecord {
                                run_id,
                                ts_ms,
                                payload_json,
                                status: None,
                                resp_len: 0,
                                latency_ms: 0,
                                resp_blob_hash: None,
                                error_text: Some(err),
                            });
                        }
                    }
                    match client
                        .send_raw_capped(
                            &target,
                            &raw,
                            FUZZER_FUZZ_MAX_RESP_BYTES,
                            FUZZER_REQ_TIMEOUT,
                        )
                        .await
                    {
                        Ok(resp) => {
                            let resp_len = resp.body.len();
                            let (hash, error_text) = match tokio::task::spawn_blocking(move || {
                                cas.store_bytes(&resp.body)
                                    .map(|(h, _)| h)
                                    .map_err(|e| format!("cas write failed: {e}"))
                            })
                            .await
                            {
                                Ok(Ok(h)) => (Some(h), None),
                                Ok(Err(e)) => (None, Some(e)),
                                Err(join_err) => {
                                    (None, Some(format!("cas task failed: {join_err}")))
                                }
                            };
                            Some(FuzzAttemptRecord {
                                run_id,
                                ts_ms,
                                payload_json,
                                status: Some(resp.status as i32),
                                resp_len,
                                latency_ms: resp.latency_ms,
                                resp_blob_hash: hash,
                                error_text,
                            })
                        }
                        Err(err) => Some(FuzzAttemptRecord {
                            run_id,
                            ts_ms,
                            payload_json,
                            status: None,
                            resp_len: 0,
                            latency_ms: 0,
                            resp_blob_hash: None,
                            error_text: Some(err),
                        }),
                    }
                });
            }

            if join_set.is_empty() {
                break;
            }

            tokio::select! {
                res = join_set.join_next() => {
                    match res {
                        Some(Ok(Some(rec))) => {
                            completed += 1;
                            if rec.error_text.is_some() {
                                attempt_errors += 1;
                            }
                            batch_bytes += rec.payload_json.len() + rec.resp_len.min(1024);
                            batch.push(rec);
                            if batch.len() >= 500 || batch_bytes >= FUZZER_BATCH_MAX_BYTES {
                                let to_send = std::mem::take(&mut batch);
                                batch_bytes = 0;
                                let ingest = self.storage.ingest().clone();
                                tokio::select! {
                                    res = ingest.send_fuzz_batch_ack(to_send) => match res {
                                        Ok(n) => persisted += n,
                                        Err(_) => persist_failed = true,
                                    },
                                    _ = spec.cancel_rx.changed(), if !cancelled => {
                                        cancelled = true;
                                        join_set.abort_all();
                                    }
                                }
                                self.emit_progress(
                                    spec.run_id,
                                    completed,
                                    total,
                                    persisted,
                                    attempt_errors,
                                    "running",
                                );
                            }
                        }
                        Some(Err(_)) if !cancelled => {
                            persist_failed = true;
                        }
                        _ => {}
                    }
                }
                _ = spec.cancel_rx.changed(), if !cancelled => {
                    cancelled = true;
                    join_set.abort_all();
                }
            }
        }

        if !batch.is_empty() {
            match self.storage.ingest().send_fuzz_batch_ack(batch).await {
                Ok(n) => persisted += n,
                Err(_) => persist_failed = true,
            }
        }
        if self.storage.ingest().flush().await.is_err() {
            persist_failed = true;
        }
        if !cancelled && (persisted != completed || completed != total) {
            persist_failed = true;
        }

        let (final_status, mut status_str) = if cancelled {
            (FuzzRunStatus::Cancelled, "cancelled")
        } else if persist_failed {
            (FuzzRunStatus::Failed, "failed")
        } else if attempt_errors > 0 {
            (FuzzRunStatus::CompletedWithErrors, "completed_with_errors")
        } else {
            (FuzzRunStatus::Completed, "completed")
        };
        if let Err(e) = self.update_run_status(spec.run_id, final_status) {
            eprintln!(
                "WARNING: failed to update fuzz run {} status: {e}",
                spec.run_id
            );
            status_str = "failed";
        }
        self.emit_progress(
            spec.run_id,
            completed,
            total,
            persisted,
            attempt_errors,
            status_str,
        );
    }

    fn emit_progress(
        &self,
        run_id: i64,
        completed: usize,
        total: usize,
        persisted: usize,
        attempt_errors: usize,
        status: &str,
    ) {
        if let Some(ws) = &self.ws_tx {
            let _ = ws.send(
                serde_json::json!({
                    "type": "fuzzer_progress",
                    "data": {
                        "run_id": run_id,
                        "completed": completed,
                        "total": total,
                        "persisted": persisted,
                        "attempt_errors": attempt_errors,
                        "status": status
                    }
                })
                .to_string(),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniper_preserves_other_marker_defaults_and_binary_substitution() {
        let tpl = b"POST /login HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nuser=\xC2\xA7admin\xC2\xA7&pass=\xC2\xA7secret\xC2\xA7&bin=\x00\xFF";
        let defaults = extract_marker_defaults(tpl);
        assert_eq!(defaults, vec![b"admin".to_vec(), b"secret".to_vec()]);

        let wl = vec![vec![b"bob".to_vec(), b"alice".to_vec()]];
        let indices: Vec<Vec<usize>> =
            PayloadIter::with_lens(AttackMode::Sniper, &wl, defaults.len()).collect();
        // 2 markers * 2 words = 4 combinations, one position at a time
        assert_eq!(indices.len(), 4);
        let sniper: Vec<Vec<Vec<u8>>> = indices
            .iter()
            .map(|idx| {
                resolve_payload_refs(AttackMode::Sniper, idx, &defaults, &wl)
                    .iter()
                    .map(|b| b.to_vec())
                    .collect()
            })
            .collect();
        assert_eq!(sniper[0], vec![b"bob".to_vec(), b"secret".to_vec()]);
        assert_eq!(sniper[1], vec![b"alice".to_vec(), b"secret".to_vec()]);
        assert_eq!(sniper[2], vec![b"admin".to_vec(), b"bob".to_vec()]);
        assert_eq!(sniper[3], vec![b"admin".to_vec(), b"alice".to_vec()]);

        let first_refs = resolve_payload_refs(AttackMode::Sniper, &indices[0], &defaults, &wl);
        let substituted = substitute_markers_and_recalc_length(tpl, &first_refs);
        assert!(substituted.ends_with(b"user=bob&pass=secret&bin=\x00\xFF"));
        assert!(find_bytes(&substituted, b"Content-Length: 27\r\n").is_some());
    }

    #[test]
    fn substitute_chunked_drops_content_length() {
        let tpl = b"POST /x HTTP/1.1\r\nHost: example.com\r\nContent-Length: 999\r\nTransfer-Encoding: chunked\r\n\r\n\xC2\xA7a\xC2\xA7";
        let out = substitute_markers_and_recalc_length(tpl, &[b"hello".to_vec()]);
        let lowered = String::from_utf8_lossy(&out).to_ascii_lowercase();
        assert!(
            !lowered.contains("content-length:"),
            "chunked templates must not carry Content-Length: {}",
            String::from_utf8_lossy(&out)
        );
        assert!(out.ends_with(b"hello"));
    }
}
