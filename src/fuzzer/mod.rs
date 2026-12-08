use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hudsucker::rustls::crypto::aws_lc_rs;
use hyper::{Method, Request, Uri};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::storage::{configure_connection, FuzzAttemptRecord, FuzzRunStatus, StorageEngine};

/// Maximum idle connections per host in the fuzzer client pool.
pub const FUZZER_POOL_MAX_IDLE_PER_HOST: usize = 64;
/// Explicit HTTP/2 initial stream window size (1 MiB).
pub const FUZZER_H2_STREAM_WINDOW: u32 = 1024 * 1024;
/// Explicit HTTP/2 initial connection window size (2 MiB).
pub const FUZZER_H2_CONN_WINDOW: u32 = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttackMode {
    /// Single payload position substituted across one wordlist.
    Sniper,
    /// Multiple positions zipped in parallel across wordlists.
    Pitchfork,
    /// Cartesian product across all positions and wordlists.
    ClusterBomb,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayResponse {
    pub status: u16,
    pub latency_ms: i64,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Counts `§...§` marker pairs in a template.
pub fn count_markers(template: &str) -> usize {
    let mut count = 0;
    let mut rest = template;
    while let Some(start) = rest.find('§') {
        let after_start = &rest[start + '§'.len_utf8()..];
        if let Some(end) = after_start.find('§') {
            count += 1;
            rest = &after_start[end + '§'.len_utf8()..];
        } else {
            break;
        }
    }
    count
}

/// Expands wordlists according to `AttackMode`.
pub fn build_payload_combinations(
    mode: AttackMode,
    wordlists: &[Vec<String>],
    num_markers: usize,
) -> Vec<Vec<String>> {
    if num_markers == 0 || wordlists.is_empty() {
        return Vec::new();
    }
    match mode {
        AttackMode::Sniper => {
            let mut out = Vec::new();
            for word in &wordlists[0] {
                out.push(vec![word.clone(); num_markers]);
            }
            out
        }
        AttackMode::Pitchfork => {
            let min_len = wordlists.iter().take(num_markers).map(Vec::len).min().unwrap_or(0);
            (0..min_len)
                .map(|i| {
                    (0..num_markers)
                        .map(|m| wordlists.get(m).and_then(|w| w.get(i)).cloned().unwrap_or_default())
                        .collect()
                })
                .collect()
        }
        AttackMode::ClusterBomb => {
            let mut acc: Vec<Vec<String>> = vec![Vec::new()];
            for m in 0..num_markers {
                let list = wordlists.get(m).map(Vec::as_slice).unwrap_or(&[]);
                let mut next = Vec::with_capacity(acc.len() * list.len().max(1));
                for prefix in &acc {
                    for word in list {
                        let mut row = prefix.clone();
                        row.push(word.clone());
                        next.push(row);
                    }
                }
                acc = next;
            }
            acc
        }
    }
}

/// Substitutes `§...§` markers sequentially and recalculates `Content-Length` if `\r\n\r\n` is present.
pub fn substitute_markers_and_recalc_length(template: &str, payloads: &[String]) -> Vec<u8> {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    let mut idx = 0usize;
    while let Some(start) = rest.find('§') {
        out.push_str(&rest[..start]);
        let after_start = &rest[start + '§'.len_utf8()..];
        if let Some(end) = after_start.find('§') {
            if let Some(val) = payloads.get(idx) {
                out.push_str(val);
            }
            idx += 1;
            rest = &after_start[end + '§'.len_utf8()..];
        } else {
            out.push('§');
            rest = after_start;
            break;
        }
    }
    out.push_str(rest);

    if let Some((head, body)) = out.split_once("\r\n\r\n") {
        let mut rebuilt_head = String::with_capacity(head.len() + 32);
        let mut saw_cl = false;
        for (i, line) in head.split("\r\n").enumerate() {
            if i > 0 {
                rebuilt_head.push_str("\r\n");
            }
            if line.to_ascii_lowercase().starts_with("content-length:") {
                rebuilt_head.push_str(&format!("Content-Length: {}", body.len()));
                saw_cl = true;
            } else {
                rebuilt_head.push_str(line);
            }
        }
        if !saw_cl && !body.is_empty() {
            rebuilt_head.push_str(&format!("\r\nContent-Length: {}", body.len()));
        }
        format!("{rebuilt_head}\r\n\r\n{body}").into_bytes()
    } else {
        out.into_bytes()
    }
}

type HttpsClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>;

/// Shared HTTP/1.1 + HTTP/2 client pool bypassing the MITM proxy listener.
#[derive(Clone)]
pub struct ReplayClient {
    client: HttpsClient,
}

impl ReplayClient {
    pub fn new() -> Self {
        let _ = aws_lc_rs::default_provider().install_default();
        let https = HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .build();
        let client = Client::builder(TokioExecutor::new())
            .pool_max_idle_per_host(FUZZER_POOL_MAX_IDLE_PER_HOST)
            .http2_initial_stream_window_size(FUZZER_H2_STREAM_WINDOW)
            .http2_initial_connection_window_size(FUZZER_H2_CONN_WINDOW)
            .build(https);
        Self { client }
    }

    /// Parses raw HTTP wire bytes and sends them to `target_url`.
    pub async fn send_raw(&self, target_url: &str, raw_request: &[u8]) -> Result<ReplayResponse, String> {
        let text = String::from_utf8_lossy(raw_request);
        let (head, body) = text
            .split_once("\r\n\r\n")
            .or_else(|| text.split_once("\n\n"))
            .unwrap_or((&text, ""));

        let mut lines = head.lines();
        let first = lines.next().ok_or_else(|| "empty request".to_owned())?;
        let mut parts = first.split_whitespace();
        let method_str = parts.next().unwrap_or("GET");
        let path_part = parts.next().unwrap_or("/");
        let method = Method::from_bytes(method_str.as_bytes()).map_err(|e| e.to_string())?;

        let base: Uri = target_url.parse().map_err(|e: hyper::http::uri::InvalidUri| e.to_string())?;
        let uri_str = if path_part.starts_with("http://") || path_part.starts_with("https://") {
            path_part.to_owned()
        } else {
            let scheme = base.scheme_str().unwrap_or("http");
            let auth = base.authority().map(|a| a.as_str()).unwrap_or("127.0.0.1");
            format!("{scheme}://{auth}{path_part}")
        };

        let mut builder = Request::builder().method(method).uri(uri_str);
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim();
                if !k.eq_ignore_ascii_case("content-length") {
                    builder = builder.header(k, v.trim());
                }
            }
        }

        let req = builder
            .body(Full::new(Bytes::from(body.as_bytes().to_vec())))
            .map_err(|e| e.to_string())?;

        let start = Instant::now();
        let resp = self.client.request(req).await.map_err(|e| e.to_string())?;
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap_or("").to_owned()))
            .collect();
        let collected = resp.into_body().collect().await.map_err(|e| e.to_string())?;
        let latency_ms = start.elapsed().as_millis() as i64;

        Ok(ReplayResponse {
            status,
            latency_ms,
            headers,
            body: collected.to_bytes().to_vec(),
        })
    }
}

impl Default for ReplayClient {
    fn default() -> Self {
        Self::new()
    }
}

/// Parameters describing a fuzzer execution job.
pub struct FuzzJobSpec {
    pub run_id: i64,
    pub target_url: String,
    pub template: String,
    pub mode: AttackMode,
    pub wordlists: Vec<Vec<String>>,
    pub concurrency: usize,
    pub cancel: Arc<AtomicBool>,
}

/// Executes unthrottled fuzz runs and batches attempts into `fuzz_attempts`.
pub struct FuzzerEngine {
    client: ReplayClient,
    storage: Arc<StorageEngine>,
}

impl FuzzerEngine {
    pub fn new(storage: Arc<StorageEngine>) -> Self {
        Self {
            client: ReplayClient::new(),
            storage,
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
        configure_connection(&conn)?;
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
            FuzzRunStatus::Failed => "failed",
            FuzzRunStatus::Cancelled => "cancelled",
        };
        let conn = Connection::open(self.storage.db_path())?;
        configure_connection(&conn)?;
        conn.execute(
            "UPDATE fuzz_runs SET status = ?1 WHERE id = ?2",
            params![status_str, run_id],
        )?;
        Ok(())
    }

    /// Runs a fuzzing campaign with `concurrency` workers and `500`-row WAL batch commits.
    pub async fn execute_run(&self, spec: FuzzJobSpec) {
        let num_markers = count_markers(&spec.template);
        let combos = build_payload_combinations(spec.mode, &spec.wordlists, num_markers);
        let sem = Arc::new(Semaphore::new(spec.concurrency.max(1)));
        let mut handles = Vec::with_capacity(combos.len());

        for payload_vec in combos {
            if spec.cancel.load(Ordering::Relaxed) {
                break;
            }
            let permit = sem.clone().acquire_owned().await.unwrap();
            let client = self.client.clone();
            let cas = self.storage.cas().clone();
            let target = spec.target_url.clone();
            let raw = substitute_markers_and_recalc_length(&spec.template, &payload_vec);
            let cancel_c = spec.cancel.clone();
            let run_id = spec.run_id;

            handles.push(tokio::spawn(async move {
                let _permit = permit;
                if cancel_c.load(Ordering::Relaxed) {
                    return None;
                }
                let ts_ms = crate::storage::gc::current_time_ms();
                let payload_json = serde_json::to_string(&payload_vec).unwrap_or_default();
                match client.send_raw(&target, &raw).await {
                    Ok(resp) => {
                        let resp_len = resp.body.len();
                        let hash = cas.store_bytes(&resp.body).ok().map(|(h, _)| h);
                        Some(FuzzAttemptRecord {
                            run_id,
                            ts_ms,
                            payload_json,
                            status: Some(resp.status as i32),
                            resp_len,
                            latency_ms: resp.latency_ms,
                            resp_blob_hash: hash,
                            error_text: None,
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
            }));
        }

        let mut batch = Vec::with_capacity(500);
        for h in handles {
            if let Ok(Some(rec)) = h.await {
                batch.push(rec);
                if batch.len() >= 500 {
                    let to_send = std::mem::take(&mut batch);
                    self.storage.ingest().send_fuzz_batch(to_send).await;
                }
            }
        }
        if !batch.is_empty() {
            self.storage.ingest().send_fuzz_batch(batch).await;
        }
        self.storage.ingest().flush().await;

        let final_status = if spec.cancel.load(Ordering::Relaxed) {
            FuzzRunStatus::Cancelled
        } else {
            FuzzRunStatus::Completed
        };
        let _ = self.update_run_status(spec.run_id, final_status);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_iterators_and_content_length_recalc() {
        let tpl = "POST /login HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nuser=§u§&pass=§p§";
        assert_eq!(count_markers(tpl), 2);

        let lists = vec![
            vec!["alice".to_owned(), "bob".to_owned()],
            vec!["123".to_owned(), "456".to_owned()],
        ];
        let pitch = build_payload_combinations(AttackMode::Pitchfork, &lists, 2);
        assert_eq!(pitch.len(), 2);
        assert_eq!(pitch[1], vec!["bob", "456"]);

        let cluster = build_payload_combinations(AttackMode::ClusterBomb, &lists, 2);
        assert_eq!(cluster.len(), 4);

        let substituted = substitute_markers_and_recalc_length(tpl, &pitch[0]);
        let s = String::from_utf8(substituted).unwrap();
        assert!(s.contains("Content-Length: 19\r\n"));
        assert!(s.ends_with("user=alice&pass=123"));
    }
}
