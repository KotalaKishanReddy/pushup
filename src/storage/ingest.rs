use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rusqlite::{params, Connection};
use tokio::sync::{broadcast, mpsc, oneshot, watch};

use super::cas::{extract_indexable_text, is_indexable_mime, CasStore};
use super::{
    configure_connection_for_mode, CaptureMode, CaptureRecord, CaptureSummary, FuzzAttemptRecord,
    MatchReplaceRule, MatchReplaceTarget, ScopeRule,
};

/// Maximum item count in the ingestion channel.
pub const INGEST_QUEUE_MAX_ITEMS: usize = 4096;
/// Maximum byte weight in the ingestion channel (32 MiB).
pub const INGEST_QUEUE_MAX_BYTES: usize = 32 * 1024 * 1024;
/// Maximum rows committed per SQLite WAL transaction batch.
pub const WAL_BATCH_SIZE: usize = 500;
/// Bounded queue capacity for the background FTS5 body-indexing CPU worker.
pub const FTS_WORKER_QUEUE_CAP: usize = 256;
/// Graceful shutdown drain timeout for the single-writer actor.
pub const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Messages processed by the single-writer SQLite actor.
pub enum WriteCmd {
    Capture {
        record: Box<CaptureRecord>,
        req_mime: Option<String>,
        req_encoding: Option<String>,
        resp_mime: Option<String>,
        resp_encoding: Option<String>,
        approx_bytes: usize,
        ack: Option<oneshot::Sender<Result<(), String>>>,
    },
    FuzzBatch {
        attempts: Vec<FuzzAttemptRecord>,
        reply: oneshot::Sender<Result<usize, String>>,
    },
    IndexBlobFts {
        blob_hash: String,
        body_text: String,
    },
    ReplaceScopeRules {
        rules: Vec<ScopeRule>,
        reply: oneshot::Sender<Result<(), String>>,
    },
    ReplaceMatchReplaceRules {
        rules: Vec<MatchReplaceRule>,
        reply: oneshot::Sender<Result<(), String>>,
    },
    Flush(oneshot::Sender<Result<(), String>>),
    Shutdown,
}

/// Metrics exposed by the ingestion subsystem.
#[derive(Debug, Default)]
pub struct IngestMetrics {
    pub ingest_drops: AtomicU64,
    pub ingest_commit_errors: AtomicU64,
    pub queued_bytes: AtomicU64,
    pub fts_shed_count: AtomicU64,
    pub closed: std::sync::atomic::AtomicBool,
    /// (hash, encoding, mime) jobs shed from the FTS pipeline, retained for
    /// a one-shot backfill during shutdown when the FTS worker is gone.
    pub fts_shed: Mutex<Vec<FtsShedItem>>,
}

/// One shed FTS indexing job: `(blob_hash, content_encoding, content_type)`.
pub type FtsShedItem = (String, Option<String>, Option<String>);

impl IngestMetrics {
    pub(crate) fn record_fts_shed(&self, item: FtsShedItem) {
        self.fts_shed_count.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut v) = self.fts_shed.lock() {
            if v.len() < 10_000 {
                v.push(item);
            }
        }
    }
}

/// Handle to submit writes to the dedicated single-writer SQLite actor.
#[derive(Clone)]
pub struct IngestHandle {
    tx: mpsc::Sender<WriteCmd>,
    fts_tx: mpsc::Sender<(String, Option<String>, Option<String>)>,
    metrics: Arc<IngestMetrics>,
}

impl IngestHandle {
    /// Handle with no actor behind it (read-only engines): all sends fail
    /// closed-admission checks or closed-channel errors.
    pub(crate) fn disconnected() -> Self {
        let (tx, rx) = mpsc::channel::<WriteCmd>(1);
        drop(rx);
        let (fts_tx, fts_rx) = mpsc::channel(1);
        drop(fts_rx);
        Self {
            tx,
            fts_tx,
            metrics: Arc::new(IngestMetrics {
                closed: AtomicBool::new(true),
                ..Default::default()
            }),
        }
    }

    /// Stops admitting new writes (called at shutdown start so the writer
    /// and FTS worker can drain a finite, quiescing queue).
    pub fn close_admission(&self) {
        self.metrics
            .closed
            .store(true, std::sync::atomic::Ordering::Release);
    }

    fn is_closed(&self) -> bool {
        self.metrics
            .closed
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Non-blocking submission for passive proxy captures. Drops on saturation to avoid stalling streams.
    pub fn try_send_capture(
        &self,
        record: CaptureRecord,
        req_mime: Option<String>,
        req_encoding: Option<String>,
        resp_mime: Option<String>,
        resp_encoding: Option<String>,
        approx_bytes: usize,
    ) -> bool {
        if self.is_closed() {
            self.metrics.ingest_drops.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let prev = self
            .metrics
            .queued_bytes
            .fetch_add(approx_bytes as u64, Ordering::Relaxed);
        // Metadata records (256 B) are exempt from the byte cap so failure
        // records are not starved by large in-flight captures.
        if approx_bytes > 256 && prev + approx_bytes as u64 > INGEST_QUEUE_MAX_BYTES as u64 {
            self.metrics
                .queued_bytes
                .fetch_sub(approx_bytes as u64, Ordering::Relaxed);
            self.metrics.ingest_drops.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        match self.tx.try_send(WriteCmd::Capture {
            record: Box::new(record),
            req_mime,
            req_encoding,
            resp_mime,
            resp_encoding,
            approx_bytes,
            ack: None,
        }) {
            Ok(()) => true,
            Err(_) => {
                self.metrics
                    .queued_bytes
                    .fetch_sub(approx_bytes as u64, Ordering::Relaxed);
                self.metrics.ingest_drops.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    /// Async backpressure-aware submission for durable capture mode.
    pub async fn send_capture_async(
        &self,
        record: CaptureRecord,
        req_mime: Option<String>,
        req_encoding: Option<String>,
        resp_mime: Option<String>,
        resp_encoding: Option<String>,
        approx_bytes: usize,
    ) -> bool {
        if self.is_closed() {
            self.metrics.ingest_drops.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let prev = self
            .metrics
            .queued_bytes
            .fetch_add(approx_bytes as u64, Ordering::Relaxed);
        if prev + approx_bytes as u64 > INGEST_QUEUE_MAX_BYTES as u64 {
            self.metrics
                .queued_bytes
                .fetch_sub(approx_bytes as u64, Ordering::Relaxed);
            self.metrics.ingest_drops.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if self
            .tx
            .send(WriteCmd::Capture {
                record: Box::new(record),
                req_mime,
                req_encoding,
                resp_mime,
                resp_encoding,
                approx_bytes,
                ack: None,
            })
            .await
            .is_err()
        {
            self.metrics
                .queued_bytes
                .fetch_sub(approx_bytes as u64, Ordering::Relaxed);
            self.metrics.ingest_drops.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        true
    }

    /// Blocking backpressure-aware submission for persistence worker threads that awaits
    /// durable SQLite transaction commit and propagates any write/commit error.
    pub fn send_capture_ack_blocking(
        &self,
        record: CaptureRecord,
        req_mime: Option<String>,
        req_encoding: Option<String>,
        resp_mime: Option<String>,
        resp_encoding: Option<String>,
        approx_bytes: usize,
    ) -> Result<(), String> {
        if self.is_closed() {
            return Err("ingest channel closed".to_owned());
        }
        let (ack_tx, ack_rx) = oneshot::channel();
        self.metrics
            .queued_bytes
            .fetch_add(approx_bytes as u64, Ordering::Relaxed);
        // Throttle: wait (instead of inflating queued_bytes unboundedly)
        // until the writer drains below the byte budget. Closed admission
        // breaks the wait so shutdown cannot deadlock here.
        while self.metrics.queued_bytes.load(Ordering::Relaxed) > INGEST_QUEUE_MAX_BYTES as u64
            && !self.is_closed()
        {
            std::thread::sleep(Duration::from_millis(2));
        }
        if self
            .tx
            .blocking_send(WriteCmd::Capture {
                record: Box::new(record),
                req_mime,
                req_encoding,
                resp_mime,
                resp_encoding,
                approx_bytes,
                ack: Some(ack_tx),
            })
            .is_err()
        {
            self.metrics
                .queued_bytes
                .fetch_sub(approx_bytes as u64, Ordering::Relaxed);
            self.metrics.ingest_drops.fetch_add(1, Ordering::Relaxed);
            return Err("ingest channel closed".to_owned());
        }
        ack_rx
            .blocking_recv()
            .map_err(|_| "writer dropped capture ack".to_owned())?
    }

    /// Async backpressure-aware submission for fuzzer attempt batches that awaits durable SQLite commit.
    pub async fn send_fuzz_batch_ack(
        &self,
        batch: Vec<FuzzAttemptRecord>,
    ) -> Result<usize, String> {
        if batch.is_empty() {
            return Ok(0);
        }
        if self.is_closed() {
            return Err("ingest channel closed".to_owned());
        }
        // Queue FTS indexing AFTER the batch commits: IndexBlobFts looks up
        // the blobs row, which does not exist until register_blob runs in
        // the batch transaction.
        let fts_hashes: Vec<String> = batch
            .iter()
            .filter_map(|a| a.resp_blob_hash.clone())
            .collect();
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(WriteCmd::FuzzBatch {
                attempts: batch,
                reply: tx,
            })
            .await
            .map_err(|_| "ingest channel closed".to_owned())?;
        let result = rx
            .await
            .map_err(|_| "writer dropped batch ack".to_owned())?;
        // Queue FTS even on an Err ack: some attempts may have committed
        // (per-attempt errors do not roll back the whole batch), and
        // IndexBlobFts harmlessly skips hashes with no blobs row.
        {
            for hash in fts_hashes {
                let item = (hash, None, Some("text/plain".to_owned()));
                if self.fts_tx.try_send(item.clone()).is_err() {
                    self.metrics.record_fts_shed(item);
                }
            }
        }
        result
    }

    /// Persists the full `scope_rules` list via the single-writer actor.
    pub async fn replace_scope_rules(&self, rules: Vec<ScopeRule>) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(WriteCmd::ReplaceScopeRules { rules, reply: tx })
            .await
            .map_err(|_| "ingest channel closed".to_owned())?;
        // No timeout: the command stays queued and will be applied by the
        // writer; timing out here would diverge DB state from the caller's
        // belief (and from in-memory rules updated only on Ok).
        rx.await.map_err(|_| "writer dropped reply".to_owned())?
    }

    /// Persists the full `match_replace_rules` list via the single-writer actor.
    pub async fn replace_match_replace_rules(
        &self,
        rules: Vec<MatchReplaceRule>,
    ) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(WriteCmd::ReplaceMatchReplaceRules { rules, reply: tx })
            .await
            .map_err(|_| "ingest channel closed".to_owned())?;
        rx.await.map_err(|_| "writer dropped reply".to_owned())?
    }

    /// Flushes all pending queued writes to SQLite and propagates commit errors.
    pub async fn flush(&self) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(WriteCmd::Flush(tx))
            .await
            .map_err(|_| "ingest channel closed".to_owned())?;
        tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, rx)
            .await
            .map_err(|_| "flush timed out".to_owned())?
            .map_err(|_| "writer dropped flush reply".to_owned())?
    }

    /// Signals the single-writer actor to exit after draining pending writes.
    pub async fn shutdown(&self) {
        let _ = self.tx.send(WriteCmd::Shutdown).await;
    }

    /// Returns shared ingestion metrics.
    pub fn metrics(&self) -> &Arc<IngestMetrics> {
        &self.metrics
    }
}

/// Runtime handles for the ingestion actor and its background FTS5 worker.
pub struct IngestRuntime {
    pub handle: IngestHandle,
    pub writer_thread: JoinHandle<()>,
    pub fts_shutdown_tx: watch::Sender<bool>,
    pub fts_task: Option<tokio::task::JoinHandle<()>>,
}

/// Spawns the single-writer SQLite actor thread and the bounded 256-item FTS5 CPU worker.
pub fn spawn_ingest_actor(
    db_path: std::path::PathBuf,
    cas: CasStore,
    ws_tx: Option<broadcast::Sender<String>>,
    capture_mode: CaptureMode,
) -> rusqlite::Result<IngestRuntime> {
    let conn = Connection::open(&db_path)?;
    configure_connection_for_mode(&conn, capture_mode)?;

    let (tx, mut rx) = mpsc::channel::<WriteCmd>(INGEST_QUEUE_MAX_ITEMS);
    let (fts_tx, mut fts_rx) =
        mpsc::channel::<(String, Option<String>, Option<String>)>(FTS_WORKER_QUEUE_CAP);
    let (fts_shutdown_tx, mut fts_shutdown_rx) = watch::channel(false);
    let metrics = Arc::new(IngestMetrics::default());

    let writer_tx_for_fts = tx.clone();
    let cas_for_fts = cas.clone();
    let metrics_for_fts = metrics.clone();
    let fts_task = tokio::runtime::Handle::try_current().ok().map(|rt| {
        rt.spawn(async move {
            loop {
                let item = tokio::select! {
                    biased;
                    res = fts_rx.recv() => match res {
                        Some(v) => v,
                        None => break,
                    },
                    _ = fts_shutdown_rx.changed() => {
                        if *fts_shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                };
                let (blob_hash, encoding, mime) = item;
                if !is_indexable_mime(mime.as_deref()) {
                    continue;
                }
                let cas_clone = cas_for_fts.clone();
                let hash_clone = blob_hash.clone();
                let shed_item = (blob_hash.clone(), encoding.clone(), mime.clone());
                let extracted = tokio::task::spawn_blocking(move || {
                    let raw = cas_clone.read_bytes(&hash_clone).ok()?;
                    extract_indexable_text(&raw, encoding.as_deref(), mime.as_deref())
                })
                .await
                .ok()
                .flatten();

                if let Some(body_text) = extracted {
                    if writer_tx_for_fts
                        .try_send(WriteCmd::IndexBlobFts {
                            blob_hash,
                            body_text,
                        })
                        .is_err()
                    {
                        metrics_for_fts.record_fts_shed(shed_item);
                    }
                }
            }
        })
    });

    let metrics_for_writer = metrics.clone();
    let fts_tx_for_writer = fts_tx.clone();
    let handle = thread::Builder::new()
        .name("pushup-sqlite-writer".to_owned())
        .spawn(move || {
            let mut batch: Vec<WriteCmd> = Vec::with_capacity(WAL_BATCH_SIZE);
            loop {
                let first = match rx.blocking_recv() {
                    Some(cmd) => cmd,
                    None => break,
                };
                if matches!(first, WriteCmd::Shutdown) {
                    fail_pending_waiters(
                        &mut batch,
                        &metrics_for_writer,
                        "ingest actor shutting down",
                    );
                    while let Ok(cmd) = rx.try_recv() {
                        batch.push(cmd);
                    }
                    fail_pending_waiters(
                        &mut batch,
                        &metrics_for_writer,
                        "ingest actor shutting down",
                    );
                    break;
                }
                batch.push(first);
                while batch.len() < WAL_BATCH_SIZE {
                    match rx.try_recv() {
                        Ok(WriteCmd::Shutdown) => {
                            flush_batch(
                                &conn,
                                &mut batch,
                                &metrics_for_writer,
                                &fts_tx_for_writer,
                                ws_tx.as_ref(),
                            );
                            while let Ok(cmd) = rx.try_recv() {
                                batch.push(cmd);
                            }
                            fail_pending_waiters(
                                &mut batch,
                                &metrics_for_writer,
                                "ingest actor shutting down",
                            );
                            return;
                        }
                        Ok(cmd) => {
                            let is_flush = matches!(
                                cmd,
                                WriteCmd::Flush(_)
                                    | WriteCmd::FuzzBatch { .. }
                                    | WriteCmd::ReplaceScopeRules { .. }
                                    | WriteCmd::ReplaceMatchReplaceRules { .. }
                            );
                            batch.push(cmd);
                            if is_flush {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                flush_batch(
                    &conn,
                    &mut batch,
                    &metrics_for_writer,
                    &fts_tx_for_writer,
                    ws_tx.as_ref(),
                );
            }
        })
        .expect("failed to spawn sqlite writer thread");

    Ok(IngestRuntime {
        handle: IngestHandle {
            tx,
            fts_tx,
            metrics,
        },
        writer_thread: handle,
        fts_shutdown_tx,
        fts_task,
    })
}

fn subtract_queued_bytes(batch: &[WriteCmd], metrics: &IngestMetrics) {
    for cmd in batch {
        if let WriteCmd::Capture { approx_bytes, .. } = cmd {
            metrics
                .queued_bytes
                .fetch_sub(*approx_bytes as u64, Ordering::Relaxed);
        }
    }
}

fn fail_pending_waiters(batch: &mut Vec<WriteCmd>, metrics: &IngestMetrics, msg: &str) {
    subtract_queued_bytes(batch, metrics);
    for cmd in batch.drain(..) {
        match cmd {
            WriteCmd::Capture { ack: Some(w), .. } => {
                let _ = w.send(Err(msg.to_owned()));
            }
            WriteCmd::Flush(w) => {
                let _ = w.send(Err(msg.to_owned()));
            }
            WriteCmd::FuzzBatch { reply, .. } => {
                let _ = reply.send(Err(msg.to_owned()));
            }
            WriteCmd::ReplaceScopeRules { reply, .. }
            | WriteCmd::ReplaceMatchReplaceRules { reply, .. } => {
                let _ = reply.send(Err(msg.to_owned()));
            }
            _ => {}
        }
    }
}

fn flush_batch(
    conn: &Connection,
    batch: &mut Vec<WriteCmd>,
    metrics: &IngestMetrics,
    fts_tx: &mpsc::Sender<(String, Option<String>, Option<String>)>,
    ws_tx: Option<&broadcast::Sender<String>>,
) {
    if batch.is_empty() {
        return;
    }

    type RuleWaiter = (oneshot::Sender<Result<(), String>>, Result<(), String>);
    type FuzzWaiter = (
        oneshot::Sender<Result<usize, String>>,
        Result<usize, String>,
    );
    type CaptureWaiter = (oneshot::Sender<Result<(), String>>, Result<(), String>);
    let mut flush_waiters: Vec<oneshot::Sender<Result<(), String>>> = Vec::new();
    let mut rule_waiters: Vec<RuleWaiter> = Vec::new();
    let mut fuzz_waiters: Vec<FuzzWaiter> = Vec::new();
    let mut capture_waiters: Vec<CaptureWaiter> = Vec::new();
    let mut pending_ws_events: Vec<CaptureSummary> = Vec::new();
    let mut pending_fts: Vec<(String, Option<String>, Option<String>)> = Vec::new();
    let mut batch_write_error: Option<String> = None;

    let mut tx = match conn.unchecked_transaction() {
        Ok(tx) => tx,
        Err(e) => {
            metrics.ingest_commit_errors.fetch_add(1, Ordering::Relaxed);
            fail_pending_waiters(batch, metrics, &e.to_string());
            return;
        }
    };

    for cmd in batch.drain(..) {
        match cmd {
            WriteCmd::Capture {
                record,
                req_mime,
                req_encoding,
                resp_mime,
                resp_encoding,
                approx_bytes,
                ack,
            } => {
                metrics
                    .queued_bytes
                    .fetch_sub(approx_bytes as u64, Ordering::Relaxed);
                let mut record_err: Option<String> = None;
                match tx.execute(
                    "INSERT INTO requests (
                        ts_ms, protocol, host, method, path, status, latency_ms,
                        req_headers_json, resp_headers_json, req_blob_hash, resp_blob_hash,
                        is_truncated, capture_state, error_text
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                    params![
                        record.ts_ms,
                        record.protocol,
                        record.host,
                        record.method,
                        record.path,
                        record.status,
                        record.latency_ms,
                        record.req_headers_json,
                        record.resp_headers_json,
                        record.req_blob_hash,
                        record.resp_blob_hash,
                        record.is_truncated as i64,
                        record.capture_state.as_str(),
                        record.error_text,
                    ],
                ) {
                    Ok(_) => {
                        let req_id = tx.last_insert_rowid();
                        if tx.execute(
                            "INSERT INTO requests_fts (rowid, host, path, req_headers, resp_headers)
                             VALUES (?1, ?2, ?3, ?4, ?5)",
                            params![
                                req_id,
                                record.host,
                                record.path,
                                record.req_headers_json,
                                record.resp_headers_json.clone().unwrap_or_default(),
                            ],
                        )
                        .is_err()
                        {
                            // FTS is a secondary index: its failure must not
                            // fail the capture ack — the requests row commits.
                            metrics.ingest_commit_errors.fetch_add(1, Ordering::Relaxed);
                        }
                        pending_ws_events.push(CaptureSummary {
                            id: req_id,
                            ts_ms: record.ts_ms,
                            protocol: record.protocol,
                            host: record.host,
                            method: record.method,
                            path: record.path,
                            status: record.status,
                            latency_ms: record.latency_ms,
                            is_truncated: record.is_truncated,
                            capture_state: record.capture_state,
                            error_text: record.error_text,
                        });

                        if let Some(hash) = record.req_blob_hash {
                            if register_blob(
                                &tx,
                                &hash,
                                record.req_size_bytes,
                                record.ts_ms,
                                metrics,
                            ) {
                                pending_fts.push((hash, req_encoding, req_mime));
                            }
                        }
                        if let Some(hash) = record.resp_blob_hash {
                            if register_blob(
                                &tx,
                                &hash,
                                record.resp_size_bytes,
                                record.ts_ms,
                                metrics,
                            ) {
                                pending_fts.push((hash, resp_encoding, resp_mime));
                            }
                        }
                    }
                    Err(e) => {
                        metrics.ingest_commit_errors.fetch_add(1, Ordering::Relaxed);
                        let msg = e.to_string();
                        batch_write_error.get_or_insert_with(|| msg.clone());
                        record_err.get_or_insert(msg);
                    }
                }
                if let Some(reply) = ack {
                    let res = match record_err {
                        Some(err) => Err(err),
                        None => Ok(()),
                    };
                    capture_waiters.push((reply, res));
                }
            }
            WriteCmd::FuzzBatch { attempts, reply } => {
                let mut inserted = 0usize;
                let mut batch_err: Option<String> = None;
                for a in attempts {
                    match tx.execute(
                        "INSERT INTO fuzz_attempts (
                            run_id, ts_ms, payload_json, status, resp_len, latency_ms, resp_blob_hash, error_text
                        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                        params![
                            a.run_id,
                            a.ts_ms,
                            a.payload_json,
                            a.status,
                            a.resp_len as i64,
                            a.latency_ms,
                            a.resp_blob_hash,
                            a.error_text,
                        ],
                    ) {
                        Ok(n) => inserted += n,
                        Err(e) => {
                            metrics.ingest_commit_errors.fetch_add(1, Ordering::Relaxed);
                            let msg = e.to_string();
                            batch_write_error.get_or_insert_with(|| msg.clone());
                            batch_err.get_or_insert(msg);
                        }
                    }
                    if let Some(hash) = a.resp_blob_hash {
                        register_blob(&tx, &hash, a.resp_len, a.ts_ms, metrics);
                    }
                }
                let res = match batch_err {
                    Some(err) => Err(err),
                    None => Ok(inserted),
                };
                fuzz_waiters.push((reply, res));
            }
            WriteCmd::IndexBlobFts {
                blob_hash,
                body_text,
            } => {
                if let Ok(rowid) = tx.query_row(
                    "SELECT rowid FROM blobs WHERE hash = ?1",
                    params![blob_hash],
                    |row| row.get::<_, i64>(0),
                ) {
                    let _ = tx.execute(
                        "INSERT OR IGNORE INTO blobs_fts (rowid, blob_hash, body_text) VALUES (?1, ?2, ?3)",
                        params![rowid, blob_hash, body_text],
                    );
                }
            }
            WriteCmd::ReplaceScopeRules { rules, reply } => {
                let res = (|| -> rusqlite::Result<()> {
                    let sp = tx.savepoint()?;
                    sp.execute("DELETE FROM scope_rules", [])?;
                    for r in rules {
                        sp.execute(
                            "INSERT INTO scope_rules (id, pattern, is_regex, include, enabled)
                             VALUES (?1, ?2, ?3, ?4, ?5)",
                            params![
                                r.id,
                                r.pattern,
                                r.is_regex as i64,
                                r.include as i64,
                                r.enabled as i64
                            ],
                        )?;
                    }
                    sp.commit()?;
                    Ok(())
                })();
                rule_waiters.push((reply, res.map_err(|e| e.to_string())));
            }
            WriteCmd::ReplaceMatchReplaceRules { rules, reply } => {
                let res = (|| -> rusqlite::Result<()> {
                    let sp = tx.savepoint()?;
                    sp.execute("DELETE FROM match_replace_rules", [])?;
                    for r in rules {
                        let target_str = match r.target {
                            MatchReplaceTarget::ReqHeader => "req_header",
                            MatchReplaceTarget::ReqBody => "req_body",
                            MatchReplaceTarget::RespHeader => "resp_header",
                            MatchReplaceTarget::RespBody => "resp_body",
                        };
                        sp.execute(
                            "INSERT INTO match_replace_rules (id, priority, target, pattern, replacement, is_regex, enabled)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                            params![
                                r.id,
                                r.priority,
                                target_str,
                                r.pattern,
                                r.replacement,
                                r.is_regex as i64,
                                r.enabled as i64
                            ],
                        )?;
                    }
                    sp.commit()?;
                    Ok(())
                })();
                rule_waiters.push((reply, res.map_err(|e| e.to_string())));
            }
            WriteCmd::Flush(waiter) => flush_waiters.push(waiter),
            WriteCmd::Shutdown => {}
        }
    }

    match tx.commit() {
        Ok(()) => {
            for item in pending_fts {
                let recovery = item.clone();
                if fts_tx.try_send(item).is_err() {
                    metrics.record_fts_shed(recovery);
                }
            }
            if let Some(ws) = ws_tx {
                for summary in pending_ws_events {
                    if let Ok(json) = serde_json::to_string(&serde_json::json!({
                        "type": "history_item",
                        "data": summary,
                    })) {
                        let _ = ws.send(json);
                    }
                }
            }
            for (reply, res) in rule_waiters {
                let _ = reply.send(res);
            }
            for (reply, res) in fuzz_waiters {
                let _ = reply.send(res);
            }
            for (reply, res) in capture_waiters {
                let _ = reply.send(res);
            }
            for w in flush_waiters {
                let _ = w.send(match &batch_write_error {
                    Some(err) => Err(err.clone()),
                    None => Ok(()),
                });
            }
        }
        Err(e) => {
            metrics.ingest_commit_errors.fetch_add(1, Ordering::Relaxed);
            let msg = e.to_string();
            for (reply, _) in rule_waiters {
                let _ = reply.send(Err(msg.clone()));
            }
            for (reply, _) in fuzz_waiters {
                let _ = reply.send(Err(msg.clone()));
            }
            for (reply, _) in capture_waiters {
                let _ = reply.send(Err(msg.clone()));
            }
            for w in flush_waiters {
                let _ = w.send(Err(msg.clone()));
            }
        }
    }
}

fn register_blob(
    conn: &Connection,
    hash: &str,
    size_bytes: usize,
    ts_ms: i64,
    metrics: &IngestMetrics,
) -> bool {
    let inserted = match conn.execute(
        "INSERT OR IGNORE INTO blobs (hash, size_bytes, created_at_ms) VALUES (?1, ?2, ?3)",
        params![hash, size_bytes as i64, ts_ms],
    ) {
        Ok(n) => n > 0,
        Err(_) => {
            metrics.ingest_commit_errors.fetch_add(1, Ordering::Relaxed);
            return false;
        }
    };
    if !inserted
        && conn
            .execute(
                "UPDATE blobs SET created_at_ms = MAX(created_at_ms, ?2) WHERE hash = ?1",
                params![hash, ts_ms],
            )
            .is_err()
    {
        metrics.ingest_commit_errors.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    // Row exists (newly inserted or pre-existing): caller should queue FTS
    // indexing either way, so a previously shed FTS job gets retried on
    // re-capture of the same blob.
    true
}
