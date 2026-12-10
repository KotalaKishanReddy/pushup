use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, Notify};

use crate::storage::cas::{CasStoreError, ZSTD_LEVEL};
use crate::storage::{CaptureMode, CaptureRecord, CaptureState, StorageEngine};

use super::tee_body::{
    CapturedPayload, TeeCompletion, TeeMetrics, GLOBAL_CAPTURE_BUDGET_BYTES, MAX_WIRE_CAPTURE_BYTES,
};

/// Default bounded queue capacity for pending persistence jobs awaiting worker execution.
pub const DEFAULT_PERSISTENCE_QUEUE_CAPACITY: usize = 4096;
/// Legacy compatibility alias for `DEFAULT_PERSISTENCE_QUEUE_CAPACITY` (bounds queued jobs, not execution concurrency).
pub const CAS_PERSIST_CONCURRENCY: usize = DEFAULT_PERSISTENCE_QUEUE_CAPACITY;
/// Default number of dedicated CAS persistence worker threads.
pub const CAS_PERSIST_WORKERS: usize = 16;

/// Validated resource and overload configuration for the persistence subsystem.
#[derive(Debug, Clone)]
pub struct PersistenceConfig {
    pub worker_count: usize,
    pub queue_capacity: usize,
    pub global_capture_budget_bytes: usize,
    pub max_wire_capture_bytes: usize,
    pub durable_fsync: bool,
    pub capture_mode: CaptureMode,
}

impl Default for PersistenceConfig {
    fn default() -> Self {
        Self::for_mode(CaptureMode::Balanced)
    }
}

impl PersistenceConfig {
    /// Returns conservative defaults tailored for the given `CaptureMode`.
    pub fn for_mode(capture_mode: CaptureMode) -> Self {
        Self {
            worker_count: CAS_PERSIST_WORKERS,
            queue_capacity: CAS_PERSIST_CONCURRENCY,
            global_capture_budget_bytes: GLOBAL_CAPTURE_BUDGET_BYTES,
            max_wire_capture_bytes: MAX_WIRE_CAPTURE_BYTES,
            durable_fsync: capture_mode == CaptureMode::Durable,
            capture_mode,
        }
    }

    /// Validates resource bounds and rejects invalid combinations.
    pub fn validate(&self) -> Result<(), String> {
        if self.worker_count == 0 {
            return Err("worker_count must be greater than 0".to_owned());
        }
        if self.queue_capacity == 0 {
            return Err("queue_capacity must be greater than 0".to_owned());
        }
        if self.global_capture_budget_bytes == 0 {
            return Err("global_capture_budget_bytes must be greater than 0".to_owned());
        }
        if self.max_wire_capture_bytes == 0 {
            return Err("max_wire_capture_bytes must be greater than 0".to_owned());
        }
        if self.max_wire_capture_bytes > self.global_capture_budget_bytes {
            return Err(format!(
                "max_wire_capture_bytes ({}) cannot exceed global_capture_budget_bytes ({})",
                self.max_wire_capture_bytes, self.global_capture_budget_bytes
            ));
        }
        if self.global_capture_budget_bytes > u32::MAX as usize {
            return Err("global_capture_budget_bytes exceeds u32::MAX".to_owned());
        }
        if self.queue_capacity > u32::MAX as usize {
            return Err("queue_capacity exceeds u32::MAX".to_owned());
        }
        Ok(())
    }
}

/// Captured request/response exchange awaiting CAS storage and SQLite commit.
pub struct PersistenceJob {
    pub req_comp: Option<TeeCompletion>,
    pub resp_comp: TeeCompletion,
    pub ts_ms: i64,
    pub latency_ms: i64,
    pub protocol: String,
    pub host: String,
    pub method: String,
    pub path: String,
    pub status: Option<i32>,
    pub req_headers_json: String,
    pub resp_headers_json: Option<String>,
    pub req_mime: Option<String>,
    pub req_encoding: Option<String>,
    pub resp_mime: Option<String>,
    pub resp_encoding: Option<String>,
}

struct WorkerActiveGuard {
    metrics: Arc<TeeMetrics>,
}

impl Drop for WorkerActiveGuard {
    fn drop(&mut self) {
        self.metrics
            .persistence_workers_active
            .fetch_sub(1, Ordering::Relaxed);
        if std::thread::panicking() {
            self.metrics.worker_panics.fetch_add(1, Ordering::Relaxed);
            self.metrics.captures_failed.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Bounded-queue, fixed-worker-pool persistence pipeline separating capture admission,
/// CAS compression/write, SQLite transaction commit, and graceful shutdown.
pub struct PersistencePipeline {
    config: PersistenceConfig,
    storage: Arc<StorageEngine>,
    metrics: Arc<TeeMetrics>,
    tx: Mutex<Option<mpsc::Sender<PersistenceJob>>>,
    workers: Mutex<Vec<std::thread::JoinHandle<()>>>,
    space_notify: Arc<Notify>,
    is_shutting_down: AtomicBool,
    shutdown_succeeded: AtomicBool,
    shutdown_failed: AtomicBool,
    shutdown_in_progress: AtomicBool,
}

impl PersistencePipeline {
    /// Validates `config`, creates the bounded work queue, and spawns `worker_count` workers.
    pub fn new(
        config: PersistenceConfig,
        storage: Arc<StorageEngine>,
        metrics: Arc<TeeMetrics>,
    ) -> Result<Self, String> {
        config.validate()?;
        let (tx, rx) = mpsc::channel::<PersistenceJob>(config.queue_capacity);
        let shared_rx = Arc::new(Mutex::new(rx));
        let space_notify = Arc::new(Notify::new());

        let mut workers = Vec::with_capacity(config.worker_count);
        for idx in 0..config.worker_count {
            let rx_clone = shared_rx.clone();
            let storage_clone = storage.clone();
            let metrics_clone = metrics.clone();
            let notify_clone = space_notify.clone();
            let capture_mode = config.capture_mode;
            let handle = std::thread::Builder::new()
                .name(format!("pushup-cas-{idx}"))
                .spawn(move || {
                    worker_loop(
                        rx_clone,
                        storage_clone,
                        metrics_clone,
                        notify_clone,
                        capture_mode,
                    );
                })
                .map_err(|e| format!("failed to spawn CAS worker {idx}: {e}"))?;
            workers.push(handle);
        }

        Ok(Self {
            config,
            storage,
            metrics,
            tx: Mutex::new(Some(tx)),
            workers: Mutex::new(workers),
            space_notify,
            is_shutting_down: AtomicBool::new(false),
            shutdown_succeeded: AtomicBool::new(false),
            shutdown_failed: AtomicBool::new(false),
            shutdown_in_progress: AtomicBool::new(false),
        })
    }

    pub fn config(&self) -> &PersistenceConfig {
        &self.config
    }

    /// Applies bounded async backpressure before starting a new response capture when
    /// `CaptureMode::Durable` is active and the persistence queue is saturated.
    pub async fn wait_capacity_if_durable(&self) {
        if self.config.capture_mode != CaptureMode::Durable {
            return;
        }
        loop {
            if self.is_shutting_down.load(Ordering::Acquire) {
                return;
            }
            let notified = self.space_notify.notified();
            let has_capacity = {
                let guard = self.tx.lock().unwrap();
                match guard.as_ref() {
                    Some(tx) => tx.capacity() > 0,
                    None => true,
                }
            };
            if has_capacity {
                return;
            }
            notified.await;
        }
    }

    /// Synchronously submits a completed capture job to the bounded queue without blocking
    /// the caller. Enforces the shutdown admission barrier and records explicit overload
    /// / failure metadata if rejected.
    pub fn try_submit(&self, job: PersistenceJob) -> bool {
        if self.is_shutting_down.load(Ordering::Acquire) {
            self.record_rejected_job(
                job,
                CaptureState::Failed,
                "persistence pipeline shutting down",
                false,
            );
            return false;
        }

        // Increment depth BEFORE sending: a worker may receive (and decrement)
        // immediately after try_send succeeds, and must not race the increment.
        let depth = self
            .metrics
            .persistence_queue_depth
            .fetch_add(1, Ordering::Relaxed)
            + 1;
        self.metrics
            .persistence_queue_high_watermark
            .fetch_max(depth, Ordering::Relaxed);
        let send_res = {
            let guard = self.tx.lock().unwrap();
            match guard.as_ref() {
                Some(tx) => tx.try_send(job),
                None => Err(mpsc::error::TrySendError::Closed(job)),
            }
        };

        match send_res {
            Ok(()) => {
                self.metrics
                    .captures_accepted
                    .fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(mpsc::error::TrySendError::Full(rejected)) => {
                self.metrics
                    .persistence_queue_depth
                    .fetch_sub(1, Ordering::Relaxed);
                self.record_rejected_job(
                    rejected,
                    CaptureState::Dropped,
                    "persistence queue saturated",
                    true,
                );
                false
            }
            Err(mpsc::error::TrySendError::Closed(rejected)) => {
                self.metrics
                    .persistence_queue_depth
                    .fetch_sub(1, Ordering::Relaxed);
                self.record_rejected_job(
                    rejected,
                    CaptureState::Failed,
                    "persistence pipeline closed",
                    false,
                );
                false
            }
        }
    }

    fn record_rejected_job(
        &self,
        mut job: PersistenceJob,
        state: CaptureState,
        reason: &str,
        count_as_queue_drop: bool,
    ) {
        // Release capture memory and semaphore permits before recording metadata.
        drop(job.req_comp.take());
        drop(job.resp_comp);

        self.metrics
            .persistence_queue_rejections
            .fetch_add(1, Ordering::Relaxed);
        if count_as_queue_drop {
            self.metrics.cas_queue_drops.fetch_add(1, Ordering::Relaxed);
        }
        match state {
            CaptureState::Dropped => {
                self.metrics
                    .captures_dropped
                    .fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                self.metrics.captures_failed.fetch_add(1, Ordering::Relaxed);
            }
        }

        let record = CaptureRecord {
            ts_ms: job.ts_ms,
            protocol: job.protocol,
            host: job.host,
            method: job.method,
            path: job.path,
            status: job.status,
            latency_ms: job.latency_ms,
            req_headers_json: job.req_headers_json,
            resp_headers_json: job.resp_headers_json,
            req_blob_hash: None,
            resp_blob_hash: None,
            req_size_bytes: 0,
            resp_size_bytes: 0,
            is_truncated: false,
            capture_state: state,
            error_text: Some(reason.to_owned()),
        };
        if !self.storage.ingest().try_send_capture(
            record,
            job.req_mime,
            job.req_encoding,
            job.resp_mime,
            job.resp_encoding,
            256,
        ) {
            self.metrics
                .database_commit_errors
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Closes the admission barrier, drains all accepted persistence jobs, and joins all
    /// worker threads up to `timeout`. Idempotent.
    pub async fn shutdown(&self, timeout: Duration) -> Result<(), String> {
        if self.shutdown_succeeded.load(Ordering::Acquire) {
            return Ok(());
        }
        if self.shutdown_failed.load(Ordering::Acquire) {
            return Err(
                "persistence shutdown previously timed out or failed; workers may still be running"
                    .to_owned(),
            );
        }
        if self.shutdown_in_progress.swap(true, Ordering::AcqRel) {
            return Err("persistence shutdown already in progress".to_owned());
        }
        let start = Instant::now();
        self.is_shutting_down.store(true, Ordering::Release);
        self.space_notify.notify_waiters();

        // Dropping the sole Sender closes the channel after all currently queued items.
        drop(self.tx.lock().unwrap().take());
        let handles: Vec<std::thread::JoinHandle<()>> =
            self.workers.lock().unwrap().drain(..).collect();

        if handles.is_empty() {
            self.shutdown_succeeded.store(true, Ordering::Release);
            self.shutdown_in_progress.store(false, Ordering::Release);
            return Ok(());
        }

        let join_fut = tokio::task::spawn_blocking(move || -> Result<(), String> {
            let mut panicked = false;
            for h in handles {
                if h.join().is_err() {
                    panicked = true;
                }
            }
            if panicked {
                Err("one or more CAS persistence workers panicked".to_owned())
            } else {
                Ok(())
            }
        });

        let res = match tokio::time::timeout(timeout, join_fut).await {
            Ok(Ok(inner)) => inner,
            Ok(Err(e)) => Err(format!("persistence shutdown join task failed: {e}")),
            Err(_) => Err("timed out draining CAS persistence workers".to_owned()),
        };

        self.metrics
            .shutdown_drain_duration_ms
            .store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
        if res.is_ok() {
            self.shutdown_succeeded.store(true, Ordering::Release);
        } else {
            // Handles were drained into the timed-out join task; a retry can
            // no longer join them, so it must never report success.
            self.shutdown_failed.store(true, Ordering::Release);
        }
        self.shutdown_in_progress.store(false, Ordering::Release);
        res
    }
}

struct BodyPersistOutcome {
    hash: Option<String>,
    truncated: bool,
    len: usize,
    dropped: bool,
    stream_error: bool,
    error: Option<String>,
}

fn persist_completion_blocking(
    storage: &StorageEngine,
    comp: Option<TeeCompletion>,
    durable_sync: bool,
    metrics: &TeeMetrics,
    compressor: &mut zstd::bulk::Compressor<'_>,
    scratch: &mut Vec<u8>,
) -> BodyPersistOutcome {
    let Some(c) = comp else {
        return BodyPersistOutcome {
            hash: None,
            truncated: false,
            len: 0,
            dropped: true,
            stream_error: false,
            error: None,
        };
    };
    if c.stream_error {
        let truncated = c.is_truncated;
        drop(c);
        return BodyPersistOutcome {
            hash: None,
            truncated,
            len: 0,
            dropped: false,
            stream_error: true,
            error: None,
        };
    }
    let truncated = c.is_truncated;
    match &c.payload {
        CapturedPayload::Inline(bytes) if bytes.is_empty() => {
            drop(c);
            BodyPersistOutcome {
                hash: None,
                truncated,
                len: 0,
                dropped: false,
                stream_error: false,
                error: None,
            }
        }
        CapturedPayload::Inline(bytes) => {
            let len = bytes.len();
            let res =
                storage
                    .cas()
                    .store_bytes_with_compressor(bytes, durable_sync, compressor, scratch);
            // Release memory & tee permits immediately after CAS write.
            drop(c);
            match res {
                Ok((h, _)) => BodyPersistOutcome {
                    hash: Some(h),
                    truncated,
                    len,
                    dropped: false,
                    stream_error: false,
                    error: None,
                },
                Err(CasStoreError::Compression(e)) => {
                    metrics
                        .cas_compression_errors
                        .fetch_add(1, Ordering::Relaxed);
                    BodyPersistOutcome {
                        hash: None,
                        truncated,
                        len,
                        dropped: false,
                        stream_error: false,
                        error: Some(format!("CAS compression error: {e}")),
                    }
                }
                Err(CasStoreError::Write(e)) => {
                    metrics.cas_write_errors.fetch_add(1, Ordering::Relaxed);
                    BodyPersistOutcome {
                        hash: None,
                        truncated,
                        len,
                        dropped: false,
                        stream_error: false,
                        error: Some(format!("CAS write error: {e}")),
                    }
                }
            }
        }
        CapturedPayload::Dropped => {
            drop(c);
            BodyPersistOutcome {
                hash: None,
                truncated,
                len: 0,
                dropped: true,
                stream_error: false,
                error: None,
            }
        }
    }
}

fn worker_loop(
    rx: Arc<Mutex<mpsc::Receiver<PersistenceJob>>>,
    storage: Arc<StorageEngine>,
    metrics: Arc<TeeMetrics>,
    space_notify: Arc<Notify>,
    capture_mode: CaptureMode,
) {
    let durable_fsync = capture_mode == CaptureMode::Durable;
    let mut compressor =
        zstd::bulk::Compressor::new(ZSTD_LEVEL).expect("valid zstd compression level");
    let mut scratch = Vec::with_capacity(64 * 1024);
    loop {
        let job = {
            let mut guard = rx.lock().unwrap();
            guard.blocking_recv()
        };
        let Some(job) = job else {
            break;
        };

        metrics
            .persistence_queue_depth
            .fetch_sub(1, Ordering::Relaxed);
        space_notify.notify_one();

        metrics
            .persistence_workers_active
            .fetch_add(1, Ordering::Relaxed);
        let _active_guard = WorkerActiveGuard {
            metrics: metrics.clone(),
        };

        let persist_start = Instant::now();
        let req_out = persist_completion_blocking(
            &storage,
            job.req_comp,
            durable_fsync,
            &metrics,
            &mut compressor,
            &mut scratch,
        );
        let resp_out = persist_completion_blocking(
            &storage,
            Some(job.resp_comp),
            durable_fsync,
            &metrics,
            &mut compressor,
            &mut scratch,
        );
        metrics.persistence_duration_ms_total.fetch_add(
            persist_start.elapsed().as_millis() as u64,
            Ordering::Relaxed,
        );

        let cas_err = match (req_out.error, resp_out.error) {
            (Some(a), Some(b)) => Some(format!("{a}; {b}")),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };

        let (capture_state, error_text) = if let Some(err) = cas_err {
            (CaptureState::Failed, Some(err))
        } else if req_out.stream_error || resp_out.stream_error {
            (
                CaptureState::Failed,
                Some("body stream aborted or errored".to_owned()),
            )
        } else if req_out.dropped || resp_out.dropped {
            (
                CaptureState::Dropped,
                Some("capture memory budget exhausted".to_owned()),
            )
        } else if req_out.truncated || resp_out.truncated {
            (CaptureState::Truncated, None)
        } else {
            (CaptureState::Complete, None)
        };

        let record = CaptureRecord {
            ts_ms: job.ts_ms,
            protocol: job.protocol,
            host: job.host,
            method: job.method,
            path: job.path,
            status: job.status,
            latency_ms: job.latency_ms,
            req_headers_json: job.req_headers_json,
            resp_headers_json: job.resp_headers_json,
            req_blob_hash: req_out.hash,
            resp_blob_hash: resp_out.hash,
            req_size_bytes: req_out.len,
            resp_size_bytes: resp_out.len,
            is_truncated: req_out.truncated || resp_out.truncated,
            capture_state,
            error_text,
        };

        let db_start = Instant::now();
        // Best-effort: never block the worker on DB acknowledgement; shed
        // the record (counted below) when the ingest queue is saturated.
        let db_res = if capture_mode == CaptureMode::BestEffort {
            if storage.ingest().try_send_capture(
                record,
                job.req_mime,
                job.req_encoding,
                job.resp_mime,
                job.resp_encoding,
                req_out.len + resp_out.len + 256,
            ) {
                Ok(())
            } else {
                Err("ingest saturated or closed (best-effort drop)".to_owned())
            }
        } else {
            storage.ingest().send_capture_ack_blocking(
                record,
                job.req_mime,
                job.req_encoding,
                job.resp_mime,
                job.resp_encoding,
                req_out.len + resp_out.len + 256,
            )
        };
        metrics
            .database_commit_duration_ms_total
            .fetch_add(db_start.elapsed().as_millis() as u64, Ordering::Relaxed);

        match db_res {
            Ok(()) => match capture_state {
                CaptureState::Failed => {
                    metrics.captures_failed.fetch_add(1, Ordering::Relaxed);
                }
                CaptureState::Dropped => {
                    metrics.captures_dropped.fetch_add(1, Ordering::Relaxed);
                }
                CaptureState::Complete | CaptureState::Truncated => {
                    metrics.captures_completed.fetch_add(1, Ordering::Relaxed);
                }
            },
            Err(_) => {
                metrics
                    .database_commit_errors
                    .fetch_add(1, Ordering::Relaxed);
                metrics.captures_failed.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}
