use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::combinators::BoxBody;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Global passive capture memory budget across all active `TeeBody` streams (48 MiB).
pub const GLOBAL_CAPTURE_BUDGET_BYTES: usize = 48 * 1024 * 1024;
/// Maximum uncompressed wire capture per message (10 MiB).
pub const MAX_WIRE_CAPTURE_BYTES: usize = 10 * 1024 * 1024;

/// Shared metrics for `TeeBody` capture and persistence diagnostics.
#[derive(Debug, Default)]
pub struct TeeMetrics {
    // Legacy counters preserved for API compatibility
    pub tee_drops: AtomicU64,
    pub cas_queue_drops: AtomicU64,
    pub tee_truncations: AtomicU64,

    // Granular lifecycle counters (R05)
    pub captures_started: AtomicU64,
    pub captures_accepted: AtomicU64,
    pub captures_completed: AtomicU64,
    pub captures_dropped: AtomicU64,
    pub captures_failed: AtomicU64,
    pub captures_truncated: AtomicU64,

    // Rejection / abort breakdown
    pub capture_memory_rejections: AtomicU64,
    pub persistence_queue_rejections: AtomicU64,
    pub stream_aborts: AtomicU64,

    // Queue & worker gauges / watermarks
    pub persistence_queue_depth: AtomicU64,
    pub persistence_queue_high_watermark: AtomicU64,
    pub persistence_workers_active: AtomicU64,

    // Error breakdown
    pub cas_write_errors: AtomicU64,
    pub cas_compression_errors: AtomicU64,
    pub database_commit_errors: AtomicU64,
    pub worker_panics: AtomicU64,

    // Duration accumulators (milliseconds)
    pub persistence_duration_ms_total: AtomicU64,
    pub database_commit_duration_ms_total: AtomicU64,
    pub shutdown_drain_duration_ms: AtomicU64,

    // Capture memory gauges
    pub capture_memory_bytes: AtomicU64,
    pub capture_memory_high_watermark: AtomicU64,
}

impl TeeMetrics {
    /// Records a byte reservation in `capture_memory_bytes` and updates `capture_memory_high_watermark`.
    pub fn record_memory_acquire(&self, bytes: usize) {
        let prev = self
            .capture_memory_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
        self.capture_memory_high_watermark
            .fetch_max(prev + bytes as u64, Ordering::Relaxed);
    }

    /// Releases a byte reservation from `capture_memory_bytes`.
    pub fn record_memory_release(&self, bytes: usize) {
        if bytes > 0 {
            self.capture_memory_bytes
                .fetch_sub(bytes as u64, Ordering::Relaxed);
        }
    }
}

/// Completed capture payload produced when a `TeeBody` reaches EOF.
#[derive(Debug)]
pub enum CapturedPayload {
    Inline(Vec<u8>),
    Dropped,
}

/// Result passed to the completion callback when `TeeBody` finishes streaming.
#[derive(Debug)]
pub struct TeeCompletion {
    pub payload: CapturedPayload,
    pub is_truncated: bool,
    pub stream_error: bool,
    pub permits: Vec<OwnedSemaphorePermit>,
    reserved_bytes: usize,
    metrics: Option<Arc<TeeMetrics>>,
}

impl Drop for TeeCompletion {
    fn drop(&mut self) {
        if self.reserved_bytes > 0 {
            if let Some(m) = &self.metrics {
                m.record_memory_release(self.reserved_bytes);
            }
            self.reserved_bytes = 0;
        }
    }
}

/// Non-blocking `http_body::Body` adapter that tees `Frame::Data` into a semaphore-bounded
/// buffer while forwarding `Frame::Data` and `Frame::Trailers` downstream immediately.
/// CAS Zstd compression and file I/O are offloaded to bounded persistence workers after completion.
pub struct TeeBody<B: HttpBody> {
    inner: B,
    semaphore: Arc<Semaphore>,
    metrics: Arc<TeeMetrics>,
    max_wire_capture_bytes: usize,
    buf: Vec<u8>,
    permits: Vec<OwnedSemaphorePermit>,
    reserved_bytes: usize,
    is_truncated: bool,
    capture_dropped: bool,
    stream_error: bool,
    finished: bool,
    on_complete: Option<Box<dyn FnOnce(TeeCompletion) + Send + Sync>>,
}

impl<B: HttpBody> TeeBody<B> {
    pub fn new<F>(
        inner: B,
        semaphore: Arc<Semaphore>,
        metrics: Arc<TeeMetrics>,
        on_complete: F,
    ) -> Self
    where
        F: FnOnce(TeeCompletion) + Send + Sync + 'static,
    {
        Self::new_with_limit(
            inner,
            semaphore,
            metrics,
            MAX_WIRE_CAPTURE_BYTES,
            on_complete,
        )
    }

    pub fn new_with_limit<F>(
        inner: B,
        semaphore: Arc<Semaphore>,
        metrics: Arc<TeeMetrics>,
        max_wire_capture_bytes: usize,
        on_complete: F,
    ) -> Self
    where
        F: FnOnce(TeeCompletion) + Send + Sync + 'static,
    {
        Self {
            inner,
            semaphore,
            metrics,
            max_wire_capture_bytes,
            buf: Vec::new(),
            permits: Vec::new(),
            reserved_bytes: 0,
            is_truncated: false,
            capture_dropped: false,
            stream_error: false,
            finished: false,
            on_complete: Some(Box::new(on_complete)),
        }
    }

    /// Converts this `TeeBody` into a `hudsucker::Body` via `BoxBody` so `Frame::Trailers` are preserved.
    pub fn into_hudsucker_body(self) -> hudsucker::Body
    where
        B: HttpBody<Data = Bytes, Error = hudsucker::Error> + Unpin + Send + Sync + 'static,
    {
        hudsucker::Body::from(BoxBody::new(self))
    }

    fn ingest_chunk(&mut self, chunk: &[u8]) {
        if self.capture_dropped || self.is_truncated || chunk.is_empty() {
            return;
        }

        let remaining = self.max_wire_capture_bytes.saturating_sub(self.buf.len());
        if remaining == 0 {
            self.mark_truncated();
            return;
        }

        let to_take = chunk.len().min(remaining);
        if to_take < chunk.len() {
            self.mark_truncated();
        }
        let slice = &chunk[..to_take];

        match self
            .semaphore
            .clone()
            .try_acquire_many_owned(slice.len() as u32)
        {
            Ok(permit) => {
                self.permits.push(permit);
                self.reserved_bytes += slice.len();
                self.metrics.record_memory_acquire(slice.len());
                self.buf.extend_from_slice(slice);
            }
            Err(_) => {
                // Global capture memory semaphore exhausted: drop capture without stalling HTTP stream.
                self.metrics
                    .capture_memory_rejections
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics.tee_drops.fetch_add(1, Ordering::Relaxed);
                self.discard_buffer();
            }
        }
    }

    fn mark_truncated(&mut self) {
        if !self.is_truncated {
            self.is_truncated = true;
            self.metrics.tee_truncations.fetch_add(1, Ordering::Relaxed);
            self.metrics
                .captures_truncated
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    fn discard_buffer(&mut self) {
        self.capture_dropped = true;
        self.buf.clear();
        self.buf.shrink_to_fit();
        self.permits.clear();
        if self.reserved_bytes > 0 {
            self.metrics.record_memory_release(self.reserved_bytes);
            self.reserved_bytes = 0;
        }
    }

    fn finish(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        let payload = if self.capture_dropped {
            CapturedPayload::Dropped
        } else {
            CapturedPayload::Inline(std::mem::take(&mut self.buf))
        };
        let permits = std::mem::take(&mut self.permits);
        let reserved_bytes = std::mem::take(&mut self.reserved_bytes);

        if let Some(cb) = self.on_complete.take() {
            cb(TeeCompletion {
                payload,
                is_truncated: self.is_truncated,
                stream_error: self.stream_error,
                permits,
                reserved_bytes,
                metrics: Some(self.metrics.clone()),
            });
        }
    }
}

impl<B> HttpBody for TeeBody<B>
where
    B: HttpBody<Data = Bytes, Error = hudsucker::Error> + Unpin,
{
    type Data = Bytes;
    type Error = hudsucker::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.finish();
                Poll::Ready(None)
            }
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    self.ingest_chunk(data);
                }
                if self.inner.is_end_stream() {
                    self.finish();
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => {
                self.stream_error = true;
                self.metrics.stream_aborts.fetch_add(1, Ordering::Relaxed);
                self.discard_buffer();
                self.finish();
                Poll::Ready(Some(Err(e)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl<B: HttpBody> Drop for TeeBody<B> {
    fn drop(&mut self) {
        if !self.finished {
            if !self.inner.is_end_stream() {
                self.stream_error = true;
                self.metrics.stream_aborts.fetch_add(1, Ordering::Relaxed);
                self.discard_buffer();
            }
            self.finish();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{BodyExt, Full, StreamBody};
    use hyper::HeaderMap;
    use std::sync::Mutex;

    #[tokio::test]
    async fn tee_body_truncates_at_10mb_and_preserves_trailers() {
        let sem = Arc::new(Semaphore::new(GLOBAL_CAPTURE_BUDGET_BYTES));
        let metrics = Arc::new(TeeMetrics::default());
        let result = Arc::new(Mutex::new(None));
        let result_clone = result.clone();

        let chunk = Bytes::from(vec![b'x'; 1024 * 1024]);
        let mut frames: Vec<Result<Frame<Bytes>, hudsucker::Error>> =
            (0..11).map(|_| Ok(Frame::data(chunk.clone()))).collect();
        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", "0".parse().unwrap());
        frames.push(Ok(Frame::trailers(trailers)));

        let stream_body = StreamBody::new(hudsucker::futures::stream::iter(frames));
        let tee = TeeBody::new(stream_body, sem, metrics.clone(), move |comp| {
            *result_clone.lock().unwrap() = Some(comp);
        });
        let body = tee.into_hudsucker_body();
        let collected = body.collect().await.unwrap();
        assert_eq!(
            collected.trailers().unwrap().get("grpc-status").unwrap(),
            "0"
        );

        let comp = result.lock().unwrap().take().unwrap();
        assert!(comp.is_truncated);
        match &comp.payload {
            CapturedPayload::Inline(buf) => assert_eq!(buf.len(), MAX_WIRE_CAPTURE_BYTES),
            other => panic!("expected Inline, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn tee_body_drops_capture_on_semaphore_exhaustion_without_stalling() {
        let sem = Arc::new(Semaphore::new(10));
        let metrics = Arc::new(TeeMetrics::default());
        let result = Arc::new(Mutex::new(None));
        let result_clone = result.clone();

        let inner =
            BoxBody::new(Full::new(Bytes::from(vec![b'a'; 1024])).map_err(|never| match never {}));
        let tee = TeeBody::new(inner, sem, metrics.clone(), move |comp| {
            *result_clone.lock().unwrap() = Some(comp);
        });
        let bytes = tee.collect().await.unwrap().to_bytes();
        assert_eq!(bytes.len(), 1024);
        assert_eq!(metrics.tee_drops.load(Ordering::Relaxed), 1);
        let comp = result.lock().unwrap().take().unwrap();
        assert!(matches!(comp.payload, CapturedPayload::Dropped));
    }

    #[tokio::test]
    async fn tee_body_holds_permits_until_completion_drops() {
        let sem = Arc::new(Semaphore::new(GLOBAL_CAPTURE_BUDGET_BYTES));
        let metrics = Arc::new(TeeMetrics::default());
        let result = Arc::new(Mutex::new(None));
        let result_clone = result.clone();

        let inner =
            BoxBody::new(Full::new(Bytes::from(vec![b'z'; 4096])).map_err(|never| match never {}));
        let tee = TeeBody::new(inner, sem.clone(), metrics, move |comp| {
            *result_clone.lock().unwrap() = Some(comp);
        });
        let _ = tee.collect().await.unwrap();

        assert_eq!(sem.available_permits(), GLOBAL_CAPTURE_BUDGET_BYTES - 4096);
        drop(result.lock().unwrap().take());
        assert_eq!(sem.available_permits(), GLOBAL_CAPTURE_BUDGET_BYTES);
    }

    #[tokio::test]
    async fn tee_body_drop_unfinished_marks_stream_error_and_releases_permits() {
        let sem = Arc::new(Semaphore::new(GLOBAL_CAPTURE_BUDGET_BYTES));
        let metrics = Arc::new(TeeMetrics::default());
        let result = Arc::new(Mutex::new(None));
        let result_clone = result.clone();

        let frames: Vec<Result<Frame<Bytes>, hudsucker::Error>> = vec![
            Ok(Frame::data(Bytes::from_static(b"part1"))),
            Ok(Frame::data(Bytes::from_static(b"part2"))),
        ];
        let stream_body = StreamBody::new(hudsucker::futures::stream::iter(frames));
        let mut tee = TeeBody::new(stream_body, sem.clone(), metrics, move |comp| {
            *result_clone.lock().unwrap() = Some(comp);
        });

        // Poll only the first frame, then drop TeeBody before EOF
        let first = tee.frame().await;
        assert!(first.is_some());
        drop(tee);

        let comp = result.lock().unwrap().take().unwrap();
        assert!(comp.stream_error);
        assert!(matches!(comp.payload, CapturedPayload::Dropped));
        drop(comp);
        assert_eq!(sem.available_permits(), GLOBAL_CAPTURE_BUDGET_BYTES);
    }
}
