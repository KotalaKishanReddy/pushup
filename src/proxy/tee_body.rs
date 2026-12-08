use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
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
/// Inline RAM slab threshold per message before spilling to `cas/tmp/` (64 KiB).
pub const INLINE_SLAB_BYTES: usize = 64 * 1024;
/// Maximum uncompressed wire capture per message (10 MiB).
pub const MAX_WIRE_CAPTURE_BYTES: usize = 10 * 1024 * 1024;

/// Shared metrics for `TeeBody` capture.
#[derive(Debug, Default)]
pub struct TeeMetrics {
    pub tee_drops: AtomicU64,
    pub tee_truncations: AtomicU64,
}

/// Completed capture payload produced when a `TeeBody` reaches EOF.
#[derive(Debug)]
pub enum CapturedPayload {
    Inline(Vec<u8>),
    SpilledZst {
        tmp_path: PathBuf,
        blake3_hex: String,
        uncompressed_len: usize,
    },
    Dropped,
}

/// Result passed to the completion callback when `TeeBody` finishes streaming.
#[derive(Debug)]
pub struct TeeCompletion {
    pub payload: CapturedPayload,
    pub is_truncated: bool,
}

struct SpillState {
    tmp_path: PathBuf,
    encoder: zstd::stream::write::Encoder<'static, File>,
}

/// Zero-copy-forwarding `http_body::Body` adapter that tees `Frame::Data` into a bounded
/// inline slab / `cas/tmp/` Zstd spill while forwarding `Frame::Data` and `Frame::Trailers`
/// downstream immediately.
pub struct TeeBody<B> {
    inner: B,
    tmp_dir: PathBuf,
    semaphore: Arc<Semaphore>,
    metrics: Arc<TeeMetrics>,
    inline_buf: Vec<u8>,
    inline_permits: Vec<OwnedSemaphorePermit>,
    spill: Option<SpillState>,
    hasher: blake3::Hasher,
    captured_bytes: usize,
    is_truncated: bool,
    capture_dropped: bool,
    finished: bool,
    on_complete: Option<Box<dyn FnOnce(TeeCompletion) + Send + Sync>>,
}

impl<B> TeeBody<B> {
    pub fn new<F>(
        inner: B,
        tmp_dir: PathBuf,
        semaphore: Arc<Semaphore>,
        metrics: Arc<TeeMetrics>,
        on_complete: F,
    ) -> Self
    where
        F: FnOnce(TeeCompletion) + Send + Sync + 'static,
    {
        Self {
            inner,
            tmp_dir,
            semaphore,
            metrics,
            inline_buf: Vec::new(),
            inline_permits: Vec::new(),
            spill: None,
            hasher: blake3::Hasher::new(),
            captured_bytes: 0,
            is_truncated: false,
            capture_dropped: false,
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

        let remaining = MAX_WIRE_CAPTURE_BYTES.saturating_sub(self.captured_bytes);
        if remaining == 0 {
            self.mark_truncated();
            return;
        }

        let to_take = chunk.len().min(remaining);
        if to_take < chunk.len() {
            self.mark_truncated();
        }
        let slice = &chunk[..to_take];
        self.hasher.update(slice);
        self.captured_bytes += slice.len();

        if self.spill.is_none() && self.inline_buf.len() + slice.len() <= INLINE_SLAB_BYTES {
            match self
                .semaphore
                .clone()
                .try_acquire_many_owned(slice.len() as u32)
            {
                Ok(permit) => {
                    self.inline_permits.push(permit);
                    self.inline_buf.extend_from_slice(slice);
                    return;
                }
                Err(_) => {
                    // Global 48 MB semaphore exhausted: drop capture without stalling HTTP stream.
                    self.drop_capture();
                    return;
                }
            }
        }

        // Spill >64 KB to temporary Zstd file in `cas/tmp/` and release inline permits.
        if self.spill.is_none() {
            if self.init_spill().is_err() {
                self.drop_capture();
                return;
            }
            self.inline_permits.clear();
        }

        if let Some(spill) = &mut self.spill {
            if spill.encoder.write_all(slice).is_err() {
                self.drop_capture();
            }
        }
    }

    fn init_spill(&mut self) -> std::io::Result<()> {
        fs::create_dir_all(&self.tmp_dir)?;
        let mut rnd = [0u8; 16];
        getrandom::fill(&mut rnd).map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        let name: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
        let tmp_path = self.tmp_dir.join(format!("spill_{name}.zst"));
        let file = File::create(&tmp_path)?;
        let mut encoder = zstd::stream::write::Encoder::new(file, 3)?;
        if !self.inline_buf.is_empty() {
            encoder.write_all(&self.inline_buf)?;
            self.inline_buf.clear();
            self.inline_buf.shrink_to_fit();
        }
        self.spill = Some(SpillState { tmp_path, encoder });
        Ok(())
    }

    fn mark_truncated(&mut self) {
        if !self.is_truncated {
            self.is_truncated = true;
            self.metrics.tee_truncations.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn drop_capture(&mut self) {
        self.capture_dropped = true;
        self.inline_buf.clear();
        self.inline_permits.clear();
        if let Some(spill) = self.spill.take() {
            let path = spill.tmp_path;
            drop(spill.encoder);
            let _ = fs::remove_file(path);
        }
        self.metrics.tee_drops.fetch_add(1, Ordering::Relaxed);
    }

    fn finish(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        let payload = if self.capture_dropped {
            CapturedPayload::Dropped
        } else if let Some(spill) = self.spill.take() {
            let path = spill.tmp_path;
            match spill.encoder.finish() {
                Ok(mut f) => {
                    let _ = f.flush();
                    CapturedPayload::SpilledZst {
                        tmp_path: path,
                        blake3_hex: self.hasher.finalize().to_hex().to_string(),
                        uncompressed_len: self.captured_bytes,
                    }
                }
                Err(_) => {
                    let _ = fs::remove_file(path);
                    CapturedPayload::Dropped
                }
            }
        } else {
            CapturedPayload::Inline(std::mem::take(&mut self.inline_buf))
        };
        self.inline_permits.clear();

        if let Some(cb) = self.on_complete.take() {
            cb(TeeCompletion {
                payload,
                is_truncated: self.is_truncated,
            });
        }
    }
}

impl<B> Drop for TeeBody<B> {
    fn drop(&mut self) {
        if !self.finished {
            if let Some(spill) = self.spill.take() {
                let path = spill.tmp_path;
                drop(spill.encoder);
                let _ = fs::remove_file(path);
            }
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
                self.drop_capture();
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

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{BodyExt, Full, StreamBody};
    use hyper::HeaderMap;
    use std::sync::Mutex;

    #[tokio::test]
    async fn tee_body_spills_truncates_and_preserves_trailers() {
        let dir = tempfile::tempdir().unwrap();
        let sem = Arc::new(Semaphore::new(GLOBAL_CAPTURE_BUDGET_BYTES));
        let metrics = Arc::new(TeeMetrics::default());
        let result = Arc::new(Mutex::new(None));
        let result_clone = result.clone();

        // Stream 11 MiB + trailing Frame::Trailers
        let chunk = Bytes::from(vec![b'x'; 1024 * 1024]);
        let mut frames: Vec<Result<Frame<Bytes>, hudsucker::Error>> =
            (0..11).map(|_| Ok(Frame::data(chunk.clone()))).collect();
        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", "0".parse().unwrap());
        frames.push(Ok(Frame::trailers(trailers)));

        let stream_body = StreamBody::new(hudsucker::futures::stream::iter(frames));
        let tee = TeeBody::new(
            stream_body,
            dir.path().to_path_buf(),
            sem,
            metrics.clone(),
            move |comp| {
                *result_clone.lock().unwrap() = Some(comp);
            },
        );
        let body = tee.into_hudsucker_body();
        let collected = body.collect().await.unwrap();
        assert!(collected.trailers().is_some());
        assert_eq!(
            collected.trailers().unwrap().get("grpc-status").unwrap(),
            "0"
        );

        let comp = result.lock().unwrap().take().unwrap();
        assert!(comp.is_truncated);
        match comp.payload {
            CapturedPayload::SpilledZst {
                tmp_path,
                uncompressed_len,
                ..
            } => {
                assert_eq!(uncompressed_len, MAX_WIRE_CAPTURE_BYTES);
                assert!(tmp_path.exists());
            }
            other => panic!("expected SpilledZst, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn tee_body_drops_capture_on_semaphore_exhaustion_without_stalling() {
        let dir = tempfile::tempdir().unwrap();
        let sem = Arc::new(Semaphore::new(10)); // Exhausted immediately for 1 KB body
        let metrics = Arc::new(TeeMetrics::default());
        let result = Arc::new(Mutex::new(None));
        let result_clone = result.clone();

        let inner = BoxBody::new(
            Full::new(Bytes::from(vec![b'a'; 1024]))
                .map_err(|never| match never {}),
        );
        let tee = TeeBody::new(
            inner,
            dir.path().to_path_buf(),
            sem,
            metrics.clone(),
            move |comp| {
                *result_clone.lock().unwrap() = Some(comp);
            },
        );
        let bytes = tee.collect().await.unwrap().to_bytes();
        assert_eq!(bytes.len(), 1024);
        assert_eq!(metrics.tee_drops.load(Ordering::Relaxed), 1);
        let comp = result.lock().unwrap().take().unwrap();
        assert!(matches!(comp.payload, CapturedPayload::Dropped));
    }
}
