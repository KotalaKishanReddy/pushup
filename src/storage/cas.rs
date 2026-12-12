use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use brotli::Decompressor as BrotliDecoder;
use flate2::read::GzDecoder;

/// Maximum decompressed UTF-8 text indexed per blob in `blobs_fts` (256 KiB).
pub const MAX_INDEX_TEXT_BYTES: usize = 256 * 1024;
/// Zstd compression level used for CAS blobs.
pub const ZSTD_LEVEL: i32 = 3;

/// Content-addressed Zstd blob store with 2-level hex directory sharding (`cas/ab/cd/<hash>.zst`).
#[derive(Debug, Clone)]
pub struct CasStore {
    root: PathBuf,
    tmp_dir: PathBuf,
}

/// Error returned by `CasStore::store_bytes_detailed`, distinguishing compression vs filesystem I/O failures.
#[derive(Debug)]
pub enum CasStoreError {
    Compression(io::Error),
    Write(io::Error),
}

impl std::fmt::Display for CasStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Compression(e) => write!(f, "CAS compression error: {e}"),
            Self::Write(e) => write!(f, "CAS write error: {e}"),
        }
    }
}

impl std::error::Error for CasStoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Compression(e) | Self::Write(e) => Some(e),
        }
    }
}

impl From<CasStoreError> for io::Error {
    fn from(err: CasStoreError) -> Self {
        match err {
            CasStoreError::Compression(e) | CasStoreError::Write(e) => e,
        }
    }
}

impl CasStore {
    /// Initializes the CAS directory tree (`cas/` and `cas/tmp/`).
    pub fn open(data_dir: &Path) -> io::Result<Self> {
        let root = data_dir.join("cas");
        let tmp_dir = root.join("tmp");
        fs::create_dir_all(&tmp_dir)?;
        Ok(Self { root, tmp_dir })
    }

    /// Opens an existing CAS tree without creating any directories.
    pub fn open_readonly(data_dir: &Path) -> io::Result<Self> {
        let root = data_dir.join("cas");
        let tmp_dir = root.join("tmp");
        Ok(Self { root, tmp_dir })
    }

    /// Returns the path to `cas/tmp/` for streaming spill files.
    pub fn tmp_dir(&self) -> &Path {
        &self.tmp_dir
    }

    /// Computes the 2-level sharded path `cas/ab/cd/<hash>.zst`.
    pub fn blob_path(&self, hash_hex: &str) -> io::Result<PathBuf> {
        if hash_hex.len() < 4 || !hash_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid BLAKE3 hex digest",
            ));
        }
        Ok(self
            .root
            .join(&hash_hex[0..2])
            .join(&hash_hex[2..4])
            .join(format!("{hash_hex}.zst")))
    }

    /// Hashes, compresses, and atomically stores `raw` bytes if not already present.
    /// Returns `(blake3_hex, uncompressed_len)`.
    pub fn store_bytes(&self, raw: &[u8]) -> io::Result<(String, usize)> {
        self.store_bytes_detailed(raw, false)
            .map_err(io::Error::from)
    }

    /// Hashes, compresses, and atomically stores `raw` bytes with optional `sync_all()` durability
    /// and detailed error classification (`Compression` vs `Write`).
    pub fn store_bytes_detailed(
        &self,
        raw: &[u8],
        durable_sync: bool,
    ) -> Result<(String, usize), CasStoreError> {
        let mut compressor =
            zstd::bulk::Compressor::new(ZSTD_LEVEL).map_err(CasStoreError::Compression)?;
        let mut scratch = Vec::new();
        self.store_bytes_with_compressor(raw, durable_sync, &mut compressor, &mut scratch)
    }

    /// Hashes, compresses using a caller-owned reusable `zstd::bulk::Compressor` and `scratch`
    /// buffer, and atomically stores `raw` bytes if not already present.
    pub fn store_bytes_with_compressor(
        &self,
        raw: &[u8],
        durable_sync: bool,
        compressor: &mut zstd::bulk::Compressor<'_>,
        scratch: &mut Vec<u8>,
    ) -> Result<(String, usize), CasStoreError> {
        let hash_hex = blake3::hash(raw).to_hex().to_string();
        let dest = self.blob_path(&hash_hex).map_err(CasStoreError::Write)?;
        if dest.exists() {
            if durable_sync {
                // Durable mode: don't trust mere existence — verify content,
                // and rewrite the blob if it is corrupt/mismatched.
                match self.verify_blob(&hash_hex) {
                    Ok(true) => {
                        touch_blob(&dest);
                        return Ok((hash_hex, raw.len()));
                    }
                    _ => {
                        let _ = fs::remove_file(&dest);
                    }
                }
            } else {
                touch_blob(&dest);
                return Ok((hash_hex, raw.len()));
            }
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(CasStoreError::Write)?;
        }
        let bound = zstd::zstd_safe::compress_bound(raw.len());
        if scratch.len() < bound {
            scratch.resize(bound, 0);
        }
        let compressed_len = compressor
            .compress_to_buffer(raw, scratch)
            .map_err(CasStoreError::Compression)?;

        let mut tmp =
            tempfile::NamedTempFile::new_in(&self.tmp_dir).map_err(CasStoreError::Write)?;
        tmp.write_all(&scratch[..compressed_len])
            .map_err(CasStoreError::Write)?;
        if durable_sync {
            tmp.as_file().sync_all().map_err(CasStoreError::Write)?;
        }
        // Prevent a single large payload from pinning megabytes in a worker's scratch buffer.
        if scratch.capacity() > 256 * 1024 {
            *scratch = Vec::with_capacity(64 * 1024);
        }
        match tmp.persist(&dest) {
            Ok(_) => {
                if durable_sync {
                    sync_parent_dir(&dest);
                }
                Ok((hash_hex, raw.len()))
            }
            Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => {
                touch_blob(&dest);
                Ok((hash_hex, raw.len()))
            }
            Err(e) => {
                // Windows rename-onto-existing surfaces as a generic error
                // kind, not AlreadyExists. Content-addressed: if dest now
                // exists, a concurrent writer stored the identical blob.
                if dest.exists() {
                    touch_blob(&dest);
                    Ok((hash_hex, raw.len()))
                } else {
                    Err(CasStoreError::Write(e.error))
                }
            }
        }
    }

    /// Reads and decompresses a stored blob by its BLAKE3 hex digest.
    pub fn read_bytes(&self, hash_hex: &str) -> io::Result<Vec<u8>> {
        let path = self.blob_path(hash_hex)?;
        let file = File::open(path)?;
        zstd::stream::decode_all(file)
    }

    /// Stream-decompresses at most `max_bytes` from a stored blob without inflating the full payload.
    pub fn read_bytes_capped(&self, hash_hex: &str, max_bytes: usize) -> io::Result<Vec<u8>> {
        let path = self.blob_path(hash_hex)?;
        let file = File::open(path)?;
        let dec = zstd::stream::Decoder::new(file)?;
        let mut out = Vec::with_capacity(max_bytes.min(64 * 1024));
        dec.take(max_bytes as u64).read_to_end(&mut out)?;
        Ok(out)
    }

    /// Deletes a stored blob file if it exists and its modification time is older than `grace`.
    pub fn delete_blob_if_older_than(
        &self,
        hash_hex: &str,
        grace: std::time::Duration,
    ) -> io::Result<bool> {
        let path = self.blob_path(hash_hex)?;
        let meta = match fs::metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        // Fail closed on uncertainty: unknown/future mtime means age cannot be
        // proven past the grace window, so keep the blob.
        let Ok(modified) = meta.modified() else {
            return Ok(false);
        };
        let Ok(age) = std::time::SystemTime::now().duration_since(modified) else {
            return Ok(false);
        };
        if age < grace {
            return Ok(false);
        }
        match fs::remove_file(path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Walks the 2-level sharded CAS tree (skipping `cas/tmp/`) and removes any `<hash>.zst`
    /// file older than `grace` for which `is_referenced(hash)` returns `false`.
    /// Returns `(files_removed, delete_errors)`.
    pub fn sweep_unindexed_orphans<F>(
        &self,
        grace: std::time::Duration,
        mut is_referenced: F,
    ) -> (usize, usize)
    where
        F: FnMut(&str) -> bool,
    {
        let mut removed = 0usize;
        let mut errors = 0usize;
        let Ok(l1_entries) = fs::read_dir(&self.root) else {
            return (0, 0);
        };
        let now = std::time::SystemTime::now();
        for l1 in l1_entries.flatten() {
            let l1_path = l1.path();
            if l1_path == self.tmp_dir || !l1_path.is_dir() {
                continue;
            }
            let Ok(l2_entries) = fs::read_dir(&l1_path) else {
                continue;
            };
            for l2 in l2_entries.flatten() {
                let l2_path = l2.path();
                if !l2_path.is_dir() {
                    continue;
                }
                let Ok(files) = fs::read_dir(&l2_path) else {
                    continue;
                };
                for file in files.flatten() {
                    let fpath = file.path();
                    if fpath.extension().and_then(|e| e.to_str()) != Some("zst") {
                        continue;
                    }
                    let Some(hash) = fpath.file_stem().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    // Fail closed on uncertainty (unknown/future mtime): keep the file.
                    let Ok(meta) = file.metadata() else {
                        continue;
                    };
                    let Ok(modified) = meta.modified() else {
                        continue;
                    };
                    let Ok(age) = now.duration_since(modified) else {
                        continue;
                    };
                    if age < grace {
                        continue;
                    }
                    if !is_referenced(hash) {
                        match fs::remove_file(&fpath) {
                            Ok(()) => removed += 1,
                            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                            Err(_) => errors += 1,
                        }
                    }
                }
            }
        }
        (removed, errors)
    }

    /// Verifies a stored CAS blob's decompressed contents match its BLAKE3 hex filename.
    pub fn verify_blob(&self, hash_hex: &str) -> io::Result<bool> {
        let path = self.blob_path(hash_hex)?;
        let file = File::open(path)?;
        match zstd::stream::decode_all(file) {
            Ok(bytes) => Ok(blake3::hash(&bytes).to_hex().as_str() == hash_hex),
            Err(e)
                if e.kind() == io::ErrorKind::Other || e.kind() == io::ErrorKind::InvalidData =>
            {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }
}

/// fsync the parent directory so a rename's directory entry is durable
/// (on Unix; a no-op elsewhere). Best-effort: some filesystems reject it.
fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    {
        if let Some(parent) = path.parent() {
            if let Ok(d) = File::open(parent) {
                let _ = d.sync_all();
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn touch_blob(path: &Path) {
    if let Ok(f) = fs::OpenOptions::new().write(true).open(path) {
        let _ = f.set_modified(std::time::SystemTime::now());
    }
}

/// Checks whether a `Content-Type` header value is in the text-indexable MIME allowlist.
pub fn is_indexable_mime(content_type: Option<&str>) -> bool {
    let Some(ct) = content_type else {
        return false;
    };
    let mime = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    mime.starts_with("text/")
        || mime == "application/json"
        || mime == "application/xml"
        || mime == "application/javascript"
        || mime == "application/x-www-form-urlencoded"
        || mime.ends_with("+json")
        || mime.ends_with("+xml")
}

/// Decompresses `gzip`/`br`/`zstd` payloads up to `MAX_INDEX_TEXT_BYTES` and truncates
/// cleanly at a UTF-8 character boundary. Returns `None` for non-text MIME types or decode failures.
pub fn extract_indexable_text(
    raw: &[u8],
    content_encoding: Option<&str>,
    content_type: Option<&str>,
) -> Option<String> {
    if raw.is_empty() || !is_indexable_mime(content_type) {
        return None;
    }

    let enc = content_encoding
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    let mut decoded = Vec::with_capacity(raw.len().min(MAX_INDEX_TEXT_BYTES));
    let limit = MAX_INDEX_TEXT_BYTES as u64;

    let read_res = match enc.as_str() {
        "" | "identity" => {
            let take_len = raw.len().min(MAX_INDEX_TEXT_BYTES);
            decoded.extend_from_slice(&raw[..take_len]);
            Ok(take_len)
        }
        "gzip" | "x-gzip" => GzDecoder::new(raw).take(limit).read_to_end(&mut decoded),
        "br" => BrotliDecoder::new(raw, 4096)
            .take(limit)
            .read_to_end(&mut decoded),
        "zstd" => match zstd::stream::Decoder::new(raw) {
            Ok(dec) => dec.take(limit).read_to_end(&mut decoded),
            Err(e) => Err(e),
        },
        _ => return None,
    };

    if read_res.is_err() && decoded.is_empty() {
        return None;
    }

    Some(truncate_utf8_lossy(&decoded, MAX_INDEX_TEXT_BYTES))
}

fn truncate_utf8_lossy(bytes: &[u8], max_bytes: usize) -> String {
    let slice = &bytes[..bytes.len().min(max_bytes)];
    match std::str::from_utf8(slice) {
        Ok(s) => s.to_owned(),
        Err(e) => {
            let valid_up_to = e.valid_up_to();
            if valid_up_to > 0 && slice.len() - valid_up_to < 4 {
                // Likely split a multi-byte UTF-8 sequence at the buffer boundary.
                std::str::from_utf8(&slice[..valid_up_to])
                    .unwrap_or_default()
                    .to_owned()
            } else {
                String::from_utf8_lossy(slice).into_owned()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;

    #[test]
    fn cas_dedup_and_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).unwrap();
        let payload = br#"{"hello":"world","status":"ok"}"#;

        let (h1, len1) = cas.store_bytes(payload).unwrap();
        let (h2, len2) = cas.store_bytes(payload).unwrap();
        assert_eq!(h1, h2);
        assert_eq!(len1, payload.len());
        assert_eq!(len2, payload.len());

        let restored = cas.read_bytes(&h1).unwrap();
        assert_eq!(restored, payload);
        assert!(cas.blob_path(&h1).unwrap().exists());
    }

    #[test]
    fn extract_text_handles_gzip_and_utf8_boundary() {
        let mut text = "a".repeat(MAX_INDEX_TEXT_BYTES - 2);
        text.push('é'); // 2 bytes -> fits exactly at 256 KB
        text.push('😀'); // 4 bytes -> crosses 256 KB boundary

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(text.as_bytes()).unwrap();
        let compressed = gz.finish().unwrap();

        let extracted = extract_indexable_text(
            &compressed,
            Some("gzip"),
            Some("application/json; charset=utf-8"),
        )
        .unwrap();
        assert!(extracted.len() <= MAX_INDEX_TEXT_BYTES);
        assert!(extracted.ends_with('é'));

        assert!(extract_indexable_text(b"\x89PNG\r\n", None, Some("image/png")).is_none());
    }

    #[test]
    fn cas_concurrent_same_blob_stores_all_succeed() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).unwrap();
        let payload = vec![b'z'; 4096];
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let cas = cas.clone();
                let payload = payload.clone();
                std::thread::spawn(move || cas.store_bytes(&payload).unwrap())
            })
            .collect();
        let mut hashes = Vec::new();
        for h in handles {
            let (hash, len) = h.join().unwrap();
            assert_eq!(len, payload.len());
            hashes.push(hash);
        }
        assert!(hashes.iter().all(|h| h == &hashes[0]));
        assert_eq!(cas.read_bytes(&hashes[0]).unwrap(), payload);
    }

    #[test]
    fn delete_blob_if_older_than_keeps_future_mtime_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).unwrap();
        let (hash, _) = cas.store_bytes(b"future").unwrap();
        let path = cas.blob_path(&hash).unwrap();
        let future = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(future)
            .unwrap();
        let removed = cas
            .delete_blob_if_older_than(&hash, std::time::Duration::from_secs(60))
            .unwrap();
        assert!(
            !removed,
            "future-mtime blob must not be deleted on grace uncertainty"
        );
        assert!(path.exists());
    }

    #[test]
    fn sweep_unindexed_orphans_keeps_future_mtime_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(dir.path()).unwrap();
        let (hash, _) = cas.store_bytes(b"future-orphan").unwrap();
        let path = cas.blob_path(&hash).unwrap();
        let future = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(future)
            .unwrap();
        let (removed, errors) =
            cas.sweep_unindexed_orphans(std::time::Duration::from_secs(60), |_| false);
        assert_eq!((removed, errors), (0, 0));
        assert!(path.exists());
    }
}
