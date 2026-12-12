use std::collections::HashMap;
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arrow::array::{
    BooleanBuilder, Int32Builder, Int64Builder, LargeBinaryBuilder, LargeStringBuilder,
};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use parquet::arrow::ArrowWriter;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::WriterProperties;
use rusqlite::{params, Connection};

use crate::storage::{configure_connection, StorageEngine};

/// SQLite cursor chunk size (1,000 rows per short-lived read).
pub const EXPORT_CURSOR_CHUNK: usize = 1_000;
/// Maximum rows per Arrow `RecordBatch`.
pub const EXPORT_BATCH_MAX_ROWS: usize = 256;
/// Maximum accumulated payload bytes per Arrow `RecordBatch` (4 MiB).
pub const EXPORT_BATCH_MAX_BYTES: usize = 4 * 1024 * 1024;
/// Flush Parquet row group when `in_progress_size()` reaches 16 MiB.
pub const PARQUET_FLUSH_BYTES: usize = 16 * 1024 * 1024;
/// Default preview body cap (256 KiB).
pub const PREVIEW_BODY_CAP_BYTES: usize = 256 * 1024;
/// Lease TTL renewed per cursor chunk (60 s).
pub const EXPORT_LEASE_TTL_MS: i64 = 60_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportSource {
    Proxy,
    Fuzzer,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyMode {
    Preview,
    Full,
    HashOnly,
}

#[derive(Debug, Clone)]
pub struct ExportConfig {
    pub source: ExportSource,
    pub body_mode: BodyMode,
    pub redact_headers: Vec<String>,
    /// Fail the export (leaving any previous output untouched) when a
    /// referenced CAS body is missing or unreadable.
    pub strict: bool,
}

#[derive(Debug, Default)]
pub struct ExportStats {
    pub rows_exported: usize,
    pub row_groups_flushed: usize,
    pub bodies_unreadable: usize,
}

/// Builds the 20-column Arrow `Schema` with `schema_version = "3"` metadata.
pub fn export_arrow_schema() -> Arc<Schema> {
    let mut meta = HashMap::new();
    meta.insert("schema_version".to_owned(), "3".to_owned());

    Arc::new(Schema::new_with_metadata(
        vec![
            Field::new("id", DataType::Int64, false),
            Field::new("ts_ms", DataType::Int64, false),
            Field::new("source", DataType::LargeUtf8, false),
            Field::new("run_id", DataType::Int64, true),
            Field::new("protocol", DataType::LargeUtf8, true),
            Field::new("host", DataType::LargeUtf8, true),
            Field::new("method", DataType::LargeUtf8, true),
            Field::new("path", DataType::LargeUtf8, true),
            Field::new("status", DataType::Int32, true),
            Field::new("latency_ms", DataType::Int64, false),
            Field::new("req_headers_json", DataType::LargeUtf8, true),
            Field::new("resp_headers_json", DataType::LargeUtf8, true),
            Field::new("req_body", DataType::LargeBinary, true),
            Field::new("resp_body", DataType::LargeBinary, true),
            Field::new("req_blob_hash", DataType::LargeUtf8, true),
            Field::new("resp_blob_hash", DataType::LargeUtf8, true),
            Field::new("payload_json", DataType::LargeUtf8, true),
            Field::new("error_text", DataType::LargeUtf8, true),
            Field::new("is_truncated", DataType::Boolean, false),
            Field::new("capture_state", DataType::LargeUtf8, false),
        ],
        meta,
    ))
}

struct LeaseGuard<'a> {
    storage: &'a StorageEngine,
    lease_id: String,
}

impl Drop for LeaseGuard<'_> {
    fn drop(&mut self) {
        let _ = self.storage.remove_export_lease(&self.lease_id);
    }
}

struct ExportRow {
    id: i64,
    ts_ms: i64,
    source: &'static str,
    run_id: Option<i64>,
    protocol: Option<String>,
    host: Option<String>,
    method: Option<String>,
    path: Option<String>,
    status: Option<i32>,
    latency_ms: i64,
    req_headers_json: Option<String>,
    resp_headers_json: Option<String>,
    req_blob_hash: Option<String>,
    resp_blob_hash: Option<String>,
    payload_json: Option<String>,
    error_text: Option<String>,
    is_truncated: bool,
    capture_state: String,
}

/// Streaming Apache Parquet exporter with byte-bounded `RecordBatch`es and `active_leases` protection.
pub struct ParquetExporter;

impl ParquetExporter {
    pub fn export(
        storage: &StorageEngine,
        out_path: &Path,
        cfg: &ExportConfig,
    ) -> Result<ExportStats, Box<dyn std::error::Error + Send + Sync>> {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).map_err(|e| format!("{e:?}"))?;
        let lease_id = format!(
            "export-{}",
            rnd.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        storage.upsert_export_lease(
            &lease_id,
            crate::storage::gc::current_time_ms() + EXPORT_LEASE_TTL_MS,
        )?;
        let _guard = LeaseGuard {
            storage,
            lease_id: lease_id.clone(),
        };

        let schema = export_arrow_schema();
        let props = WriterProperties::builder()
            .set_compression(Compression::ZSTD(ZstdLevel::try_new(3)?))
            .build();
        let parent = out_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)?;
        let tmp = tempfile::NamedTempFile::new_in(parent)?;
        let file = tmp.reopen()?;
        let mut writer = ArrowWriter::try_new(file, schema.clone(), Some(props))?;
        let mut stats = ExportStats::default();
        let redact_set: Vec<String> = cfg
            .redact_headers
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();

        // One read snapshot for the whole export: rows inserted or deleted
        // after the first chunk read do not leak into (or vanish from) it.
        let snapshot_conn = Connection::open(storage.db_path())?;
        configure_connection(&snapshot_conn)?;
        snapshot_conn.execute_batch("BEGIN;")?;

        if matches!(cfg.source, ExportSource::Proxy | ExportSource::All) {
            Self::export_table(
                storage,
                &snapshot_conn,
                &lease_id,
                true,
                cfg.body_mode,
                &redact_set,
                &schema,
                &mut writer,
                &mut stats,
            )?;
        }
        if matches!(cfg.source, ExportSource::Fuzzer | ExportSource::All) {
            Self::export_table(
                storage,
                &snapshot_conn,
                &lease_id,
                false,
                cfg.body_mode,
                &redact_set,
                &schema,
                &mut writer,
                &mut stats,
            )?;
        }
        snapshot_conn.execute_batch("COMMIT;")?;

        if cfg.strict && stats.bodies_unreadable > 0 {
            return Err(format!(
                "strict export aborted: {} referenced bod{} unreadable",
                stats.bodies_unreadable,
                if stats.bodies_unreadable == 1 {
                    "y is"
                } else {
                    "ies are"
                }
            )
            .into());
        }

        writer.close()?;

        // Stream-hash the temp file and count ALL row groups (including the
        // final group flushed by close), then prepare the manifest alongside
        // it. Only then replace the destination pair, so a failure above
        // leaves any previous export + manifest untouched.
        let mut hasher = blake3::Hasher::new();
        {
            let mut f = File::open(tmp.path())?;
            std::io::copy(&mut f, &mut hasher)?;
        }
        let parquet_blake3 = hasher.finalize().to_hex().to_string();
        let total_row_groups = {
            use parquet::file::reader::FileReader as _;
            let reader = parquet::file::reader::SerializedFileReader::new(File::open(tmp.path())?)?;
            reader.metadata().num_row_groups()
        };
        stats.row_groups_flushed = total_row_groups;

        let manifest_path =
            Path::new(&format!("{}.manifest.json", out_path.display())).to_path_buf();
        let manifest = serde_json::json!({
            "schema_version": "3",
            "rows_exported": stats.rows_exported,
            "row_groups_flushed": stats.row_groups_flushed,
            "parquet_blake3": parquet_blake3,
            "redacted_headers": redact_set,
            "bodies_unreadable": stats.bodies_unreadable,
        });
        let mut manifest_tmp = tempfile::NamedTempFile::new_in(parent)?;
        manifest_tmp.write_all(&serde_json::to_vec_pretty(&manifest)?)?;
        manifest_tmp.flush()?;

        tmp.as_file().sync_all()?;
        manifest_tmp.as_file().sync_all()?;
        tmp.persist(out_path)?;
        manifest_tmp.persist(manifest_path)?;
        #[cfg(unix)]
        {
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(stats)
    }

    #[allow(clippy::too_many_arguments)]
    fn export_table(
        storage: &StorageEngine,
        conn: &Connection,
        lease_id: &str,
        is_proxy: bool,
        body_mode: BodyMode,
        redact_headers: &[String],
        schema: &Arc<Schema>,
        writer: &mut ArrowWriter<File>,
        stats: &mut ExportStats,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut last_id = 0i64;
        loop {
            storage.upsert_export_lease(
                lease_id,
                crate::storage::gc::current_time_ms() + EXPORT_LEASE_TTL_MS,
            )?;

            let mut chunk = Self::fetch_chunk(conn, is_proxy, last_id)?;
            if chunk.is_empty() {
                break;
            }
            if !redact_headers.is_empty() {
                for row in &mut chunk {
                    if let Some(ref mut h) = row.req_headers_json {
                        *h = redact_headers_json(h, redact_headers);
                    }
                    if let Some(ref mut h) = row.resp_headers_json {
                        *h = redact_headers_json(h, redact_headers);
                    }
                }
            }
            last_id = chunk.last().map(|r| r.id).unwrap_or(last_id);

            let mut idx = 0usize;
            let mut last_lease_renewal = Instant::now();
            while idx < chunk.len() {
                let mut builder = BatchAccumulator::new(schema.clone());
                let mut acc_bytes = 0usize;
                let mut rows_in_batch = 0usize;

                while idx < chunk.len() && rows_in_batch < EXPORT_BATCH_MAX_ROWS {
                    // A chunk of large Full bodies can run past the 60s lease
                    // TTL; renew mid-chunk so GC cannot sweep blobs mid-export.
                    if last_lease_renewal.elapsed() > Duration::from_secs(30) {
                        storage.upsert_export_lease(
                            lease_id,
                            crate::storage::gc::current_time_ms() + EXPORT_LEASE_TTL_MS,
                        )?;
                        last_lease_renewal = Instant::now();
                    }
                    let row = &chunk[idx];
                    let req_body = load_body_opt(storage, row.req_blob_hash.as_deref(), body_mode);
                    let resp_body =
                        load_body_opt(storage, row.resp_blob_hash.as_deref(), body_mode);
                    if body_mode != BodyMode::HashOnly {
                        if row.req_blob_hash.is_some() && req_body.is_none() {
                            stats.bodies_unreadable += 1;
                        }
                        if row.resp_blob_hash.is_some() && resp_body.is_none() {
                            stats.bodies_unreadable += 1;
                        }
                    }
                    let row_bytes = req_body.as_ref().map_or(0, Vec::len)
                        + resp_body.as_ref().map_or(0, Vec::len);

                    if rows_in_batch > 0 && acc_bytes + row_bytes > EXPORT_BATCH_MAX_BYTES {
                        break;
                    }
                    builder.push(row, req_body.as_deref(), resp_body.as_deref());
                    acc_bytes += row_bytes;
                    rows_in_batch += 1;
                    idx += 1;

                    if acc_bytes >= EXPORT_BATCH_MAX_BYTES {
                        break;
                    }
                }

                let batch = builder.finish()?;
                stats.rows_exported += batch.num_rows();
                writer.write(&batch)?;
                if writer.in_progress_size() >= PARQUET_FLUSH_BYTES {
                    writer.flush()?;
                    stats.row_groups_flushed += 1;
                }
            }
        }
        Ok(())
    }

    fn fetch_chunk(
        conn: &Connection,
        is_proxy: bool,
        last_id: i64,
    ) -> rusqlite::Result<Vec<ExportRow>> {
        if is_proxy {
            let mut stmt = conn.prepare(
                "SELECT id, ts_ms, protocol, host, method, path, status, latency_ms,
                        req_headers_json, resp_headers_json, req_blob_hash, resp_blob_hash,
                        is_truncated, capture_state, error_text
                 FROM requests WHERE id > ?1 ORDER BY id ASC LIMIT ?2",
            )?;
            let rows = stmt
                .query_map(params![last_id, EXPORT_CURSOR_CHUNK as i64], |r| {
                    Ok(ExportRow {
                        id: r.get(0)?,
                        ts_ms: r.get(1)?,
                        source: "proxy",
                        run_id: None,
                        protocol: Some(r.get(2)?),
                        host: Some(r.get(3)?),
                        method: Some(r.get(4)?),
                        path: Some(r.get(5)?),
                        status: r.get(6)?,
                        latency_ms: r.get(7)?,
                        req_headers_json: Some(r.get(8)?),
                        resp_headers_json: r.get(9)?,
                        req_blob_hash: r.get(10)?,
                        resp_blob_hash: r.get(11)?,
                        payload_json: None,
                        error_text: r.get(14)?,
                        is_truncated: r.get::<_, i64>(12)? != 0,
                        capture_state: r.get(13)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, run_id, ts_ms, payload_json, status, latency_ms, resp_blob_hash, error_text
                 FROM fuzz_attempts WHERE id > ?1 ORDER BY id ASC LIMIT ?2",
            )?;
            let rows = stmt
                .query_map(params![last_id, EXPORT_CURSOR_CHUNK as i64], |r| {
                    let error_text: Option<String> = r.get(7)?;
                    let capture_state = if error_text.is_some() {
                        "failed".to_owned()
                    } else {
                        "complete".to_owned()
                    };
                    Ok(ExportRow {
                        id: r.get(0)?,
                        ts_ms: r.get(2)?,
                        source: "fuzzer",
                        run_id: Some(r.get(1)?),
                        protocol: None,
                        host: None,
                        method: None,
                        path: None,
                        status: r.get(4)?,
                        latency_ms: r.get(5)?,
                        req_headers_json: None,
                        resp_headers_json: None,
                        req_blob_hash: None,
                        resp_blob_hash: r.get(6)?,
                        payload_json: Some(r.get(3)?),
                        error_text,
                        is_truncated: false,
                        capture_state,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        }
    }
}

fn load_body_opt(storage: &StorageEngine, hash: Option<&str>, mode: BodyMode) -> Option<Vec<u8>> {
    let h = hash?;
    match mode {
        BodyMode::HashOnly => None,
        BodyMode::Preview => match storage.cas().read_bytes_capped(h, PREVIEW_BODY_CAP_BYTES) {
            Ok(b) => Some(b),
            Err(e) => {
                eprintln!("warning: exported body for blob {h} unreadable ({e}); exporting null");
                None
            }
        },
        BodyMode::Full => match storage.cas().read_bytes(h) {
            Ok(b) => Some(b),
            Err(e) => {
                eprintln!("warning: exported body for blob {h} unreadable ({e}); exporting null");
                None
            }
        },
    }
}

struct BatchAccumulator {
    schema: Arc<Schema>,
    id: Int64Builder,
    ts_ms: Int64Builder,
    source: LargeStringBuilder,
    run_id: Int64Builder,
    protocol: LargeStringBuilder,
    host: LargeStringBuilder,
    method: LargeStringBuilder,
    path: LargeStringBuilder,
    status: Int32Builder,
    latency_ms: Int64Builder,
    req_headers_json: LargeStringBuilder,
    resp_headers_json: LargeStringBuilder,
    req_body: LargeBinaryBuilder,
    resp_body: LargeBinaryBuilder,
    req_blob_hash: LargeStringBuilder,
    resp_blob_hash: LargeStringBuilder,
    payload_json: LargeStringBuilder,
    error_text: LargeStringBuilder,
    is_truncated: BooleanBuilder,
    capture_state: LargeStringBuilder,
}

impl BatchAccumulator {
    fn new(schema: Arc<Schema>) -> Self {
        Self {
            schema,
            id: Int64Builder::new(),
            ts_ms: Int64Builder::new(),
            source: LargeStringBuilder::new(),
            run_id: Int64Builder::new(),
            protocol: LargeStringBuilder::new(),
            host: LargeStringBuilder::new(),
            method: LargeStringBuilder::new(),
            path: LargeStringBuilder::new(),
            status: Int32Builder::new(),
            latency_ms: Int64Builder::new(),
            req_headers_json: LargeStringBuilder::new(),
            resp_headers_json: LargeStringBuilder::new(),
            req_body: LargeBinaryBuilder::new(),
            resp_body: LargeBinaryBuilder::new(),
            req_blob_hash: LargeStringBuilder::new(),
            resp_blob_hash: LargeStringBuilder::new(),
            payload_json: LargeStringBuilder::new(),
            error_text: LargeStringBuilder::new(),
            is_truncated: BooleanBuilder::new(),
            capture_state: LargeStringBuilder::new(),
        }
    }

    fn push(&mut self, r: &ExportRow, req_body: Option<&[u8]>, resp_body: Option<&[u8]>) {
        self.id.append_value(r.id);
        self.ts_ms.append_value(r.ts_ms);
        self.source.append_value(r.source);
        self.run_id.append_option(r.run_id);
        self.protocol.append_option(r.protocol.as_deref());
        self.host.append_option(r.host.as_deref());
        self.method.append_option(r.method.as_deref());
        self.path.append_option(r.path.as_deref());
        self.status.append_option(r.status);
        self.latency_ms.append_value(r.latency_ms);
        self.req_headers_json
            .append_option(r.req_headers_json.as_deref());
        self.resp_headers_json
            .append_option(r.resp_headers_json.as_deref());
        self.req_body.append_option(req_body);
        self.resp_body.append_option(resp_body);
        self.req_blob_hash.append_option(r.req_blob_hash.as_deref());
        self.resp_blob_hash
            .append_option(r.resp_blob_hash.as_deref());
        self.payload_json.append_option(r.payload_json.as_deref());
        self.error_text.append_option(r.error_text.as_deref());
        self.is_truncated.append_value(r.is_truncated);
        self.capture_state.append_value(&r.capture_state);
    }

    fn finish(mut self) -> Result<RecordBatch, arrow::error::ArrowError> {
        RecordBatch::try_new(
            self.schema,
            vec![
                Arc::new(self.id.finish()),
                Arc::new(self.ts_ms.finish()),
                Arc::new(self.source.finish()),
                Arc::new(self.run_id.finish()),
                Arc::new(self.protocol.finish()),
                Arc::new(self.host.finish()),
                Arc::new(self.method.finish()),
                Arc::new(self.path.finish()),
                Arc::new(self.status.finish()),
                Arc::new(self.latency_ms.finish()),
                Arc::new(self.req_headers_json.finish()),
                Arc::new(self.resp_headers_json.finish()),
                Arc::new(self.req_body.finish()),
                Arc::new(self.resp_body.finish()),
                Arc::new(self.req_blob_hash.finish()),
                Arc::new(self.resp_blob_hash.finish()),
                Arc::new(self.payload_json.finish()),
                Arc::new(self.error_text.finish()),
                Arc::new(self.is_truncated.finish()),
                Arc::new(self.capture_state.finish()),
            ],
        )
    }
}

fn redact_headers_json(raw_json: &str, redact_headers: &[String]) -> String {
    if let Ok(mut pairs) = serde_json::from_str::<Vec<(String, String)>>(raw_json) {
        for (k, v) in &mut pairs {
            if redact_headers.iter().any(|r| k.eq_ignore_ascii_case(r)) {
                *v = "[REDACTED]".to_owned();
            }
        }
        return serde_json::to_string(&pairs).unwrap_or_else(|_| raw_json.to_owned());
    }
    if let Ok(mut map) =
        serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(raw_json)
    {
        for (k, v) in &mut map {
            if redact_headers.iter().any(|r| k.eq_ignore_ascii_case(r)) {
                *v = serde_json::Value::String("[REDACTED]".to_owned());
            }
        }
        return serde_json::to_string(&map).unwrap_or_else(|_| raw_json.to_owned());
    }
    // Fail closed: never export unparseable headers unredacted.
    "[]".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::CaptureRecord;
    use parquet::file::reader::{FileReader, SerializedFileReader};

    #[tokio::test]
    async fn parquet_exporter_handles_large_binary_and_cleans_lease() {
        let dir = tempfile::tempdir().unwrap();
        let engine = StorageEngine::open(dir.path()).unwrap();
        let (h, _) = engine.cas().store_bytes(&vec![b'Z'; 300_000]).unwrap();
        let now = crate::storage::gc::current_time_ms();
        engine.ingest().try_send_capture(
            CaptureRecord {
                ts_ms: now,
                protocol: "HTTP/1.1".to_owned(),
                host: "example.com".to_owned(),
                method: "POST".to_owned(),
                path: "/upload".to_owned(),
                status: Some(200),
                latency_ms: 5,
                req_headers_json: "{}".to_owned(),
                resp_headers_json: Some("{}".to_owned()),
                req_blob_hash: Some(h.clone()),
                resp_blob_hash: Some(h),
                req_size_bytes: 300_000,
                resp_size_bytes: 300_000,
                is_truncated: false,
                capture_state: crate::storage::CaptureState::Complete,
                error_text: None,
            },
            None,
            None,
            None,
            None,
            128,
        );
        engine.ingest().flush().await.unwrap();

        let out_file = dir.path().join("out.parquet");
        let stats = ParquetExporter::export(
            &engine,
            &out_file,
            &ExportConfig {
                source: ExportSource::All,
                body_mode: BodyMode::Preview,
                redact_headers: vec![],
                strict: false,
            },
        )
        .unwrap();
        assert_eq!(stats.rows_exported, 1);

        let reader = SerializedFileReader::new(File::open(&out_file).unwrap()).unwrap();
        assert_eq!(reader.metadata().file_metadata().num_rows(), 1);

        let lease_count: i64 = engine
            .with_reader(0, |c| {
                c.query_row("SELECT COUNT(*) FROM active_leases", [], |r| r.get(0))
            })
            .unwrap();
        assert_eq!(lease_count, 0);
    }
}
