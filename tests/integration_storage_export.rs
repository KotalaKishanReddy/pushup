use std::fs::File;

use parquet::file::reader::{FileReader, SerializedFileReader};
use pushup::export::{BodyMode, ExportConfig, ExportSource, ParquetExporter};
use pushup::storage::{CaptureRecord, StorageEngine};

#[tokio::test]
async fn end_to_end_fts5_search_and_parquet_export() {
    let dir = tempfile::tempdir().unwrap();
    let engine = StorageEngine::open(dir.path()).unwrap();

    let body = br#"{"finding":"sql_injection_marker"}"#;
    let (h, _) = engine.cas().store_bytes(body).unwrap();
    let now = pushup::storage::gc::current_time_ms();

    engine.ingest().try_send_capture(
        CaptureRecord {
            ts_ms: now,
            protocol: "HTTP/2".to_owned(),
            host: "target.local".to_owned(),
            method: "POST".to_owned(),
            path: "/api/login".to_owned(),
            status: Some(500),
            latency_ms: 19,
            req_headers_json: r#"{"content-type":"application/json"}"#.to_owned(),
            resp_headers_json: Some(r#"{"content-type":"application/json"}"#.to_owned()),
            req_blob_hash: Some(h.clone()),
            resp_blob_hash: Some(h),
            is_truncated: false,
        },
        Some("application/json".to_owned()),
        None,
        Some("application/json".to_owned()),
        None,
        512,
    );
    engine.ingest().flush().await;
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    engine.ingest().flush().await;

    // Verify FTS5 body + metadata match
    let matched: i64 = engine
        .with_reader(0, |c| {
            c.query_row(
                "SELECT COUNT(*) FROM blobs_fts WHERE blobs_fts MATCH 'sql_injection_marker'",
                [],
                |r| r.get(0),
            )
        })
        .unwrap();
    assert_eq!(matched, 1);

    let out_parquet = dir.path().join("capture.parquet");
    let stats = ParquetExporter::export(
        &engine,
        &out_parquet,
        &ExportConfig {
            source: ExportSource::All,
            body_mode: BodyMode::Preview,
        },
    )
    .unwrap();
    assert_eq!(stats.rows_exported, 1);

    let reader = SerializedFileReader::new(File::open(&out_parquet).unwrap()).unwrap();
    assert_eq!(reader.metadata().file_metadata().num_rows(), 1);
}
