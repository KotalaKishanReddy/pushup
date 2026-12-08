# `pushup` v1.0.1

Offline-first, low-memory Rust web/API security proxy, replayer, and unthrottled fuzzer.

## Quick Start

```bash
cargo build --release
./target/release/pushup start
```

1. Install the generated Root CA (`~/.local/share/pushup/ca.crt`) in your browser or test client.
2. Point your browser proxy to `127.0.0.1:8080`.
3. Open the printed `http://127.0.0.1:8081/#bootstrap=<code>` URL in your browser.

## CLI Commands

* `pushup start [--proxy-port 8080] [--ui-port 8081] [--insecure] [--data-dir <path>]`
* `pushup export --out <file.parquet> [--source proxy|fuzzer|all] [--body-mode preview|full|hash-only] [--data-dir <path>]`
* `pushup gc [--data-dir <path>]`

## Terminology

`pushup` uses standard security testing terminology across the CLI, REST/WS API, and Web UI:
`Proxy`, `Intercept`, `History`, `Replay`, `Fuzzer`, `Match & Replace`, and `Scope`.

## Apache Parquet Schema (`schema_version = "1"`)

Exports are Zstd-compressed Parquet files readable directly by DuckDB, Polars, or Python:
`id`, `ts_ms`, `source`, `run_id`, `protocol`, `host`, `method`, `path`, `status`, `latency_ms`, `req_headers_json`, `resp_headers_json`, `req_body`, `resp_body`, `req_blob_hash`, `resp_blob_hash`, `payload_json`, `error_text`, `tags_json`, `is_truncated`.
