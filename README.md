# `pushup`

> **IN DEVELOPMENT, NOT PRODUCTION READY**
>
> Contributions are welcome.

[![Build & Publish Package](https://github.com/KotalaKishanReddy/pushup/actions/workflows/release.yml/badge.svg)](https://github.com/KotalaKishanReddy/pushup/actions/workflows/release.yml)
[![Release](https://img.shields.io/github/v/release/KotalaKishanReddy/pushup?color=1E6FE8&label=release)](https://github.com/KotalaKishanReddy/pushup/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-3EA4D8.svg)](https://github.com/KotalaKishanReddy/pushup/blob/master/LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.89%2B-0F5E7A.svg)](https://www.rust-lang.org/)

Offline-first, low-memory Rust web/API security proxy, replayer, and rate-controllable fuzzer with SQLite WAL + FTS5 metadata, `BLAKE3`/Zstd content-addressed storage, streaming Apache Parquet export, and a stdio MCP server.

## Install

### From GitHub Container Registry (Package)

```bash
docker pull ghcr.io/kotalakishanreddy/pushup:latest
docker run --rm -p 127.0.0.1:8080:8080 -p 127.0.0.1:8081:8081 -v pushup-data:/data \
  ghcr.io/kotalakishanreddy/pushup:latest \
  start --bind 0.0.0.0 --allow-remote --data-dir /data
```

> **Security note:** Always bind published Docker ports to `127.0.0.1` so the unauthenticated forward proxy (`8080`) is never exposed on public network interfaces.

### From GitHub Release Binary
Download the latest archive from [Releases](https://github.com/KotalaKishanReddy/pushup/releases):

```bash
tar -xzf pushup-v1.1.0-x86_64-unknown-linux-gnu.tar.gz
./pushup start
```

### From Source (Cargo)

```bash
cargo install --git https://github.com/KotalaKishanReddy/pushup
pushup start
```

### Local Build

```bash
git clone https://github.com/KotalaKishanReddy/pushup.git
cd pushup
cargo build --release
./target/release/pushup start
```

1. Install the generated Root CA (`<data_dir>/ca.crt`, e.g. `~/.local/share/pushup/ca.crt` on Linux) in your browser or test client.
2. Point your browser proxy to `127.0.0.1:8080`.
3. Open the printed `http://127.0.0.1:8081/#bootstrap=<code>` URL in your browser.

## CLI Commands

* `pushup start [--proxy-port 8080] [--ui-port 8081] [--bind 127.0.0.1] [--proxy-bind <ip>] [--ui-bind <ip>] [--capture-mode balanced|durable|best-effort] [--allow-remote] [--allow-loopback-upstream] [--insecure] [--data-dir <path>]`
* `pushup export --out <file.parquet> [--source proxy|fuzzer|all] [--body-mode preview|full|hash-only] [--redact-headers <hdr1,hdr2>] [--data-dir <path>]`
* `pushup gc [--offline] [--data-dir <path>]`
* `pushup prune --keep-days <days> [--data-dir <path>]`
* `pushup status [--data-dir <path>]`
* `pushup mcp [--allow-active] [--insecure] [--allow-private-targets] [--allow-out-of-scope] [--data-dir <path>]`

## Reproducible Benchmark (`v1.1.0`)

Run the in-process proxy + SQLite WAL + CAS benchmark locally:

```bash
cargo bench --bench proxy_bench
```

Measured on Linux `x86_64` (`N = 2000` mixed plain and gzip-compressed 512B `BLAKE3`-XOF HTTP responses, `concurrency = 16`, release/bench profile, including full CAS Zstd + SQLite WAL drain and 100% byte-for-byte CAS verification):

| Metric | Measured (`proxy_bench`) |
| :--- | :--- |
| **Persisted Throughput** | `14,418.8 req/s` |
| **Latency (P50 / P95 / P99)** | `0.62 ms` / `1.10 ms` / `1.47 ms` |
| **Peak Process RSS (`VmHWM`)** | `62.48 MB` (includes in-process upstream + proxy + load tasks) |
| **Complete & CAS Verified** | `2000 / 2000` (`0.00%` loss, `100%` byte-for-byte verified) |

## Documentation

* [Architecture](ARCHITECTURE.md)
* [User Guide](USER_GUIDE.md)
* [Security Policy](SECURITY.md)
* [Migration Guide (`v1.0.x` → `v1.1.0`)](MIGRATION.md)
* [Changelog](CHANGELOG.md)

## Apache Parquet Schema (`schema_version = "2"`)

Exports are atomic Zstd-compressed Parquet files accompanied by `<out>.manifest.json` (`schema_version`, `rows_exported`, `row_groups_flushed`, `parquet_blake3`, `redacted_headers`) and readable directly by DuckDB, Polars, or Python:
`id`, `ts_ms`, `source`, `run_id`, `protocol`, `host`, `method`, `path`, `status`, `latency_ms`, `req_headers_json`, `resp_headers_json`, `req_body`, `resp_body`, `req_blob_hash`, `resp_blob_hash`, `payload_json`, `error_text`, `tags_json`, `is_truncated`, `capture_state`.
