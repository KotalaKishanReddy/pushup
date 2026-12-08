# `pushup`

[![Build & Publish Package](https://github.com/KotalaKishanReddy/pushup/actions/workflows/release.yml/badge.svg)](https://github.com/KotalaKishanReddy/pushup/actions/workflows/release.yml)
[![Release](https://img.shields.io/github/v/release/KotalaKishanReddy/pushup?color=1E6FE8&label=release)](https://github.com/KotalaKishanReddy/pushup/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-3EA4D8.svg)](https://github.com/KotalaKishanReddy/pushup/blob/master/LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.87%2B-0F5E7A.svg)](https://www.rust-lang.org/)

Offline-first, low-memory Rust web/API security proxy, replayer, and unthrottled fuzzer with SQLite WAL + FTS5 metadata, `BLAKE3`/Zstd content-addressed storage, and streaming Apache Parquet export.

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
tar -xzf pushup-v1.0.4-x86_64-unknown-linux-gnu.tar.gz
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

1. Install the generated Root CA (`~/.local/share/pushup/ca.crt`) in your browser or test client.
2. Point your browser proxy to `127.0.0.1:8080`.
3. Open the printed `http://127.0.0.1:8081/#bootstrap=<code>` URL in your browser.

## CLI Commands

* `pushup start [--proxy-port 8080] [--ui-port 8081] [--bind 127.0.0.1] [--allow-remote] [--allow-loopback-upstream] [--insecure] [--data-dir <path>]`
* `pushup export --out <file.parquet> [--source proxy|fuzzer|all] [--body-mode preview|full|hash-only] [--data-dir <path>]`
* `pushup gc [--data-dir <path>]`

## Reproducible Benchmark (`v1.0.4`)

Run the in-process proxy + SQLite WAL + CAS benchmark locally:

```bash
cargo bench --bench proxy_bench
```

Measured on Linux `x86_64` (`N = 2000` incompressible 512B BLAKE3-XOF HTTP responses, `concurrency = 16`, release/bench profile, including full CAS Zstd + SQLite WAL drain and 100% byte-for-byte CAS verification):

| Metric | Measured (`proxy_bench`) |
| :--- | :--- |
| **Persisted Throughput** | `19,707.1 req/s` |
| **Latency (P50 / P95 / P99)** | `0.47 ms` / `0.81 ms` / `1.20 ms` |
| **Peak Process RSS (`VmHWM`)** | `41.45 MB` (includes in-process upstream + proxy + load tasks) |
| **Complete & CAS Verified** | `2000 / 2000` (`0.00%` loss, `100%` byte-for-byte verified) |

### Legacy Comparison (`v1.0.1` vs `caido-cli 0.60.0`)

| Metric | `pushup v1.0.1` | `caido-cli 0.60.0` |
| :--- | :--- | :--- |
| **Release Binary Size** | `28.1 MB` | `134.2 MB` |
| **Port-Ready Startup Time** | `20.5 ms` | `101.7 ms` |
| **Idle RSS** | `12.9 MB` | `209.7 MB` |
| **Post-200-Request RSS** | `13.8 MB` | `279.9 MB` |

> *Note: Local smoke measurement on Linux `x86_64` comparing idle startup and RSS after 200 proxied requests, not a full multi-hour load or feature-parity benchmark.*

## Terminology

`pushup` uses standard security testing terminology across the CLI, REST/WS API, and Web UI:
`Proxy`, `Intercept`, `History`, `Replay`, `Fuzzer`, `Match & Replace`, and `Scope`.

## Apache Parquet Schema (`schema_version = "2"`)

Exports are Zstd-compressed Parquet files readable directly by DuckDB, Polars, or Python:
`id`, `ts_ms`, `source`, `run_id`, `protocol`, `host`, `method`, `path`, `status`, `latency_ms`, `req_headers_json`, `resp_headers_json`, `req_body`, `resp_body`, `req_blob_hash`, `resp_blob_hash`, `payload_json`, `error_text`, `tags_json`, `is_truncated`, `capture_state`.
