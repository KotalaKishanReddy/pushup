# Contributing to `pushup`

## Prerequisites

* Rust **1.87+** (`rustup update stable`)
* `cargo` and `clippy`

## Development Checks

Run all checks locally before opening a pull request:

```bash
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```

## Architecture Overview

* `src/proxy/`: `hudsucker` MITM proxy, `PushupCa`, `TeeBody`, Scope, Match & Replace, and Intercept queue.
* `src/storage/`: SQLite WAL + FTS5 metadata store, single-writer `IngestActor`, `BLAKE3`/Zstd CAS, and mark-and-sweep GC.
* `src/fuzzer/`: `ReplayClient`, lazy `PayloadIter` attack modes (`sniper`, `pitchfork`, `cluster_bomb`), and bounded concurrent fuzzer runner.
* `src/export/`: Streaming Zstd-compressed Apache Parquet exporter with active GC lease coordination.
* `src/daemon/`: CLI (`clap`), `AuthState`, Axum REST/WebSocket API, and embedded `ui/` assets.
