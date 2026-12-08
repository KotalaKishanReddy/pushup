# Pushup Architecture (`v1.1.0`)

Pushup is a single-binary, offline-first Rust HTTP/HTTPS security testing engine built on **Tokio**, **Hyper**, **Hudsucker (`0.25`)**, **SQLite WAL + FTS5**, **BLAKE3 + Zstandard CAS**, and **Apache Parquet**.

## Core Subsystems

```text
  Browser / Client ──▶ Proxy (:8080, Hudsucker + PolicyResolver)
                            │
                            ├──▶ TeeBody + Bounded CAS Persist Semaphore
                            ├──▶ Strict HTTP Parser & Byte-Safe Match & Replace
                            ├──▶ Intercept Queue (Drop / Reject on Overflow/Timeout)
                            └──▶ SQLite WAL Ingest Batcher + Zstd CAS (cas/ab/cd/<hash>.zst)

  Control Plane (:8081, Axum)
    ├──▶ AuthState (Bootstrap -> HttpOnly Session + Constant-Time CSRF + WS Tickets)
    ├──▶ REST + WebSocket API (/api/history, /api/intercept, /api/replay, /api/fuzzer, /api/metrics)
    └──▶ Vanilla HTML/CSS/JS UI (ui/index.html, ui/app.js)
```

## Key Design Guarantees

1. **Strict Parsing & Byte Preservation (`src/proxy/handler.rs`):**
   - `parse_raw_http_request` validates request lines, headers, and CRLF framing without `split_whitespace()` corruption or silent payload truncation.
   - Unedited interceptions (`modified_raw_b64: null`) forward exact original bytes verbatim.
   - Body Match & Replace uses `regex::bytes::Regex` (`try_replace_bytes_capped`) and preserves non-UTF-8 payloads and duplicate/opaque headers.
2. **Connection-Time Outbound Policy (`PolicyResolver`):**
   - Wired directly into `HttpConnector::new_with_resolver` for both `PushupHttpHandler` and `ReplayClient`, eliminating DNS-rebinding TOCTOU gaps.
3. **Explicit Capture Lifecycle & Crash Recovery (`src/storage/`):**
   - `InFlightGuard` records `CaptureState::Failed` with `error_text` when upstream connections fail or abort before response completion.
   - `StorageEngine::open_with_mode` supports `Balanced`, `Durable` (`PRAGMA synchronous = FULL`), and `BestEffort` modes, and marks interrupted `running`/`paused` fuzzer runs as `failed` on startup.
4. **Atomic Parquet Export & Integrity (`src/export/mod.rs`):**
   - Exports stream in bounded batches via `tempfile::NamedTempFile` + atomic `persist`, redact configured headers to `[REDACTED]`, and emit `<out>.manifest.json` with `schema_version = "2"` and `parquet_blake3`.
5. **Stdio MCP Server (`src/daemon/mcp.rs`):**
   - Exposes `history_search`, `history_get`, `cas_stats`, and gated `replay_send` (`--allow-active`) over JSON-RPC 2.0.
