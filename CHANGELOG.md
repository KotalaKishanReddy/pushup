# Changelog

All notable changes to `pushup` are documented in this file.

## [1.1.0] - 2026-12-08

### Security & Policy Hardening
* Added `PolicyResolver` wired into both live proxy (`PushupHttpHandler`) and active `ReplayClient` / `FuzzerEngine` HTTP connectors, enforcing connection-time IPv4/IPv6 outbound policy (blocking loopback, link-local, RFC1918/ULA private, CGNAT, multicast, unspecified, and IPv4-mapped IPv6 addresses when `--allow-remote` is set without `--allow-loopback-upstream`).
* Enforced active `ScopeRule` validation on `POST /api/replay` and `POST /api/fuzzer/runs` (`403 Forbidden` when out of scope unless `allow_out_of_scope: true` is passed).
* Added separated `--proxy-bind` and `--ui-bind` flags alongside `--bind`, and fixed Docker bootstrap URL printing when `--ui-bind` is unspecified (`0.0.0.0`).
* Added constant-time `ct_eq` comparison for Bearer tokens and `X-CSRF-Token` validation.

### Proxy, Parsing & Interception
* Replaced whitespace-splitting request parsing with strict `parse_raw_http_request` across both Intercept and Replay.
* Preserved exact original bytes on unedited intercept forwards (`modified_raw_b64: null`) and untouched duplicate/opaque headers.
* Made Match & Replace body rewrites binary-safe using `regex::bytes::Regex` (`try_replace_bytes_capped`) and validated regex rules at `PUT /api/match-replace` (`400 Bad Request` on invalid regex).
* Eliminated silent auto-forwarding on intercept timeout or queue saturation; added configurable `max_pending`, `timeout_secs`, `overflow_action` (`drop` -> `502` or `reject` -> `503`), and `intercept_overflow` WebSocket events.
* Added `InFlightGuard` to record `capture_state = 'failed'` and `error_text` when upstream connections fail or abort before response completion.

### Storage, Export & CLI/MCP
* Added migration `004_v1_1_0.sql` (`requests.error_text`, `PRAGMA user_version = 4`), `CaptureMode::{Balanced, Durable, BestEffort}`, startup crash recovery marking leftover `running`/`paused` fuzzer runs as `failed`, and `CasStore::verify_blob`.
* Switched `GET /api/history` to newest-first (`ORDER BY id DESC`) with cursor pagination, `search_mode=literal|fts` (returning `400 Bad Request` on FTS5 syntax errors), and `DELETE /api/history/{id}`, `DELETE /api/history`, and `DELETE /api/fuzzer/runs/{id}`.
* Added fuzzer `rate_limit_rps` and `POST /api/fuzzer/runs/{id}/pause` & `.../resume`.
* Made `ParquetExporter::export` atomic via `NamedTempFile` + `persist`, added `--redact-headers`, and emitted `<out>.manifest.json` with `parquet_blake3`.
* Added `pushup status`, `pushup prune --keep-days`, `pushup gc --offline`, and `pushup mcp` (stdio JSON-RPC 2.0 server).

### Web UI
* Overhauled `ui/index.html` and `ui/app.js` with newest-first history + `Prev`/`Next` cursor pagination, literal/FTS search selector + error banner, Hex body inspector, `interceptDrafts` preserving unsaved edits + Text/Hex toggle, Fuzzer rate-limit & Pause/Resume/Cancel + Results table, structured Scope & Match & Replace rule builders, and live capture/DB metrics.
