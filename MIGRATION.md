# Migration Guide (`v1.0.x` → `v1.1.0`)

## Database Schema (`user_version = 4`)
`pushup v1.1.0` automatically applies migration `004_v1_1_0.sql` on startup:
* Adds `requests.error_text TEXT` to persist upstream transport errors and aborted-stream diagnostics.
* Sets `PRAGMA user_version = 4`.
* Marks any leftover `fuzz_runs` in `running` or `paused` state from a prior crash as `failed`.

No manual SQLite migration steps are required.

## Behavioral Changes to Note
1. **History Ordering:** `GET /api/history` now returns rows newest-first (`ORDER BY id DESC`) with `cursor` pagination (`id < cursor`).
2. **Search Default:** `GET /api/history` defaults to `search_mode=literal`; pass `search_mode=fts` for FTS5 queries (syntax errors now return `400 Bad Request`).
3. **Intercept Safety:** Timed-out or overflowing intercepted requests now return `502`/`503` (`drop` or `reject`) instead of auto-forwarding.
4. **Scope Enforcement:** Replay and Fuzzer requests now require matching `Scope` rules unless `allow_out_of_scope: true` is explicitly specified.
5. **Parquet Export:** `pushup export` writes atomically and generates `<out>.manifest.json` alongside the `.parquet` file.
