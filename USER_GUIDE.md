# Pushup User Guide (`v1.1.0`)

## Starting Pushup

```bash
pushup start \
  --proxy-bind 127.0.0.1 --proxy-port 8080 \
  --ui-bind 127.0.0.1 --ui-port 8081 \
  --capture-mode balanced
```

Open the printed `http://127.0.0.1:8081/#bootstrap=<code>` URL in your browser and install `<data_dir>/ca.crt` in your test browser/client.

### Capture Modes
* `balanced` (default): SQLite WAL `synchronous = NORMAL`, bounded CAS persist concurrency.
* `durable`: SQLite WAL `synchronous = FULL` for maximum crash durability.
* `best-effort`: Prioritizes forwarding throughput under extreme saturation.

## Web UI Workflows

* **History:** Newest-first table with `Prev`/`Next` cursor pagination, `Literal` (`LIKE ... ESCAPE '\'`) and `FTS5` search modes (invalid FTS syntax returns a clear `400` error), Request/Response/**Hex**/Metadata/Preview tabs, and per-item or bulk deletion.
* **Intercept:** Configure `max_pending`, `timeout_secs`, and `overflow_action` (`drop` or `reject` — Pushup never auto-forwards on timeout or queue saturation). Unsaved edits are preserved in `interceptDrafts` across live updates, with a Text/Hex editor toggle.
* **Replay & Fuzzer:** Enforces configured `Scope` rules (`403` when out of scope unless `Allow out-of-scope` is checked). Fuzzer supports `rate_limit_rps`, `Pause` / `Resume` / `Cancel`, and an interactive results inspector.
* **Rules:** Structured builders for **Scope** (`Include`/`Exclude`, literal or regex) and **Match & Replace** (target, pattern, replacement, priority).

## CLI & MCP Maintenance

```bash
# Inspect DB size and row counts
pushup status

# Export Parquet with header redaction + BLAKE3 manifest
pushup export --out traffic.parquet --source all --body-mode full --redact-headers authorization,cookie

# Prune records older than 30 days & run offline GC
pushup prune --keep-days 30
pushup gc --offline

# Run stdio MCP server (read-only by default; add --allow-active to enable replay_send)
pushup mcp
```

## Troubleshooting

* **Bootstrap link expired / "Session expired":** bootstrap codes are single-use and live 60 seconds. Restart `pushup start` and open the freshly printed `http://127.0.0.1:8081/#bootstrap=<code>` URL.
* **403 on every UI/API request:** the `Host`/`Origin` must match the UI bind. Use the exact host:port you bound (`127.0.0.1`, `localhost`, `[::1]`, or the configured LAN bind IP) — other hostnames are rejected as DNS-rebinding protection.
* **"Address already in use" / proxy port bound errors:** another process (or a previous pushup) holds `--proxy-port`/`--ui-port`. Stop it, or pick different ports. Maintenance commands (`status`, `export`, `gc`, `prune`) are safe to run in another terminal while the daemon runs; they no longer disturb active fuzz runs.
* **HTTPS sites show certificate errors:** install `<data_dir>/ca.crt` (printed at startup) into the browser/client trust store and restart the client. The CA private key (`ca.key`, mode `0600` on Unix) must stay secret — anyone holding it can MITM.
* **Captures missing or marked `failed`/`dropped`:** check the Metrics bar / `GET /api/metrics` — `tee_drops`/`capture_memory_rejections` mean the global capture memory budget was exhausted, `persistence_queue_rejections` means the persistence queue saturated, and `database_commit_errors` means SQLite writes failed (check disk space and data-dir permissions).
* **`database is locked` errors:** the ingest actor is the single writer; direct writers are the API delete handlers and CLI maintenance. Brief `SQLITE_BUSY` can occur under load — it is retried via `busy_timeout` (5s). Persistent locking usually means another pushup process holds the same data dir.
* **Export manifest mismatch:** `<out>.manifest.json` records the Parquet BLAKE3 and row counts. If you move/rename the `.parquet` file, move its manifest with it; re-export to regenerate a matching pair.
* **Fuzz run stuck in `running`:** after a crash the next daemon start marks leftover runs `failed`. While the daemon is alive, use Pause/Cancel from the Fuzzer tab; `pushup status` in another terminal does not alter run state.
* **MCP `replay_send` blocked:** it needs `--allow-active` at MCP launch, the target must pass Scope rules (unless the server was launched with `--allow-out-of-scope`), and private/loopback targets additionally need `--allow-private-targets`. These are server-side flags — they cannot be set per call.
