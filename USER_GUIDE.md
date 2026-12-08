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
