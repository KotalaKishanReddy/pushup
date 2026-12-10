# Goldfish Annotated Review Report
Status: resolved

**Target:** `pushup repository @ a25f17a` (`full file`)

## Prioritized Findings & AI Suggestions

### [Issue 1] [audit] - Severity: Major
*   **Affected Scope:** [Lines 377-386](src/proxy/mod.rs#L377-L386) (handle_request header handling)
*   **Discrepancy Description:** Unedited proxy forwarding passes `Proxy-Authorization` and other hop-by-hop headers to origin servers. Only the edited-request path strips them (`strip_hop_by_hop_headers`); hudsucker's `normalize_request` removes only `Host`.
*   **Rationale:** Proxy credentials leak to every origin; hop-by-hop headers can confuse origin framing.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Justification:*** Verified in hudsucker 0.25 source (`internal.rs:488-490` removes only Host) and in `handle_request`, which strips only `x-pushup-hop`.
*   ***Proposed Edit:***
    *   Location: src/proxy/mod.rs handle_request, immediately after loop/SSRF checks and before the CONNECT/WS early return's downstream path (apply to all non-CONNECT forwarded requests)
    *   Change: run existing `strip_hop_by_hop_headers` over request headers collected into a Vec, mirroring `parse_edited_request`, before Match-&-Replace/intercept/TeeBody steps.

### [Issue 2] [audit] - Severity: Major
*   **Affected Scope:** [Lines 243-312](src/storage/mod.rs#L243-L312) (StorageEngine::open_inner)
*   **Discrepancy Description:** No lock stops two daemons using one data directory. Both spawn writers, recovery flips the other's runs, and `auth.token` on disk can differ from the first process's in-memory token.
*   **Rationale:** Silent token confusion, SQLITE_BUSY, wrong fuzz-run states.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Justification:*** Grep for flock/lockfile/single-instance across `src/` returns nothing; `AuthState::init` unconditionally overwrites the token file.
*   ***Proposed Edit:***
    *   Location: src/daemon/main.rs Start arm, before `StorageEngine::open_with_mode`
    *   Change: create `<data_dir>/pushup.lock` with `OpenOptions::create_new`, write pid, refuse to start if it exists; hold the file handle for process lifetime. Maintenance commands do not take the lock.

### [Issue 3] [audit] - Severity: Major
*   **Affected Scope:** [Lines 73-74](src/proxy/ca.rs#L73-L74) (PushupCa::load_or_create)
*   **Discrepancy Description:** CA cert is written with `fs::write`, then the key. A crash between them, or two concurrent starts, leaves a mismatched pair; next start fails or silently rotates the CA.
*   **Rationale:** Pushup will not start until the user deletes CA files by hand; browsers suddenly distrust the proxy.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Justification:*** Order verified at ca.rs:73-74; no temp-file/rename or lock on this path.
*   ***Proposed Edit:***
    *   Location: src/proxy/ca.rs load_or_create generation branch
    *   Change: write key and cert to temp files in the data dir (key with 0600), then rename key first and cert second; the Issue 2 lock serializes concurrent starts.

### [Issue 4] [audit] - Severity: Major
*   **Affected Scope:** [Lines 389-398](src/daemon/main.rs#L389-L398) (Prune arm)
*   **Discrepancy Description:** Prune deletes old `requests` rows in one statement. `fuzz_runs.template_req_id REFERENCES requests(id)` (001_init.sql:29) blocks the whole delete if any run references a pruned request.
*   **Rationale:** One old fuzz run stops all pruning forever; disk keeps growing.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Justification:*** FK enforcement is on for rusqlite bundled connections (proven by existing FK ack test); the DELETE is a single statement at main.rs:395.
*   ***Proposed Edit:***
    *   Location: src/daemon/main.rs Prune arm, same connection/transaction as the DELETE
    *   Change: first `UPDATE fuzz_runs SET template_req_id = NULL WHERE template_req_id IN (SELECT id FROM requests WHERE ts_ms < ?1)`, then the existing DELETE; wrap both in one transaction.

### [Issue 5] [audit] - Severity: Major
*   **Affected Scope:** [Lines 29-31](src/storage/mod.rs#L29-L31) (CaptureMode enum) and [Lines 605-614](src/proxy/persistence.rs#L605-L614) (worker ack path)
*   **Discrepancy Description:** `--capture-mode best-effort` changes nothing: the variant is mapped from CLI and stored, never branched on. Workers block on `send_capture_ack_blocking` in every mode.
*   **Rationale:** USER_GUIDE promises throughput prioritisation under saturation; a stalled DB stalls forwarding workers identically in all modes.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Justification:*** Grep for `BestEffort` in `src/` returns only the enum and CLI mapping; `PersistenceConfig::for_mode` treats Balanced and BestEffort identically.
*   ***Proposed Edit:***
    *   Location: src/proxy/persistence.rs worker_loop DB submit (currently unconditional `send_capture_ack_blocking`)
    *   Change: thread `capture_mode` into worker_loop; for BestEffort use `try_send_capture` (drop counting as before on false), keep ack-blocking for Balanced/Durable.

### [Issue 6] [audit] - Severity: Major
*   **Affected Scope:** [Lines 900-925](src/daemon/api.rs#L900-L925) (put_scope; same pattern in put_match_replace)
*   **Discrepancy Description:** Handlers persist rules via the ingest actor, then assign in-memory rules after the await. Two concurrent PUTs can land in memory in the opposite order to the DB.
*   **Rationale:** UI/API later reads DB order as truth while the proxy enforces the other set until restart.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Justification:*** Order verified in put_scope: `replace_scope_rules(...).await` then `*scope_rules.write().await = rules`. No serialization across the await exists.
*   ***Proposed Edit:***
    *   Location: src/daemon/api.rs put_scope and put_match_replace
    *   Change: acquire the corresponding `scope_rules`/`match_replace_rules` write lock BEFORE the ingest replace await and hold it across the in-memory assignment (assignments already take that write lock).

### [Issue 7] [audit] - Severity: Major
*   **Affected Scope:** [Lines 205-215](src/proxy/handler.rs#L205-L215) (is_in_scope) and [Lines 386-390](src/fuzzer/mod.rs#L386-L390) (send_raw_capped header forwarding)
*   **Discrepancy Description:** Scope matching is substring on `host+path_and_query`, so `api.example.com` also matches `api.example.com.evil.com` and query strings. Replay/fuzzer scope checks never inspect the raw template's `Host` header, which is forwarded verbatim (only Content-Length is dropped).
*   **Rationale:** Credential-bearing replays can be routed by vhost to a different site than the scope-checked target URL host.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Justification:*** `target.contains(pattern)` verified at handler.rs:205-215; `send_raw_capped` forwards all parsed headers except content-length. Substring host semantics are a pre-existing documented pattern language — the Host-header check is the precise, non-breaking fix; host-aware matching is a separate product decision for the user at the gate.
*   ***Proposed Edit:***
    *   Location: src/daemon/api.rs validate_request_scope and src/fuzzer/mod.rs per-attempt scope check
    *   Change: when the parsed raw request has a Host header, also require `is_in_scope(rules, host_header_only, effective_path)`; reuse `extract_host_only` on the target URI with parsed headers.

### [Issue 8] [audit] - Severity: Major
*   **Affected Scope:** [Lines 215-220](src/proxy/handler.rs#L215-L220) (is_in_scope regex) and [Lines 558-560](src/proxy/handler.rs#L558-L560) (try_replace_bytes_capped)
*   **Discrepancy Description:** `Regex::new` runs per scope check per request and per match-replace rule per header line/body application. Rule counts are operator-set with no cap at PUT.
*   **Rationale:** Unauthenticated proxied traffic forces repeated regex compilation — CPU amplification proportional to rules × requests.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Justification:*** Both call sites verified by grep; is_in_scope is called on the hot proxy path for every in-scope evaluation.
*   ***Proposed Edit:***
    *   Location: src/proxy/handler.rs is_in_scope and try_replace_bytes_capped; rule storage in src/proxy/mod.rs handler state
    *   Change: compile regexes once when rules are loaded/saved (store compiled `Regex`/`BytesRegex` alongside each rule in handler state); matching sites use the precompiled forms. Keep the invalid-regex fail-closed semantics by storing the compile error state.

### [Issue 9] [audit] - Severity: Major
*   **Affected Scope:** [Lines 243-312](src/storage/mod.rs#L243-L312) (open_inner)
*   **Discrepancy Description:** Every `StorageEngine::open` (status, MCP, export, gc) runs migrations, a full `pragma_foreign_key_check` scan, spawns the writer thread + FTS worker, and opens two reader connections.
*   **Rationale:** Read-only inspection pays full engine startup and spawns threads/connections that are immediately discarded.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Justification:*** spawn_ingest_actor at mod.rs:306 and readers at :310 run unconditionally; `open_without_recovery` only skips the running-run UPDATE, not the actor/FK scan.
*   ***Proposed Edit:***
    *   Location: src/storage/mod.rs add `open_readonly` (migrations + FK check only, no actor/readers spawn beyond one connection exposed via with_reader over a single connection); src/daemon/main.rs Status and src/daemon/mcp.rs use it
    *   Change: keep full engine for daemon/export/gc which need lease writes or the writer.

### [Issue 10] [audit] - Severity: Major
*   **Affected Scope:** [Lines 339-360](src/storage/mod.rs#L339-L360) (shutdown drain)
*   **Discrepancy Description:** Captures committed by flush #2 during FTS drain can have their `pending_fts` shed after the FTS worker exits; admission-close narrows but does not eliminate the window for submissions racing close.
*   **Rationale:** Bodies exist but body search never finds them; only `fts_shed_count` hints at it.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Justification:*** Shutdown order verified: close_admission → flush → signal FTS → await (5s) → flush → writer stop. Submissions that passed the closed check just before close can still commit in flush #2.
*   ***Proposed Edit:***
    *   Location: src/storage/mod.rs shutdown, after FTS worker join and before writer shutdown
    *   Change: collect hashes whose blobs row has no blobs_fts entry among blobs registered during this shutdown (track via a writer-side pending list returned by flush, or anti-join bounded by created_at >= shutdown start) and index them synchronously (read capped + extract + INSERT OR IGNORE) before stopping the writer.

### [Issue 11] [audit] - Severity: Nit
*   **Affected Scope:** [Lines 194-203](src/proxy/tee_body.rs#L194-L203) (ingest_chunk permit acquisition)
*   **Discrepancy Description:** One `OwnedSemaphorePermit` per body chunk; a 10 MiB body in small frames creates hundreds of permit objects.
*   **Rationale:** Minor allocation/atomic churn on large bodies.
*   ***AI Suggestion:*** DECLINE
*   ***Justification:*** Nit-level cost; hyper frame sizes are typically large, and replacing the semaphore with a custom counter touches the permit-release lifecycle (TeeCompletion drop) for little gain. Recorded, not fixed.
*   ***Proposed Edit:***
    *   Location: none
    *   Change: none (declined)

### [Issue 12] [audit] - Severity: Major
*   **Affected Scope:** [Lines 162-186](src/fuzzer/mod.rs#L162-L186) (PayloadIter) and [Lines 595-596](src/fuzzer/mod.rs#L595-L596) (per-attempt scope clone)
*   **Discrepancy Description:** Sniper mode clones the full defaults vector per payload; pitchfork/cluster clone each selected word; every spawned attempt clones the full scope_rules Vec.
*   **Rationale:** At 64-way concurrency with 100k-entry wordlists, per-attempt copying dominates allocation churn.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Justification:*** Clone sites verified by grep. Iterator API yields owned `Vec<Vec<u8>>`, forcing copies.
*   ***Proposed Edit:***
    *   Location: src/fuzzer/mod.rs PayloadIter and FuzzJobSpec
    *   Change: wrap defaults/wordlists in `Arc`, yield index rows (`Vec<usize>` + mode), resolve bytes only for substitution; change `FuzzJobSpec.scope_rules` to `Arc<Vec<ScopeRule>>` (one clone at spawn in api.rs).

### [Issue 13] [audit] - Severity: Major
*   **Affected Scope:** [Lines 70-74](src/storage/gc.rs#L70-L74) (GC delete loop) and [Lines 328-330](src/export/mod.rs#L328-L330) (fetch_chunk connection)
*   **Discrepancy Description:** GC executes one DELETE per hash (up to 500). Export opens a new SQLite connection and reapplies pragmas per 1000-row chunk.
*   **Rationale:** Per-item/per-chunk round trips where one statement/connection suffices.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Justification:*** Loop and per-chunk `Connection::open` verified at the cited lines.
*   ***Proposed Edit:***
    *   Location: src/storage/gc.rs hash deletion; src/export/mod.rs fetch_chunk
    *   Change: single `DELETE FROM blobs WHERE hash IN (SELECT hash FROM blobs WHERE ...)`-equivalent bounded temp-table or chunked IN list within the same tx; pass one `&Connection` into fetch_chunk opened once per export_table call.

### [Issue 14] [audit] - Severity: Major
*   **Affected Scope:** [Lines 259-292](src/daemon/main.rs#L259-L292) (startup select timeout/abort), [Lines 838-860](src/daemon/api.rs#L838-L860) (delete-run 409 path), [Lines 413-414](src/daemon/mcp.rs#L413-L414) (MCP private-target path)
*   **Discrepancy Description:** Three behaviour-changing paths have no automated test: other-server shutdown abort after 5s, delete-run CONFLICT when the task outlives the wait, and MCP replay reaching a private target only with the server flag.
*   **Rationale:** Hang/SSRF-adjacent logic can regress silently; two were only verified manually.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Justification:*** Grep of tests/ shows termination, conflict, and allow-private branches unexercised (MCP test covers the scope-block branch only).
*   ***Proposed Edit:***
    *   Location: tests/bug_regressions.rs (add three tests)
    *   Change: (1) spawn binary with occupied proxy port, assert exit within timeout; (2) insert a never-removing cancels entry for a run id, DELETE expects 409 (bound made a named const so the test can use the real bound or a test-shortened one); (3) MCP stdio smoke variant with `--allow-private-targets --allow-active` against a local upstream asserts replay succeeds, and without the flag asserts blocked.

### [Issue 15] [audit] - Severity: Major
*   **Affected Scope:** [Lines 83-85](src/daemon/auth.rs#L83-L85) (AuthState::init_inner token generation)
*   **Discrepancy Description:** Every start generates a new bearer token and overwrites `auth.token`. External clients holding the previous token get 401 after each restart.
*   **Rationale:** The file looks like lasting configuration (`init` docstring says "persists"), but behaves as per-boot rotation.
*   ***AI Suggestion:*** ESCALATE
*   ***Justification:*** Whether per-restart rotation is deliberate security policy or an accident cannot be decided from code readable in the repo — no doc or comment states the intent. Needs the operator's knowledge, not a code fix guess.
*   ***Proposed Edit:***
    *   Location: none until user decides
    *   Change: if rotation is unwanted — load existing valid 64-hex token from auth.token (tightening mode to 0600) and generate only when missing/invalid; if wanted — document rotation in SECURITY.md/USER_GUIDE so clients re-read the file.

### [Issue 16] [audit] - Severity: Major
*   **Affected Scope:** [Lines 375-427](ui/app.js#L375-L427) (connectWebSocket) and [Lines 468-478](ui/app.js#L468-L478) (replay send handler)
*   **Discrepancy Description:** If the first WebSocket ticket fetch fails, `connectWebSocket` returns with no retry (retry exists only in `ws.onclose`). Replay/Fuzz start buttons are never disabled while in flight.
*   **Rationale:** Page loaded while the daemon is briefly unavailable never gets live updates until reload; double-clicks double-send replay or double-start fuzz runs (first run id lost from UI state).
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Justification:*** Verified in ui/app.js: early `return` on `!res.ok`, retry only in onclose; no `disabled` toggling in send/start handlers.
*   ***Proposed Edit:***
    *   Location: ui/app.js connectWebSocket and the replay/fuzz click handlers
    *   Change: schedule the same 3s retry on ticket-fetch failure; set `btn.disabled = true` on click and restore in `finally`.

### [Issue 17] [audit] - Severity: Nit
*   **Affected Scope:** [Lines 159-180](src/storage/cas.rs#L159-L180) (promote_temp_zst)
*   **Discrepancy Description:** `promote_temp_zst` has no caller anywhere in src, tests, benches, ui, or workflows (whole-tree grep).
*   **Rationale:** Dead public API with untested rename semantics.
*   ***AI Suggestion:*** PROPOSE FIX
*   ***Justification:*** Whole-tree grep returns only the definition.
*   ***Proposed Edit:***
    *   Location: src/storage/cas.rs
    *   Change: delete `promote_temp_zst` (about 20 lines). No dependency impact.

### [Issue 18] [audit] - Severity: Nit
*   **Affected Scope:** [Lines 627-628](src/storage/ingest.rs#L627-L628) (hardcoded tags) and [Lines 85-86](src/export/mod.rs#L85-L86) (export tags_json column)
*   **Discrepancy Description:** `tags_json` is always `'[]'`/NULL: schema default, hardcoded summary value, export column — no API ever writes a tag.
*   **Rationale:** Dead feature surface across DB schema, API JSON, and Parquet schema v2.
*   ***AI Suggestion:*** ESCALATE
*   ***Justification:*** Removal touches the exported Parquet schema (compatibility promise to consumers) — a versioning/product decision outside what reviewers could read. Needs the user's call: drop in schema v3, or wire a real tagging API.
*   ***Proposed Edit:***
    *   Location: none until user decides
    *   Change: if dropping — remove column plumbing in migrations (new schema version), ingest summary, API selects, export schema/builder; if keeping — document tags as reserved and stop implying support.

### [Issue 19] [audit] - Severity: Nit
*   **Affected Scope:** [Lines 30-33](tests/integration_proxy.rs#L30-L33) (free_addr copies in three test files)
*   **Discrepancy Description:** `free_addr` and similar send helpers are near-copied across integration tests, persistence tests, and proxy_bench.
*   **Rationale:** Test-only duplication; fixes land in one copy.
*   ***AI Suggestion:*** DECLINE
*   ***Justification:*** Nit confined to test code; churn of a shared test helper module risks touching many files for no behaviour gain. Recorded only.
*   ***Proposed Edit:***
    *   Location: none
    *   Change: none (declined)

### [Issue 20] [audit] - Severity: Nit
*   **Affected Scope:** [Lines 1-1484](src/proxy/handler.rs#L1-L1484) and [Lines 1-1206](src/daemon/api.rs#L1-L1206) (oversized modules)
*   **Discrepancy Description:** handler.rs mixes TLS, body, scope/SSRF, match-replace, wire parsing, intercept; api.rs mixes auth, history, replay, fuzzer, rules, intercept, metrics, static.
*   **Rationale:** Harder review and riskier edits; no user-visible bug follows from size alone.
*   ***AI Suggestion:*** DECLINE
*   ***Justification:*** Structural suggestion with high churn and regression risk, no behaviour defect. A concrete split map exists from the audit (policy/match_replace/wire/intercept facade-preserving moves) if the user wants it as a separate exercise.
*   ***Proposed Edit:***
    *   Location: none
    *   Change: none (declined)
