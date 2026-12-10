PRAGMA journal_mode = WAL;
PRAGMA journal_size_limit = 67108864;

CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY,
    ts_ms INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    host TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    status INTEGER,
    latency_ms INTEGER NOT NULL,
    req_headers_json TEXT NOT NULL,
    resp_headers_json TEXT,
    req_blob_hash TEXT,
    resp_blob_hash TEXT,
    is_truncated INTEGER NOT NULL DEFAULT 0,
    tags_json TEXT NOT NULL DEFAULT '[]'
);

CREATE INDEX IF NOT EXISTS idx_requests_req_hash ON requests(req_blob_hash);
CREATE INDEX IF NOT EXISTS idx_requests_resp_hash ON requests(resp_blob_hash);
CREATE INDEX IF NOT EXISTS idx_requests_ts ON requests(ts_ms);

CREATE TABLE IF NOT EXISTS fuzz_runs (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    target_url TEXT NOT NULL,
    template_req_id INTEGER REFERENCES requests(id),
    created_at_ms INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed', 'cancelled'))
);

CREATE TABLE IF NOT EXISTS fuzz_attempts (
    id INTEGER PRIMARY KEY,
    run_id INTEGER NOT NULL REFERENCES fuzz_runs(id),
    ts_ms INTEGER NOT NULL,
    payload_json TEXT NOT NULL,
    status INTEGER,
    resp_len INTEGER NOT NULL,
    latency_ms INTEGER NOT NULL,
    resp_blob_hash TEXT,
    error_text TEXT
);

CREATE INDEX IF NOT EXISTS idx_fuzz_attempts_run_id ON fuzz_attempts(run_id, id);
CREATE INDEX IF NOT EXISTS idx_fuzz_resp_hash ON fuzz_attempts(resp_blob_hash);

CREATE TABLE IF NOT EXISTS scope_rules (
    id INTEGER PRIMARY KEY,
    pattern TEXT NOT NULL,
    is_regex INTEGER NOT NULL,
    include INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS match_replace_rules (
    id INTEGER PRIMARY KEY,
    priority INTEGER NOT NULL,
    target TEXT NOT NULL CHECK (target IN ('req_header', 'req_body', 'resp_header', 'resp_body')),
    pattern TEXT NOT NULL,
    replacement TEXT NOT NULL,
    is_regex INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS blobs (
    hash TEXT PRIMARY KEY,
    size_bytes INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS active_leases (
    lease_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    expires_at_ms INTEGER NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS requests_fts USING fts5(
    host,
    path,
    req_headers,
    resp_headers
);

CREATE VIRTUAL TABLE IF NOT EXISTS blobs_fts USING fts5(
    blob_hash UNINDEXED,
    body_text
);

CREATE TRIGGER IF NOT EXISTS trg_requests_fts_delete
AFTER DELETE ON requests
BEGIN
    DELETE FROM requests_fts WHERE rowid = OLD.id;
END;

CREATE TRIGGER IF NOT EXISTS trg_blobs_fts_delete
AFTER DELETE ON blobs
BEGIN
    DELETE FROM blobs_fts WHERE rowid = OLD.rowid;
END;

PRAGMA user_version = 1;
