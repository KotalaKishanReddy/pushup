CREATE TABLE fuzz_runs_new (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    target_url TEXT NOT NULL,
    template_req_id INTEGER REFERENCES requests(id),
    created_at_ms INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'completed_with_errors', 'failed', 'cancelled'))
);
INSERT INTO fuzz_runs_new (id, name, target_url, template_req_id, created_at_ms, status)
SELECT id, name, target_url, template_req_id, created_at_ms, status FROM fuzz_runs;
DROP TABLE fuzz_runs;
ALTER TABLE fuzz_runs_new RENAME TO fuzz_runs;
PRAGMA user_version = 3;
