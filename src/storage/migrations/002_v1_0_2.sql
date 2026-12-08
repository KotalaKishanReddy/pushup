ALTER TABLE requests ADD COLUMN capture_state TEXT NOT NULL DEFAULT 'complete';
UPDATE requests SET capture_state = 'truncated' WHERE is_truncated = 1;
PRAGMA user_version = 2;
