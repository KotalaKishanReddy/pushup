pub mod cas;
pub mod gc;
pub mod ingest;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, watch};

use self::cas::CasStore;
use self::ingest::{spawn_ingest_actor, IngestHandle};

const MIGRATION_001: &str = include_str!("migrations/001_init.sql");
const MIGRATION_002: &str = include_str!("migrations/002_v1_0_2.sql");
const MIGRATION_003: &str = include_str!("migrations/003_v1_0_3.sql");
const MIGRATION_004: &str = include_str!("migrations/004_v1_1_0.sql");
const MIGRATION_005: &str = include_str!("migrations/005_drop_tags.sql");

/// Highest supported schema version (PRAGMA user_version).
pub const MAX_SCHEMA_VERSION: i64 = 5;

/// Persistence durability mode for passive traffic captures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureMode {
    #[default]
    Balanced,
    Durable,
    BestEffort,
}

/// Lifecycle completeness state of a captured HTTP exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CaptureState {
    #[default]
    Complete,
    Truncated,
    Dropped,
    Failed,
}

impl CaptureState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Truncated => "truncated",
            Self::Dropped => "dropped",
            Self::Failed => "failed",
        }
    }

    pub fn from_db(s: &str) -> Self {
        match s {
            "truncated" => Self::Truncated,
            "dropped" => Self::Dropped,
            "failed" => Self::Failed,
            _ => Self::Complete,
        }
    }
}

/// Applies per-connection SQLite PRAGMAs required on every writer and reader connection.
pub fn configure_connection(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "PRAGMA synchronous = NORMAL;
         PRAGMA cache_size = -16384;
         PRAGMA busy_timeout = 5000;
         PRAGMA wal_autocheckpoint = 1000;",
    )
}

/// Like [`configure_connection`], plus `synchronous = FULL` in durable mode.
/// Must be applied to the actual writer connection (the pragma is per-connection).
pub fn configure_connection_for_mode(conn: &Connection, mode: CaptureMode) -> rusqlite::Result<()> {
    configure_connection(conn)?;
    if mode == CaptureMode::Durable {
        conn.execute_batch("PRAGMA synchronous = FULL;")?;
    }
    Ok(())
}

/// Captured passive HTTP/HTTPS/HTTP2 request+response record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureRecord {
    pub ts_ms: i64,
    pub protocol: String,
    pub host: String,
    pub method: String,
    pub path: String,
    pub status: Option<i32>,
    pub latency_ms: i64,
    pub req_headers_json: String,
    pub resp_headers_json: Option<String>,
    pub req_blob_hash: Option<String>,
    pub resp_blob_hash: Option<String>,
    pub req_size_bytes: usize,
    pub resp_size_bytes: usize,
    pub is_truncated: bool,
    pub capture_state: CaptureState,
    #[serde(default)]
    pub error_text: Option<String>,
}

/// Paginated history summary returned by `GET /api/history`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureSummary {
    pub id: i64,
    pub ts_ms: i64,
    pub protocol: String,
    pub host: String,
    pub method: String,
    pub path: String,
    pub status: Option<i32>,
    pub latency_ms: i64,
    pub is_truncated: bool,
    pub capture_state: CaptureState,
    #[serde(default)]
    pub error_text: Option<String>,
}

/// Fuzzer run status enum persisted in `fuzz_runs.status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FuzzRunStatus {
    Running,
    Completed,
    CompletedWithErrors,
    Failed,
    Cancelled,
}

/// Single fuzzing attempt record persisted in `fuzz_attempts`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzAttemptRecord {
    pub run_id: i64,
    pub ts_ms: i64,
    pub payload_json: String,
    pub status: Option<i32>,
    pub resp_len: usize,
    pub latency_ms: i64,
    pub resp_blob_hash: Option<String>,
    pub error_text: Option<String>,
}

/// Scope matching rule persisted in `scope_rules`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeRule {
    pub id: i64,
    pub pattern: String,
    pub is_regex: bool,
    pub include: bool,
    pub enabled: bool,
}

/// Target field for `Match & Replace` rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchReplaceTarget {
    ReqHeader,
    ReqBody,
    RespHeader,
    RespBody,
}

/// Rewrite rule persisted in `match_replace_rules`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchReplaceRule {
    pub id: i64,
    pub priority: i32,
    pub target: MatchReplaceTarget,
    pub pattern: String,
    pub replacement: String,
    pub is_regex: bool,
    pub enabled: bool,
}

/// Unified storage engine managing SQLite WAL, 2-reader pool, single-writer actor, and CAS.
pub struct StorageEngine {
    db_path: PathBuf,
    capture_mode: CaptureMode,
    readonly: bool,
    cas: CasStore,
    ingest: IngestHandle,
    readers: Vec<Arc<Mutex<Connection>>>,
    _writer_thread: Mutex<Option<JoinHandle<()>>>,
    fts_shutdown_tx: watch::Sender<bool>,
    fts_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    is_shutdown: AtomicBool,
    shutdown_done: AtomicBool,
}

impl StorageEngine {
    /// Opens or initializes `<data_dir>/pushup.db` and `<data_dir>/cas/`, running migrations.
    pub fn open(data_dir: &Path) -> rusqlite::Result<Self> {
        Self::open_with_ws(data_dir, None)
    }

    /// Opens `StorageEngine` with an optional `ws_tx` broadcast channel for `history_item` events.
    pub fn open_with_ws(
        data_dir: &Path,
        ws_tx: Option<broadcast::Sender<String>>,
    ) -> rusqlite::Result<Self> {
        Self::open_with_mode(data_dir, ws_tx, CaptureMode::Balanced)
    }

    /// Opens `StorageEngine` with explicit `CaptureMode` durability settings.
    pub fn open_with_mode(
        data_dir: &Path,
        ws_tx: Option<broadcast::Sender<String>>,
        capture_mode: CaptureMode,
    ) -> rusqlite::Result<Self> {
        Self::open_inner(data_dir, ws_tx, capture_mode, true, false)
    }

    /// Opens `StorageEngine` without crash-recovery side effects: leftover
    /// `running`/`paused` fuzz runs are left untouched. For read-only or
    /// maintenance openers (status/export/gc/mcp/prune) that may run while a
    /// daemon owns the data dir.
    pub fn open_without_recovery(data_dir: &Path) -> rusqlite::Result<Self> {
        Self::open_inner(data_dir, None, CaptureMode::Balanced, false, false)
    }

    /// Opens a genuinely read-only inspection engine: the DB is opened with
    /// SQLite's READ_ONLY flag, nothing is created or migrated, and no
    /// writer/FTS threads are spawned. Requires an existing DB at
    /// [`MAX_SCHEMA_VERSION`] (run `pushup start` once to initialize/migrate).
    /// For `status` and MCP read paths that may run beside a live daemon.
    pub fn open_readonly(data_dir: &Path) -> rusqlite::Result<Self> {
        let db_path = data_dir.join("pushup.db");
        if !db_path.exists() {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "no database at {} (run `pushup start` once to initialize)",
                        db_path.display()
                    ),
                )),
            ));
        }
        let conn =
            Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA cache_size = -16384;")?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version != MAX_SCHEMA_VERSION {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Integer,
                Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "read-only open requires schema version {MAX_SCHEMA_VERSION}, found {version}; \
                         run `pushup start` once to migrate"
                    ),
                )),
            ));
        }
        let fk_violations: i64 =
            conn.query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| {
                r.get(0)
            })?;
        if fk_violations > 0 {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Integer,
                Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("foreign key violations detected: {fk_violations}"),
                )),
            ));
        }
        let cas = CasStore::open_readonly(data_dir).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
        })?;
        let (fts_shutdown_tx, _) = watch::channel(false);
        Ok(Self {
            db_path,
            capture_mode: CaptureMode::Balanced,
            readonly: true,
            cas,
            ingest: IngestHandle::disconnected(),
            readers: vec![Arc::new(Mutex::new(conn))],
            _writer_thread: Mutex::new(None),
            fts_shutdown_tx,
            fts_task: Mutex::new(None),
            is_shutdown: AtomicBool::new(false),
            shutdown_done: AtomicBool::new(false),
        })
    }

    fn open_inner(
        data_dir: &Path,
        ws_tx: Option<broadcast::Sender<String>>,
        capture_mode: CaptureMode,
        recover_interrupted_runs: bool,
        readonly: bool,
    ) -> rusqlite::Result<Self> {
        std::fs::create_dir_all(data_dir).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700));
        }
        let db_path = data_dir.join("pushup.db");
        let cas = CasStore::open(data_dir).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
        })?;

        let init_conn = Connection::open(&db_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600));
        }
        let version: i64 = init_conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version > 5 {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Integer,
                Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("unsupported database schema version {version} (max supported: 5)"),
                )),
            ));
        }
        if version < 1 {
            // journal_mode cannot be changed inside a transaction (SQLite
            // silently ignores it), so set WAL + busy_timeout BEFORE BEGIN.
            init_conn.execute_batch(
                "PRAGMA journal_mode = WAL; PRAGMA journal_size_limit = 67108864; PRAGMA busy_timeout = 5000;",
            )?;
            init_conn.execute_batch(&format!("BEGIN IMMEDIATE;\n{MIGRATION_001}\nCOMMIT;"))?;
        }
        if version < 2 {
            init_conn.execute_batch(&format!("BEGIN IMMEDIATE;\n{MIGRATION_002}\nCOMMIT;"))?;
        }
        if version < 3 {
            init_conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
            init_conn.execute_batch(&format!("BEGIN IMMEDIATE;\n{MIGRATION_003}\nCOMMIT;"))?;
            init_conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        }
        if version < 4 {
            init_conn.execute_batch(&format!("BEGIN IMMEDIATE;\n{MIGRATION_004}\nCOMMIT;"))?;
        }
        if version < 5 {
            init_conn.execute_batch(&format!("BEGIN IMMEDIATE;\n{MIGRATION_005}\nCOMMIT;"))?;
        }
        // FK integrity is verified on EVERY open (not only the migrating
        // one): a violation left behind by a failed first open must keep
        // failing instead of being silently accepted by the next start.
        let fk_violations: i64 =
            init_conn.query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| {
                r.get(0)
            })?;
        if fk_violations > 0 {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Integer,
                Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("foreign key violations detected: {fk_violations}"),
                )),
            ));
        }
        // Recover any interrupted fuzzer runs left over from a prior crash.
        if recover_interrupted_runs {
            let _ = init_conn.execute(
                "UPDATE fuzz_runs SET status = 'failed' WHERE status IN ('running', 'paused')",
                [],
            );
        }
        configure_connection_for_mode(&init_conn, capture_mode)?;
        drop(init_conn);

        let (ingest_handle, writer_thread, fts_shutdown_tx, fts_task) = if readonly {
            let (fts_shutdown_tx, _) = watch::channel(false);
            (IngestHandle::disconnected(), None, fts_shutdown_tx, None)
        } else {
            let runtime = spawn_ingest_actor(db_path.clone(), cas.clone(), ws_tx, capture_mode)?;
            (
                runtime.handle,
                Some(runtime.writer_thread),
                runtime.fts_shutdown_tx,
                runtime.fts_task,
            )
        };

        let reader_count = if readonly { 1 } else { 2 };
        let mut readers = Vec::with_capacity(reader_count);
        for _ in 0..reader_count {
            let r = Connection::open(&db_path)?;
            configure_connection_for_mode(&r, capture_mode)?;
            readers.push(Arc::new(Mutex::new(r)));
        }

        Ok(Self {
            db_path,
            capture_mode,
            readonly,
            cas,
            ingest: ingest_handle,
            readers,
            _writer_thread: Mutex::new(writer_thread),
            fts_shutdown_tx,
            fts_task: Mutex::new(fts_task),
            is_shutdown: AtomicBool::new(false),
            shutdown_done: AtomicBool::new(false),
        })
    }

    /// Flushes queued writes, signals the ingest and FTS actors to stop, and joins both cleanly.
    /// Idempotent: subsequent calls after shutdown completes return `Ok(())`.
    pub async fn shutdown(&self) -> Result<(), String> {
        if self.is_shutdown.swap(true, Ordering::AcqRel) {
            return if self.shutdown_done.load(Ordering::Acquire) {
                Ok(())
            } else {
                Err("storage shutdown already in progress".to_owned())
            };
        }
        if self.readonly {
            self.shutdown_done.store(true, Ordering::Release);
            return Ok(());
        }
        self.ingest.close_admission();
        let mut flush_res = self.ingest.flush().await;
        // Drain the FTS worker FIRST (it sends IndexBlobFts commands to the
        // still-live writer), then flush once more so those index writes
        // commit, and only then stop the writer. The old order joined the
        // writer first, silently losing queued FTS extractions.
        let _ = self.fts_shutdown_tx.send(true);
        let fts_handle = self.fts_task.lock().expect("fts mutex poisoned").take();
        if let Some(fh) = fts_handle {
            // Bounded: a worker continuously fed by in-flight captures must
            // not hang shutdown forever (admission is already closed above,
            // so its queue is finite; this is a backstop).
            if tokio::time::timeout(std::time::Duration::from_secs(5), fh)
                .await
                .is_err()
                && flush_res.is_ok()
            {
                flush_res = Err("timed out draining FTS worker".to_owned());
            }
        }
        if let Err(e) = self.ingest.flush().await {
            if flush_res.is_ok() {
                flush_res = Err(e);
            }
        }
        self.ingest.shutdown().await;
        let handle = self
            ._writer_thread
            .lock()
            .expect("writer mutex poisoned")
            .take();
        let join_res = if let Some(h) = handle {
            tokio::task::spawn_blocking(move || {
                h.join()
                    .map_err(|_| "ingest writer thread panicked".to_owned())
            })
            .await
            .map_err(|e| format!("shutdown join task failed: {e}"))
            .and_then(|r| r)
        } else {
            Ok(())
        };
        // Backfill FTS jobs shed after the FTS worker exited (late captures
        // committed by flush #2). Writer is stopped, so use a direct conn.
        let shed: Vec<(String, Option<String>, Option<String>)> = {
            let mut guard = self
                .ingest
                .metrics()
                .fts_shed
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        if !shed.is_empty() {
            if let Ok(conn) = Connection::open(&self.db_path) {
                let _ = configure_connection_for_mode(&conn, self.capture_mode);
                let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
                for (hash, enc, mime) in shed {
                    if !seen.insert(hash.clone()) {
                        continue;
                    }
                    let rowid: Option<i64> = conn
                        .query_row(
                            "SELECT rowid FROM blobs WHERE hash = ?1",
                            params![hash],
                            |r| r.get::<_, i64>(0),
                        )
                        .ok();
                    let Some(rowid) = rowid else { continue };
                    let Ok(raw) = self.cas.read_bytes(&hash) else {
                        continue;
                    };
                    if let Some(text) =
                        cas::extract_indexable_text(&raw, enc.as_deref(), mime.as_deref())
                    {
                        let _ = conn.execute(
                            "INSERT OR IGNORE INTO blobs_fts (rowid, blob_hash, body_text) VALUES (?1, ?2, ?3)",
                            params![rowid, hash, text],
                        );
                    }
                }
            }
        }
        self.shutdown_done.store(true, Ordering::Release);
        flush_res?;
        join_res
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn capture_mode(&self) -> CaptureMode {
        self.capture_mode
    }

    pub fn cas(&self) -> &CasStore {
        &self.cas
    }

    pub fn ingest(&self) -> &IngestHandle {
        &self.ingest
    }

    /// Executes a read closure against one of the pooled SQLite reader connections.
    pub fn with_reader<F, T>(&self, idx: usize, f: F) -> rusqlite::Result<T>
    where
        F: FnOnce(&Connection) -> rusqlite::Result<T>,
    {
        let conn = self.readers[idx % self.readers.len()]
            .lock()
            .expect("reader mutex poisoned");
        f(&conn)
    }

    /// Runs an immediate garbage collection pass using a dedicated connection.
    pub fn run_gc(&self, now_ms: i64) -> rusqlite::Result<gc::GcStats> {
        let mut conn = Connection::open(&self.db_path)?;
        configure_connection_for_mode(&conn, self.capture_mode)?;
        gc::run_gc(&mut conn, &self.cas, now_ms)
    }

    /// Inserts or refreshes a coarse export lease in `active_leases`.
    pub fn upsert_export_lease(&self, lease_id: &str, expires_at_ms: i64) -> rusqlite::Result<()> {
        let conn = Connection::open(&self.db_path)?;
        configure_connection_for_mode(&conn, self.capture_mode)?;
        conn.execute(
            "INSERT INTO active_leases (lease_id, kind, expires_at_ms) VALUES (?1, 'export', ?2)
             ON CONFLICT(lease_id) DO UPDATE SET expires_at_ms = excluded.expires_at_ms",
            params![lease_id, expires_at_ms],
        )?;
        Ok(())
    }

    /// Removes an export lease from `active_leases`.
    pub fn remove_export_lease(&self, lease_id: &str) -> rusqlite::Result<()> {
        let conn = Connection::open(&self.db_path)?;
        configure_connection_for_mode(&conn, self.capture_mode)?;
        conn.execute(
            "DELETE FROM active_leases WHERE lease_id = ?1",
            params![lease_id],
        )?;
        Ok(())
    }

    /// Loads persisted `scope_rules` from SQLite.
    pub fn load_scope_rules(&self) -> rusqlite::Result<Vec<ScopeRule>> {
        self.with_reader(0, |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, pattern, is_regex, include, enabled FROM scope_rules ORDER BY id ASC",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(ScopeRule {
                        id: r.get(0)?,
                        pattern: r.get(1)?,
                        is_regex: r.get::<_, i64>(2)? != 0,
                        include: r.get::<_, i64>(3)? != 0,
                        enabled: r.get::<_, i64>(4)? != 0,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    /// Loads persisted `match_replace_rules` from SQLite.
    pub fn load_match_replace_rules(&self) -> rusqlite::Result<Vec<MatchReplaceRule>> {
        self.with_reader(0, |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, priority, target, pattern, replacement, is_regex, enabled
                 FROM match_replace_rules ORDER BY priority ASC, id ASC",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    let t_str: String = r.get(2)?;
                    let target = match t_str.as_str() {
                        "req_header" => MatchReplaceTarget::ReqHeader,
                        "req_body" => MatchReplaceTarget::ReqBody,
                        "resp_header" => MatchReplaceTarget::RespHeader,
                        _ => MatchReplaceTarget::RespBody,
                    };
                    Ok(MatchReplaceRule {
                        id: r.get(0)?,
                        priority: r.get(1)?,
                        target,
                        pattern: r.get(3)?,
                        replacement: r.get(4)?,
                        is_regex: r.get::<_, i64>(5)? != 0,
                        enabled: r.get::<_, i64>(6)? != 0,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durable_mode_sets_synchronous_full_on_connections() {
        let conn = Connection::open_in_memory().unwrap();
        super::configure_connection_for_mode(&conn, CaptureMode::Durable).unwrap();
        let sync: i64 = conn
            .query_row("PRAGMA synchronous", [], |r| r.get(0))
            .unwrap();
        assert_eq!(sync, 2, "durable mode must use synchronous=FULL");

        let conn = Connection::open_in_memory().unwrap();
        super::configure_connection_for_mode(&conn, CaptureMode::Balanced).unwrap();
        let sync: i64 = conn
            .query_row("PRAGMA synchronous", [], |r| r.get(0))
            .unwrap();
        assert_eq!(sync, 1, "balanced mode must use synchronous=NORMAL");
    }

    #[tokio::test]
    async fn storage_ingest_and_gc_respects_grace_and_leases() {
        let dir = tempfile::tempdir().unwrap();
        let engine = StorageEngine::open(dir.path()).unwrap();

        let (req_hash, _) = engine.cas().store_bytes(b"req_body").unwrap();
        let (resp_hash, _) = engine
            .cas()
            .store_bytes(br#"{"secret":"token_abc"}"#)
            .unwrap();

        let now = gc::current_time_ms();
        let ok = engine.ingest().try_send_capture(
            CaptureRecord {
                ts_ms: now,
                protocol: "HTTP/2".to_owned(),
                host: "example.com".to_owned(),
                method: "GET".to_owned(),
                path: "/api/test".to_owned(),
                status: Some(200),
                latency_ms: 12,
                req_headers_json: "{}".to_owned(),
                resp_headers_json: Some("{}".to_owned()),
                req_blob_hash: Some(req_hash.clone()),
                resp_blob_hash: Some(resp_hash.clone()),
                req_size_bytes: 8,
                resp_size_bytes: 22,
                is_truncated: false,
                capture_state: CaptureState::Complete,
                error_text: None,
            },
            None,
            None,
            Some("application/json".to_owned()),
            None,
            256,
        );
        assert!(ok);
        engine.ingest().flush().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        engine.ingest().flush().await.unwrap();

        let count: i64 = engine
            .with_reader(0, |c| {
                c.query_row("SELECT COUNT(*) FROM requests", [], |r| r.get(0))
            })
            .unwrap();
        assert_eq!(count, 1);

        // Orphaned blob within grace window is preserved; past grace window is swept unless lease active.
        let (orphan_hash, _) = engine.cas().store_bytes(b"orphan").unwrap();
        let orphan_path = engine.cas().blob_path(&orphan_hash).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&orphan_path)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(120))
            .unwrap();
        let conn = Connection::open(engine.db_path()).unwrap();
        conn.execute(
            "INSERT INTO blobs (hash, size_bytes, created_at_ms) VALUES (?1, 6, ?2)",
            params![orphan_hash, now - 120_000],
        )
        .unwrap();

        engine.upsert_export_lease("exp-1", now + 60_000).unwrap();
        let gc_paused = engine.run_gc(now).unwrap();
        assert!(gc_paused.skipped_due_to_export_lease);
        assert_eq!(gc_paused.blobs_removed, 0);

        engine.remove_export_lease("exp-1").unwrap();
        let gc_ran = engine.run_gc(now).unwrap();
        assert!(!gc_ran.skipped_due_to_export_lease);
        assert_eq!(gc_ran.blobs_removed, 1);
        assert_eq!(gc_ran.cas_files_removed, 1);
    }
}
