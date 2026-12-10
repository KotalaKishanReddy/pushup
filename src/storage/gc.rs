use std::fs;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection};

use super::cas::CasStore;

/// Minimum age before unreferenced blobs or temporary spill files are eligible for deletion (60 s).
pub const GC_GRACE_WINDOW_MS: i64 = 60_000;
/// Maximum blob rows deleted per GC pass.
pub const GC_BATCH_LIMIT: usize = 500;

/// Summary of a single garbage collection pass.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct GcStats {
    pub tmp_files_removed: usize,
    pub blobs_removed: usize,
    pub cas_files_removed: usize,
    pub cas_delete_errors: usize,
    pub skipped_due_to_export_lease: bool,
}

/// Runs one incremental mark-and-sweep GC pass:
/// 1. Always sweeps `cas/tmp/*` files older than `60 s`.
/// 2. Checks `active_leases` (`expires_at_ms > now_ms`); if an export lease is active, skips `blobs`/CAS sweep.
/// 3. Otherwise deletes up to `LIMIT 500` unreferenced `blobs` rows older than `60 s` (triggering `blobs_fts` cleanup)
///    and removes their `cas/ab/cd/<hash>.zst` files, then runs `PRAGMA wal_checkpoint(PASSIVE)`.
pub fn run_gc(conn: &mut Connection, cas: &CasStore, now_ms: i64) -> rusqlite::Result<GcStats> {
    let mut stats = GcStats {
        tmp_files_removed: sweep_tmp_dir(cas, Duration::from_millis(GC_GRACE_WINDOW_MS as u64)),
        ..Default::default()
    };

    let cutoff_ms = now_ms - GC_GRACE_WINDOW_MS;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let has_active_lease: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM active_leases WHERE expires_at_ms > ?1 LIMIT 1)",
            params![now_ms],
            |row| row.get(0),
        )
        // Fail closed: on query error, assume a lease may be active and skip.
        .unwrap_or(true);

    if has_active_lease {
        stats.skipped_due_to_export_lease = true;
        return Ok(stats);
    }

    let hashes: Vec<String> = {
        let mut stmt = tx.prepare(
            "SELECT hash FROM blobs
             WHERE created_at_ms < ?1
               AND hash NOT IN (
                   SELECT req_blob_hash FROM requests WHERE req_blob_hash IS NOT NULL
                   UNION
                   SELECT resp_blob_hash FROM requests WHERE resp_blob_hash IS NOT NULL
                   UNION
                   SELECT resp_blob_hash FROM fuzz_attempts WHERE resp_blob_hash IS NOT NULL
               )
             LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![cutoff_ms, GC_BATCH_LIMIT as i64], |row| row.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };

    if !hashes.is_empty() {
        let placeholders = vec!["?"; hashes.len()].join(", ");
        let sql = format!("DELETE FROM blobs WHERE hash IN ({placeholders})");
        let deleted = tx.execute(&sql, rusqlite::params_from_iter(hashes.iter()))?;
        stats.blobs_removed += deleted;
    }
    tx.commit()?;

    let grace = Duration::from_millis(GC_GRACE_WINDOW_MS as u64);
    for hash in &hashes {
        match cas.delete_blob_if_older_than(hash, grace) {
            Ok(true) => stats.cas_files_removed += 1,
            Ok(false) => {}
            Err(_) => stats.cas_delete_errors += 1,
        }
    }

    // Reconcile any orphaned CAS files that were written to disk before a failed DB commit.
    let sim_offset_ms = (now_ms - current_time_ms()).max(0) as u64;
    let orphan_grace = grace.saturating_sub(Duration::from_millis(sim_offset_ms));
    let (orphan_removed, orphan_errors) = cas.sweep_unindexed_orphans(orphan_grace, |hash| {
        conn.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM blobs WHERE hash = ?1
                UNION ALL
                SELECT 1 FROM requests WHERE req_blob_hash = ?1 OR resp_blob_hash = ?1
                UNION ALL
                SELECT 1 FROM fuzz_attempts WHERE resp_blob_hash = ?1
            )",
            params![hash],
            |r| r.get::<_, bool>(0),
        )
        .unwrap_or(true)
    });
    stats.cas_files_removed += orphan_removed;
    stats.cas_delete_errors += orphan_errors;

    let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
    Ok(stats)
}

fn sweep_tmp_dir(cas: &CasStore, max_age: Duration) -> usize {
    let Ok(entries) = fs::read_dir(cas.tmp_dir()) else {
        return 0;
    };
    let now = SystemTime::now();
    let mut removed = 0;
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        if now.duration_since(modified).unwrap_or_default() >= max_age
            && fs::remove_file(entry.path()).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

/// Returns current UNIX epoch milliseconds.
pub fn current_time_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
