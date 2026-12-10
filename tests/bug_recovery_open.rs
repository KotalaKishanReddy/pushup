//! Regression test: non-daemon open must not mark active fuzz runs failed.
use pushup::storage::StorageEngine;

#[tokio::test]
async fn open_without_recovery_preserves_running_fuzz_run() {
    let dir = tempfile::tempdir().unwrap();
    let engine = StorageEngine::open(dir.path()).unwrap();
    let conn = rusqlite::Connection::open(engine.db_path()).unwrap();
    conn.execute(
        "INSERT INTO fuzz_runs (name, target_url, created_at_ms, status)
         VALUES ('active', 'http://127.0.0.1', 1, 'running')",
        [],
    )
    .unwrap();
    drop(conn);
    engine.shutdown().await.unwrap();

    let engine2 = StorageEngine::open_without_recovery(dir.path()).unwrap();
    let status: String = engine2
        .with_reader(0, |c| {
            c.query_row("SELECT status FROM fuzz_runs WHERE id = 1", [], |r| {
                r.get(0)
            })
        })
        .unwrap();
    assert_eq!(
        status, "running",
        "read-only/maintenance open must not flip an active run to failed"
    );
    engine2.shutdown().await.unwrap();
}
