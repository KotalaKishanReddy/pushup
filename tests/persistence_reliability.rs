use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::Path;
use axum::routing::get;
use axum::Router;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;

use pushup::proxy::ca::PushupCa;
use pushup::proxy::{
    start_proxy_server_with_shutdown, PersistenceConfig, ProxyConfig, PushupHttpHandler,
};
use pushup::storage::{CaptureMode, StorageEngine};

fn free_addr() -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
}

async fn wait_ready(addr: SocketAddr) {
    for _ in 0..50 {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("server on {addr} did not become ready in time");
}

async fn send_proxy_req(proxy_addr: SocketAddr, upstream_addr: SocketAddr, path: &str) -> Vec<u8> {
    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!(
        "GET http://{upstream_addr}{path} HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    assert!(buf.windows(6).any(|w| w == b"200 OK"));
    buf
}

fn read_proc_status_u64(prefix: &str) -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix(prefix) {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

fn count_open_fds() -> Option<usize> {
    std::fs::read_dir("/proc/self/fd").ok().map(|rd| rd.count())
}

#[test]
fn persistence_config_rejects_invalid_combinations() {
    let mut cfg = PersistenceConfig::default();
    assert!(cfg.validate().is_ok());

    cfg.worker_count = 0;
    assert!(cfg.validate().is_err());

    cfg = PersistenceConfig::default();
    cfg.queue_capacity = 0;
    assert!(cfg.validate().is_err());

    cfg = PersistenceConfig::default();
    cfg.global_capture_budget_bytes = 0;
    assert!(cfg.validate().is_err());

    cfg = PersistenceConfig::default();
    cfg.max_wire_capture_bytes = 0;
    assert!(cfg.validate().is_err());

    cfg = PersistenceConfig::default();
    cfg.max_wire_capture_bytes = cfg.global_capture_budget_bytes + 1;
    assert!(cfg.validate().is_err());
}

#[tokio::test]
async fn durable_mode_applies_backpressure_with_tiny_queue_and_zero_loss() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_router = Router::new().route(
        "/item/{id}",
        get(|Path(id): Path<usize>| async move { format!("durable-payload-{id:04}") }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream_router).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let (ws_tx, _) = broadcast::channel(64);
    let storage = Arc::new(
        StorageEngine::open_with_mode(dir.path(), Some(ws_tx.clone()), CaptureMode::Durable)
            .unwrap(),
    );
    let (_, _, ca) = PushupCa::load_or_create(dir.path()).unwrap();
    let proxy_addr = free_addr();

    let cfg = PersistenceConfig {
        worker_count: 1,
        queue_capacity: 2,
        global_capture_budget_bytes: 1024 * 1024,
        max_wire_capture_bytes: 256 * 1024,
        durable_fsync: true,
        capture_mode: CaptureMode::Durable,
    };
    let handler = PushupHttpHandler::new_with_persistence(
        ProxyConfig {
            proxy_port: proxy_addr.port(),
            ui_port: 8081,
            insecure_upstream_tls: false,
            allow_remote: false,
            allow_loopback_upstream: true,
            instance_id: "durable-test".to_owned(),
        },
        storage.clone(),
        ws_tx,
        cfg,
    )
    .unwrap();

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let server_handler = handler.clone();
    let proxy_task = tokio::spawn(async move {
        start_proxy_server_with_shutdown(proxy_addr, ca, server_handler, async move {
            let _ = shutdown_rx.wait_for(|v| *v).await;
        })
        .await
    });
    wait_ready(proxy_addr).await;

    let mut set = tokio::task::JoinSet::new();
    for id in 0..24usize {
        set.spawn(async move {
            send_proxy_req(proxy_addr, upstream_addr, &format!("/item/{id}")).await;
        });
    }
    while let Some(res) = set.join_next().await {
        res.unwrap();
    }

    let _ = shutdown_tx.send(true);
    let _ = proxy_task.await.unwrap();
    handler
        .drain_cas_persists(Duration::from_secs(10))
        .await
        .unwrap();
    // Idempotent second drain call
    handler
        .drain_cas_persists(Duration::from_secs(5))
        .await
        .unwrap();
    storage.shutdown().await.unwrap();
    // Idempotent second storage shutdown
    storage.shutdown().await.unwrap();

    let tm = &handler.tee_metrics;
    assert_eq!(tm.captures_started.load(Ordering::Relaxed), 24);
    assert_eq!(tm.captures_completed.load(Ordering::Relaxed), 24);
    assert_eq!(tm.captures_failed.load(Ordering::Relaxed), 0);
    assert_eq!(tm.persistence_queue_rejections.load(Ordering::Relaxed), 0);
    assert_eq!(tm.capture_memory_bytes.load(Ordering::Relaxed), 0);
    assert_eq!(tm.persistence_queue_depth.load(Ordering::Relaxed), 0);
    assert_eq!(tm.persistence_workers_active.load(Ordering::Relaxed), 0);

    let reopened = StorageEngine::open(dir.path()).unwrap();
    let rows: Vec<(String, String)> = reopened
        .with_reader(0, |c| {
            let mut stmt = c.prepare(
                "SELECT path, resp_blob_hash FROM requests WHERE capture_state = 'complete' ORDER BY id ASC",
            )?;
            let list = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                .filter_map(Result::ok)
                .collect();
            Ok(list)
        })
        .unwrap();
    assert_eq!(rows.len(), 24);
    for (path, hash) in rows {
        let id: usize = path.rsplit('/').next().unwrap().parse().unwrap();
        let stored = reopened.cas().read_bytes(&hash).unwrap();
        assert_eq!(stored, format!("durable-payload-{id:04}").as_bytes());
    }
    reopened.shutdown().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn cas_write_error_records_failed_state_and_explicit_error_text() {
    use std::os::unix::fs::PermissionsExt;

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_router = Router::new().route("/err", get(|| async { "fail-body-payload" }));
    tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream_router).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let (ws_tx, _) = broadcast::channel(16);
    let storage = Arc::new(StorageEngine::open_with_ws(dir.path(), Some(ws_tx.clone())).unwrap());
    let (_, _, ca) = PushupCa::load_or_create(dir.path()).unwrap();
    let proxy_addr = free_addr();

    let handler = PushupHttpHandler::new(
        ProxyConfig {
            proxy_port: proxy_addr.port(),
            ui_port: 8081,
            insecure_upstream_tls: false,
            allow_remote: false,
            allow_loopback_upstream: true,
            instance_id: "cas-err-test".to_owned(),
        },
        storage.clone(),
        ws_tx,
    );

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let server_handler = handler.clone();
    let proxy_task = tokio::spawn(async move {
        start_proxy_server_with_shutdown(proxy_addr, ca, server_handler, async move {
            let _ = shutdown_rx.wait_for(|v| *v).await;
        })
        .await
    });
    wait_ready(proxy_addr).await;

    // Make cas/tmp read-only so NamedTempFile::new_in fails deterministically.
    let tmp_dir = storage.cas().tmp_dir().to_path_buf();
    let orig_perms = std::fs::metadata(&tmp_dir).unwrap().permissions();
    std::fs::set_permissions(&tmp_dir, std::fs::Permissions::from_mode(0o555)).unwrap();

    send_proxy_req(proxy_addr, upstream_addr, "/err").await;

    let _ = shutdown_tx.send(true);
    let _ = proxy_task.await.unwrap();
    handler
        .drain_cas_persists(Duration::from_secs(5))
        .await
        .unwrap();

    // Restore permissions before tempdir cleanup.
    std::fs::set_permissions(&tmp_dir, orig_perms).unwrap();

    let tm = &handler.tee_metrics;
    assert_eq!(tm.cas_write_errors.load(Ordering::Relaxed), 1);
    assert_eq!(tm.captures_failed.load(Ordering::Relaxed), 1);
    assert_eq!(tm.captures_completed.load(Ordering::Relaxed), 0);
    assert_eq!(tm.capture_memory_bytes.load(Ordering::Relaxed), 0);

    let (state, err_text): (String, Option<String>) = storage
        .with_reader(0, |c| {
            c.query_row(
                "SELECT capture_state, error_text FROM requests ORDER BY id DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
        })
        .unwrap();
    assert_eq!(state, "failed");
    assert!(
        err_text
            .as_deref()
            .unwrap_or("")
            .contains("CAS write error"),
        "expected CAS write error in error_text, got: {err_text:?}"
    );
    storage.shutdown().await.unwrap();
}

#[tokio::test]
async fn mixed_payload_sizes_truncation_and_repeated_lifecycle_resource_bounds() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_router = Router::new()
        .route("/empty", get(|| async { "" }))
        .route("/small", get(|| async { "ok-small" }))
        .route(
            "/large",
            get(|| async { vec![b'X'; 32 * 1024] }), // > 16 KiB max_wire_capture_bytes
        );
    tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream_router).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let initial_threads = read_proc_status_u64("Threads:").unwrap_or(0);
    let initial_fds = count_open_fds().unwrap_or(0);

    for round in 0..3usize {
        let (ws_tx, _) = broadcast::channel(32);
        let storage =
            Arc::new(StorageEngine::open_with_ws(dir.path(), Some(ws_tx.clone())).unwrap());
        let (_, _, ca) = PushupCa::load_or_create(dir.path()).unwrap();
        let proxy_addr = free_addr();

        let cfg = PersistenceConfig {
            worker_count: 2,
            queue_capacity: 16,
            global_capture_budget_bytes: 512 * 1024,
            max_wire_capture_bytes: 16 * 1024,
            durable_fsync: false,
            capture_mode: CaptureMode::Balanced,
        };
        let handler = PushupHttpHandler::new_with_persistence(
            ProxyConfig {
                proxy_port: proxy_addr.port(),
                ui_port: 8081,
                insecure_upstream_tls: false,
                allow_remote: false,
                allow_loopback_upstream: true,
                instance_id: format!("lifecycle-{round}"),
            },
            storage.clone(),
            ws_tx,
            cfg,
        )
        .unwrap();

        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let server_handler = handler.clone();
        let proxy_task = tokio::spawn(async move {
            start_proxy_server_with_shutdown(proxy_addr, ca, server_handler, async move {
                let _ = shutdown_rx.wait_for(|v| *v).await;
            })
            .await
        });
        wait_ready(proxy_addr).await;

        send_proxy_req(proxy_addr, upstream_addr, "/empty").await;
        send_proxy_req(proxy_addr, upstream_addr, "/small").await;
        send_proxy_req(proxy_addr, upstream_addr, "/large").await;

        let _ = shutdown_tx.send(true);
        let _ = proxy_task.await.unwrap();
        handler
            .drain_cas_persists(Duration::from_secs(5))
            .await
            .unwrap();
        storage.shutdown().await.unwrap();

        assert_eq!(
            handler
                .tee_metrics
                .capture_memory_bytes
                .load(Ordering::Relaxed),
            0
        );
        assert_eq!(
            handler
                .tee_metrics
                .persistence_queue_depth
                .load(Ordering::Relaxed),
            0
        );
        assert_eq!(
            handler
                .tee_metrics
                .persistence_workers_active
                .load(Ordering::Relaxed),
            0
        );
        assert_eq!(
            handler
                .tee_metrics
                .captures_truncated
                .load(Ordering::Relaxed),
            1
        );

        let tmp_count = std::fs::read_dir(storage.cas().tmp_dir()).unwrap().count();
        assert_eq!(
            tmp_count, 0,
            "leaked temp files in cas/tmp on round {round}"
        );
    }

    // Verify all 9 records across 3 rounds persisted cleanly and no threads/FDs leaked.
    let final_storage = StorageEngine::open(dir.path()).unwrap();
    let total: i64 = final_storage
        .with_reader(0, |c| {
            c.query_row("SELECT COUNT(*) FROM requests", [], |r| r.get(0))
        })
        .unwrap();
    assert_eq!(total, 9);
    let truncated: i64 = final_storage
        .with_reader(0, |c| {
            c.query_row(
                "SELECT COUNT(*) FROM requests WHERE capture_state = 'truncated'",
                [],
                |r| r.get(0),
            )
        })
        .unwrap();
    assert_eq!(truncated, 3);
    final_storage.shutdown().await.unwrap();

    // Other tests in this binary run in parallel in the same process and
    // transiently hold threads/FDs; poll until they drain (bounded) instead
    // of asserting at a single racy instant. A real leak persists past the
    // settle window and still fails below.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let threads_ok = read_proc_status_u64("Threads:")
            .map(|n| n <= initial_threads + 4)
            .unwrap_or(true);
        let fds_ok = count_open_fds()
            .map(|n| n <= initial_fds + 8)
            .unwrap_or(true);
        if (threads_ok && fds_ok) || std::time::Instant::now() >= deadline {
            if let Some(final_threads) = read_proc_status_u64("Threads:") {
                assert!(
                    final_threads <= initial_threads + 4,
                    "thread leak suspected: initial={initial_threads}, final={final_threads}"
                );
            }
            if let Some(final_fds) = count_open_fds() {
                assert!(
                    final_fds <= initial_fds + 8,
                    "FD leak suspected: initial={initial_fds}, final={final_fds}"
                );
            }
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn queue_saturation_records_dropped_state_and_explicit_reason() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use pushup::proxy::persistence::{PersistenceJob, PersistencePipeline};
    use pushup::proxy::tee_body::{TeeBody, TeeMetrics};
    use tokio::sync::Semaphore;

    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(StorageEngine::open(dir.path()).unwrap());
    let metrics = Arc::new(TeeMetrics::default());
    let cfg = PersistenceConfig {
        worker_count: 1,
        queue_capacity: 1,
        global_capture_budget_bytes: 1024 * 1024,
        max_wire_capture_bytes: 256 * 1024,
        durable_fsync: false,
        capture_mode: CaptureMode::Balanced,
    };
    let pipeline = PersistencePipeline::new(cfg, storage.clone(), metrics.clone()).unwrap();
    let tee_sem = Arc::new(Semaphore::new(1024 * 1024));

    let mut submitted = 0usize;
    let mut rejected = 0usize;
    for i in 0..32usize {
        let req_slot = Arc::new(std::sync::Mutex::new(None));
        let req_slot_cb = req_slot.clone();
        let req_body = Full::new(Bytes::new()).map_err(|never| match never {});
        let req_tee = TeeBody::new(req_body, tee_sem.clone(), metrics.clone(), move |comp| {
            *req_slot_cb.lock().unwrap() = Some(comp);
        });
        let _ = req_tee.collect().await.unwrap();
        let req_comp = req_slot.lock().unwrap().take();

        let slot = Arc::new(std::sync::Mutex::new(None));
        let slot_cb = slot.clone();
        let body = Full::new(Bytes::from(format!(
            "burst-payload-{i:04}-{}",
            "a".repeat(2048)
        )))
        .map_err(|never| match never {});
        let tee = TeeBody::new(body, tee_sem.clone(), metrics.clone(), move |comp| {
            *slot_cb.lock().unwrap() = Some(comp);
        });
        let _ = tee.collect().await.unwrap();
        let resp_comp = slot.lock().unwrap().take().unwrap();
        let ok = pipeline.try_submit(PersistenceJob {
            req_comp,
            resp_comp,
            ts_ms: 1_700_000_000_000 + i as i64,
            latency_ms: 1,
            protocol: "HTTP/1.1".to_owned(),
            host: "example.local".to_owned(),
            method: "GET".to_owned(),
            path: format!("/burst/{i}"),
            status: Some(200),
            req_headers_json: "[]".to_owned(),
            resp_headers_json: Some("[]".to_owned()),
            req_mime: None,
            req_encoding: None,
            resp_mime: Some("text/plain".to_owned()),
            resp_encoding: None,
        });
        if ok {
            submitted += 1;
        } else {
            rejected += 1;
        }
    }

    assert!(
        rejected > 0,
        "expected queue saturation rejections with queue_capacity=1"
    );
    assert_eq!(submitted + rejected, 32);

    pipeline.shutdown(Duration::from_secs(5)).await.unwrap();
    storage.ingest().flush().await.unwrap();

    assert_eq!(metrics.capture_memory_bytes.load(Ordering::Relaxed), 0);
    assert_eq!(metrics.persistence_queue_depth.load(Ordering::Relaxed), 0);
    assert_eq!(
        metrics.persistence_queue_rejections.load(Ordering::Relaxed),
        rejected as u64
    );
    assert_eq!(
        metrics.captures_dropped.load(Ordering::Relaxed),
        rejected as u64
    );
    assert_eq!(
        metrics.captures_completed.load(Ordering::Relaxed),
        submitted as u64
    );

    let dropped_db: i64 = storage
        .with_reader(0, |c| {
            c.query_row(
                "SELECT COUNT(*) FROM requests WHERE capture_state = 'dropped' AND error_text = 'persistence queue saturated'",
                [],
                |r| r.get(0),
            )
        })
        .unwrap();
    assert_eq!(dropped_db, rejected as i64);
    storage.shutdown().await.unwrap();
}

#[tokio::test]
async fn database_commit_error_propagates_to_metrics_on_closed_ingest() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use pushup::proxy::persistence::{PersistenceJob, PersistencePipeline};
    use pushup::proxy::tee_body::{TeeBody, TeeMetrics};
    use tokio::sync::Semaphore;

    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(StorageEngine::open(dir.path()).unwrap());
    let metrics = Arc::new(TeeMetrics::default());
    let pipeline = PersistencePipeline::new(
        PersistenceConfig::default(),
        storage.clone(),
        metrics.clone(),
    )
    .unwrap();

    // Shut down storage BEFORE submitting to pipeline so SQLite commit fails explicitly.
    storage.shutdown().await.unwrap();

    let tee_sem = Arc::new(Semaphore::new(1024 * 1024));
    let slot = Arc::new(std::sync::Mutex::new(None));
    let slot_cb = slot.clone();
    let body = Full::new(Bytes::from_static(b"db-fail-payload")).map_err(|never| match never {});
    let tee = TeeBody::new(body, tee_sem, metrics.clone(), move |comp| {
        *slot_cb.lock().unwrap() = Some(comp);
    });
    let _ = tee.collect().await.unwrap();
    let resp_comp = slot.lock().unwrap().take().unwrap();

    assert!(pipeline.try_submit(PersistenceJob {
        req_comp: None,
        resp_comp,
        ts_ms: 1_700_000_000_000,
        latency_ms: 1,
        protocol: "HTTP/1.1".to_owned(),
        host: "example.local".to_owned(),
        method: "GET".to_owned(),
        path: "/db-fail".to_owned(),
        status: Some(200),
        req_headers_json: "[]".to_owned(),
        resp_headers_json: Some("[]".to_owned()),
        req_mime: None,
        req_encoding: None,
        resp_mime: None,
        resp_encoding: None,
    }));

    pipeline.shutdown(Duration::from_secs(5)).await.unwrap();
    assert_eq!(metrics.database_commit_errors.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.captures_failed.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.captures_completed.load(Ordering::Relaxed), 0);
    assert_eq!(metrics.capture_memory_bytes.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn orphaned_cas_blob_from_failed_db_commit_is_reconciled_by_gc() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use pushup::proxy::persistence::{PersistenceJob, PersistencePipeline};
    use pushup::proxy::tee_body::{TeeBody, TeeMetrics};
    use tokio::sync::Semaphore;

    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(StorageEngine::open(dir.path()).unwrap());
    let metrics = Arc::new(TeeMetrics::default());
    let pipeline = PersistencePipeline::new(
        PersistenceConfig::default(),
        storage.clone(),
        metrics.clone(),
    )
    .unwrap();

    // Shut down DB ingest before submitting so CAS write succeeds but SQLite commit fails.
    storage.shutdown().await.unwrap();

    let payload_bytes = b"orphan-cas-reconcile-payload";
    let expected_hash = blake3::hash(payload_bytes).to_hex().to_string();
    let tee_sem = Arc::new(Semaphore::new(1024 * 1024));

    let req_slot = Arc::new(std::sync::Mutex::new(None));
    let req_slot_cb = req_slot.clone();
    let req_tee = TeeBody::new(
        Full::new(Bytes::new()).map_err(|never| match never {}),
        tee_sem.clone(),
        metrics.clone(),
        move |comp| *req_slot_cb.lock().unwrap() = Some(comp),
    );
    let _ = req_tee.collect().await.unwrap();
    let req_comp = req_slot.lock().unwrap().take();

    let resp_slot = Arc::new(std::sync::Mutex::new(None));
    let resp_slot_cb = resp_slot.clone();
    let resp_tee = TeeBody::new(
        Full::new(Bytes::from_static(payload_bytes)).map_err(|never| match never {}),
        tee_sem,
        metrics.clone(),
        move |comp| *resp_slot_cb.lock().unwrap() = Some(comp),
    );
    let _ = resp_tee.collect().await.unwrap();
    let resp_comp = resp_slot.lock().unwrap().take().unwrap();

    assert!(pipeline.try_submit(PersistenceJob {
        req_comp,
        resp_comp,
        ts_ms: 1_700_000_000_000,
        latency_ms: 1,
        protocol: "HTTP/1.1".to_owned(),
        host: "example.local".to_owned(),
        method: "GET".to_owned(),
        path: "/orphan".to_owned(),
        status: Some(200),
        req_headers_json: "[]".to_owned(),
        resp_headers_json: Some("[]".to_owned()),
        req_mime: None,
        req_encoding: None,
        resp_mime: None,
        resp_encoding: None,
    }));
    pipeline.shutdown(Duration::from_secs(5)).await.unwrap();

    assert_eq!(metrics.database_commit_errors.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.captures_completed.load(Ordering::Relaxed), 0);
    let blob_path = storage.cas().blob_path(&expected_hash).unwrap();
    assert!(blob_path.exists(), "CAS blob should exist before GC");

    // Reopen storage and run GC after grace period to reconcile the unreferenced CAS blob.
    let reopened = StorageEngine::open(dir.path()).unwrap();
    let future_ms = pushup::storage::gc::current_time_ms() + 120_000;
    let gc_stats = reopened.run_gc(future_ms).unwrap();
    assert!(gc_stats.cas_files_removed >= 1);
    assert!(
        !blob_path.exists(),
        "orphaned CAS blob should be removed by GC"
    );
    reopened.shutdown().await.unwrap();
}

#[test]
fn corrupted_cas_blob_is_detected_by_verify_blob() {
    let dir = tempfile::tempdir().unwrap();
    let cas = pushup::storage::cas::CasStore::open(dir.path()).unwrap();
    let (hash, _) = cas.store_bytes(b"valid-cas-payload").unwrap();
    assert!(cas.verify_blob(&hash).unwrap());

    // Corrupt the stored zstd file on disk.
    let path = cas.blob_path(&hash).unwrap();
    std::fs::write(&path, b"corrupted-not-zstd").unwrap();
    assert!(!cas.verify_blob(&hash).unwrap());
}

#[tokio::test]
async fn stream_abort_mid_body_records_failed_and_releases_all_reservations() {
    use bytes::Bytes;
    use http_body::Frame;
    use http_body_util::{BodyExt, StreamBody};
    use pushup::proxy::persistence::{PersistenceJob, PersistencePipeline};
    use pushup::proxy::tee_body::{TeeBody, TeeMetrics};
    use tokio::sync::Semaphore;

    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(StorageEngine::open(dir.path()).unwrap());
    let metrics = Arc::new(TeeMetrics::default());
    let pipeline = PersistencePipeline::new(
        PersistenceConfig::default(),
        storage.clone(),
        metrics.clone(),
    )
    .unwrap();

    let budget = 64 * 1024;
    let tee_sem = Arc::new(Semaphore::new(budget));

    let req_slot = Arc::new(std::sync::Mutex::new(None));
    let req_slot_cb = req_slot.clone();
    let req_tee = TeeBody::new(
        http_body_util::Full::new(Bytes::new()).map_err(|never| match never {}),
        tee_sem.clone(),
        metrics.clone(),
        move |comp| *req_slot_cb.lock().unwrap() = Some(comp),
    );
    let _ = req_tee.collect().await.unwrap();
    let req_comp = req_slot.lock().unwrap().take();

    let resp_slot = Arc::new(std::sync::Mutex::new(None));
    let resp_slot_cb = resp_slot.clone();
    let frames: Vec<Result<Frame<Bytes>, hudsucker::Error>> = vec![
        Ok(Frame::data(Bytes::from(vec![b'A'; 4096]))),
        Ok(Frame::data(Bytes::from(vec![b'B'; 4096]))),
    ];
    let stream_body = StreamBody::new(hudsucker::futures::stream::iter(frames));
    let mut resp_tee = TeeBody::new(stream_body, tee_sem.clone(), metrics.clone(), move |comp| {
        *resp_slot_cb.lock().unwrap() = Some(comp);
    });
    // Poll only first frame, then drop TeeBody to simulate mid-stream cancellation/abort.
    let _ = resp_tee.frame().await;
    drop(resp_tee);

    let resp_comp = resp_slot.lock().unwrap().take().unwrap();
    assert!(resp_comp.stream_error);
    assert!(pipeline.try_submit(PersistenceJob {
        req_comp,
        resp_comp,
        ts_ms: 1_700_000_000_000,
        latency_ms: 1,
        protocol: "HTTP/1.1".to_owned(),
        host: "example.local".to_owned(),
        method: "GET".to_owned(),
        path: "/aborted".to_owned(),
        status: Some(200),
        req_headers_json: "[]".to_owned(),
        resp_headers_json: Some("[]".to_owned()),
        req_mime: None,
        req_encoding: None,
        resp_mime: None,
        resp_encoding: None,
    }));

    pipeline.shutdown(Duration::from_secs(5)).await.unwrap();
    storage.ingest().flush().await.unwrap();

    assert_eq!(metrics.stream_aborts.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.captures_failed.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.captures_completed.load(Ordering::Relaxed), 0);
    assert_eq!(metrics.capture_memory_bytes.load(Ordering::Relaxed), 0);
    assert_eq!(tee_sem.available_permits(), budget);

    let state: String = storage
        .with_reader(0, |c| {
            c.query_row(
                "SELECT capture_state FROM requests WHERE path = '/aborted'",
                [],
                |r| r.get(0),
            )
        })
        .unwrap();
    assert_eq!(state, "failed");
    storage.shutdown().await.unwrap();
}
