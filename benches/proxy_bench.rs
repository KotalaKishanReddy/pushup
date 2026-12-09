use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::Path;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;

use pushup::proxy::ca::PushupCa;
use pushup::proxy::{start_proxy_server, ProxyConfig, PushupHttpHandler};
use pushup::storage::StorageEngine;

fn free_addr() -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
}

fn read_proc_kb(prefix: &str) -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix(prefix) {
            let num = rest.split_whitespace().next()?.parse::<u64>().ok()?;
            return Some(num);
        }
    }
    None
}

fn read_vm_hwm_kb() -> Option<u64> {
    read_proc_kb("VmHWM:")
}

fn read_vm_rss_kb() -> Option<u64> {
    read_proc_kb("VmRSS:")
}

fn gen_gzip_body(id: usize) -> Vec<u8> {
    let raw = gen_incompressible_body(id);
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    enc.write_all(&raw).unwrap();
    enc.finish().unwrap()
}

fn gen_incompressible_body(id: usize) -> Vec<u8> {
    let mut buf = vec![0u8; 512];
    blake3::Hasher::new()
        .update(&id.to_le_bytes())
        .finalize_xof()
        .fill(&mut buf);
    buf
}

async fn send_once(proxy_addr: SocketAddr, upstream_addr: SocketAddr, idx: usize) -> Duration {
    let start = Instant::now();
    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!(
        "GET http://{upstream_addr}/bench/{idx} HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::with_capacity(1024);
    stream.read_to_end(&mut buf).await.unwrap();
    assert!(buf.windows(6).any(|w| w == b"200 OK"));
    start.elapsed()
}

fn main() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_router = Router::new().route(
            "/bench/{id}",
            get(|Path(id): Path<usize>| async move {
                if id % 2 == 1 {
                    (
                        [(axum::http::header::CONTENT_ENCODING, "gzip")],
                        gen_gzip_body(id),
                    )
                        .into_response()
                } else {
                    gen_incompressible_body(id).into_response()
                }
            }),
        );
        tokio::spawn(async move {
            let _ = axum::serve(upstream_listener, upstream_router).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let (ws_tx, _) = broadcast::channel(64);
        let storage =
            Arc::new(StorageEngine::open_with_ws(dir.path(), Some(ws_tx.clone())).unwrap());
        let (_, _, ca) = PushupCa::load_or_create(dir.path()).unwrap();
        let proxy_addr = free_addr();
        let handler = PushupHttpHandler::new(
            ProxyConfig {
                proxy_port: proxy_addr.port(),
                ui_port: 8081,
                insecure_upstream_tls: false,
                allow_remote: false,
                allow_loopback_upstream: true,
                instance_id: "bench".to_owned(),
            },
            storage.clone(),
            ws_tx,
        );
        let drain_handler = handler.clone();
        tokio::spawn(async move {
            let _ = start_proxy_server(proxy_addr, ca, handler).await;
        });

        loop {
            if TcpStream::connect(proxy_addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        const TOTAL_REQS: usize = 2000;
        const CONCURRENCY: usize = 16;
        let idle_rss_mb = read_vm_rss_kb().map(|kb| kb as f64 / 1024.0).unwrap_or(0.0);
        let mut latencies_us = Vec::with_capacity(TOTAL_REQS);
        let wall_start = Instant::now();

        let mut sent = 0usize;
        while sent < TOTAL_REQS {
            let batch_n = (TOTAL_REQS - sent).min(CONCURRENCY);
            let mut set = tokio::task::JoinSet::new();
            for offset in 0..batch_n {
                set.spawn(send_once(proxy_addr, upstream_addr, sent + offset));
            }
            while let Some(res) = set.join_next().await {
                latencies_us.push(res.unwrap().as_micros() as u64);
            }
            sent += batch_n;
        }

        drain_handler
            .drain_cas_persists(Duration::from_secs(10))
            .await
            .unwrap();
        storage.ingest().flush().await.unwrap();
        let persisted_wall = wall_start.elapsed();

        let tee_drops = drain_handler
            .tee_metrics
            .tee_drops
            .load(std::sync::atomic::Ordering::Relaxed);
        let cas_queue_drops = drain_handler
            .tee_metrics
            .cas_queue_drops
            .load(std::sync::atomic::Ordering::Relaxed);
        let ingest_drops = storage
            .ingest()
            .metrics()
            .ingest_drops
            .load(std::sync::atomic::Ordering::Relaxed);
        let ingest_errors = storage
            .ingest()
            .metrics()
            .ingest_commit_errors
            .load(std::sync::atomic::Ordering::Relaxed);

        let complete_count: i64 = storage
            .with_reader(0, |c| {
                c.query_row(
                    "SELECT COUNT(*) FROM requests WHERE capture_state = 'complete'",
                    [],
                    |r| r.get(0),
                )
            })
            .unwrap();
        assert_eq!(
            complete_count, TOTAL_REQS as i64,
            "incomplete captures: tee_drops={tee_drops}, cas_queue_drops={cas_queue_drops}, ingest_drops={ingest_drops}, ingest_errors={ingest_errors}"
        );

        // Verify byte-for-byte CAS body integrity against the deterministic XOF payload
        let rows: Vec<(String, String)> = storage
            .with_reader(0, |c| {
                let mut stmt =
                    c.prepare("SELECT path, resp_blob_hash FROM requests ORDER BY id ASC")?;
                let list = stmt
                    .query_map([], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                    })?
                    .filter_map(Result::ok)
                    .collect();
                Ok(list)
            })
            .unwrap();
        assert_eq!(rows.len(), TOTAL_REQS);
        for (path, hash) in rows {
            let id: usize = path
                .rsplit('/')
                .next()
                .unwrap()
                .parse()
                .unwrap();
            let stored = storage.cas().read_bytes(&hash).unwrap();
            let expected = if id % 2 == 1 {
                gen_gzip_body(id)
            } else {
                gen_incompressible_body(id)
            };
            assert_eq!(stored, expected);
        }

        latencies_us.sort_unstable();
        let p50 = latencies_us[TOTAL_REQS / 2] as f64 / 1000.0;
        let p95 = latencies_us[(TOTAL_REQS * 95) / 100] as f64 / 1000.0;
        let p99 = latencies_us[(TOTAL_REQS * 99) / 100] as f64 / 1000.0;
        let rps = TOTAL_REQS as f64 / persisted_wall.as_secs_f64();
        let peak_rss_mb = read_vm_hwm_kb().map(|kb| kb as f64 / 1024.0).unwrap_or(0.0);
        let post_rss_mb = read_vm_rss_kb().map(|kb| kb as f64 / 1024.0).unwrap_or(0.0);
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);

        println!(
            "proxy_bench (N={TOTAL_REQS} incompressible 512B bodies, concurrency={CONCURRENCY}, os={}/{}, cpus={cpus}):",
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        println!("  Persisted RPS: {rps:.1} req/s");
        println!("  Latency P50:   {p50:.2} ms");
        println!("  Latency P95:   {p95:.2} ms");
        println!("  Latency P99:   {p99:.2} ms");
        println!("  Idle RSS:      {idle_rss_mb:.2} MB (VmRSS)");
        println!("  Peak RSS:      {peak_rss_mb:.2} MB (VmHWM)");
        println!("  Post RSS:      {post_rss_mb:.2} MB (VmRSS)");
        println!("  Verified:      {complete_count}/{TOTAL_REQS} (loss=0.00%, 100% CAS verified)");
    });
}
