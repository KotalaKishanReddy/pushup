use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::Path;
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

fn read_vm_hwm_kb() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let num = rest.split_whitespace().next()?.parse::<u64>().ok()?;
            return Some(num);
        }
    }
    None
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
        let padding = "x".repeat(480);
        let upstream_router = Router::new().route(
            "/bench/{id}",
            get(move |Path(id): Path<usize>| {
                let pad = padding.clone();
                async move { format!("pushup_bench_{id:06}_{pad}") }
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

        // Wait for all background CAS writes and SQLite WAL commits before stopping the throughput timer
        let mut complete_count = 0i64;
        for _ in 0..200 {
            storage.ingest().flush().await.unwrap();
            complete_count = storage
                .with_reader(0, |c| {
                    c.query_row(
                        "SELECT COUNT(*) FROM requests WHERE capture_state = 'complete'",
                        [],
                        |r| r.get(0),
                    )
                })
                .unwrap();
            if complete_count as usize >= TOTAL_REQS {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let persisted_wall = wall_start.elapsed();
        assert_eq!(complete_count, TOTAL_REQS as i64);

        latencies_us.sort_unstable();
        let p50 = latencies_us[TOTAL_REQS / 2] as f64 / 1000.0;
        let p95 = latencies_us[(TOTAL_REQS * 95) / 100] as f64 / 1000.0;
        let p99 = latencies_us[(TOTAL_REQS * 99) / 100] as f64 / 1000.0;
        let rps = TOTAL_REQS as f64 / persisted_wall.as_secs_f64();
        let peak_rss_mb = read_vm_hwm_kb().map(|kb| kb as f64 / 1024.0).unwrap_or(0.0);

        println!("proxy_bench (N={TOTAL_REQS} unique ~500B bodies, concurrency={CONCURRENCY}):");
        println!("  Persisted RPS: {rps:.1} req/s");
        println!("  Latency P50:   {p50:.2} ms");
        println!("  Latency P95:   {p95:.2} ms");
        println!("  Latency P99:   {p99:.2} ms");
        println!("  Peak RSS:      {peak_rss_mb:.2} MB (VmHWM)");
        println!("  Complete:      {complete_count}/{TOTAL_REQS} (loss=0.00%)");
    });
}
