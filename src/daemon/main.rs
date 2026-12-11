use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use tokio::sync::{broadcast, Mutex, Semaphore};

use pushup::daemon::api::{build_router, AppState, FuzzTaskTracker};
use pushup::daemon::auth::{random_hex, AuthState};
use pushup::export::{BodyMode, ExportConfig, ExportSource, ParquetExporter};
use pushup::fuzzer::{ReplayClient, GLOBAL_FUZZER_CONCURRENCY};
use pushup::proxy::ca::PushupCa;
use pushup::proxy::{
    start_proxy_server_with_shutdown, PersistenceConfig, ProxyConfig, PushupHttpHandler,
};
use pushup::storage::{CaptureMode, StorageEngine};

#[derive(Parser)]
#[command(
    name = "pushup",
    version,
    about = "Low-memory Rust web/API security proxy & fuzzer"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the MITM proxy and local Web UI daemon
    Start {
        #[arg(long, default_value_t = 8080)]
        proxy_port: u16,
        #[arg(long, default_value_t = 8081)]
        ui_port: u16,
        #[arg(long, default_value_t = IpAddr::V4(Ipv4Addr::LOCALHOST))]
        bind: IpAddr,
        #[arg(long)]
        proxy_bind: Option<IpAddr>,
        #[arg(long)]
        ui_bind: Option<IpAddr>,
        #[arg(long, default_value_t = false)]
        allow_remote: bool,
        #[arg(long, default_value_t = false)]
        allow_loopback_upstream: bool,
        #[arg(long, default_value_t = false)]
        insecure: bool,
        #[arg(long, value_enum, default_value_t = CliCaptureMode::Balanced)]
        capture_mode: CliCaptureMode,
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Export captured/fuzzed traffic to Apache Parquet
    Export {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, value_enum, default_value_t = CliSource::All)]
        source: CliSource,
        #[arg(long, value_enum, default_value_t = CliBodyMode::Preview)]
        body_mode: CliBodyMode,
        #[arg(long, value_delimiter = ',')]
        redact_headers: Vec<String>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Run incremental mark-and-sweep garbage collection
    Gc {
        #[arg(long, default_value_t = false)]
        offline: bool,
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Prune history records older than N days
    Prune {
        #[arg(long, default_value_t = 30)]
        keep_days: u64,
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Show storage status and counts.
    Status {
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Run stdio JSON-RPC 2.0 MCP server for AI assistants.
    Mcp {
        #[arg(long)]
        allow_active: bool,
        #[arg(long)]
        insecure: bool,
        #[arg(long)]
        allow_private_targets: bool,
        #[arg(long)]
        allow_out_of_scope: bool,
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
}

#[derive(Clone, ValueEnum)]
enum CliCaptureMode {
    Balanced,
    Durable,
    BestEffort,
}

#[derive(Clone, ValueEnum)]
enum CliSource {
    Proxy,
    Fuzzer,
    All,
}

#[derive(Clone, ValueEnum)]
enum CliBodyMode {
    Preview,
    Full,
    HashOnly,
}

fn resolve_data_dir(custom: Option<PathBuf>) -> PathBuf {
    custom.unwrap_or_else(|| {
        dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("pushup")
    })
}

/// Single-instance guard for the daemon: one live process per data dir.
/// The lock file is removed on graceful exit (Drop). After a crash the
/// recorded pid is checked for liveness and a stale lock is reclaimed.
struct DataDirLock {
    path: PathBuf,
}

impl Drop for DataDirLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn lock_pid_is_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        // Linux fast path: /proc/<pid> existence.
        if std::path::Path::new("/proc/self").exists() {
            return std::path::Path::new(&format!("/proc/{pid}")).exists();
        }
        // macOS/BSD: kill -0 probe.
        match std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
        {
            Ok(s) => s.success(),
            Err(_) => true,
        }
    }
    #[cfg(windows)]
    {
        match std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
        {
            Ok(out) => {
                let text = String::from_utf8_lossy(&out.stdout);
                text.split_whitespace().any(|tok| tok == pid.to_string())
            }
            Err(_) => true,
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        true // conservative: treat as alive, operator removes manually
    }
}

fn acquire_data_dir_lock(
    data_dir: &std::path::Path,
) -> Result<DataDirLock, Box<dyn std::error::Error + Send + Sync>> {
    std::fs::create_dir_all(data_dir)?;
    let path = data_dir.join("pushup.lock");
    for attempt in 0..2 {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut f) => {
                use std::io::Write;
                let _ = writeln!(f, "{}", std::process::id());
                return Ok(DataDirLock { path });
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // Stale lock from a crashed daemon: reclaim once if the
                // recorded pid is verifiably dead.
                let stale = std::fs::read_to_string(&path)
                    .ok()
                    .and_then(|s| s.trim().parse::<u32>().ok())
                    .map(|pid| pid != std::process::id() && !lock_pid_is_alive(pid))
                    .unwrap_or(false);
                if attempt == 0 && stale {
                    let _ = std::fs::remove_file(&path);
                    continue;
                }
                return Err(format!(
                    "pushup data directory {} is already in use by another pushup process \
                     (lock file {} exists; delete it only if no pushup process is running)",
                    data_dir.display(),
                    path.display()
                )
                .into());
            }
            Err(e) => return Err(e.into()),
        }
    }
    Err("pushup data directory lock acquisition failed".into())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Start {
            proxy_port,
            ui_port,
            bind,
            proxy_bind,
            ui_bind,
            allow_remote,
            allow_loopback_upstream,
            insecure,
            capture_mode,
            data_dir,
        } => {
            let p_bind = proxy_bind.unwrap_or(bind);
            let u_bind = ui_bind.unwrap_or(bind);
            if (!p_bind.is_loopback() || !u_bind.is_loopback()) && !allow_remote {
                return Err(format!(
                    "Refusing to bind non-loopback address (proxy={p_bind}, ui={u_bind}) without --allow-remote"
                )
                .into());
            }
            if !p_bind.is_loopback() || !u_bind.is_loopback() {
                eprintln!(
                    "WARNING: binding to non-loopback address (proxy={p_bind}, ui={u_bind}, --allow-remote enabled)"
                );
            }
            if insecure {
                eprintln!(
                    "WARNING: --insecure enabled; upstream TLS certificate verification is disabled"
                );
            }

            let dir = resolve_data_dir(data_dir);
            let _data_lock = acquire_data_dir_lock(&dir)?;
            let (ws_tx, _) = broadcast::channel(256);
            let mode = match capture_mode {
                CliCaptureMode::Balanced => CaptureMode::Balanced,
                CliCaptureMode::Durable => CaptureMode::Durable,
                CliCaptureMode::BestEffort => CaptureMode::BestEffort,
            };
            let storage = Arc::new(StorageEngine::open_with_mode(
                &dir,
                Some(ws_tx.clone()),
                mode,
            )?);
            let (ca_crt, _ca_key, ca) = PushupCa::load_or_create(&dir)?;
            let (auth, bootstrap) = AuthState::init_with_bind(&dir, ui_port, u_bind)?;

            let instance_id = random_hex(12)?;
            let handler = PushupHttpHandler::new_with_persistence(
                ProxyConfig {
                    proxy_port,
                    ui_port,
                    insecure_upstream_tls: insecure,
                    allow_remote,
                    allow_loopback_upstream,
                    instance_id,
                },
                storage.clone(),
                ws_tx.clone(),
                PersistenceConfig::for_mode(mode),
            )
            .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.into() })?;

            let storage_for_shutdown = storage.clone();
            let fuzz_cancels = Arc::new(Mutex::new(HashMap::new()));
            let fuzz_cancels_for_shutdown = fuzz_cancels.clone();
            let fuzz_pauses = Arc::new(Mutex::new(HashMap::new()));
            let fuzz_tracker = FuzzTaskTracker::default();
            let fuzz_tracker_for_shutdown = fuzz_tracker.clone();
            let handler_for_shutdown = handler.clone();
            let state = AppState {
                auth,
                storage,
                proxy_handler: handler.clone(),
                replay_client: ReplayClient::new_with_policy(
                    insecure,
                    allow_loopback_upstream || !allow_remote,
                ),
                insecure,
                global_fuzz_sem: Arc::new(Semaphore::new(GLOBAL_FUZZER_CONCURRENCY)),
                fuzz_cancels,
                fuzz_pauses,
                fuzz_tracker,
                ws_tx,
            };

            let proxy_addr = SocketAddr::new(p_bind, proxy_port);
            let ui_addr = SocketAddr::new(u_bind, ui_port);
            let display_ui_host = if u_bind.is_unspecified() {
                "127.0.0.1".to_owned()
            } else {
                u_bind.to_string()
            };

            println!("pushup v{} started", env!("CARGO_PKG_VERSION"));
            println!("  Proxy:   http://{proxy_addr}");
            println!("  Root CA: {}", ca_crt.display());
            println!("  Web UI:  http://{display_ui_host}:{ui_port}/#bootstrap={bootstrap}");

            let (shutdown_tx, _) = tokio::sync::watch::channel(false);
            let mut proxy_rx = shutdown_tx.subscribe();
            let mut ui_rx = shutdown_tx.subscribe();
            let shutdown_tx_main = shutdown_tx.clone();
            let fuzz_cancels_cleanup = fuzz_cancels_for_shutdown.clone();
            let intercept_for_shutdown = handler_for_shutdown.intercept.clone();
            tokio::spawn(async move {
                shutdown_signal().await;
                eprintln!("Shutting down pushup gracefully...");
                for tx in fuzz_cancels_for_shutdown.lock().await.values() {
                    let _ = tx.send(true);
                }
                intercept_for_shutdown.cancel_all_and_drop().await;
                let _ = shutdown_tx.send(true);
            });

            let proxy_fut = start_proxy_server_with_shutdown(proxy_addr, ca, handler, async move {
                let _ = proxy_rx.wait_for(|v| *v).await;
            });
            let listener = tokio::net::TcpListener::bind(ui_addr).await?;
            let ui_fut =
                axum::serve(listener, build_router(state)).with_graceful_shutdown(async move {
                    let _ = ui_rx.wait_for(|v| *v).await;
                });

            let mut proxy_task = tokio::spawn(proxy_fut);
            let mut ui_task = tokio::spawn(async move { ui_fut.await });
            // If either server ends/errors first (e.g. proxy bind failure),
            // signal the other to shut down (bounded) instead of hanging.
            let (proxy_res, ui_res): (Result<(), String>, Result<(), String>) = tokio::select! {
                biased;
                r = &mut proxy_task => {
                    let _ = shutdown_tx_main.send(true);
                    let ui_r = match tokio::time::timeout(Duration::from_secs(5), &mut ui_task).await {
                        Ok(r) => r.map_err(|e| format!("ui server task failed: {e}")).and_then(|r| r.map_err(|e| e.to_string())),
                        Err(_) => {
                            ui_task.abort();
                            Err("ui server did not shut down within 5s".to_owned())
                        }
                    };
                    (
                        r.map_err(|e| format!("proxy server task failed: {e}")).and_then(|r| r.map_err(|e| e.to_string())),
                        ui_r,
                    )
                }
                r = &mut ui_task => {
                    let _ = shutdown_tx_main.send(true);
                    let proxy_r = match tokio::time::timeout(Duration::from_secs(5), &mut proxy_task).await {
                        Ok(r) => r.map_err(|e| format!("proxy server task failed: {e}")).and_then(|r| r.map_err(|e| e.to_string())),
                        Err(_) => {
                            proxy_task.abort();
                            Err("proxy server did not shut down within 5s".to_owned())
                        }
                    };
                    (
                        proxy_r,
                        r.map_err(|e| format!("ui server task failed: {e}")).and_then(|r| r.map_err(|e| e.to_string())),
                    )
                }
            };
            // Cancel fuzz runs even when a server ended without an OS signal.
            for tx in fuzz_cancels_cleanup.lock().await.values() {
                let _ = tx.send(true);
            }
            // Run every cleanup step even if an earlier one fails; log all.
            let mut cleanup_err: Option<String> = None;
            match fuzz_tracker_for_shutdown
                .wait_idle(Duration::from_secs(5))
                .await
            {
                Ok(()) => {}
                Err(e) => {
                    if cleanup_err.is_none() {
                        cleanup_err = Some(e);
                    } else {
                        eprintln!("WARNING: additional cleanup error: {e}");
                    }
                }
            }
            match handler_for_shutdown
                .drain_cas_persists(Duration::from_secs(5))
                .await
            {
                Ok(()) => {}
                Err(e) => {
                    if cleanup_err.is_none() {
                        cleanup_err = Some(e);
                    } else {
                        eprintln!("WARNING: additional cleanup error: {e}");
                    }
                }
            }
            match storage_for_shutdown.shutdown().await {
                Ok(()) => {}
                Err(e) => {
                    if cleanup_err.is_none() {
                        cleanup_err = Some(e);
                    } else {
                        eprintln!("WARNING: additional cleanup error: {e}");
                    }
                }
            }
            proxy_res?;
            ui_res?;
            if let Some(e) = cleanup_err {
                return Err(e.into());
            }
        }
        Commands::Export {
            out,
            source,
            body_mode,
            redact_headers,
            data_dir,
        } => {
            let dir = resolve_data_dir(data_dir);
            let storage = StorageEngine::open_without_recovery(&dir)?;
            let cfg = ExportConfig {
                source: match source {
                    CliSource::Proxy => ExportSource::Proxy,
                    CliSource::Fuzzer => ExportSource::Fuzzer,
                    CliSource::All => ExportSource::All,
                },
                body_mode: match body_mode {
                    CliBodyMode::Preview => BodyMode::Preview,
                    CliBodyMode::Full => BodyMode::Full,
                    CliBodyMode::HashOnly => BodyMode::HashOnly,
                },
                redact_headers,
            };
            let stats = ParquetExporter::export(&storage, &out, &cfg)?;
            println!(
                "Exported {} rows ({} flushed row groups) to {}",
                stats.rows_exported,
                stats.row_groups_flushed,
                out.display()
            );
        }
        Commands::Gc { offline, data_dir } => {
            let dir = resolve_data_dir(data_dir);
            let storage = StorageEngine::open_without_recovery(&dir)?;
            let stats = storage.run_gc(pushup::storage::gc::current_time_ms())?;
            if stats.skipped_due_to_export_lease && !offline {
                return Err("GC skipped due to active export lease".into());
            }
            println!("{stats:?}");
        }
        Commands::Prune {
            keep_days,
            data_dir,
        } => {
            let dir = resolve_data_dir(data_dir);
            let storage = StorageEngine::open_without_recovery(&dir)?;
            // i128 math + clamp: huge --keep-days must not overflow/panic or wrap to a future cutoff.
            let cutoff_ms = ((pushup::storage::gc::current_time_ms() as i128)
                - (keep_days as i128) * 24 * 60 * 60 * 1000)
                .clamp(i64::MIN as i128, i64::MAX as i128) as i64;
            let mut conn = rusqlite::Connection::open(storage.db_path())?;
            pushup::storage::configure_connection_for_mode(&conn, storage.capture_mode())?;
            let tx = conn.transaction()?;
            tx.execute(
                "UPDATE fuzz_runs SET template_req_id = NULL
                 WHERE template_req_id IN (SELECT id FROM requests WHERE ts_ms < ?1)",
                rusqlite::params![cutoff_ms],
            )?;
            let deleted = tx.execute(
                "DELETE FROM requests WHERE ts_ms < ?1",
                rusqlite::params![cutoff_ms],
            )?;
            tx.commit()?;
            println!("Pruned {deleted} request records older than {keep_days} days");
        }
        Commands::Status { data_dir } => {
            let dir = resolve_data_dir(data_dir);
            let db_path = dir.join("pushup.db");
            let storage = StorageEngine::open_readonly(&dir)?;
            let db_size = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0)
                + std::fs::metadata(format!("{}-wal", db_path.display()))
                    .map(|m| m.len())
                    .unwrap_or(0);
            let (requests, fuzz_runs) = storage.with_reader(0, |conn| {
                let reqs: i64 =
                    conn.query_row("SELECT COUNT(*) FROM requests", [], |r| r.get(0))?;
                let runs: i64 =
                    conn.query_row("SELECT COUNT(*) FROM fuzz_runs", [], |r| r.get(0))?;
                Ok((reqs, runs))
            })?;
            println!(
                "db={} size_bytes={} requests={} fuzz_runs={}",
                db_path.display(),
                db_size,
                requests,
                fuzz_runs
            );
        }
        Commands::Mcp {
            allow_active,
            insecure,
            allow_private_targets,
            allow_out_of_scope,
            data_dir,
        } => {
            let dir = resolve_data_dir(data_dir);
            pushup::daemon::mcp::run_mcp_stdio(
                &dir,
                allow_active,
                insecure,
                allow_private_targets,
                allow_out_of_scope,
            )
            .await
            .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e.to_string().into() })?;
        }
    }
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}
