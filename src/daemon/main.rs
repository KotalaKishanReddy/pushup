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
    version = "1.1.0",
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
            let (auth, bootstrap) = AuthState::init(&dir, ui_port)?;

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

            println!("pushup v1.1.0 started");
            println!("  Proxy:   http://{proxy_addr}");
            println!("  Root CA: {}", ca_crt.display());
            println!("  Web UI:  http://{display_ui_host}:{ui_port}/#bootstrap={bootstrap}");

            let (shutdown_tx, _) = tokio::sync::watch::channel(false);
            let mut proxy_rx = shutdown_tx.subscribe();
            let mut ui_rx = shutdown_tx.subscribe();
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

            let (proxy_res, ui_res) = tokio::join!(proxy_fut, ui_fut);
            fuzz_tracker_for_shutdown
                .wait_idle(Duration::from_secs(5))
                .await?;
            handler_for_shutdown
                .drain_cas_persists(Duration::from_secs(5))
                .await?;
            storage_for_shutdown.shutdown().await?;
            proxy_res?;
            ui_res?;
        }
        Commands::Export {
            out,
            source,
            body_mode,
            redact_headers,
            data_dir,
        } => {
            let dir = resolve_data_dir(data_dir);
            let storage = StorageEngine::open(&dir)?;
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
            let storage = StorageEngine::open(&dir)?;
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
            let cutoff_ms =
                pushup::storage::gc::current_time_ms() - (keep_days as i64) * 24 * 60 * 60 * 1000;
            let conn = rusqlite::Connection::open(dir.join("pushup.db"))?;
            let deleted = conn.execute(
                "DELETE FROM requests WHERE ts_ms < ?1",
                rusqlite::params![cutoff_ms],
            )?;
            println!("Pruned {deleted} request records older than {keep_days} days");
        }
        Commands::Status { data_dir } => {
            let dir = resolve_data_dir(data_dir);
            let db_path = dir.join("pushup.db");
            let db_size = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
            let storage = StorageEngine::open(&dir)?;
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
            data_dir,
        } => {
            let dir = resolve_data_dir(data_dir);
            pushup::daemon::mcp::run_mcp_stdio(&dir, allow_active, insecure)
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> {
                    e.to_string().into()
                })?;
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
