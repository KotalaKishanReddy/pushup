use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand, ValueEnum};
use tokio::sync::{broadcast, Mutex};

use pushup::daemon::api::{build_router, AppState};
use pushup::daemon::auth::{random_hex, AuthState};
use pushup::export::{BodyMode, ExportConfig, ExportSource, ParquetExporter};
use pushup::fuzzer::ReplayClient;
use pushup::proxy::ca::PushupCa;
use pushup::proxy::{start_proxy_server, ProxyConfig, PushupHttpHandler};
use pushup::storage::StorageEngine;

#[derive(Parser)]
#[command(name = "pushup", version = "1.0.1", about = "Low-memory Rust web/API security proxy & fuzzer")]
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
        #[arg(long, default_value_t = false)]
        insecure: bool,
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
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Run incremental mark-and-sweep garbage collection
    Gc {
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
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
            insecure,
            data_dir,
        } => {
            let dir = resolve_data_dir(data_dir);
            let storage = Arc::new(StorageEngine::open(&dir)?);
            let (ca_crt, _ca_key, ca) = PushupCa::load_or_create(&dir)?;
            let (auth, bootstrap) = AuthState::init(&dir, ui_port)?;

            let instance_id = random_hex(12)?;
            let handler = PushupHttpHandler::new(
                ProxyConfig {
                    proxy_port,
                    ui_port,
                    insecure_upstream_tls: insecure,
                    instance_id,
                },
                storage.clone(),
            );

            let (ws_tx, _) = broadcast::channel(256);
            let state = AppState {
                auth,
                storage,
                proxy_handler: handler.clone(),
                replay_client: ReplayClient::new(),
                fuzz_cancels: Arc::new(Mutex::new(HashMap::new())),
                ws_tx,
            };

            let proxy_addr: SocketAddr = format!("127.0.0.1:{proxy_port}").parse()?;
            let ui_addr: SocketAddr = format!("127.0.0.1:{ui_port}").parse()?;

            println!("pushup v1.0.1 started");
            println!("  Proxy:   http://{proxy_addr}");
            println!("  Root CA: {}", ca_crt.display());
            println!("  Web UI:  http://{ui_addr}/#bootstrap={bootstrap}");

            let proxy_fut = start_proxy_server(proxy_addr, ca, handler);
            let listener = tokio::net::TcpListener::bind(ui_addr).await?;
            let ui_fut = axum::serve(listener, build_router(state));

            tokio::select! {
                r = proxy_fut => { r?; }
                r = ui_fut => { r?; }
            }
        }
        Commands::Export {
            out,
            source,
            body_mode,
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
            };
            let stats = ParquetExporter::export(&storage, &out, &cfg)?;
            println!(
                "Exported {} rows ({} flushed row groups) to {}",
                stats.rows_exported,
                stats.row_groups_flushed,
                out.display()
            );
        }
        Commands::Gc { data_dir } => {
            let dir = resolve_data_dir(data_dir);
            let storage = StorageEngine::open(&dir)?;
            let stats = storage.run_gc(pushup::storage::gc::current_time_ms())?;
            println!("{stats:?}");
        }
    }
    Ok(())
}
