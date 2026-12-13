//! `voxcored` — Pure VoxCore Server daemon.

use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use tracing_subscriber::EnvFilter;
use voxcore_proto::hash_password;
use voxcore_server::config::Config;
use voxcore_server::{VoxCoreServerBundle, VoxCoreServerConfig};
use voxcore_server_core::{BootstrapDefaults, MemoryStore, SqliteStore, Storage};

#[derive(Debug, Parser)]
#[command(name = "voxcored", about = "VoxCore native server daemon")]
struct Cli {
    /// Path to TOML configuration file.
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// Override TCP control bind address (e.g. 0.0.0.0:9987).
    #[arg(long)]
    bind: Option<String>,

    /// Override UDP voice bind address (e.g. 0.0.0.0:9987).
    #[arg(long)]
    voice_bind: Option<String>,

    /// Override TCP file-transfer bind address (e.g. 0.0.0.0:30033).
    #[arg(long)]
    filetransfer_bind: Option<String>,

    /// Advertised host/IP sent to clients for file transfers and RTMP.
    #[arg(long)]
    advertise_host: Option<String>,

    /// Override TCP RTMP 1.0 bind address (e.g. 0.0.0.0:1935).
    #[arg(long)]
    rtmp_bind: Option<String>,

    /// Override advertised RTMP host/IP sent to clients.
    #[arg(long)]
    rtmp_advertise_host: Option<String>,

    /// Disable the built-in RTMP 1.0 server.
    #[arg(long)]
    disable_rtmp: bool,

    /// Override SQLite database path.
    #[arg(long)]
    db_path: Option<String>,

    /// Override channel file repository directory.
    #[arg(long)]
    files_dir: Option<String>,

    /// Use ephemeral in-memory storage instead of SQLite.
    #[arg(long)]
    memory: bool,

    /// Require a server join password.
    #[arg(long)]
    password: Option<String>,

    /// Set a fixed initial admin token.
    #[arg(long)]
    admin_token: Option<String>,

    /// Override log level filter (e.g. info, debug).
    #[arg(long)]
    log_level: Option<String>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let mut cfg = Config::load_or_default(cli.config.as_deref())?;

    if let Some(b) = cli.bind {
        cfg.network.control_bind = b;
    }
    if let Some(b) = cli.voice_bind {
        cfg.network.voice_bind = b;
    }
    if let Some(b) = cli.filetransfer_bind {
        cfg.network.filetransfer_bind = b;
    }
    if let Some(h) = cli.advertise_host {
        cfg.network.advertise_host = h;
    }
    if let Some(b) = cli.rtmp_bind {
        cfg.rtmp.bind = b;
    }
    if let Some(h) = cli.rtmp_advertise_host {
        cfg.rtmp.advertise_host = h;
    }
    if cli.disable_rtmp {
        cfg.rtmp.enabled = false;
    }
    if let Some(db) = cli.db_path {
        cfg.storage.db_path = db;
    }
    if let Some(files) = cli.files_dir {
        cfg.storage.files_dir = files;
    }
    if cli.memory {
        cfg.storage.backend = "memory".into();
    }
    if let Some(pw) = cli.password {
        cfg.server.password = pw;
    }
    if let Some(tok) = cli.admin_token {
        cfg.server.admin_token = tok;
    }
    if let Some(lvl) = cli.log_level {
        cfg.logging.level = lvl;
    }

    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(&cfg.logging.level));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let store: Arc<dyn Storage> = match cfg.storage.backend.as_str() {
        "memory" => Arc::new(MemoryStore::new()),
        _ => Arc::new(SqliteStore::open(&cfg.storage.db_path)?),
    };

    let pw_hash = if cfg.server.password.is_empty() {
        String::new()
    } else {
        hash_password(&cfg.server.password)
    };
    let admin_token = if cfg.server.admin_token.trim().is_empty() {
        None
    } else {
        Some(cfg.server.admin_token.trim().to_string())
    };

    let bundle = VoxCoreServerBundle::start(
        store,
        VoxCoreServerConfig {
            control_bind: cfg.network.control_bind.clone(),
            voice_bind: cfg.network.voice_bind.clone(),
            filetransfer_bind: cfg.network.filetransfer_bind.clone(),
            advertise_host: cfg.network.advertise_host.clone(),
            rtmp_enabled: cfg.rtmp.enabled,
            rtmp_bind: cfg.rtmp.bind.clone(),
            rtmp_advertise_host: cfg.rtmp.advertise_host.clone(),
            rtmp_pending_timeout_secs: cfg.rtmp.pending_timeout_secs,
            files_dir: PathBuf::from(&cfg.storage.files_dir),
            defaults: BootstrapDefaults {
                name: cfg.server.name.clone(),
                welcome_message: cfg.server.welcome_message.clone(),
                max_clients: cfg.server.max_clients,
                password_hash: pw_hash,
                admin_token,
            },
        },
    )
    .await?;

    println!("------------------------------------------------------------------");
    println!("VoxCore Pure Native Server (X25519+EAX + Opus + FileTransfer + RTMP)");
    println!("Control TCP         : {}", bundle.control_addr());
    println!("Voice UDP           : {}", bundle.voice_addr());
    println!("FileTransfer TCP    : {}", bundle.filetransfer_addr());
    if let Some(rtmp) = bundle.rtmp_addr() {
        println!("RTMP 1.0 TCP        : {}", rtmp);
    } else {
        println!("RTMP 1.0 TCP        : disabled");
    }
    println!("Server UID          : {}", bundle.server_uid());
    if !bundle.admin_token().is_empty() {
        println!("Admin Token         : {}", bundle.admin_token());
    }
    println!("Storage backend     : {}", cfg.storage.backend);
    println!("Files directory     : {}", cfg.storage.files_dir);
    println!("------------------------------------------------------------------");

    wait_for_shutdown_signal().await;
    tracing::info!("shutdown signal received...");
    bundle.shutdown("Server shutting down").await;
    tracing::info!("voxcored stopped cleanly");
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
