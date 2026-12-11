//! `univoxd` — Univox server binary (TeamSpeak 3 native protocol).

mod config;

use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use tracing_subscriber::EnvFilter;
use univox_rtmp::RtmpServer;
use univox_server_core::{BootstrapDefaults, MemoryStore, ServerEngine, SqliteStore, Storage};
use univox_server_ts3::{
    ExternalLicenseProvider, FileTransferManager, HandshakeMode, LicenseProvider,
    SelfSignedLicenseProvider, Ts3FileTransferServer, Ts3QueryConfig, Ts3QueryServer, Ts3UdpConfig,
    Ts3UdpServer,
};
use univox_ts3_proto::hash_password;

use crate::config::Config;

#[derive(Debug, Parser)]
#[command(name = "univoxd", about = "Univox server daemon (TS3 native protocol)")]
struct Cli {
    /// Path to TOML configuration file.
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// Override UDP voice/control bind address (e.g. 0.0.0.0:9987).
    #[arg(long)]
    voice_bind: Option<String>,

    /// Override TCP ServerQuery bind address (e.g. 127.0.0.1:10011).
    #[arg(long)]
    query_bind: Option<String>,

    /// Override TCP FileTransfer bind address (e.g. 0.0.0.0:30033).
    #[arg(long)]
    filetransfer_bind: Option<String>,

    /// Override SQLite database file path.
    #[arg(long)]
    db_path: Option<String>,

    /// Override file transfer storage directory.
    #[arg(long)]
    files_dir: Option<String>,

    /// Use ephemeral in-memory storage instead of SQLite.
    #[arg(long)]
    memory: bool,

    /// Override TS3 cryptographic handshake mode: initivexpand2 (default) or legacy.
    #[arg(long)]
    handshake: Option<String>,

    /// Override TCP RTMP 1.0 stream bind address (e.g. 0.0.0.0:1935).
    #[arg(long)]
    rtmp_bind: Option<String>,

    /// Advertised RTMP host/IP sent to Univox clients (defaults to voice peer IP).
    #[arg(long)]
    rtmp_advertise_host: Option<String>,

    /// Disable the built-in RTMP 1.0 streaming server.
    #[arg(long)]
    disable_rtmp: bool,

    /// Override log level filter (e.g. info, debug, univox_server_ts3=debug).
    #[arg(long)]
    log_level: Option<String>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let mut cfg = Config::load_or_default(cli.config.as_deref())?;

    if let Some(bind) = cli.voice_bind {
        cfg.network.voice_bind = bind;
    }
    if let Some(bind) = cli.query_bind {
        cfg.network.query_bind = bind;
    }
    if let Some(bind) = cli.filetransfer_bind {
        cfg.network.filetransfer_bind = bind;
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
    if let Some(hs) = cli.handshake {
        cfg.ts3.handshake = hs;
    }
    if let Some(bind) = cli.rtmp_bind {
        cfg.rtmp.bind = bind;
    }
    if let Some(host) = cli.rtmp_advertise_host {
        cfg.rtmp.advertise_host = host;
    }
    if cli.disable_rtmp {
        cfg.rtmp.enabled = false;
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
    let defaults = BootstrapDefaults {
        name: cfg.server.name.clone(),
        welcome_message: cfg.server.welcome_message.clone(),
        max_clients: cfg.server.max_clients,
        security_level: cfg.server.security_level,
        password_hash: pw_hash,
    };

    let engine = ServerEngine::start(store, defaults).await?;
    let boot = engine.bootstrap_info().await;

    let license_provider: Arc<dyn LicenseProvider> =
        if !cfg.ts3.license_chain_b64.is_empty() && !cfg.ts3.license_priv_b64.is_empty() {
            Arc::new(ExternalLicenseProvider::from_base64(
                &cfg.ts3.license_chain_b64,
                &cfg.ts3.license_priv_b64,
            )?)
        } else {
            Arc::new(SelfSignedLicenseProvider::from_base64(
                &boot.license_root_priv_b64,
                &boot.license_root_pub_b64,
                "Univox",
            )?)
        };

    let handshake_mode = if cfg.ts3.handshake.eq_ignore_ascii_case("legacy")
        || cfg.ts3.allow_legacy_initivexpand
    {
        HandshakeMode::Legacy
    } else if cfg.ts3.handshake.eq_ignore_ascii_case("initivexpand2") {
        HandshakeMode::InitIvExpand2
    } else {
        return Err(format!(
            "invalid ts3.handshake '{}'; expected 'initivexpand2' or 'legacy'",
            cfg.ts3.handshake
        )
        .into());
    };

    let ft_manager = Arc::new(FileTransferManager::new(
        &cfg.storage.files_dir,
        &cfg.network.filetransfer_advertise_ip,
    ));
    let ft_server =
        Ts3FileTransferServer::bind(&cfg.network.filetransfer_bind, ft_manager.clone()).await?;

    let udp_server = Ts3UdpServer::bind_with_ft(
        &cfg.network.voice_bind,
        engine.clone(),
        license_provider,
        Ts3UdpConfig {
            rsa_puzzle_level: cfg.ts3.rsa_puzzle_level,
            handshake_mode,
        },
        Some(ft_manager),
    )
    .await?;

    let query_server = Ts3QueryServer::bind(
        &cfg.network.query_bind,
        engine.clone(),
        Ts3QueryConfig {
            voice_port: udp_server.local_addr().port(),
            filetransfer_port: ft_server.local_addr().port(),
            advertise_ip: cfg.network.filetransfer_advertise_ip.clone(),
            ..Default::default()
        },
    )
    .await?;

    let rtmp_server = if cfg.rtmp.enabled {
        let srv = RtmpServer::bind(&cfg.rtmp.bind, engine.rtmp_manager().clone()).await?;
        let rtmp_port = srv.local_addr().port();
        let advertise_host = if cfg.rtmp.advertise_host.is_empty() {
            cfg.network.filetransfer_advertise_ip.clone()
        } else {
            cfg.rtmp.advertise_host.clone()
        };
        engine.rtmp_manager().configure(
            true,
            advertise_host,
            rtmp_port,
            cfg.rtmp.pending_timeout_secs,
        );
        Some(srv)
    } else {
        engine.rtmp_manager().configure(false, "", 0, cfg.rtmp.pending_timeout_secs);
        None
    };

    println!("------------------------------------------------------------------");
    println!("Univox Native Server (TS3 Control/Voice + RTMP 1.0 Streaming)");
    println!("Voice/Control UDP   : {}", udp_server.local_addr());
    println!("ServerQuery TCP     : {}", query_server.local_addr());
    println!("FileTransfer TCP    : {}", ft_server.local_addr());
    if let Some(ref srv) = rtmp_server {
        println!("RTMP TCP            : {}", srv.local_addr());
    } else {
        println!("RTMP TCP            : disabled");
    }
    println!("TS3 Handshake       : {:?}", handshake_mode);
    println!("Server UID          : {}", boot.server_uid);
    println!("ServerQuery admin   : serveradmin / {}", boot.serveradmin_password);
    if let Some(ref token) = boot.initial_admin_token {
        println!("Admin Privilege Key : {token}");
    }
    println!("Storage backend     : {}", cfg.storage.backend);
    println!("Files directory     : {}", cfg.storage.files_dir);
    println!("------------------------------------------------------------------");

    wait_for_shutdown_signal().await;
    tracing::info!("shutdown signal received, disconnecting clients...");
    engine.shutdown("Server shutting down").await;
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    udp_server.shutdown().await;
    query_server.shutdown().await;
    ft_server.shutdown().await;
    if let Some(srv) = rtmp_server {
        srv.shutdown().await;
    }
    tracing::info!("univoxd stopped cleanly");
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
