//! Pure Univox server library (`UnivoxServerBundle`) powering `univoxd` and E2E tests.

pub mod config;
pub mod control;
pub mod filetransfer;
pub mod voice;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use univox_rtmp::RtmpServer;
use univox_server_core::{BootstrapDefaults, ServerEngine, Storage};

use crate::control::UnivoxControlServer;
use crate::filetransfer::UnivoxFileServer;
use crate::voice::UnivoxVoiceServer;

#[derive(Debug, Clone)]
pub struct UnivoxServerConfig {
    pub control_bind: String,
    pub voice_bind: String,
    pub filetransfer_bind: String,
    pub advertise_host: String,
    pub rtmp_enabled: bool,
    pub rtmp_bind: String,
    pub rtmp_advertise_host: String,
    pub rtmp_pending_timeout_secs: u64,
    pub files_dir: PathBuf,
    pub defaults: BootstrapDefaults,
}

impl Default for UnivoxServerConfig {
    fn default() -> Self {
        Self {
            control_bind: "0.0.0.0:9987".into(),
            voice_bind: "0.0.0.0:9987".into(),
            filetransfer_bind: "0.0.0.0:30033".into(),
            advertise_host: String::new(),
            rtmp_enabled: true,
            rtmp_bind: "0.0.0.0:1935".into(),
            rtmp_advertise_host: String::new(),
            rtmp_pending_timeout_secs: 300,
            files_dir: PathBuf::from("./data/files"),
            defaults: BootstrapDefaults::default(),
        }
    }
}

pub struct UnivoxServerBundle {
    engine: Arc<ServerEngine>,
    control: UnivoxControlServer,
    voice: UnivoxVoiceServer,
    filetransfer: UnivoxFileServer,
    rtmp: Option<RtmpServer>,
    server_uid: String,
    admin_token: String,
}

impl UnivoxServerBundle {
    pub async fn start(
        store: Arc<dyn Storage>,
        cfg: UnivoxServerConfig,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let engine = ServerEngine::start(store, cfg.defaults, &cfg.files_dir).await?;
        let boot = engine.bootstrap_info().await;

        let voice = UnivoxVoiceServer::bind(&cfg.voice_bind, engine.clone()).await?;
        let filetransfer = UnivoxFileServer::bind(&cfg.filetransfer_bind, engine.clone()).await?;
        engine
            .file_manager()
            .configure(&cfg.advertise_host, filetransfer.local_addr().port());

        let control = UnivoxControlServer::bind(
            &cfg.control_bind,
            engine.clone(),
            Arc::clone(voice.registry()),
            voice.local_addr().port(),
        )
        .await?;

        let rtmp = if cfg.rtmp_enabled {
            let srv = RtmpServer::bind(&cfg.rtmp_bind, engine.rtmp_manager().clone()).await?;
            let host = if cfg.rtmp_advertise_host.is_empty() {
                cfg.advertise_host.clone()
            } else {
                cfg.rtmp_advertise_host.clone()
            };
            engine.rtmp_manager().configure(
                true,
                host,
                srv.local_addr().port(),
                cfg.rtmp_pending_timeout_secs,
            );
            Some(srv)
        } else {
            engine
                .rtmp_manager()
                .configure(false, "", 0, cfg.rtmp_pending_timeout_secs);
            None
        };

        Ok(Self {
            engine,
            control,
            voice,
            filetransfer,
            rtmp,
            server_uid: boot.server_uid,
            admin_token: boot.admin_token,
        })
    }

    pub fn engine(&self) -> &Arc<ServerEngine> {
        &self.engine
    }

    pub fn control_addr(&self) -> SocketAddr {
        self.control.local_addr()
    }

    pub fn voice_addr(&self) -> SocketAddr {
        self.voice.local_addr()
    }

    pub fn filetransfer_addr(&self) -> SocketAddr {
        self.filetransfer.local_addr()
    }

    pub fn rtmp_addr(&self) -> Option<SocketAddr> {
        self.rtmp.as_ref().map(RtmpServer::local_addr)
    }

    pub fn server_uid(&self) -> &str {
        &self.server_uid
    }

    pub fn admin_token(&self) -> &str {
        &self.admin_token
    }

    pub async fn shutdown(self, reason: &str) {
        self.engine.shutdown(reason).await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        self.control.shutdown().await;
        self.voice.shutdown().await;
        self.filetransfer.shutdown().await;
        if let Some(srv) = self.rtmp {
            srv.shutdown().await;
        }
    }
}
