//! Configuration model and TOML loader for `voxcored`.

use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Config {
    pub network: NetworkConfig,
    pub server: ServerConfig,
    pub storage: StorageConfig,
    pub rtmp: RtmpConfig,
    pub logging: LoggingConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfig {
    pub control_bind: String,
    pub voice_bind: String,
    pub filetransfer_bind: String,
    pub advertise_host: String,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            control_bind: "0.0.0.0:9987".into(),
            voice_bind: "0.0.0.0:9987".into(),
            filetransfer_bind: "0.0.0.0:30033".into(),
            advertise_host: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub name: String,
    pub welcome_message: String,
    pub max_clients: u32,
    pub password: String,
    pub admin_token: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            name: "VoxCore Server".into(),
            welcome_message: "Welcome to VoxCore Server".into(),
            max_clients: 64,
            password: String::new(),
            admin_token: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StorageConfig {
    pub backend: String,
    pub db_path: String,
    pub files_dir: String,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            backend: "sqlite".into(),
            db_path: "./data/voxcore.db".into(),
            files_dir: "./data/files".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RtmpConfig {
    pub enabled: bool,
    pub bind: String,
    pub advertise_host: String,
    pub pending_timeout_secs: u64,
}

impl Default for RtmpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind: "0.0.0.0:1935".into(),
            advertise_host: String::new(),
            pending_timeout_secs: 300,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LoggingConfig {
    pub level: String,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".into(),
        }
    }
}

impl Config {
    pub fn load_or_default(path: Option<&Path>) -> Result<Self, String> {
        match path {
            Some(p) => {
                let raw = std::fs::read_to_string(p)
                    .map_err(|e| format!("failed to read {}: {e}", p.display()))?;
                toml::from_str(&raw).map_err(|e| format!("failed to parse {}: {e}", p.display()))
            }
            None => Ok(Self::default()),
        }
    }
}
