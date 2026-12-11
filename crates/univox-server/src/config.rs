//! Configuration model and TOML loader for `univoxd`.

use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub network: NetworkConfig,
    pub server: ServerConfig,
    pub storage: StorageConfig,
    pub ts3: Ts3Config,
    pub rtmp: RtmpConfig,
    pub logging: LoggingConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            network: NetworkConfig::default(),
            server: ServerConfig::default(),
            storage: StorageConfig::default(),
            ts3: Ts3Config::default(),
            rtmp: RtmpConfig::default(),
            logging: LoggingConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfig {
    pub voice_bind: String,
    pub query_bind: String,
    pub filetransfer_bind: String,
    pub filetransfer_advertise_ip: String,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            voice_bind: "0.0.0.0:9987".into(),
            query_bind: "127.0.0.1:10011".into(),
            filetransfer_bind: "0.0.0.0:30033".into(),
            filetransfer_advertise_ip: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub name: String,
    pub welcome_message: String,
    pub max_clients: u32,
    pub security_level: u8,
    pub password: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            name: "Univox Server".into(),
            welcome_message: "Welcome to Univox Server".into(),
            max_clients: 32,
            security_level: 8,
            password: String::new(),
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
            db_path: "./data/univox.db".into(),
            files_dir: "./data/files".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Ts3Config {
    pub license_mode: String,
    pub external_license_path: String,
    pub license_chain_b64: String,
    pub license_priv_b64: String,
    pub handshake: String,
    pub allow_legacy_initivexpand: bool,
    pub rsa_puzzle_level: u32,
}

impl Default for Ts3Config {
    fn default() -> Self {
        Self {
            license_mode: "self_signed".into(),
            external_license_path: String::new(),
            license_chain_b64: String::new(),
            license_priv_b64: String::new(),
            handshake: "initivexpand2".into(),
            allow_legacy_initivexpand: false,
            rsa_puzzle_level: 1000,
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
            pending_timeout_secs: 30,
        }
    }
}
