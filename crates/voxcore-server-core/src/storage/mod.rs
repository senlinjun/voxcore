//! Storage abstraction for [`crate::ServerEngine`] (memory + SQLite WAL).

pub mod memory;
#[cfg(feature = "sqlite")]
pub mod sqlite;

use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use voxcore_proto::{hash_password, random_token};

use crate::error::ServerResult;
use crate::model::{Channel, ServerInfo};

#[derive(Debug, Clone)]
pub struct BootstrapDefaults {
    pub name: String,
    pub welcome_message: String,
    pub max_clients: u32,
    pub password_hash: String,
    pub admin_token: Option<String>,
}

impl Default for BootstrapDefaults {
    fn default() -> Self {
        Self {
            name: "VoxCore Server".into(),
            welcome_message: "Welcome to VoxCore Server".into(),
            max_clients: 64,
            password_hash: String::new(),
            admin_token: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PersistedState {
    pub server: ServerInfo,
    pub channels: Vec<Channel>,
    pub bootstrap_admin_token: Option<String>,
}

#[async_trait]
pub trait Storage: Send + Sync {
    async fn bootstrap(&self, defaults: &BootstrapDefaults) -> ServerResult<PersistedState>;
    async fn save_server(&self, info: &ServerInfo) -> ServerResult<()>;
    async fn upsert_channel(&self, channel: &Channel) -> ServerResult<()>;
    async fn delete_channel(&self, cid: u64) -> ServerResult<()>;
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn default_seed_state(defaults: &BootstrapDefaults) -> (PersistedState, String) {
    let admin_token = defaults
        .admin_token
        .clone()
        .unwrap_or_else(|| format!("adm_{}", random_token(18)));
    let server = ServerInfo {
        uid: random_token(16),
        name: defaults.name.clone(),
        welcome_message: defaults.welcome_message.clone(),
        max_clients: defaults.max_clients,
        password_hash: defaults.password_hash.clone(),
        admin_token_hash: hash_password(&admin_token),
        created_at: unix_now(),
    };
    let lobby = Channel {
        cid: 1,
        parent_id: None,
        name: "Lobby".into(),
        topic: String::new(),
        description: "Default VoxCore channel".into(),
        password_hash: String::new(),
        is_default: true,
        permanent: true,
        user_limit: 0,
        order: 0,
    };
    let persisted = PersistedState {
        server,
        channels: vec![lobby],
        bootstrap_admin_token: Some(admin_token.clone()),
    };
    (persisted, admin_token)
}
