//! Persistence abstraction (`SqliteStore` for production, `MemoryStore` for tests).

pub mod memory;
#[cfg(feature = "sqlite")]
pub mod sqlite;

use async_trait::async_trait;
use base64::Engine as _;
use rand::RngCore;
use univox_ts3_proto::{hash_password, EccKeyPrivP256, LicenseChainBuilder};

use crate::error::ServerResult;
use crate::model::{
    BanRule, BootstrapInfo, Channel, ChannelGroup, ChannelGroupAssignment, ClientDbRecord,
    ComplainEntry, OfflineMessage, Permanence, PrivilegeKey, QueryLogin, ServerGroup, ServerInfo,
    TempPassword,
};
use crate::permissions::{
    default_seed_permissions, PermEntry, PermissionStore, CGID_CHANNEL_ADMIN, CGID_GUEST,
    CGID_OPERATOR, CGID_VOICE, SGID_GUEST, SGID_NORMAL, SGID_QUERY_ADMIN, SGID_SERVER_ADMIN,
};

/// Which of the 5 TS3 permission scopes a row belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermScope {
    ServerGroup(u64),
    Client(u64),
    Channel(u64),
    ChannelGroup(u64),
    ChannelClient { cid: u64, cldbid: u64 },
}

#[derive(Debug, Clone)]
pub struct PersistedState {
    pub server_info: ServerInfo,
    pub bootstrap: BootstrapInfo,
    pub channels: Vec<Channel>,
    pub server_groups: Vec<ServerGroup>,
    pub channel_groups: Vec<ChannelGroup>,
    pub channel_group_assignments: Vec<ChannelGroupAssignment>,
    pub permissions: PermissionStore,
    pub privilege_keys: Vec<PrivilegeKey>,
    pub bans: Vec<BanRule>,
    pub complaints: Vec<ComplainEntry>,
    pub offline_messages: Vec<OfflineMessage>,
    pub temp_passwords: Vec<TempPassword>,
    pub query_logins: Vec<QueryLogin>,
}

/// Shared initial state factory when booting a brand-new server database.
pub fn initial_bootstrap_state(
    default_name: &str,
    default_welcome: &str,
    default_max_clients: u32,
    default_security_level: u8,
    default_password_hash: &str,
    now: u64,
) -> PersistedState {
    let engine = base64::engine::general_purpose::STANDARD;
    let identity_key = EccKeyPrivP256::create();
    let server_uid = identity_key.to_pub().get_uid();
    let server_identity_der_b64 = identity_key.to_ts();

    let (root_priv, root_pub) = LicenseChainBuilder::generate_root_keypair();
    let license_root_priv_b64 = engine.encode(root_priv.to_bytes());
    let license_root_pub_b64 = engine.encode(root_pub);

    let serveradmin_password = random_token(16);
    let initial_admin_token = format!("univox-{}", random_token(24));

    let server_info = ServerInfo {
        id: 1,
        name: default_name.to_string(),
        welcome_message: default_welcome.to_string(),
        max_clients: default_max_clients,
        password_hash: default_password_hash.to_string(),
        needed_identity_security_level: default_security_level,
        created_at: now,
        ..Default::default()
    };

    let default_channel = Channel {
        cid: 1,
        pid: 0,
        order: 0,
        name: "Default Channel".into(),
        topic: String::new(),
        description: String::new(),
        password_hash: String::new(),
        permanence: Permanence::Permanent,
        is_default: true,
        codec: 4,
        codec_quality: 6,
        max_clients: -1,
        max_family_clients: -1,
        needed_talk_power: 0,
        delete_delay: 0,
        phonetic_name: String::new(),
        icon_id: 0,
        ext: Default::default(),
    };

    let server_groups = vec![
        ServerGroup {
            sgid: SGID_QUERY_ADMIN,
            name: "Admin Server Query".into(),
            kind: 2,
            sort_id: 1,
            ext: Default::default(),
        },
        ServerGroup {
            sgid: SGID_SERVER_ADMIN,
            name: "Server Admin".into(),
            kind: 1,
            sort_id: 10,
            ext: Default::default(),
        },
        ServerGroup {
            sgid: SGID_NORMAL,
            name: "Normal".into(),
            kind: 1,
            sort_id: 20,
            ext: Default::default(),
        },
        ServerGroup {
            sgid: SGID_GUEST,
            name: "Guest".into(),
            kind: 1,
            sort_id: 30,
            ext: Default::default(),
        },
    ];

    let channel_groups = vec![
        ChannelGroup {
            cgid: CGID_CHANNEL_ADMIN,
            name: "Channel Admin".into(),
            kind: 1,
            sort_id: 10,
            ext: Default::default(),
        },
        ChannelGroup {
            cgid: CGID_OPERATOR,
            name: "Operator".into(),
            kind: 1,
            sort_id: 20,
            ext: Default::default(),
        },
        ChannelGroup {
            cgid: CGID_VOICE,
            name: "Voice".into(),
            kind: 1,
            sort_id: 30,
            ext: Default::default(),
        },
        ChannelGroup {
            cgid: CGID_GUEST,
            name: "Guest".into(),
            kind: 1,
            sort_id: 40,
            ext: Default::default(),
        },
    ];

    let privilege_keys = vec![PrivilegeKey {
        token: initial_admin_token.clone(),
        token_type: 0,
        id1: SGID_SERVER_ADMIN,
        id2: 0,
        description: "Initial Server Admin privilege key".into(),
        created_at: now,
    }];

    let query_logins = vec![QueryLogin {
        login_name: "serveradmin".into(),
        password_hash: hash_password(&serveradmin_password),
        cldbid: 0,
        uid: "serveradmin".into(),
    }];

    PersistedState {
        server_info,
        bootstrap: BootstrapInfo {
            server_uid,
            serveradmin_password,
            initial_admin_token: Some(initial_admin_token),
            server_identity_der_b64,
            license_root_priv_b64,
            license_root_pub_b64,
        },
        channels: vec![default_channel],
        server_groups,
        channel_groups,
        channel_group_assignments: Vec::new(),
        permissions: default_seed_permissions(),
        privilege_keys,
        bans: Vec::new(),
        complaints: Vec::new(),
        offline_messages: Vec::new(),
        temp_passwords: Vec::new(),
        query_logins,
    }
}

pub fn random_token(len: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut rng = rand::thread_rng();
    let mut out = String::with_capacity(len);
    let mut bytes = vec![0u8; len];
    rng.fill_bytes(&mut bytes);
    for b in bytes {
        out.push(ALPHABET[(b as usize) % ALPHABET.len()] as char);
    }
    out
}

/// Configuration defaults passed on first DB bootstrap.
#[derive(Debug, Clone)]
pub struct BootstrapDefaults {
    pub name: String,
    pub welcome_message: String,
    pub max_clients: u32,
    pub security_level: u8,
    pub password_hash: String,
}

impl Default for BootstrapDefaults {
    fn default() -> Self {
        Self {
            name: "Univox Server".into(),
            welcome_message: "Welcome to Univox Server".into(),
            max_clients: 32,
            security_level: 8,
            password_hash: String::new(),
        }
    }
}

#[async_trait]
pub trait Storage: Send + Sync {
    async fn load_or_init(&self, defaults: &BootstrapDefaults, now: u64) -> ServerResult<PersistedState>;
    async fn save_server_info(&self, info: &ServerInfo) -> ServerResult<()>;
    async fn upsert_channel(&self, channel: &Channel) -> ServerResult<()>;
    async fn delete_channel(&self, cid: u64) -> ServerResult<()>;

    // Client DB
    async fn get_or_create_client(
        &self,
        uid: &str,
        nickname: &str,
        ip: &str,
        now: u64,
        default_group: u64,
    ) -> ServerResult<ClientDbRecord>;
    async fn list_clients(&self, start: u64, limit: u64) -> ServerResult<Vec<ClientDbRecord>>;
    async fn get_client_by_dbid(&self, cldbid: u64) -> ServerResult<Option<ClientDbRecord>>;
    async fn get_client_by_uid(&self, uid: &str) -> ServerResult<Option<ClientDbRecord>>;
    async fn update_client_description(&self, cldbid: u64, description: &str) -> ServerResult<bool>;
    async fn update_client_avatar(&self, cldbid: u64, avatar_md5: &str) -> ServerResult<()>;
    async fn delete_client_db(&self, cldbid: u64) -> ServerResult<bool>;
    async fn set_custom_field(&self, cldbid: u64, ident: &str, value: &str) -> ServerResult<()>;
    async fn search_custom_fields(&self, ident: &str, pattern: &str) -> ServerResult<Vec<(u64, String, String)>>;

    // Groups & Permissions
    async fn set_client_server_groups(&self, cldbid: u64, groups: &[u64]) -> ServerResult<()>;
    async fn upsert_server_group(&self, group: &ServerGroup) -> ServerResult<()>;
    async fn delete_server_group(&self, sgid: u64) -> ServerResult<()>;
    async fn set_client_channel_group(&self, cldbid: u64, cid: u64, cgid: u64, default_cgid: u64) -> ServerResult<()>;
    async fn set_perm(&self, scope: PermScope, entry: PermEntry) -> ServerResult<()>;
    async fn del_perm(&self, scope: PermScope, permid: u16) -> ServerResult<()>;
    async fn replace_all_from_snapshot(
        &self,
        info: &ServerInfo,
        channels: &[Channel],
        server_groups: &[ServerGroup],
        channel_groups: &[ChannelGroup],
        perms: &PermissionStore,
    ) -> ServerResult<()>;

    // Privilege keys
    async fn consume_privilege_key(&self, token: &str) -> ServerResult<Option<PrivilegeKey>>;
    async fn insert_privilege_key(&self, key: &PrivilegeKey) -> ServerResult<()>;
    async fn list_privilege_keys(&self) -> ServerResult<Vec<PrivilegeKey>>;
    async fn delete_privilege_key(&self, token: &str) -> ServerResult<bool>;

    // Bans
    async fn insert_ban(&self, ban: &mut BanRule) -> ServerResult<()>;
    async fn delete_ban(&self, banid: u64) -> ServerResult<bool>;
    async fn delete_all_bans(&self) -> ServerResult<()>;

    // Complaints
    async fn insert_complaint(&self, c: &ComplainEntry) -> ServerResult<()>;
    async fn delete_complaint(&self, tcldbid: u64, fcldbid: u64) -> ServerResult<bool>;

    // Offline messages
    async fn insert_offline_message(&self, msg: &mut OfflineMessage) -> ServerResult<()>;
    async fn delete_offline_message(&self, msgid: u64) -> ServerResult<bool>;
    async fn set_offline_message_read(&self, msgid: u64, flag_read: bool) -> ServerResult<bool>;

    // Temp passwords
    async fn insert_temp_password(&self, pw: &TempPassword) -> ServerResult<()>;
    async fn delete_temp_password(&self, pw_clear: &str) -> ServerResult<bool>;

    // Query logins
    async fn upsert_query_login(&self, login: &QueryLogin) -> ServerResult<()>;
    async fn delete_query_login(&self, cldbid: u64) -> ServerResult<bool>;
}
