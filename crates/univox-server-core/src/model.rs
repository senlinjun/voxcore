//! Protocol-agnostic single-instance server domain models.

use std::collections::{BTreeMap, HashSet};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha1::{Digest, Sha1};

/// Channel permanence mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Permanence {
    Permanent,
    SemiPermanent,
    Temporary,
}

impl Default for Permanence {
    fn default() -> Self {
        Self::Permanent
    }
}

/// Single-instance virtual server configuration & metadata (`sid=1` in TS3 Query).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerInfo {
    pub id: u64,
    pub name: String,
    pub welcome_message: String,
    pub max_clients: u32,
    pub password_hash: String,
    pub needed_identity_security_level: u8,
    pub codec_encryption_mode: u8,
    pub hostmessage: String,
    pub hostmessage_mode: u8,
    pub hostbanner_url: String,
    pub hostbanner_gfx_url: String,
    pub hostbanner_gfx_interval: u32,
    pub hostbanner_mode: u8,
    pub default_server_group: u64,
    pub default_channel_group: u64,
    pub default_channel_admin_group: u64,
    pub icon_id: u32,
    pub created_at: u64,
    #[serde(default)]
    pub ext: BTreeMap<String, Value>,
}

impl Default for ServerInfo {
    fn default() -> Self {
        Self {
            id: 1,
            name: "Univox Server".into(),
            welcome_message: "Welcome to Univox Server".into(),
            max_clients: 32,
            password_hash: String::new(),
            needed_identity_security_level: 8,
            codec_encryption_mode: 1,
            hostmessage: String::new(),
            hostmessage_mode: 0,
            hostbanner_url: String::new(),
            hostbanner_gfx_url: String::new(),
            hostbanner_gfx_interval: 0,
            hostbanner_mode: 0,
            default_server_group: 8,
            default_channel_group: 8,
            default_channel_admin_group: 5,
            icon_id: 0,
            created_at: 0,
            ext: BTreeMap::new(),
        }
    }
}

/// A channel in the single-instance channel tree.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Channel {
    pub cid: u64,
    pub pid: u64,
    pub order: u64,
    pub name: String,
    pub topic: String,
    pub description: String,
    pub password_hash: String,
    pub permanence: Permanence,
    pub is_default: bool,
    pub codec: u8,
    pub codec_quality: u8,
    pub max_clients: i32,
    pub max_family_clients: i32,
    pub needed_talk_power: i32,
    pub delete_delay: u32,
    pub phonetic_name: String,
    pub icon_id: u32,
    #[serde(default)]
    pub ext: BTreeMap<String, Value>,
}

impl Default for Channel {
    fn default() -> Self {
        Self {
            cid: 0,
            pid: 0,
            order: 0,
            name: String::new(),
            topic: String::new(),
            description: String::new(),
            password_hash: String::new(),
            permanence: Permanence::Temporary,
            is_default: false,
            codec: 4, // OpusVoice
            codec_quality: 6,
            max_clients: -1,
            max_family_clients: -1,
            needed_talk_power: 0,
            delete_delay: 0,
            phonetic_name: String::new(),
            icon_id: 0,
            ext: BTreeMap::new(),
        }
    }
}

/// Persistent identity record in `clients` table.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientDbRecord {
    pub cldbid: u64,
    pub uid: String,
    pub nickname: String,
    pub description: String,
    pub created_at: u64,
    pub last_connected: u64,
    pub total_connections: u64,
    pub last_ip: String,
    pub avatar_md5: String,
    pub server_groups: Vec<u64>,
    #[serde(default)]
    pub custom_fields: BTreeMap<String, String>,
    #[serde(default)]
    pub ext: BTreeMap<String, Value>,
}

/// Compute TS3's `client_base64HashClientUID` (40 lowercase `'a'..='p'` nibbles
/// of the 20-byte decoded UID; falls back to SHA-1 of UID if non-20-byte).
pub fn base64_hash_client_uid(uid: &str) -> String {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(uid.trim())
        .ok()
        .filter(|b| b.len() == 20)
        .unwrap_or_else(|| Sha1::digest(uid.as_bytes()).to_vec());
    let mut out = String::with_capacity(40);
    for b in raw {
        out.push((b'a' + (b >> 4)) as char);
        out.push((b'a' + (b & 0x0f)) as char);
    }
    out
}

/// Per-client connection statistics (pushed via `setconnectioninfo` and queried
/// via `getconnectioninfo`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClientConnectionStats {
    pub ping: f32,
    pub ping_deviation: f32,
    pub packets_sent_total: u64,
    pub packets_received_total: u64,
    pub bytes_sent_total: u64,
    pub bytes_received_total: u64,
    pub loss_speech_up: f32,
    pub loss_total_up: f32,
    pub loss_speech_down: f32,
    pub loss_total_down: f32,
    pub bw_sent_last_second: u64,
    pub bw_recv_last_second: u64,
}

/// Live connected client state.
#[derive(Debug, Clone)]
pub struct OnlineClient {
    pub clid: u16,
    pub cldbid: u64,
    pub uid: String,
    pub cid: u64,
    pub nickname: String,
    /// `0` = regular voice client, `1` = ServerQuery client.
    pub client_type: u8,
    pub input_hardware: bool,
    pub output_hardware: bool,
    pub input_muted: bool,
    pub output_muted: bool,
    pub away: bool,
    pub away_message: String,
    pub talk_power: i32,
    pub talk_request_time: u64,
    pub talk_request_msg: String,
    pub is_channel_commander: bool,
    pub is_priority_speaker: bool,
    pub is_recording: bool,
    pub badges: String,
    pub meta_data: String,
    pub description: String,
    pub avatar_md5: String,
    pub icon_id: u32,
    pub version: String,
    pub platform: String,
    pub subscribed_channels: HashSet<u64>,
    pub local_muted: HashSet<u16>,
    pub server_groups: Vec<u64>,
    pub channel_group: u64,
    pub connected_at: u64,
    pub last_active_at: u64,
    pub peer_ip: String,
    pub connection_stats: ClientConnectionStats,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerGroup {
    pub sgid: u64,
    pub name: String,
    /// 0 = template, 1 = regular, 2 = ServerQuery.
    pub kind: u8,
    pub sort_id: u32,
    #[serde(default)]
    pub ext: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelGroup {
    pub cgid: u64,
    pub name: String,
    /// 0 = template, 1 = regular, 2 = ServerQuery.
    pub kind: u8,
    pub sort_id: u32,
    #[serde(default)]
    pub ext: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelGroupAssignment {
    pub cid: u64,
    pub cldbid: u64,
    pub cgid: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivilegeKey {
    pub token: String,
    /// 0 = server group, 1 = channel group.
    pub token_type: u8,
    pub id1: u64,
    pub id2: u64,
    pub description: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BanRule {
    pub banid: u64,
    pub ip: String,
    pub name: String,
    pub uid: String,
    pub created_at: u64,
    /// Duration in seconds; `0` = permanent.
    pub duration_secs: u64,
    pub invoker_name: String,
    pub invoker_cldbid: u64,
    pub invoker_uid: String,
    pub reason: String,
    pub enforcements: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplainEntry {
    pub tcldbid: u64,
    pub tname: String,
    pub fcldbid: u64,
    pub fname: String,
    pub message: String,
    pub timestamp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflineMessage {
    pub msgid: u64,
    pub sender_uid: String,
    pub receiver_uid: String,
    pub subject: String,
    pub message: String,
    pub timestamp: u64,
    pub flag_read: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TempPassword {
    pub pw_clear: String,
    pub pw_hash: String,
    pub desc: String,
    pub start: u64,
    pub end: u64,
    pub tcid: u64,
    pub tcpw_hash: String,
    pub creator_cldbid: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryLogin {
    pub login_name: String,
    pub password_hash: String,
    pub cldbid: u64,
    pub uid: String,
}

/// Bootstrap secrets emitted when initializing an empty database.
#[derive(Debug, Clone)]
pub struct BootstrapInfo {
    pub server_uid: String,
    pub serveradmin_password: String,
    pub initial_admin_token: Option<String>,
    pub server_identity_der_b64: String,
    pub license_root_priv_b64: String,
    pub license_root_pub_b64: String,
}

/// Input parameters when a client issues `clientinit`.
#[derive(Debug, Clone, Default)]
pub struct ClientConnectParams {
    pub uid: String,
    pub omega_b64: String,
    pub key_offset: u64,
    pub nickname: String,
    pub version: String,
    pub platform: String,
    pub input_hardware: bool,
    pub output_hardware: bool,
    pub input_muted: bool,
    pub output_muted: bool,
    pub default_channel: String,
    pub channel_password_hash: String,
    pub server_password_hash: String,
    pub default_token: String,
    pub meta_data: String,
    pub peer_ip: String,
}

/// Result returned to the protocol adapter after `client_connect`.
#[derive(Debug, Clone)]
pub struct ClientConnectResult {
    pub client: OnlineClient,
    pub server_info: ServerInfo,
    pub channels: Vec<Channel>,
    pub visible_clients: Vec<OnlineClient>,
    pub client_db: ClientDbRecord,
}

#[derive(Debug, Clone, Default)]
pub struct ClientUpdateParams {
    pub nickname: Option<String>,
    pub input_muted: Option<bool>,
    pub output_muted: Option<bool>,
    pub away: Option<bool>,
    pub away_message: Option<String>,
    pub is_channel_commander: Option<bool>,
    pub is_priority_speaker: Option<bool>,
    pub is_recording: Option<bool>,
    pub badges: Option<String>,
    pub meta_data: Option<String>,
    pub avatar_md5: Option<String>,
    pub talk_request_time: Option<u64>,
    pub talk_request_msg: Option<String>,
    pub talk_request_clear: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ChannelCreateParams {
    pub name: String,
    pub pid: u64,
    pub order: u64,
    pub topic: String,
    pub description: String,
    pub password_plain: Option<String>,
    pub permanence: Permanence,
    pub is_default: bool,
    pub codec: Option<u8>,
    pub codec_quality: Option<u8>,
    pub max_clients: Option<i32>,
    pub max_family_clients: Option<i32>,
    pub needed_talk_power: Option<i32>,
    pub delete_delay: Option<u32>,
    pub phonetic_name: String,
}

#[derive(Debug, Clone, Default)]
pub struct ChannelEditParams {
    pub name: Option<String>,
    pub order: Option<u64>,
    pub topic: Option<String>,
    pub description: Option<String>,
    pub password_plain: Option<String>,
    pub permanence: Option<Permanence>,
    pub is_default: Option<bool>,
    pub codec: Option<u8>,
    pub codec_quality: Option<u8>,
    pub max_clients: Option<i32>,
    pub max_family_clients: Option<i32>,
    pub needed_talk_power: Option<i32>,
    pub delete_delay: Option<u32>,
    pub phonetic_name: Option<String>,
    pub icon_id: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct ServerEditParams {
    pub name: Option<String>,
    pub welcome_message: Option<String>,
    pub max_clients: Option<u32>,
    pub password_plain: Option<String>,
    pub needed_identity_security_level: Option<u8>,
    pub codec_encryption_mode: Option<u8>,
    pub hostmessage: Option<String>,
    pub hostmessage_mode: Option<u8>,
    pub hostbanner_url: Option<String>,
    pub hostbanner_gfx_url: Option<String>,
    pub hostbanner_gfx_interval: Option<u32>,
    pub hostbanner_mode: Option<u8>,
    pub icon_id: Option<u32>,
}
