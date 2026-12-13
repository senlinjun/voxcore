//! Typed JSON-over-EAX control messages & events for VoxCore.

use serde::{Deserialize, Serialize};

use crate::error::ErrorCode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberRole {
    #[default]
    Member,
    Admin,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WireServerInfo {
    pub uid: String,
    pub name: String,
    pub welcome_message: String,
    pub max_clients: u32,
    pub online_clients: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WireChannelInfo {
    pub cid: u64,
    pub parent_id: Option<u64>,
    pub name: String,
    pub topic: String,
    pub description: String,
    pub is_default: bool,
    pub permanent: bool,
    pub password_protected: bool,
    pub user_limit: u64,
    pub order: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WireMemberInfo {
    pub member_id: u64,
    pub uid: String,
    pub nickname: String,
    pub cid: u64,
    pub role: MemberRole,
    pub input_muted: bool,
    pub output_muted: bool,
    pub joined_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum WireMessageTarget {
    Server,
    Channel(u64),
    Direct(u64),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireFileEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireFileTicket {
    pub token: String,
    pub host: String,
    pub port: u16,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireRtmpStreamInfo {
    pub stream_id: String,
    pub cid: u64,
    pub publisher_id: u64,
    pub publisher_uid: String,
    pub publisher_nickname: String,
    pub title: String,
    pub has_password: bool,
    pub viewer_count: u64,
    pub started_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireRtmpTicket {
    pub stream_id: String,
    pub cid: u64,
    pub app: String,
    pub stream_key: String,
    pub rtmp_host: String,
    pub rtmp_port: u16,
    pub rtmp_url: String,
    pub has_password: bool,
    pub publisher_id: Option<u64>,
    pub publisher_nickname: Option<String>,
    pub title: Option<String>,
    #[serde(default)]
    pub expires_in_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case")]
pub enum ClientFrame {
    Request { id: u64, op: ClientOp },
    Ping { ts: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case")]
pub enum ServerFrame {
    Response { id: u64, result: RpcResult },
    Event { event: ServerEvent },
    Pong { ts: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RpcResult {
    Ok { payload: ResponsePayload },
    Err { code: u32, message: String },
}

impl RpcResult {
    pub fn ok(payload: ResponsePayload) -> Self {
        Self::Ok { payload }
    }

    pub fn err(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::Err {
            code: code.as_u32(),
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ClientOp {
    Auth {
        nickname: String,
        #[serde(default)]
        server_password: String,
        #[serde(default)]
        admin_token: String,
        #[serde(default)]
        client_uid: String,
    },
    Disconnect {
        #[serde(default)]
        reason: String,
    },
    GetSnapshot,
    UpdateSelf {
        nickname: Option<String>,
        input_muted: Option<bool>,
        output_muted: Option<bool>,
    },
    EditServer {
        name: Option<String>,
        welcome_message: Option<String>,
        max_clients: Option<u32>,
    },
    CreateChannel {
        name: String,
        parent_id: Option<u64>,
        #[serde(default)]
        topic: String,
        #[serde(default)]
        description: String,
        password: Option<String>,
        #[serde(default = "default_true")]
        permanent: bool,
        #[serde(default)]
        user_limit: u64,
        #[serde(default)]
        order: u64,
    },
    EditChannel {
        cid: u64,
        name: Option<String>,
        topic: Option<String>,
        description: Option<String>,
        password: Option<String>,
        permanent: Option<bool>,
        user_limit: Option<u64>,
        order: Option<u64>,
    },
    DeleteChannel {
        cid: u64,
    },
    JoinChannel {
        cid: u64,
        password: Option<String>,
    },
    MoveMember {
        member_id: u64,
        cid: u64,
    },
    KickMember {
        member_id: u64,
        #[serde(default)]
        reason: String,
    },
    SetMemberRole {
        member_id: u64,
        role: MemberRole,
    },
    SendMessage {
        target: WireMessageTarget,
        text: String,
    },
    Poke {
        member_id: u64,
        message: String,
    },
    FileList {
        cid: u64,
        #[serde(default)]
        path: String,
    },
    FileMakeDir {
        cid: u64,
        path: String,
    },
    FileDelete {
        cid: u64,
        path: String,
    },
    FileRename {
        cid: u64,
        old_path: String,
        new_path: String,
    },
    FileInitUpload {
        cid: u64,
        path: String,
        size: u64,
        #[serde(default)]
        overwrite: bool,
    },
    FileInitDownload {
        cid: u64,
        path: String,
    },
    RtmpPublishInit {
        cid: u64,
        #[serde(default)]
        title: String,
        password: Option<String>,
    },
    RtmpPlayInit {
        cid: u64,
        password: Option<String>,
    },
    RtmpStop {
        cid: u64,
        #[serde(default)]
        reason: String,
    },
    RtmpList {
        cid: Option<u64>,
    },
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ResponsePayload {
    Empty,
    AuthOk {
        member_id: u64,
        session_id: u32,
        voice_port: u16,
        server: WireServerInfo,
        channels: Vec<WireChannelInfo>,
        members: Vec<WireMemberInfo>,
        rtmp_streams: Vec<WireRtmpStreamInfo>,
    },
    Snapshot {
        server: WireServerInfo,
        channels: Vec<WireChannelInfo>,
        members: Vec<WireMemberInfo>,
        rtmp_streams: Vec<WireRtmpStreamInfo>,
    },
    ChannelCreated {
        cid: u64,
    },
    FileList {
        entries: Vec<WireFileEntry>,
    },
    FileTicket {
        ticket: WireFileTicket,
    },
    RtmpTicket {
        ticket: WireRtmpTicket,
    },
    RtmpStreams {
        streams: Vec<WireRtmpStreamInfo>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ServerEvent {
    ServerUpdated {
        server: WireServerInfo,
    },
    ChannelCreated {
        channel: WireChannelInfo,
        invoker_id: Option<u64>,
    },
    ChannelUpdated {
        channel: WireChannelInfo,
        invoker_id: Option<u64>,
    },
    ChannelDeleted {
        cid: u64,
        invoker_id: Option<u64>,
    },
    MemberJoined {
        member: WireMemberInfo,
    },
    MemberUpdated {
        member: WireMemberInfo,
    },
    MemberMoved {
        member_id: u64,
        from_cid: u64,
        to_cid: u64,
        invoker_id: Option<u64>,
    },
    MemberLeft {
        member_id: u64,
        cid: u64,
        reason: String,
        kicked_by: Option<u64>,
    },
    MessageReceived {
        target: WireMessageTarget,
        author_id: u64,
        author_name: String,
        text: String,
        timestamp: u64,
    },
    Poked {
        from_id: u64,
        from_name: String,
        message: String,
    },
    RtmpStreamStarted {
        stream: WireRtmpStreamInfo,
    },
    RtmpStreamStopped {
        cid: u64,
        stream_id: String,
        publisher_id: u64,
        reason: String,
        forced_by: Option<u64>,
    },
    ServerShutdown {
        reason: String,
    },
}
