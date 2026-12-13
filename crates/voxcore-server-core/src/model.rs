//! Core server data models for VoxCore.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use voxcore_proto::{
    MemberRole, WireChannelInfo, WireFileEntry, WireMemberInfo, WireServerInfo,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerInfo {
    pub uid: String,
    pub name: String,
    pub welcome_message: String,
    pub max_clients: u32,
    pub password_hash: String,
    pub admin_token_hash: String,
    pub created_at: u64,
}

impl Default for ServerInfo {
    fn default() -> Self {
        Self {
            uid: String::new(),
            name: "VoxCore Server".into(),
            welcome_message: "Welcome to VoxCore Server".into(),
            max_clients: 64,
            password_hash: String::new(),
            admin_token_hash: String::new(),
            created_at: 0,
        }
    }
}

impl ServerInfo {
    pub fn to_wire(&self, online_clients: u32) -> WireServerInfo {
        WireServerInfo {
            uid: self.uid.clone(),
            name: self.name.clone(),
            welcome_message: self.welcome_message.clone(),
            max_clients: self.max_clients,
            online_clients,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Channel {
    pub cid: u64,
    pub parent_id: Option<u64>,
    pub name: String,
    pub topic: String,
    pub description: String,
    pub password_hash: String,
    pub is_default: bool,
    pub permanent: bool,
    pub user_limit: u64,
    pub order: u64,
}

impl Channel {
    pub fn to_wire(&self) -> WireChannelInfo {
        WireChannelInfo {
            cid: self.cid,
            parent_id: self.parent_id,
            name: self.name.clone(),
            topic: self.topic.clone(),
            description: self.description.clone(),
            is_default: self.is_default,
            permanent: self.permanent,
            password_protected: !self.password_hash.is_empty(),
            user_limit: self.user_limit,
            order: self.order,
        }
    }
}

#[derive(Debug, Clone)]
pub struct OnlineMember {
    pub member_id: u64,
    pub session_id: u32,
    pub uid: String,
    pub nickname: String,
    pub cid: u64,
    pub role: MemberRole,
    pub input_muted: bool,
    pub output_muted: bool,
    pub peer_ip: IpAddr,
    pub joined_at: u64,
}

impl OnlineMember {
    pub fn to_wire(&self) -> WireMemberInfo {
        WireMemberInfo {
            member_id: self.member_id,
            uid: self.uid.clone(),
            nickname: self.nickname.clone(),
            cid: self.cid,
            role: self.role,
            input_muted: self.input_muted,
            output_muted: self.output_muted,
            joined_at: self.joined_at,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BootstrapInfo {
    pub server_uid: String,
    pub admin_token: String,
}

#[derive(Debug, Clone)]
pub struct ClientAuthParams {
    pub nickname: String,
    pub server_password: String,
    pub admin_token: String,
    pub client_uid: String,
    pub peer_ip: IpAddr,
}

#[derive(Debug, Clone)]
pub struct ClientAuthResult {
    pub member: OnlineMember,
    pub server: WireServerInfo,
    pub channels: Vec<WireChannelInfo>,
    pub members: Vec<WireMemberInfo>,
    pub rtmp_streams: Vec<voxcore_proto::WireRtmpStreamInfo>,
}

#[derive(Debug, Clone, Default)]
pub struct ChannelCreateParams {
    pub name: String,
    pub parent_id: Option<u64>,
    pub topic: String,
    pub description: String,
    pub password: Option<String>,
    pub permanent: bool,
    pub user_limit: u64,
    pub order: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ChannelEditParams {
    pub name: Option<String>,
    pub topic: Option<String>,
    pub description: Option<String>,
    pub password: Option<String>,
    pub permanent: Option<bool>,
    pub user_limit: Option<u64>,
    pub order: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct ServerEditParams {
    pub name: Option<String>,
    pub welcome_message: Option<String>,
    pub max_clients: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct MemberUpdateParams {
    pub nickname: Option<String>,
    pub input_muted: Option<bool>,
    pub output_muted: Option<bool>,
}

pub type FileEntry = WireFileEntry;
