//! Full 5-tier TS3 permission engine and `permid <-> permsid` registry.
//!
//! Tier evaluation order (lowest to highest priority):
//! 1. `ServerGroup` (negated takes min, otherwise max across groups; `skip` or
//!    `b_client_skip_channelgroup_permissions` skips tiers 3 & 4)
//! 2. `Client` (overrides tier 1; `skip` skips tiers 3 & 4)
//! 3. `Channel` (skipped if `skip_channel` is set)
//! 4. `ChannelGroup` (skipped if `skip_channel` is set)
//! 5. `ChannelClient` (always overrides)

use std::collections::HashMap;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::error::{ServerError, ServerResult};
use crate::model::{Channel, OnlineClient, Permanence};

/// Default ServerGroup IDs matching standard TS3 templates.
pub const SGID_QUERY_ADMIN: u64 = 2;
pub const SGID_SERVER_ADMIN: u64 = 6;
pub const SGID_NORMAL: u64 = 7;
pub const SGID_GUEST: u64 = 8;

/// Default ChannelGroup IDs matching standard TS3 templates.
pub const CGID_CHANNEL_ADMIN: u64 = 5;
pub const CGID_OPERATOR: u64 = 6;
pub const CGID_VOICE: u64 = 7;
pub const CGID_GUEST: u64 = 8;

/// A single permission assignment entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermEntry {
    pub permid: u16,
    pub value: i32,
    pub negated: bool,
    pub skip: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct PermDef {
    pub id: u16,
    pub name: &'static str,
    pub desc: &'static str,
}

pub mod permid {
    pub const B_VIRTUALSERVER_INFO_VIEW: u16 = 24;
    pub const B_VIRTUALSERVER_CONNECTIONINFO_VIEW: u16 = 25;
    pub const B_VIRTUALSERVER_CHANNEL_LIST: u16 = 26;
    pub const B_VIRTUALSERVER_CHANNEL_SEARCH: u16 = 27;
    pub const B_VIRTUALSERVER_CLIENT_LIST: u16 = 28;
    pub const B_VIRTUALSERVER_CLIENT_SEARCH: u16 = 29;
    pub const B_VIRTUALSERVER_CLIENT_DBLIST: u16 = 30;
    pub const B_VIRTUALSERVER_CLIENT_DBSEARCH: u16 = 31;
    pub const B_VIRTUALSERVER_CLIENT_DBINFO: u16 = 32;
    pub const B_VIRTUALSERVER_CLIENT_DBMODIFY: u16 = 33;
    pub const B_VIRTUALSERVER_CLIENT_DBDELETE: u16 = 34;
    pub const B_VIRTUALSERVER_MODIFY_NAME: u16 = 35;
    pub const B_VIRTUALSERVER_MODIFY_PASSWORD: u16 = 45;
    pub const B_VIRTUALSERVER_MODIFY_HOSTBANNER: u16 = 47;
    pub const B_VIRTUALSERVER_TOKEN_LIST: u16 = 38;
    pub const B_VIRTUALSERVER_TOKEN_ADD: u16 = 39;
    pub const B_VIRTUALSERVER_TOKEN_USE: u16 = 40;
    pub const B_VIRTUALSERVER_TOKEN_DELETE: u16 = 41;
    pub const B_VIRTUALSERVER_SNAPSHOT_CREATE: u16 = 48;
    pub const B_VIRTUALSERVER_SNAPSHOT_DEPLOY: u16 = 49;
    pub const B_VIRTUALSERVER_SERVERTEMPPASSWORD_ADD: u16 = 50;
    pub const B_VIRTUALSERVER_SERVERTEMPPASSWORD_LIST: u16 = 51;
    pub const B_VIRTUALSERVER_SERVERTEMPPASSWORD_DEL: u16 = 52;
    pub const B_VIRTUALSERVER_MODIFY_SETTINGS: u16 = 53;

    pub const B_CHANNEL_CREATE_PERMANENT: u16 = 74;
    pub const B_CHANNEL_CREATE_SEMI_PERMANENT: u16 = 75;
    pub const B_CHANNEL_CREATE_TEMPORARY: u16 = 76;
    pub const B_CHANNEL_MODIFY_PARENT: u16 = 82;
    pub const B_CHANNEL_MODIFY_NAME: u16 = 83;
    pub const B_CHANNEL_MODIFY_TOPIC: u16 = 84;
    pub const B_CHANNEL_MODIFY_DESCRIPTION: u16 = 85;
    pub const B_CHANNEL_MODIFY_PASSWORD: u16 = 86;
    pub const B_CHANNEL_MODIFY_CODEC: u16 = 87;
    pub const B_CHANNEL_MODIFY_SORTORDER: u16 = 88;
    pub const B_CHANNEL_MODIFY_NEEDED_TALK_POWER: u16 = 89;
    pub const I_CHANNEL_MODIFY_POWER: u16 = 90;
    pub const I_CHANNEL_NEEDED_MODIFY_POWER: u16 = 91;
    pub const B_CHANNEL_DELETE_PERMANENT: u16 = 97;
    pub const B_CHANNEL_DELETE_SEMI_PERMANENT: u16 = 98;
    pub const B_CHANNEL_DELETE_TEMPORARY: u16 = 99;
    pub const I_CHANNEL_DELETE_POWER: u16 = 100;
    pub const I_CHANNEL_NEEDED_DELETE_POWER: u16 = 101;
    pub const I_CHANNEL_SUBSCRIBE_POWER: u16 = 112;
    pub const I_CHANNEL_NEEDED_SUBSCRIBE_POWER: u16 = 113;

    pub const I_ICON_ID: u16 = 146;
    pub const B_VIRTUALSERVER_SERVERGROUP_LIST: u16 = 154;
    pub const B_VIRTUALSERVER_SERVERGROUP_PERMISSION_LIST: u16 = 155;
    pub const B_VIRTUALSERVER_SERVERGROUP_CLIENT_LIST: u16 = 156;
    pub const B_VIRTUALSERVER_CHANNELGROUP_LIST: u16 = 157;
    pub const B_VIRTUALSERVER_CHANNELGROUP_PERMISSION_LIST: u16 = 158;
    pub const B_VIRTUALSERVER_CHANNELGROUP_CLIENT_LIST: u16 = 159;
    pub const B_VIRTUALSERVER_SERVERGROUP_CREATE: u16 = 163;
    pub const B_VIRTUALSERVER_SERVERGROUP_DELETE: u16 = 164;
    pub const I_GROUP_MEMBER_ADD_POWER: u16 = 165;
    pub const I_GROUP_NEEDED_MEMBER_ADD_POWER: u16 = 166;
    pub const I_GROUP_MEMBER_REMOVE_POWER: u16 = 167;
    pub const I_GROUP_NEEDED_MEMBER_REMOVE_POWER: u16 = 168;
    pub const I_GROUP_MODIFY_POWER: u16 = 169;
    pub const I_GROUP_NEEDED_MODIFY_POWER: u16 = 170;
    pub const I_PERMISSION_MODIFY_POWER: u16 = 175;
    pub const B_CLIENT_SKIP_CHANNELGROUP_PERMISSIONS: u16 = 182;

    pub const I_CLIENT_KICK_FROM_SERVER_POWER: u16 = 200;
    pub const I_CLIENT_NEEDED_KICK_FROM_SERVER_POWER: u16 = 201;
    pub const I_CLIENT_KICK_FROM_CHANNEL_POWER: u16 = 202;
    pub const I_CLIENT_NEEDED_KICK_FROM_CHANNEL_POWER: u16 = 203;
    pub const I_CLIENT_BAN_POWER: u16 = 204;
    pub const I_CLIENT_NEEDED_BAN_POWER: u16 = 205;
    pub const I_CLIENT_MOVE_POWER: u16 = 206;
    pub const I_CLIENT_NEEDED_MOVE_POWER: u16 = 207;
    pub const I_CLIENT_COMPLAIN_POWER: u16 = 208;
    pub const I_CLIENT_NEEDED_COMPLAIN_POWER: u16 = 209;
    pub const B_CLIENT_COMPLAIN_LIST: u16 = 210;
    pub const B_CLIENT_COMPLAIN_DELETE_OWN: u16 = 211;
    pub const B_CLIENT_COMPLAIN_DELETE: u16 = 212;
    pub const B_CLIENT_BAN_LIST: u16 = 213;
    pub const B_CLIENT_BAN_CREATE: u16 = 214;
    pub const B_CLIENT_BAN_DELETE_OWN: u16 = 215;
    pub const B_CLIENT_BAN_DELETE: u16 = 216;
    pub const I_CLIENT_BAN_MAX_BANTIME: u16 = 217;
    pub const B_CLIENT_SERVER_TEXTMESSAGE_SEND: u16 = 218;
    pub const B_CLIENT_CHANNEL_TEXTMESSAGE_SEND: u16 = 219;
    pub const B_CLIENT_PRIVATE_TEXTMESSAGE_SEND: u16 = 220;
    pub const B_CLIENT_OFFLINE_TEXTMESSAGE_SEND: u16 = 222;
    pub const I_CLIENT_TALK_POWER: u16 = 223;
    pub const I_CLIENT_NEEDED_TALK_POWER: u16 = 224;
    pub const I_CLIENT_POKE_POWER: u16 = 225;
    pub const I_CLIENT_NEEDED_POKE_POWER: u16 = 226;
    pub const B_CLIENT_IS_TALKER: u16 = 227;
    pub const I_CLIENT_WHISPER_POWER: u16 = 228;
    pub const I_CLIENT_NEEDED_WHISPER_POWER: u16 = 229;

    pub const I_FT_FILE_UPLOAD_POWER: u16 = 237;
    pub const I_FT_NEEDED_FILE_UPLOAD_POWER: u16 = 238;
    pub const I_FT_FILE_DOWNLOAD_POWER: u16 = 239;
    pub const I_FT_NEEDED_FILE_DOWNLOAD_POWER: u16 = 240;
    pub const I_FT_FILE_DELETE_POWER: u16 = 241;
    pub const I_FT_NEEDED_FILE_DELETE_POWER: u16 = 242;
    pub const I_FT_FILE_RENAME_POWER: u16 = 243;
    pub const I_FT_NEEDED_FILE_RENAME_POWER: u16 = 244;
    pub const I_FT_FILE_BROWSE_POWER: u16 = 245;
    pub const I_FT_NEEDED_FILE_BROWSE_POWER: u16 = 246;
    pub const I_FT_DIRECTORY_CREATE_POWER: u16 = 247;
    pub const I_FT_NEEDED_DIRECTORY_CREATE_POWER: u16 = 248;

    pub const B_CLIENT_CREATE_MODIFY_SERVERQUERY_LOGIN: u16 = 260;
    pub const B_SERVERQUERY_LOGIN: u16 = 261;
    pub const B_RTMP_STREAM_PUBLISH: u16 = 262;
    pub const B_RTMP_STREAM_FORCE_STOP: u16 = 263;
}

use permid::*;

const PERM_DEFS: &[PermDef] = &[
    PermDef { id: B_VIRTUALSERVER_INFO_VIEW, name: "b_virtualserver_info_view", desc: "Retrieve virtual server information" },
    PermDef { id: B_VIRTUALSERVER_CONNECTIONINFO_VIEW, name: "b_virtualserver_connectioninfo_view", desc: "Retrieve virtual server connection information" },
    PermDef { id: B_VIRTUALSERVER_CHANNEL_LIST, name: "b_virtualserver_channel_list", desc: "List channels on a virtual server" },
    PermDef { id: B_VIRTUALSERVER_CHANNEL_SEARCH, name: "b_virtualserver_channel_search", desc: "Search for channels on a virtual server" },
    PermDef { id: B_VIRTUALSERVER_CLIENT_LIST, name: "b_virtualserver_client_list", desc: "List clients online on a virtual server" },
    PermDef { id: B_VIRTUALSERVER_CLIENT_SEARCH, name: "b_virtualserver_client_search", desc: "Search for clients online on a virtual server" },
    PermDef { id: B_VIRTUALSERVER_CLIENT_DBLIST, name: "b_virtualserver_client_dblist", desc: "List client identities known by the virtual server" },
    PermDef { id: B_VIRTUALSERVER_CLIENT_DBSEARCH, name: "b_virtualserver_client_dbsearch", desc: "Search for client identities known by the virtual server" },
    PermDef { id: B_VIRTUALSERVER_CLIENT_DBINFO, name: "b_virtualserver_client_dbinfo", desc: "Retrieve client information" },
    PermDef { id: B_VIRTUALSERVER_CLIENT_DBMODIFY, name: "b_virtualserver_client_dbmodify", desc: "Modify client database entries" },
    PermDef { id: B_VIRTUALSERVER_CLIENT_DBDELETE, name: "b_virtualserver_client_dbdelete", desc: "Delete client database entries" },
    PermDef { id: B_VIRTUALSERVER_MODIFY_NAME, name: "b_virtualserver_modify_name", desc: "Modify virtual server name" },
    PermDef { id: B_VIRTUALSERVER_MODIFY_PASSWORD, name: "b_virtualserver_modify_password", desc: "Modify virtual server password" },
    PermDef { id: B_VIRTUALSERVER_MODIFY_HOSTBANNER, name: "b_virtualserver_modify_hostbanner", desc: "Modify virtual server hostbanner" },
    PermDef { id: B_VIRTUALSERVER_TOKEN_LIST, name: "b_virtualserver_token_list", desc: "List privilege keys available" },
    PermDef { id: B_VIRTUALSERVER_TOKEN_ADD, name: "b_virtualserver_token_add", desc: "Create new privilege keys" },
    PermDef { id: B_VIRTUALSERVER_TOKEN_USE, name: "b_virtualserver_token_use", desc: "Use a privilege key to gain access to groups" },
    PermDef { id: B_VIRTUALSERVER_TOKEN_DELETE, name: "b_virtualserver_token_delete", desc: "Delete a privilege key" },
    PermDef { id: B_VIRTUALSERVER_SNAPSHOT_CREATE, name: "b_virtualserver_snapshot_create", desc: "Create server snapshots" },
    PermDef { id: B_VIRTUALSERVER_SNAPSHOT_DEPLOY, name: "b_virtualserver_snapshot_deploy", desc: "Deploy server snapshots" },
    PermDef { id: B_VIRTUALSERVER_SERVERTEMPPASSWORD_ADD, name: "b_virtualserver_servertemppassword_add", desc: "Create temporary server passwords" },
    PermDef { id: B_VIRTUALSERVER_SERVERTEMPPASSWORD_LIST, name: "b_virtualserver_servertemppassword_list", desc: "List temporary server passwords" },
    PermDef { id: B_VIRTUALSERVER_SERVERTEMPPASSWORD_DEL, name: "b_virtualserver_servertemppassword_del", desc: "Delete temporary server passwords" },
    PermDef { id: B_VIRTUALSERVER_MODIFY_SETTINGS, name: "b_virtualserver_modify_settings", desc: "Modify virtual server settings" },
    PermDef { id: B_CHANNEL_CREATE_PERMANENT, name: "b_channel_create_permanent", desc: "Create permanent channels" },
    PermDef { id: B_CHANNEL_CREATE_SEMI_PERMANENT, name: "b_channel_create_semi_permanent", desc: "Create semi-permanent channels" },
    PermDef { id: B_CHANNEL_CREATE_TEMPORARY, name: "b_channel_create_temporary", desc: "Create temporary channels" },
    PermDef { id: B_CHANNEL_MODIFY_PARENT, name: "b_channel_modify_parent", desc: "Move channels" },
    PermDef { id: B_CHANNEL_MODIFY_NAME, name: "b_channel_modify_name", desc: "Modify channel name" },
    PermDef { id: B_CHANNEL_MODIFY_TOPIC, name: "b_channel_modify_topic", desc: "Modify channel topic" },
    PermDef { id: B_CHANNEL_MODIFY_DESCRIPTION, name: "b_channel_modify_description", desc: "Modify channel description" },
    PermDef { id: B_CHANNEL_MODIFY_PASSWORD, name: "b_channel_modify_password", desc: "Modify channel password" },
    PermDef { id: B_CHANNEL_MODIFY_CODEC, name: "b_channel_modify_codec", desc: "Modify channel codec" },
    PermDef { id: B_CHANNEL_MODIFY_SORTORDER, name: "b_channel_modify_sortorder", desc: "Modify channel sort order" },
    PermDef { id: B_CHANNEL_MODIFY_NEEDED_TALK_POWER, name: "b_channel_modify_needed_talk_power", desc: "Change needed channel talk power" },
    PermDef { id: I_CHANNEL_MODIFY_POWER, name: "i_channel_modify_power", desc: "Channel modify power" },
    PermDef { id: I_CHANNEL_NEEDED_MODIFY_POWER, name: "i_channel_needed_modify_power", desc: "Needed channel modify power" },
    PermDef { id: B_CHANNEL_DELETE_PERMANENT, name: "b_channel_delete_permanent", desc: "Delete permanent channels" },
    PermDef { id: B_CHANNEL_DELETE_SEMI_PERMANENT, name: "b_channel_delete_semi_permanent", desc: "Delete semi-permanent channels" },
    PermDef { id: B_CHANNEL_DELETE_TEMPORARY, name: "b_channel_delete_temporary", desc: "Delete temporary channels" },
    PermDef { id: I_CHANNEL_DELETE_POWER, name: "i_channel_delete_power", desc: "Delete channel power" },
    PermDef { id: I_CHANNEL_NEEDED_DELETE_POWER, name: "i_channel_needed_delete_power", desc: "Needed delete channel power" },
    PermDef { id: I_CHANNEL_SUBSCRIBE_POWER, name: "i_channel_subscribe_power", desc: "Channel subscribe power" },
    PermDef { id: I_CHANNEL_NEEDED_SUBSCRIBE_POWER, name: "i_channel_needed_subscribe_power", desc: "Needed channel subscribe power" },
    PermDef { id: I_ICON_ID, name: "i_icon_id", desc: "Group/channel/client icon identifier" },
    PermDef { id: B_VIRTUALSERVER_SERVERGROUP_LIST, name: "b_virtualserver_servergroup_list", desc: "List server groups" },
    PermDef { id: B_VIRTUALSERVER_SERVERGROUP_PERMISSION_LIST, name: "b_virtualserver_servergroup_permission_list", desc: "List server group permissions" },
    PermDef { id: B_VIRTUALSERVER_SERVERGROUP_CLIENT_LIST, name: "b_virtualserver_servergroup_client_list", desc: "List clients from a server group" },
    PermDef { id: B_VIRTUALSERVER_CHANNELGROUP_LIST, name: "b_virtualserver_channelgroup_list", desc: "List channel groups" },
    PermDef { id: B_VIRTUALSERVER_CHANNELGROUP_PERMISSION_LIST, name: "b_virtualserver_channelgroup_permission_list", desc: "List channel group permissions" },
    PermDef { id: B_VIRTUALSERVER_CHANNELGROUP_CLIENT_LIST, name: "b_virtualserver_channelgroup_client_list", desc: "List clients from a channel group" },
    PermDef { id: B_VIRTUALSERVER_SERVERGROUP_CREATE, name: "b_virtualserver_servergroup_create", desc: "Create server groups" },
    PermDef { id: B_VIRTUALSERVER_SERVERGROUP_DELETE, name: "b_virtualserver_servergroup_delete", desc: "Delete server groups" },
    PermDef { id: I_GROUP_MEMBER_ADD_POWER, name: "i_group_member_add_power", desc: "Group member add power" },
    PermDef { id: I_GROUP_NEEDED_MEMBER_ADD_POWER, name: "i_group_needed_member_add_power", desc: "Needed group member add power" },
    PermDef { id: I_GROUP_MEMBER_REMOVE_POWER, name: "i_group_member_remove_power", desc: "Group member delete power" },
    PermDef { id: I_GROUP_NEEDED_MEMBER_REMOVE_POWER, name: "i_group_needed_member_remove_power", desc: "Needed group member delete power" },
    PermDef { id: I_GROUP_MODIFY_POWER, name: "i_group_modify_power", desc: "Group modify power" },
    PermDef { id: I_GROUP_NEEDED_MODIFY_POWER, name: "i_group_needed_modify_power", desc: "Needed group modify power" },
    PermDef { id: I_PERMISSION_MODIFY_POWER, name: "i_permission_modify_power", desc: "Permission modify power" },
    PermDef { id: B_CLIENT_SKIP_CHANNELGROUP_PERMISSIONS, name: "b_client_skip_channelgroup_permissions", desc: "Ignore channel group permissions" },
    PermDef { id: I_CLIENT_KICK_FROM_SERVER_POWER, name: "i_client_kick_from_server_power", desc: "Client kick power from server" },
    PermDef { id: I_CLIENT_NEEDED_KICK_FROM_SERVER_POWER, name: "i_client_needed_kick_from_server_power", desc: "Needed client kick power from server" },
    PermDef { id: I_CLIENT_KICK_FROM_CHANNEL_POWER, name: "i_client_kick_from_channel_power", desc: "Client kick power from channel" },
    PermDef { id: I_CLIENT_NEEDED_KICK_FROM_CHANNEL_POWER, name: "i_client_needed_kick_from_channel_power", desc: "Needed client kick power from channel" },
    PermDef { id: I_CLIENT_BAN_POWER, name: "i_client_ban_power", desc: "Client ban power" },
    PermDef { id: I_CLIENT_NEEDED_BAN_POWER, name: "i_client_needed_ban_power", desc: "Needed client ban power" },
    PermDef { id: I_CLIENT_MOVE_POWER, name: "i_client_move_power", desc: "Client move power" },
    PermDef { id: I_CLIENT_NEEDED_MOVE_POWER, name: "i_client_needed_move_power", desc: "Needed client move power" },
    PermDef { id: I_CLIENT_COMPLAIN_POWER, name: "i_client_complain_power", desc: "Complain power" },
    PermDef { id: I_CLIENT_NEEDED_COMPLAIN_POWER, name: "i_client_needed_complain_power", desc: "Needed complain power" },
    PermDef { id: B_CLIENT_COMPLAIN_LIST, name: "b_client_complain_list", desc: "Show complain list" },
    PermDef { id: B_CLIENT_COMPLAIN_DELETE_OWN, name: "b_client_complain_delete_own", desc: "Delete own complains" },
    PermDef { id: B_CLIENT_COMPLAIN_DELETE, name: "b_client_complain_delete", desc: "Delete complains" },
    PermDef { id: B_CLIENT_BAN_LIST, name: "b_client_ban_list", desc: "Show banlist" },
    PermDef { id: B_CLIENT_BAN_CREATE, name: "b_client_ban_create", desc: "Add a ban" },
    PermDef { id: B_CLIENT_BAN_DELETE_OWN, name: "b_client_ban_delete_own", desc: "Delete own bans" },
    PermDef { id: B_CLIENT_BAN_DELETE, name: "b_client_ban_delete", desc: "Delete bans" },
    PermDef { id: I_CLIENT_BAN_MAX_BANTIME, name: "i_client_ban_max_bantime", desc: "Max bantime" },
    PermDef { id: B_CLIENT_SERVER_TEXTMESSAGE_SEND, name: "b_client_server_textmessage_send", desc: "Send server text messages" },
    PermDef { id: B_CLIENT_CHANNEL_TEXTMESSAGE_SEND, name: "b_client_channel_textmessage_send", desc: "Send channel text messages" },
    PermDef { id: B_CLIENT_PRIVATE_TEXTMESSAGE_SEND, name: "b_client_private_textmessage_send", desc: "Send private text messages" },
    PermDef { id: B_CLIENT_OFFLINE_TEXTMESSAGE_SEND, name: "b_client_offline_textmessage_send", desc: "Send offline messages to clients" },
    PermDef { id: I_CLIENT_TALK_POWER, name: "i_client_talk_power", desc: "Client talk power" },
    PermDef { id: I_CLIENT_NEEDED_TALK_POWER, name: "i_client_needed_talk_power", desc: "Needed client talk power" },
    PermDef { id: I_CLIENT_POKE_POWER, name: "i_client_poke_power", desc: "Client poke power" },
    PermDef { id: I_CLIENT_NEEDED_POKE_POWER, name: "i_client_needed_poke_power", desc: "Needed client poke power" },
    PermDef { id: B_CLIENT_IS_TALKER, name: "b_client_is_talker", desc: "Client is talker in moderated channels" },
    PermDef { id: I_CLIENT_WHISPER_POWER, name: "i_client_whisper_power", desc: "Client whisper power" },
    PermDef { id: I_CLIENT_NEEDED_WHISPER_POWER, name: "i_client_needed_whisper_power", desc: "Client needed whisper power" },
    PermDef { id: I_FT_FILE_UPLOAD_POWER, name: "i_ft_file_upload_power", desc: "File upload power" },
    PermDef { id: I_FT_NEEDED_FILE_UPLOAD_POWER, name: "i_ft_needed_file_upload_power", desc: "Needed file upload power" },
    PermDef { id: I_FT_FILE_DOWNLOAD_POWER, name: "i_ft_file_download_power", desc: "File download power" },
    PermDef { id: I_FT_NEEDED_FILE_DOWNLOAD_POWER, name: "i_ft_needed_file_download_power", desc: "Needed file download power" },
    PermDef { id: I_FT_FILE_DELETE_POWER, name: "i_ft_file_delete_power", desc: "File delete power" },
    PermDef { id: I_FT_NEEDED_FILE_DELETE_POWER, name: "i_ft_needed_file_delete_power", desc: "Needed file delete power" },
    PermDef { id: I_FT_FILE_RENAME_POWER, name: "i_ft_file_rename_power", desc: "File rename power" },
    PermDef { id: I_FT_NEEDED_FILE_RENAME_POWER, name: "i_ft_needed_file_rename_power", desc: "Needed file rename power" },
    PermDef { id: I_FT_FILE_BROWSE_POWER, name: "i_ft_file_browse_power", desc: "File browse power" },
    PermDef { id: I_FT_NEEDED_FILE_BROWSE_POWER, name: "i_ft_needed_file_browse_power", desc: "Needed file browse power" },
    PermDef { id: I_FT_DIRECTORY_CREATE_POWER, name: "i_ft_directory_create_power", desc: "Create directory power" },
    PermDef { id: I_FT_NEEDED_DIRECTORY_CREATE_POWER, name: "i_ft_needed_directory_create_power", desc: "Needed create directory power" },
    PermDef { id: B_CLIENT_CREATE_MODIFY_SERVERQUERY_LOGIN, name: "b_client_create_modify_serverquery_login", desc: "Create or modify ServerQuery logins" },
    PermDef { id: B_SERVERQUERY_LOGIN, name: "b_serverquery_login", desc: "Login to ServerQuery" },
    PermDef { id: B_RTMP_STREAM_PUBLISH, name: "b_rtmp_stream_publish", desc: "Publish RTMP stream in current channel" },
    PermDef { id: B_RTMP_STREAM_FORCE_STOP, name: "b_rtmp_stream_force_stop", desc: "Force-stop active RTMP stream" },
];

static BY_NAME: OnceLock<HashMap<&'static str, u16>> = OnceLock::new();
static BY_ID: OnceLock<HashMap<u16, &'static PermDef>> = OnceLock::new();

pub fn all_perm_defs() -> &'static [PermDef] {
    PERM_DEFS
}

pub fn permid_by_name(name: &str) -> Option<u16> {
    let map = BY_NAME.get_or_init(|| PERM_DEFS.iter().map(|d| (d.name, d.id)).collect());
    map.get(name).copied()
}

pub fn permname_by_id(id: u16) -> Option<&'static str> {
    let map = BY_ID.get_or_init(|| PERM_DEFS.iter().map(|d| (d.id, d)).collect());
    map.get(&id).map(|d| d.name)
}

pub fn resolve_permid_arg(permid: Option<u16>, permsid: Option<&str>) -> ServerResult<u16> {
    if let Some(id) = permid {
        return Ok(id);
    }
    if let Some(sid) = permsid {
        return permid_by_name(sid)
            .ok_or_else(|| ServerError::invalid_param(format!("unknown permission {sid}")));
    }
    Err(ServerError::invalid_param("missing permid or permsid"))
}

/// 5-tier permission tables stored in memory and mirrored to Storage.
#[derive(Debug, Clone, Default)]
pub struct PermissionStore {
    pub server_group: HashMap<u64, HashMap<u16, PermEntry>>,
    pub client: HashMap<u64, HashMap<u16, PermEntry>>,
    pub channel: HashMap<u64, HashMap<u16, PermEntry>>,
    pub channel_group: HashMap<u64, HashMap<u16, PermEntry>>,
    pub channel_client: HashMap<(u64, u64), HashMap<u16, PermEntry>>,
}

impl PermissionStore {
    /// Evaluate a permission across the 5 TS3 tiers for a client in a channel.
    pub fn resolve(
        &self,
        cldbid: u64,
        server_groups: &[u64],
        cid: u64,
        channel_group: u64,
        perm: u16,
    ) -> Option<i32> {
        let global_skip = if perm != B_CLIENT_SKIP_CHANNELGROUP_PERMISSIONS {
            self.resolve_tier1_2(
                cldbid,
                server_groups,
                B_CLIENT_SKIP_CHANNELGROUP_PERMISSIONS,
            )
            .0
            .unwrap_or(0)
                > 0
        } else {
            false
        };

        let (mut value, mut skip_channel) = self.resolve_tier1_2(cldbid, server_groups, perm);
        skip_channel |= global_skip;

        if !skip_channel {
            // Tier 3: Channel
            if let Some(entry) = self.channel.get(&cid).and_then(|m| m.get(&perm)) {
                value = Some(entry.value);
            }
            // Tier 4: ChannelGroup
            if let Some(entry) = self
                .channel_group
                .get(&channel_group)
                .and_then(|m| m.get(&perm))
            {
                value = Some(entry.value);
            }
        }

        // Tier 5: ChannelClient (always overrides)
        if let Some(entry) = self
            .channel_client
            .get(&(cid, cldbid))
            .and_then(|m| m.get(&perm))
        {
            value = Some(entry.value);
        }

        value
    }

    fn resolve_tier1_2(
        &self,
        cldbid: u64,
        server_groups: &[u64],
        perm: u16,
    ) -> (Option<i32>, bool) {
        // Tier 1: ServerGroups
        let mut group_entries: Vec<PermEntry> = Vec::new();
        for sgid in server_groups {
            if let Some(e) = self.server_group.get(sgid).and_then(|m| m.get(&perm)) {
                group_entries.push(*e);
            }
        }
        let mut value = if group_entries.is_empty() {
            None
        } else if group_entries.iter().any(|e| e.negated) {
            group_entries
                .iter()
                .filter(|e| e.negated)
                .map(|e| e.value)
                .min()
        } else {
            group_entries.iter().map(|e| e.value).max()
        };
        let mut skip = group_entries.iter().any(|e| e.skip);

        // Tier 2: Client
        if let Some(entry) = self.client.get(&cldbid).and_then(|m| m.get(&perm)) {
            value = Some(entry.value);
            skip |= entry.skip;
        }
        (value, skip)
    }

    pub fn resolve_or_zero(
        &self,
        cldbid: u64,
        server_groups: &[u64],
        cid: u64,
        channel_group: u64,
        perm: u16,
    ) -> i32 {
        self.resolve(cldbid, server_groups, cid, channel_group, perm)
            .unwrap_or(0)
    }

    pub fn has_bool(
        &self,
        cldbid: u64,
        server_groups: &[u64],
        cid: u64,
        channel_group: u64,
        perm: u16,
    ) -> bool {
        self.resolve_or_zero(cldbid, server_groups, cid, channel_group, perm) > 0
    }
}

/// Seed default permissions for initial ServerGroups & ChannelGroups.
pub fn default_seed_permissions() -> PermissionStore {
    let mut store = PermissionStore::default();

    let add_sg = |store: &mut PermissionStore, sgid: u64, id: u16, val: i32, skip: bool| {
        store.server_group.entry(sgid).or_default().insert(
            id,
            PermEntry {
                permid: id,
                value: val,
                negated: false,
                skip,
            },
        );
    };
    let add_cg = |store: &mut PermissionStore, cgid: u64, id: u16, val: i32| {
        store.channel_group.entry(cgid).or_default().insert(
            id,
            PermEntry {
                permid: id,
                value: val,
                negated: false,
                skip: false,
            },
        );
    };

    // ServerQuery Admin (2) & Server Admin (6): full 100/75 powers + skip channel groups.
    for sgid in [SGID_QUERY_ADMIN, SGID_SERVER_ADMIN] {
        let p = if sgid == SGID_QUERY_ADMIN { 100 } else { 75 };
        add_sg(&mut store, sgid, B_CLIENT_SKIP_CHANNELGROUP_PERMISSIONS, 1, false);
        for d in PERM_DEFS {
            if d.id == I_ICON_ID || d.id == B_CLIENT_SKIP_CHANNELGROUP_PERMISSIONS {
                continue;
            }
            if d.name.starts_with("b_") {
                add_sg(&mut store, sgid, d.id, 1, true);
            } else if d.id == I_CLIENT_BAN_MAX_BANTIME {
                add_sg(&mut store, sgid, d.id, -1, true);
            } else if d.name.starts_with("i_") {
                add_sg(&mut store, sgid, d.id, p, true);
            }
        }
    }

    // Normal (7)
    for &b in &[
        B_VIRTUALSERVER_INFO_VIEW,
        B_VIRTUALSERVER_CHANNEL_LIST,
        B_VIRTUALSERVER_CHANNEL_SEARCH,
        B_VIRTUALSERVER_CLIENT_LIST,
        B_VIRTUALSERVER_CLIENT_SEARCH,
        B_VIRTUALSERVER_SERVERGROUP_LIST,
        B_VIRTUALSERVER_CHANNELGROUP_LIST,
        B_VIRTUALSERVER_TOKEN_USE,
        B_CHANNEL_CREATE_SEMI_PERMANENT,
        B_CHANNEL_CREATE_TEMPORARY,
        B_CLIENT_CHANNEL_TEXTMESSAGE_SEND,
        B_CLIENT_PRIVATE_TEXTMESSAGE_SEND,
        B_CLIENT_SERVER_TEXTMESSAGE_SEND,
        B_CLIENT_OFFLINE_TEXTMESSAGE_SEND,
        B_CLIENT_COMPLAIN_DELETE_OWN,
        B_RTMP_STREAM_PUBLISH,
    ] {
        add_sg(&mut store, SGID_NORMAL, b, 1, false);
    }
    add_sg(&mut store, SGID_NORMAL, I_CHANNEL_SUBSCRIBE_POWER, 50, false);
    add_sg(&mut store, SGID_NORMAL, I_CLIENT_POKE_POWER, 50, false);
    add_sg(&mut store, SGID_NORMAL, I_CLIENT_WHISPER_POWER, 50, false);
    add_sg(&mut store, SGID_NORMAL, I_CLIENT_NEEDED_WHISPER_POWER, 0, false);
    add_sg(&mut store, SGID_NORMAL, I_CLIENT_COMPLAIN_POWER, 50, false);
    add_sg(&mut store, SGID_NORMAL, I_CLIENT_NEEDED_KICK_FROM_SERVER_POWER, 50, false);
    add_sg(&mut store, SGID_NORMAL, I_CLIENT_NEEDED_KICK_FROM_CHANNEL_POWER, 50, false);
    add_sg(&mut store, SGID_NORMAL, I_CLIENT_NEEDED_MOVE_POWER, 50, false);
    add_sg(&mut store, SGID_NORMAL, I_CLIENT_NEEDED_BAN_POWER, 50, false);
    add_sg(&mut store, SGID_NORMAL, I_FT_FILE_UPLOAD_POWER, 50, false);
    add_sg(&mut store, SGID_NORMAL, I_FT_FILE_DOWNLOAD_POWER, 50, false);
    add_sg(&mut store, SGID_NORMAL, I_FT_FILE_BROWSE_POWER, 50, false);
    add_sg(&mut store, SGID_NORMAL, I_FT_DIRECTORY_CREATE_POWER, 50, false);

    // Guest (8)
    for &b in &[
        B_VIRTUALSERVER_INFO_VIEW,
        B_VIRTUALSERVER_CHANNEL_LIST,
        B_VIRTUALSERVER_CHANNEL_SEARCH,
        B_VIRTUALSERVER_CLIENT_LIST,
        B_VIRTUALSERVER_CLIENT_SEARCH,
        B_VIRTUALSERVER_SERVERGROUP_LIST,
        B_VIRTUALSERVER_CHANNELGROUP_LIST,
        B_VIRTUALSERVER_TOKEN_USE,
        B_CHANNEL_CREATE_TEMPORARY,
        B_CLIENT_CHANNEL_TEXTMESSAGE_SEND,
        B_CLIENT_PRIVATE_TEXTMESSAGE_SEND,
        B_RTMP_STREAM_PUBLISH,
    ] {
        add_sg(&mut store, SGID_GUEST, b, 1, false);
    }
    add_sg(&mut store, SGID_GUEST, I_CHANNEL_SUBSCRIBE_POWER, 25, false);
    add_sg(&mut store, SGID_GUEST, I_CLIENT_POKE_POWER, 25, false);
    add_sg(&mut store, SGID_GUEST, I_CLIENT_WHISPER_POWER, 25, false);
    add_sg(&mut store, SGID_GUEST, I_CLIENT_NEEDED_WHISPER_POWER, 0, false);
    add_sg(&mut store, SGID_GUEST, I_CLIENT_NEEDED_KICK_FROM_SERVER_POWER, 25, false);
    add_sg(&mut store, SGID_GUEST, I_CLIENT_NEEDED_KICK_FROM_CHANNEL_POWER, 25, false);
    add_sg(&mut store, SGID_GUEST, I_CLIENT_NEEDED_MOVE_POWER, 25, false);
    add_sg(&mut store, SGID_GUEST, I_CLIENT_NEEDED_BAN_POWER, 25, false);
    add_sg(&mut store, SGID_GUEST, I_FT_FILE_DOWNLOAD_POWER, 25, false);
    add_sg(&mut store, SGID_GUEST, I_FT_FILE_BROWSE_POWER, 25, false);

    // Channel Admin (5)
    for &b in &[
        B_CHANNEL_MODIFY_NAME,
        B_CHANNEL_MODIFY_TOPIC,
        B_CHANNEL_MODIFY_DESCRIPTION,
        B_CHANNEL_MODIFY_PASSWORD,
        B_CHANNEL_MODIFY_CODEC,
        B_CHANNEL_MODIFY_SORTORDER,
        B_CHANNEL_MODIFY_NEEDED_TALK_POWER,
        B_CHANNEL_DELETE_TEMPORARY,
        B_RTMP_STREAM_PUBLISH,
        B_RTMP_STREAM_FORCE_STOP,
    ] {
        add_cg(&mut store, CGID_CHANNEL_ADMIN, b, 1);
    }
    add_cg(&mut store, CGID_CHANNEL_ADMIN, I_CHANNEL_MODIFY_POWER, 50);
    add_cg(&mut store, CGID_CHANNEL_ADMIN, I_CHANNEL_DELETE_POWER, 50);
    add_cg(&mut store, CGID_CHANNEL_ADMIN, I_CLIENT_TALK_POWER, 50);
    add_cg(&mut store, CGID_CHANNEL_ADMIN, I_CLIENT_KICK_FROM_CHANNEL_POWER, 50);
    add_cg(&mut store, CGID_CHANNEL_ADMIN, I_CLIENT_MOVE_POWER, 50);
    add_cg(&mut store, CGID_CHANNEL_ADMIN, I_GROUP_MEMBER_ADD_POWER, 50);
    add_cg(&mut store, CGID_CHANNEL_ADMIN, I_GROUP_MEMBER_REMOVE_POWER, 50);
    add_cg(&mut store, CGID_CHANNEL_ADMIN, I_GROUP_NEEDED_MEMBER_ADD_POWER, 50);
    add_cg(&mut store, CGID_CHANNEL_ADMIN, I_GROUP_NEEDED_MEMBER_REMOVE_POWER, 50);

    // Operator (6)
    add_cg(&mut store, CGID_OPERATOR, I_CLIENT_TALK_POWER, 25);
    add_cg(&mut store, CGID_OPERATOR, I_CLIENT_KICK_FROM_CHANNEL_POWER, 25);
    add_cg(&mut store, CGID_OPERATOR, I_GROUP_MEMBER_ADD_POWER, 25);
    add_cg(&mut store, CGID_OPERATOR, I_GROUP_NEEDED_MEMBER_ADD_POWER, 50);

    // Voice (7)
    add_cg(&mut store, CGID_VOICE, I_CLIENT_TALK_POWER, 25);

    store
}

/// Effective powers cached on an online client and in [`crate::media::VoiceRouter`].
#[derive(Debug, Clone, Copy)]
pub struct EffectivePowers {
    pub talk_power: i32,
    pub whisper_power: i32,
    pub needed_whisper_power: i32,
    pub kick_server_power: i32,
    pub needed_kick_server_power: i32,
    pub kick_channel_power: i32,
    pub needed_kick_channel_power: i32,
    pub move_power: i32,
    pub needed_move_power: i32,
    pub poke_power: i32,
    pub needed_poke_power: i32,
    pub subscribe_power: i32,
    pub ban_power: i32,
    pub needed_ban_power: i32,
}

/// Actor descriptor supporting both UDP voice clients and ServerQuery sessions.
#[derive(Debug, Clone)]
pub struct ActorContext {
    pub clid: u16,
    pub cldbid: u64,
    pub uid: String,
    pub nickname: String,
    pub cid: u64,
    pub server_groups: Vec<u64>,
    pub channel_group: u64,
    pub is_query: bool,
}

impl From<&OnlineClient> for ActorContext {
    fn from(c: &OnlineClient) -> Self {
        Self {
            clid: c.clid,
            cldbid: c.cldbid,
            uid: c.uid.clone(),
            nickname: c.nickname.clone(),
            cid: c.cid,
            server_groups: c.server_groups.clone(),
            channel_group: c.channel_group,
            is_query: c.client_type != 0,
        }
    }
}

/// Evaluates permissions against the 5-tier [`PermissionStore`].
#[derive(Debug, Default, Clone)]
pub struct PermissionEngine;

impl PermissionEngine {
    pub fn is_admin(server_groups: &[u64]) -> bool {
        server_groups
            .iter()
            .any(|&g| g == SGID_SERVER_ADMIN || g == SGID_QUERY_ADMIN)
    }

    pub fn effective_powers(
        perms: &PermissionStore,
        cldbid: u64,
        server_groups: &[u64],
        cid: u64,
        channel_group: u64,
    ) -> EffectivePowers {
        EffectivePowers {
            talk_power: perms.resolve_or_zero(cldbid, server_groups, cid, channel_group, I_CLIENT_TALK_POWER),
            whisper_power: perms.resolve_or_zero(cldbid, server_groups, cid, channel_group, I_CLIENT_WHISPER_POWER),
            needed_whisper_power: perms.resolve_or_zero(cldbid, server_groups, cid, channel_group, I_CLIENT_NEEDED_WHISPER_POWER),
            kick_server_power: perms.resolve_or_zero(cldbid, server_groups, cid, channel_group, I_CLIENT_KICK_FROM_SERVER_POWER),
            needed_kick_server_power: perms.resolve_or_zero(cldbid, server_groups, cid, channel_group, I_CLIENT_NEEDED_KICK_FROM_SERVER_POWER),
            kick_channel_power: perms.resolve_or_zero(cldbid, server_groups, cid, channel_group, I_CLIENT_KICK_FROM_CHANNEL_POWER),
            needed_kick_channel_power: perms.resolve_or_zero(cldbid, server_groups, cid, channel_group, I_CLIENT_NEEDED_KICK_FROM_CHANNEL_POWER),
            move_power: perms.resolve_or_zero(cldbid, server_groups, cid, channel_group, I_CLIENT_MOVE_POWER),
            needed_move_power: perms.resolve_or_zero(cldbid, server_groups, cid, channel_group, I_CLIENT_NEEDED_MOVE_POWER),
            poke_power: perms.resolve_or_zero(cldbid, server_groups, cid, channel_group, I_CLIENT_POKE_POWER),
            needed_poke_power: perms.resolve_or_zero(cldbid, server_groups, cid, channel_group, I_CLIENT_NEEDED_POKE_POWER),
            subscribe_power: perms.resolve_or_zero(cldbid, server_groups, cid, channel_group, I_CHANNEL_SUBSCRIBE_POWER),
            ban_power: perms.resolve_or_zero(cldbid, server_groups, cid, channel_group, I_CLIENT_BAN_POWER),
            needed_ban_power: perms.resolve_or_zero(cldbid, server_groups, cid, channel_group, I_CLIENT_NEEDED_BAN_POWER),
        }
    }

    pub fn require_bool(perms: &PermissionStore, actor: &ActorContext, perm: u16) -> ServerResult<()> {
        if perms.has_bool(
            actor.cldbid,
            &actor.server_groups,
            actor.cid,
            actor.channel_group,
            perm,
        ) {
            Ok(())
        } else {
            Err(ServerError::permission(perm))
        }
    }

    pub fn check_server_edit(perms: &PermissionStore, actor: &ActorContext) -> ServerResult<()> {
        Self::require_bool(perms, actor, B_VIRTUALSERVER_MODIFY_NAME)
    }

    pub fn check_channel_create(
        perms: &PermissionStore,
        actor: &ActorContext,
        permanence: Permanence,
    ) -> ServerResult<()> {
        let perm = match permanence {
            Permanence::Permanent => B_CHANNEL_CREATE_PERMANENT,
            Permanence::SemiPermanent => B_CHANNEL_CREATE_SEMI_PERMANENT,
            Permanence::Temporary => B_CHANNEL_CREATE_TEMPORARY,
        };
        Self::require_bool(perms, actor, perm)
    }

    pub fn check_channel_edit(
        perms: &PermissionStore,
        actor: &ActorContext,
        channel: &Channel,
    ) -> ServerResult<()> {
        let power = perms.resolve_or_zero(
            actor.cldbid,
            &actor.server_groups,
            channel.cid,
            actor.channel_group,
            I_CHANNEL_MODIFY_POWER,
        );
        let needed = perms
            .channel
            .get(&channel.cid)
            .and_then(|m| m.get(&I_CHANNEL_NEEDED_MODIFY_POWER))
            .map(|e| e.value)
            .unwrap_or(0);
        if power >= needed
            && (power > 0
                || perms.has_bool(
                    actor.cldbid,
                    &actor.server_groups,
                    channel.cid,
                    actor.channel_group,
                    B_CHANNEL_MODIFY_NAME,
                ))
        {
            Ok(())
        } else {
            Err(ServerError::permission(B_CHANNEL_MODIFY_NAME))
        }
    }

    pub fn check_channel_delete(
        perms: &PermissionStore,
        actor: &ActorContext,
        channel: &Channel,
    ) -> ServerResult<()> {
        let bool_perm = match channel.permanence {
            Permanence::Permanent => B_CHANNEL_DELETE_PERMANENT,
            Permanence::SemiPermanent => B_CHANNEL_DELETE_SEMI_PERMANENT,
            Permanence::Temporary => B_CHANNEL_DELETE_TEMPORARY,
        };
        if perms.has_bool(
            actor.cldbid,
            &actor.server_groups,
            channel.cid,
            actor.channel_group,
            bool_perm,
        ) {
            return Ok(());
        }
        Err(ServerError::permission(bool_perm))
    }

    pub fn check_channel_move(perms: &PermissionStore, actor: &ActorContext) -> ServerResult<()> {
        Self::require_bool(perms, actor, B_CHANNEL_MODIFY_PARENT)
    }

    pub fn check_move_other(
        perms: &PermissionStore,
        actor: &ActorContext,
        target: &OnlineClient,
    ) -> ServerResult<()> {
        let a = Self::effective_powers(
            perms,
            actor.cldbid,
            &actor.server_groups,
            actor.cid,
            actor.channel_group,
        );
        let t = Self::effective_powers(
            perms,
            target.cldbid,
            &target.server_groups,
            target.cid,
            target.channel_group,
        );
        if a.move_power >= t.needed_move_power && a.move_power > 0 {
            Ok(())
        } else {
            Err(ServerError::permission(I_CLIENT_MOVE_POWER))
        }
    }

    pub fn check_kick(
        perms: &PermissionStore,
        actor: &ActorContext,
        target: &OnlineClient,
        from_server: bool,
    ) -> ServerResult<()> {
        let a = Self::effective_powers(
            perms,
            actor.cldbid,
            &actor.server_groups,
            actor.cid,
            actor.channel_group,
        );
        let t = Self::effective_powers(
            perms,
            target.cldbid,
            &target.server_groups,
            target.cid,
            target.channel_group,
        );
        if from_server {
            if a.kick_server_power >= t.needed_kick_server_power && a.kick_server_power > 0 {
                Ok(())
            } else {
                Err(ServerError::permission(I_CLIENT_KICK_FROM_SERVER_POWER))
            }
        } else if a.kick_channel_power >= t.needed_kick_channel_power && a.kick_channel_power > 0 {
            Ok(())
        } else {
            Err(ServerError::permission(I_CLIENT_KICK_FROM_CHANNEL_POWER))
        }
    }

    pub fn check_text_message(
        perms: &PermissionStore,
        actor: &ActorContext,
        mode: u8,
    ) -> ServerResult<()> {
        let perm = match mode {
            1 => B_CLIENT_PRIVATE_TEXTMESSAGE_SEND,
            2 => B_CLIENT_CHANNEL_TEXTMESSAGE_SEND,
            _ => B_CLIENT_SERVER_TEXTMESSAGE_SEND,
        };
        Self::require_bool(perms, actor, perm)
    }

    pub fn check_poke(
        perms: &PermissionStore,
        actor: &ActorContext,
        target: &OnlineClient,
    ) -> ServerResult<()> {
        let a = Self::effective_powers(
            perms,
            actor.cldbid,
            &actor.server_groups,
            actor.cid,
            actor.channel_group,
        );
        let t = Self::effective_powers(
            perms,
            target.cldbid,
            &target.server_groups,
            target.cid,
            target.channel_group,
        );
        if a.poke_power >= t.needed_poke_power {
            Ok(())
        } else {
            Err(ServerError::permission(I_CLIENT_POKE_POWER))
        }
    }

    pub fn check_ft(
        perms: &PermissionStore,
        actor: &ActorContext,
        cid: u64,
        power_perm: u16,
        needed_perm: u16,
    ) -> ServerResult<()> {
        let p = perms.resolve_or_zero(
            actor.cldbid,
            &actor.server_groups,
            cid,
            actor.channel_group,
            power_perm,
        );
        let needed = perms
            .channel
            .get(&cid)
            .and_then(|m| m.get(&needed_perm))
            .map(|e| e.value)
            .unwrap_or(0);
        if p >= needed && p > 0 {
            Ok(())
        } else {
            Err(ServerError::permission(power_perm))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn five_tier_resolution_precedence() {
        let mut store = PermissionStore::default();
        let pid = I_CLIENT_TALK_POWER;

        // Tier 1: ServerGroup 7 = 10, ServerGroup 8 = 20 -> max = 20
        store.server_group.entry(7).or_default().insert(
            pid,
            PermEntry { permid: pid, value: 10, negated: false, skip: false },
        );
        store.server_group.entry(8).or_default().insert(
            pid,
            PermEntry { permid: pid, value: 20, negated: false, skip: false },
        );
        assert_eq!(store.resolve(1, &[7, 8], 1, 5, pid), Some(20));

        // Negated in ServerGroup takes min among negated entries.
        store.server_group.entry(9).or_default().insert(
            pid,
            PermEntry { permid: pid, value: -5, negated: true, skip: false },
        );
        assert_eq!(store.resolve(1, &[7, 8, 9], 1, 5, pid), Some(-5));

        // Tier 2 (Client) overrides Tier 1.
        store.client.entry(1).or_default().insert(
            pid,
            PermEntry { permid: pid, value: 30, negated: false, skip: false },
        );
        assert_eq!(store.resolve(1, &[7, 8, 9], 1, 5, pid), Some(30));

        // Tier 3 (Channel) & Tier 4 (ChannelGroup) override Tier 2 when skip=false.
        store.channel.entry(1).or_default().insert(
            pid,
            PermEntry { permid: pid, value: 40, negated: false, skip: false },
        );
        assert_eq!(store.resolve(1, &[7, 8], 1, 5, pid), Some(40));
        store.channel_group.entry(5).or_default().insert(
            pid,
            PermEntry { permid: pid, value: 50, negated: false, skip: false },
        );
        assert_eq!(store.resolve(1, &[7, 8], 1, 5, pid), Some(50));

        // Skip on Client suppresses Tier 3 & 4, returning 30.
        store.client.get_mut(&1).unwrap().get_mut(&pid).unwrap().skip = true;
        assert_eq!(store.resolve(1, &[7, 8], 1, 5, pid), Some(30));

        // Tier 5 (ChannelClient) overrides even when skip=true.
        store.channel_client.entry((1, 1)).or_default().insert(
            pid,
            PermEntry { permid: pid, value: 99, negated: false, skip: false },
        );
        assert_eq!(store.resolve(1, &[7, 8], 1, 5, pid), Some(99));
    }

    #[test]
    fn perm_registry_lookup_roundtrip() {
        let id = permid_by_name("i_icon_id").unwrap();
        assert_eq!(id, I_ICON_ID);
        assert_eq!(permname_by_id(id), Some("i_icon_id"));
    }
}
