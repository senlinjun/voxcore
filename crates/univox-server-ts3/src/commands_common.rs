//! Shared TS3 command execution & row formatting for UDP client protocol and
//! ServerQuery TCP protocol.

use std::time::{SystemTime, UNIX_EPOCH};

use univox_server_core::{
    all_perm_defs, base64_hash_client_uid, ActorContext, BanRule, Channel,
    ChannelCreateParams, ChannelEditParams, ChannelGroup, ComplainEntry, OfflineMessage,
    OnlineClient, PermScope, Permanence, PrivilegeKey, RtmpStreamInfo, ServerEditParams,
    ServerEngine, ServerError, ServerGroup, ServerInfo, ServerResult, TempPassword,
};
use univox_ts3_proto::{Command, ReasonId, Row, Ts3Error};

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn error_command(
    code: i32,
    msg: &str,
    failed_permid: Option<u16>,
    return_code: Option<&str>,
) -> Command {
    let mut cmd = Command::new("error").param("id", code).param("msg", msg);
    if let Some(pid) = failed_permid {
        cmd = cmd.param("failed_permid", pid);
    }
    if let Some(rc) = return_code {
        cmd = cmd.param("return_code", rc);
    }
    cmd
}

pub fn rtmp_stream_row(s: &RtmpStreamInfo) -> Row {
    vec![
        ("stream_id".into(), s.stream_id.clone()),
        ("cid".into(), s.cid.to_string()),
        ("publisher_clid".into(), s.publisher_clid.to_string()),
        ("publisher_cldbid".into(), s.publisher_cldbid.to_string()),
        ("publisher_uid".into(), s.publisher_uid.clone()),
        ("publisher_nickname".into(), s.publisher_nickname.clone()),
        ("title".into(), s.title.clone()),
        ("has_password".into(), u8::from(s.has_password).to_string()),
        ("viewer_count".into(), s.viewer_count.to_string()),
        ("started_at".into(), s.started_at.to_string()),
    ]
}

pub fn ok_command(return_code: Option<&str>) -> Command {
    error_command(Ts3Error::OK, "ok", None, return_code)
}

pub fn server_err_command(err: &ServerError, return_code: Option<&str>) -> Command {
    error_command(err.code, &err.msg, err.failed_permid, return_code)
}

pub fn join_u64s(vals: &[u64]) -> String {
    vals.iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

pub fn channel_row(ch: &Channel, use_cpid: bool) -> Row {
    let parent_key = if use_cpid { "cpid" } else { "pid" };
    vec![
        ("cid".into(), ch.cid.to_string()),
        (parent_key.into(), ch.pid.to_string()),
        ("channel_order".into(), ch.order.to_string()),
        ("channel_name".into(), ch.name.clone()),
        ("channel_topic".into(), ch.topic.clone()),
        ("channel_description".into(), ch.description.clone()),
        (
            "channel_flag_password".into(),
            u8::from(!ch.password_hash.is_empty()).to_string(),
        ),
        (
            "channel_flag_permanent".into(),
            u8::from(ch.permanence == Permanence::Permanent).to_string(),
        ),
        (
            "channel_flag_semi_permanent".into(),
            u8::from(ch.permanence == Permanence::SemiPermanent).to_string(),
        ),
        (
            "channel_flag_default".into(),
            u8::from(ch.is_default).to_string(),
        ),
        ("channel_codec".into(), ch.codec.to_string()),
        ("channel_codec_quality".into(), ch.codec_quality.to_string()),
        ("channel_maxclients".into(), ch.max_clients.to_string()),
        (
            "channel_maxfamilyclients".into(),
            ch.max_family_clients.to_string(),
        ),
        (
            "channel_needed_talk_power".into(),
            ch.needed_talk_power.to_string(),
        ),
        ("channel_delete_delay".into(), ch.delete_delay.to_string()),
        ("channel_name_phonetic".into(), ch.phonetic_name.clone()),
        ("channel_icon_id".into(), ch.icon_id.to_string()),
        (
            "channel_flag_maxclients_unlimited".into(),
            u8::from(ch.max_clients < 0).to_string(),
        ),
        (
            "channel_flag_maxfamilyclients_unlimited".into(),
            u8::from(ch.max_family_clients < 0).to_string(),
        ),
        (
            "channel_flag_maxfamilyclients_inherited".into(),
            "1".into(),
        ),
        ("channel_codec_latency_factor".into(), "1".into()),
        ("channel_codec_is_unencrypted".into(), "0".into()),
        ("channel_forced_silence".into(), "0".into()),
        ("channel_needed_subscribe_power".into(), "0".into()),
        ("channel_flag_private".into(), "0".into()),
        ("channel_banner_gfx_url".into(), String::new()),
        ("channel_banner_mode".into(), "0".into()),
    ]
}

pub fn build_client_row(c: &OnlineClient, for_enterview: bool, now: u64) -> Row {
    let chan_key = if for_enterview { "ctid" } else { "cid" };
    let mut row = Vec::with_capacity(26);
    if for_enterview {
        row.push(("cfid".into(), "0".into()));
        row.push((chan_key.into(), c.cid.to_string()));
        row.push(("reasonid".into(), "0".into()));
    }
    row.push(("clid".into(), c.clid.to_string()));
    if !for_enterview {
        row.push((chan_key.into(), c.cid.to_string()));
    }
    row.push(("client_database_id".into(), c.cldbid.to_string()));
    row.push(("client_nickname".into(), c.nickname.clone()));
    row.push(("client_type".into(), c.client_type.to_string()));
    row.push(("client_unique_identifier".into(), c.uid.clone()));
    row.push(("client_input_muted".into(), u8::from(c.input_muted).to_string()));
    row.push(("client_output_muted".into(), u8::from(c.output_muted).to_string()));
    row.push((
        "client_input_hardware".into(),
        u8::from(c.input_hardware).to_string(),
    ));
    row.push((
        "client_output_hardware".into(),
        u8::from(c.output_hardware).to_string(),
    ));
    row.push(("client_away".into(), u8::from(c.away).to_string()));
    row.push(("client_away_message".into(), c.away_message.clone()));
    row.push(("client_talk_power".into(), c.talk_power.to_string()));
    row.push((
        "client_talk_request".into(),
        u8::from(c.talk_request_time > 0).to_string(),
    ));
    row.push(("client_talk_request_msg".into(), c.talk_request_msg.clone()));
    row.push((
        "client_is_channel_commander".into(),
        u8::from(c.is_channel_commander).to_string(),
    ));
    row.push((
        "client_is_priority_speaker".into(),
        u8::from(c.is_priority_speaker).to_string(),
    ));
    row.push(("client_is_recording".into(), u8::from(c.is_recording).to_string()));
    row.push(("client_servergroups".into(), join_u64s(&c.server_groups)));
    row.push(("client_channel_group_id".into(), c.channel_group.to_string()));
    row.push(("client_badges".into(), c.badges.clone()));
    row.push(("client_meta_data".into(), c.meta_data.clone()));
    row.push(("client_description".into(), c.description.clone()));
    row.push(("client_flag_avatar".into(), c.avatar_md5.clone()));
    row.push(("client_icon_id".into(), c.icon_id.to_string()));
    row.push(("client_is_talker".into(), "0".into()));
    row.push(("client_is_muted".into(), "0".into()));
    row.push(("client_country".into(), String::new()));
    row.push(("client_nickname_phonetic".into(), String::new()));
    row.push((
        "client_channel_group_inherited_channel_id".into(),
        c.cid.to_string(),
    ));
    row.push(("client_unread_messages".into(), "0".into()));
    row.push(("client_needed_serverquery_view_power".into(), "75".into()));
    row.push(("client_integrations".into(), String::new()));
    row.push(("client_myteamspeak_id".into(), String::new()));
    row.push(("client_myteamspeak_avatar".into(), String::new()));
    row.push(("client_signed_badges".into(), String::new()));
    let idle_ms = now.saturating_sub(c.last_active_at).saturating_mul(1000);
    row.push(("client_idle_time".into(), idle_ms.to_string()));
    row
}

pub fn server_info_row(info: &ServerInfo, server_uid: &str, online: usize) -> Row {
    vec![
        ("virtualserver_id".into(), info.id.to_string()),
        ("virtualserver_unique_identifier".into(), server_uid.into()),
        ("virtualserver_name".into(), info.name.clone()),
        (
            "virtualserver_welcomemessage".into(),
            info.welcome_message.clone(),
        ),
        (
            "virtualserver_maxclients".into(),
            info.max_clients.to_string(),
        ),
        ("virtualserver_clientsonline".into(), online.to_string()),
        (
            "virtualserver_flag_password".into(),
            u8::from(!info.password_hash.is_empty()).to_string(),
        ),
        (
            "virtualserver_needed_identity_security_level".into(),
            info.needed_identity_security_level.to_string(),
        ),
        (
            "virtualserver_codec_encryption_mode".into(),
            info.codec_encryption_mode.to_string(),
        ),
        ("virtualserver_hostmessage".into(), info.hostmessage.clone()),
        (
            "virtualserver_hostmessage_mode".into(),
            info.hostmessage_mode.to_string(),
        ),
        (
            "virtualserver_hostbanner_url".into(),
            info.hostbanner_url.clone(),
        ),
        (
            "virtualserver_hostbanner_gfx_url".into(),
            info.hostbanner_gfx_url.clone(),
        ),
        (
            "virtualserver_hostbanner_gfx_interval".into(),
            info.hostbanner_gfx_interval.to_string(),
        ),
        (
            "virtualserver_hostbanner_mode".into(),
            info.hostbanner_mode.to_string(),
        ),
        ("virtualserver_icon_id".into(), info.icon_id.to_string()),
        ("virtualserver_status".into(), "online".into()),
        ("virtualserver_version".into(), "3.13.8 [Build: 1700000000]".into()),
        ("virtualserver_platform".into(), "Linux".into()),
    ]
}

pub fn server_group_row(g: &ServerGroup) -> Row {
    vec![
        ("sgid".into(), g.sgid.to_string()),
        ("name".into(), g.name.clone()),
        ("type".into(), g.kind.to_string()),
        ("iconid".into(), "0".into()),
        ("savedb".into(), "1".into()),
        ("sortid".into(), g.sort_id.to_string()),
    ]
}

pub fn channel_group_row(g: &ChannelGroup) -> Row {
    vec![
        ("cgid".into(), g.cgid.to_string()),
        ("name".into(), g.name.clone()),
        ("type".into(), g.kind.to_string()),
        ("iconid".into(), "0".into()),
        ("savedb".into(), "1".into()),
        ("sortid".into(), g.sort_id.to_string()),
    ]
}

pub fn ban_row(b: &BanRule) -> Row {
    vec![
        ("banid".into(), b.banid.to_string()),
        ("ip".into(), b.ip.clone()),
        ("name".into(), b.name.clone()),
        ("uid".into(), b.uid.clone()),
        ("lastnickname".into(), b.name.clone()),
        ("created".into(), b.created_at.to_string()),
        ("duration".into(), b.duration_secs.to_string()),
        ("invokername".into(), b.invoker_name.clone()),
        ("invokercldbid".into(), b.invoker_cldbid.to_string()),
        ("invokeruid".into(), b.invoker_uid.clone()),
        ("reason".into(), b.reason.clone()),
        ("enforcements".into(), b.enforcements.to_string()),
    ]
}

pub fn complain_row(c: &ComplainEntry) -> Row {
    vec![
        ("tcldbid".into(), c.tcldbid.to_string()),
        ("tname".into(), c.tname.clone()),
        ("fcldbid".into(), c.fcldbid.to_string()),
        ("fname".into(), c.fname.clone()),
        ("message".into(), c.message.clone()),
        ("timestamp".into(), c.timestamp.to_string()),
    ]
}

pub fn offline_message_row(m: &OfflineMessage, include_body: bool) -> Row {
    let mut row = vec![
        ("msgid".into(), m.msgid.to_string()),
        ("cluid".into(), m.sender_uid.clone()),
        ("subject".into(), m.subject.clone()),
        ("timestamp".into(), m.timestamp.to_string()),
        ("flag_read".into(), u8::from(m.flag_read).to_string()),
    ];
    if include_body {
        row.push(("message".into(), m.message.clone()));
    }
    row
}

pub fn temp_password_row(tp: &TempPassword) -> Row {
    vec![
        ("nickname".into(), String::new()),
        ("uid".into(), String::new()),
        ("desc".into(), tp.desc.clone()),
        ("pw_clear".into(), tp.pw_clear.clone()),
        ("start".into(), tp.start.to_string()),
        ("end".into(), tp.end.to_string()),
        ("tcid".into(), tp.tcid.to_string()),
    ]
}

pub fn privilege_key_row(k: &PrivilegeKey) -> Row {
    vec![
        ("token".into(), k.token.clone()),
        ("token_type".into(), k.token_type.to_string()),
        ("token_id1".into(), k.id1.to_string()),
        ("token_id2".into(), k.id2.to_string()),
        ("token_created".into(), k.created_at.to_string()),
        ("token_description".into(), k.description.clone()),
    ]
}

pub fn client_db_info_row(rec: &univox_server_core::ClientDbRecord) -> Row {
    vec![
        ("client_unique_identifier".into(), rec.uid.clone()),
        ("client_nickname".into(), rec.nickname.clone()),
        ("client_database_id".into(), rec.cldbid.to_string()),
        ("client_created".into(), rec.created_at.to_string()),
        ("client_lastconnected".into(), rec.last_connected.to_string()),
        (
            "client_totalconnections".into(),
            rec.total_connections.to_string(),
        ),
        ("client_flag_avatar".into(), rec.avatar_md5.clone()),
        ("client_description".into(), rec.description.clone()),
        ("client_lastip".into(), rec.last_ip.clone()),
        (
            "client_base64HashClientUID".into(),
            base64_hash_client_uid(&rec.uid),
        ),
    ]
}

pub fn perm_row(entry: univox_server_core::PermEntry, use_sid: bool) -> Row {
    let mut row = Vec::with_capacity(4);
    if use_sid {
        if let Some(name) = ServerEngine::perm_name(entry.permid) {
            row.push(("permsid".into(), name.to_string()));
        } else {
            row.push(("permid".into(), entry.permid.to_string()));
        }
    } else {
        row.push(("permid".into(), entry.permid.to_string()));
    }
    row.push(("permvalue".into(), entry.value.to_string()));
    row.push(("permnegated".into(), u8::from(entry.negated).to_string()));
    row.push(("permskip".into(), u8::from(entry.skip).to_string()));
    row
}

pub fn parse_perm_scope_and_entry(cmd: &Command) -> ServerResult<(u16, i32, bool, bool)> {
    let permid_num = cmd.get("permid").and_then(|v| v.parse::<u16>().ok());
    let permsid = cmd.get("permsid");
    let pid = ServerEngine::resolve_permid_arg(permid_num, permsid)?;
    let val = cmd
        .get("permvalue")
        .and_then(|v| v.parse::<i64>().ok())
        .map(|v| v as i32)
        .ok_or_else(|| ServerError::invalid_param("missing permvalue"))?;
    let negated = cmd.get("permnegated") == Some("1");
    let skip = cmd.get("permskip") == Some("1");
    Ok((pid, val, negated, skip))
}

pub fn parse_perm_del_id(cmd: &Command) -> ServerResult<u16> {
    let permid_num = cmd.get("permid").and_then(|v| v.parse::<u16>().ok());
    let permsid = cmd.get("permsid");
    ServerEngine::resolve_permid_arg(permid_num, permsid)
}

/// Shared execution for common server/channel/group/permission/ban/db commands.
/// Returns `None` if `cmd.name` is transport-specific.
pub async fn exec_shared_command(
    engine: &ServerEngine,
    actor: &ActorContext,
    cmd: &Command,
) -> Option<ServerResult<Vec<Row>>> {
    match cmd.name.as_str() {
        "serverinfo" => {
            let info = engine.server_info().await;
            let boot = engine.bootstrap_info().await;
            let online = engine.online_client_count().await;
            Some(Ok(vec![server_info_row(&info, &boot.server_uid, online)]))
        }
        "serveredit" => {
            let params = ServerEditParams {
                name: cmd.get("virtualserver_name").map(String::from),
                welcome_message: cmd.get("virtualserver_welcomemessage").map(String::from),
                max_clients: cmd
                    .get("virtualserver_maxclients")
                    .and_then(|v| v.parse().ok()),
                password_plain: cmd.get("virtualserver_password").map(String::from),
                needed_identity_security_level: cmd
                    .get("virtualserver_needed_identity_security_level")
                    .and_then(|v| v.parse().ok()),
                codec_encryption_mode: cmd
                    .get("virtualserver_codec_encryption_mode")
                    .and_then(|v| v.parse().ok()),
                hostmessage: cmd.get("virtualserver_hostmessage").map(String::from),
                hostmessage_mode: cmd
                    .get("virtualserver_hostmessage_mode")
                    .and_then(|v| v.parse().ok()),
                hostbanner_url: cmd.get("virtualserver_hostbanner_url").map(String::from),
                hostbanner_gfx_url: cmd
                    .get("virtualserver_hostbanner_gfx_url")
                    .map(String::from),
                hostbanner_gfx_interval: cmd
                    .get("virtualserver_hostbanner_gfx_interval")
                    .and_then(|v| v.parse().ok()),
                hostbanner_mode: cmd
                    .get("virtualserver_hostbanner_mode")
                    .and_then(|v| v.parse().ok()),
                icon_id: cmd
                    .get("virtualserver_icon_id")
                    .and_then(|v| v.parse().ok()),
            };
            Some(engine.server_edit(actor, params).await.map(|()| Vec::new()))
        }
        "channellist" => {
            let channels = engine.channels().await;
            Some(Ok(channels.iter().map(|c| channel_row(c, false)).collect()))
        }
        "channelfind" => {
            let pat = cmd.get("pattern").unwrap_or("");
            let matches = engine.channel_find(pat).await;
            if matches.is_empty() {
                Some(Err(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET)))
            } else {
                Some(Ok(matches
                    .into_iter()
                    .map(|c| vec![("cid".into(), c.cid.to_string()), ("channel_name".into(), c.name)])
                    .collect()))
            }
        }
        "channelcreate" => {
            let permanence = if cmd.get("channel_flag_permanent") == Some("1") {
                Permanence::Permanent
            } else if cmd.get("channel_flag_semi_permanent") == Some("1") {
                Permanence::SemiPermanent
            } else {
                Permanence::Temporary
            };
            let params = ChannelCreateParams {
                name: cmd.get("channel_name").unwrap_or("").to_string(),
                pid: cmd.get("cpid").and_then(|v| v.parse().ok()).unwrap_or(0),
                order: cmd
                    .get("channel_order")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0),
                topic: cmd.get("channel_topic").unwrap_or("").to_string(),
                description: cmd.get("channel_description").unwrap_or("").to_string(),
                password_plain: cmd.get("channel_password").map(String::from),
                permanence,
                is_default: cmd.get("channel_flag_default") == Some("1"),
                codec: cmd.get("channel_codec").and_then(|v| v.parse().ok()),
                codec_quality: cmd
                    .get("channel_codec_quality")
                    .and_then(|v| v.parse().ok()),
                max_clients: cmd.get("channel_maxclients").and_then(|v| v.parse().ok()),
                max_family_clients: cmd
                    .get("channel_maxfamilyclients")
                    .and_then(|v| v.parse().ok()),
                needed_talk_power: cmd
                    .get("channel_needed_talk_power")
                    .and_then(|v| v.parse().ok()),
                delete_delay: cmd
                    .get("channel_delete_delay")
                    .and_then(|v| v.parse().ok()),
                phonetic_name: cmd.get("channel_name_phonetic").unwrap_or("").to_string(),
            };
            Some(
                engine
                    .channel_create(actor, params)
                    .await
                    .map(|cid| vec![vec![("cid".into(), cid.to_string())]]),
            )
        }
        "channeledit" => {
            let Some(cid) = cmd.get("cid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing cid")));
            };
            let permanence = if cmd.get("channel_flag_permanent") == Some("1") {
                Some(Permanence::Permanent)
            } else if cmd.get("channel_flag_semi_permanent") == Some("1") {
                Some(Permanence::SemiPermanent)
            } else if cmd.get("channel_flag_temporary") == Some("1") {
                Some(Permanence::Temporary)
            } else {
                None
            };
            let params = ChannelEditParams {
                name: cmd.get("channel_name").map(String::from),
                order: cmd.get("channel_order").and_then(|v| v.parse().ok()),
                topic: cmd.get("channel_topic").map(String::from),
                description: cmd.get("channel_description").map(String::from),
                password_plain: cmd.get("channel_password").map(String::from),
                permanence,
                is_default: cmd
                    .get("channel_flag_default")
                    .and_then(|v| v.parse::<u8>().ok())
                    .map(|v| v != 0),
                codec: cmd.get("channel_codec").and_then(|v| v.parse().ok()),
                codec_quality: cmd
                    .get("channel_codec_quality")
                    .and_then(|v| v.parse().ok()),
                max_clients: cmd.get("channel_maxclients").and_then(|v| v.parse().ok()),
                max_family_clients: cmd
                    .get("channel_maxfamilyclients")
                    .and_then(|v| v.parse().ok()),
                needed_talk_power: cmd
                    .get("channel_needed_talk_power")
                    .and_then(|v| v.parse().ok()),
                delete_delay: cmd
                    .get("channel_delete_delay")
                    .and_then(|v| v.parse().ok()),
                phonetic_name: cmd.get("channel_name_phonetic").map(String::from),
                icon_id: cmd.get("channel_icon_id").and_then(|v| v.parse().ok()),
            };
            Some(
                engine
                    .channel_edit(actor, cid, params)
                    .await
                    .map(|()| Vec::new()),
            )
        }
        "channeldelete" => {
            let Some(cid) = cmd.get("cid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing cid")));
            };
            let force = cmd.get("force") == Some("1");
            Some(
                engine
                    .channel_delete(actor, cid, force)
                    .await
                    .map(|()| Vec::new()),
            )
        }
        "channelmove" => {
            let Some(cid) = cmd.get("cid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing cid")));
            };
            let new_pid = cmd.get("cpid").and_then(|v| v.parse().ok()).unwrap_or(0);
            let new_order = cmd.get("order").and_then(|v| v.parse().ok()).unwrap_or(0);
            Some(
                engine
                    .channel_move(actor, cid, new_pid, new_order)
                    .await
                    .map(|()| Vec::new()),
            )
        }
        "clientlist" => {
            let now = unix_now();
            let clients = engine.clients().await;
            Some(Ok(clients
                .iter()
                .map(|c| build_client_row(c, false, now))
                .collect()))
        }
        "clientfind" => {
            let pat = cmd.get("pattern").unwrap_or("");
            let matches = engine.client_find(pat).await;
            if matches.is_empty() {
                Some(Err(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET)))
            } else {
                Some(Ok(matches
                    .into_iter()
                    .map(|c| {
                        vec![
                            ("clid".into(), c.clid.to_string()),
                            ("client_nickname".into(), c.nickname),
                            ("client_unique_identifier".into(), c.uid),
                        ]
                    })
                    .collect()))
            }
        }
        "clientmove" => {
            let target_clid = cmd
                .get("clid")
                .and_then(|v| v.parse::<u16>().ok())
                .unwrap_or(actor.clid);
            let Some(cid) = cmd.get("cid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing cid")));
            };
            Some(
                engine
                    .client_move(actor, target_clid, cid, cmd.get("cpw"))
                    .await
                    .map(|()| Vec::new()),
            )
        }
        "clientkick" => {
            let Some(target_clid) = cmd.get("clid").and_then(|v| v.parse::<u16>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing clid")));
            };
            let reason_id = cmd
                .get("reasonid")
                .and_then(|v| v.parse::<u8>().ok())
                .unwrap_or(ReasonId::ServerKick.as_u8());
            let reason_msg = cmd.get("reasonmsg").unwrap_or("");
            Some(
                engine
                    .client_kick(actor, target_clid, reason_id, reason_msg)
                    .await
                    .map(|()| Vec::new()),
            )
        }
        "sendtextmessage" => {
            let mode = cmd
                .get("targetmode")
                .and_then(|v| v.parse::<u8>().ok())
                .unwrap_or(0);
            let target = cmd.get("target").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            let msg = cmd.get("msg").unwrap_or("");
            Some(
                engine
                    .send_text_message(actor, mode, target, msg)
                    .await
                    .map(|()| Vec::new()),
            )
        }
        "clientpoke" => {
            let Some(target_clid) = cmd.get("clid").and_then(|v| v.parse::<u16>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing clid")));
            };
            let msg = cmd.get("msg").unwrap_or("");
            Some(
                engine
                    .client_poke(actor, target_clid, msg)
                    .await
                    .map(|()| Vec::new()),
            )
        }
        "servergroupadd" => {
            let name = cmd.get("name").unwrap_or("");
            let kind = cmd.get("type").and_then(|v| v.parse().ok()).unwrap_or(1);
            Some(
                engine
                    .server_group_add(actor, name, kind)
                    .await
                    .map(|g| vec![vec![("sgid".into(), g.sgid.to_string())]]),
            )
        }
        "servergroupdel" => {
            let Some(sgid) = cmd.get("sgid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing sgid")));
            };
            Some(
                engine
                    .server_group_del(actor, sgid)
                    .await
                    .map(|()| Vec::new()),
            )
        }
        "servergroupaddclient" => {
            let Some(sgid) = cmd.get("sgid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing sgid")));
            };
            let Some(cldbid) = cmd.get("cldbid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing cldbid")));
            };
            Some(
                engine
                    .server_group_add_client(actor, sgid, cldbid)
                    .await
                    .map(|()| Vec::new()),
            )
        }
        "servergroupdelclient" => {
            let Some(sgid) = cmd.get("sgid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing sgid")));
            };
            let Some(cldbid) = cmd.get("cldbid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing cldbid")));
            };
            Some(
                engine
                    .server_group_del_client(actor, sgid, cldbid)
                    .await
                    .map(|()| Vec::new()),
            )
        }
        "servergroupsbyclientid" => {
            let Some(cldbid) = cmd.get("cldbid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing cldbid")));
            };
            Some(engine.server_groups_by_client_id(cldbid).await.map(|gs| {
                gs.into_iter()
                    .map(|g| {
                        vec![
                            ("name".into(), g.name),
                            ("sgid".into(), g.sgid.to_string()),
                            ("cldbid".into(), cldbid.to_string()),
                        ]
                    })
                    .collect()
            }))
        }
        "setclientchannelgroup" => {
            let Some(cgid) = cmd.get("cgid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing cgid")));
            };
            let Some(cid) = cmd.get("cid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing cid")));
            };
            let Some(cldbid) = cmd.get("cldbid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing cldbid")));
            };
            Some(
                engine
                    .set_client_channel_group(actor, cgid, cid, cldbid)
                    .await
                    .map(|()| Vec::new()),
            )
        }
        "channelgroupclientlist" => {
            let cid = cmd.get("cid").and_then(|v| v.parse::<u64>().ok());
            let cldbid = cmd.get("cldbid").and_then(|v| v.parse::<u64>().ok());
            let cgid = cmd.get("cgid").and_then(|v| v.parse::<u64>().ok());
            let rows = engine.channel_group_client_list(cid, cldbid, cgid).await;
            if rows.is_empty() {
                Some(Err(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET)))
            } else {
                Some(Ok(rows
                    .into_iter()
                    .map(|a| {
                        vec![
                            ("cid".into(), a.cid.to_string()),
                            ("cldbid".into(), a.cldbid.to_string()),
                            ("cgid".into(), a.cgid.to_string()),
                        ]
                    })
                    .collect()))
            }
        }
        "clientaddperm" => {
            let Some(cldbid) = cmd.get("cldbid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing cldbid")));
            };
            match parse_perm_scope_and_entry(cmd) {
                Ok((pid, val, neg, skip)) => Some(
                    engine
                        .add_perm(actor, PermScope::Client(cldbid), pid, val, neg, skip)
                        .await
                        .map(|()| Vec::new()),
                ),
                Err(e) => Some(Err(e)),
            }
        }
        "clientdelperm" => {
            let Some(cldbid) = cmd.get("cldbid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing cldbid")));
            };
            match parse_perm_del_id(cmd) {
                Ok(pid) => Some(
                    engine
                        .del_perm(actor, PermScope::Client(cldbid), pid)
                        .await
                        .map(|()| Vec::new()),
                ),
                Err(e) => Some(Err(e)),
            }
        }
        "channeladdperm" => {
            let Some(cid) = cmd.get("cid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing cid")));
            };
            match parse_perm_scope_and_entry(cmd) {
                Ok((pid, val, neg, skip)) => Some(
                    engine
                        .add_perm(actor, PermScope::Channel(cid), pid, val, neg, skip)
                        .await
                        .map(|()| Vec::new()),
                ),
                Err(e) => Some(Err(e)),
            }
        }
        "channeldelperm" => {
            let Some(cid) = cmd.get("cid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing cid")));
            };
            match parse_perm_del_id(cmd) {
                Ok(pid) => Some(
                    engine
                        .del_perm(actor, PermScope::Channel(cid), pid)
                        .await
                        .map(|()| Vec::new()),
                ),
                Err(e) => Some(Err(e)),
            }
        }
        "channelpermlist" => {
            let Some(cid) = cmd.get("cid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing cid")));
            };
            let use_sid = cmd.options.iter().any(|o| o == "permsid");
            let list = engine.list_perms(PermScope::Channel(cid)).await;
            if list.is_empty() {
                Some(Err(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET)))
            } else {
                Some(Ok(list.into_iter().map(|e| perm_row(e, use_sid)).collect()))
            }
        }
        "servergroupaddperm" => {
            let Some(sgid) = cmd.get("sgid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing sgid")));
            };
            match parse_perm_scope_and_entry(cmd) {
                Ok((pid, val, neg, skip)) => Some(
                    engine
                        .add_perm(actor, PermScope::ServerGroup(sgid), pid, val, neg, skip)
                        .await
                        .map(|()| Vec::new()),
                ),
                Err(e) => Some(Err(e)),
            }
        }
        "servergroupdelperm" => {
            let Some(sgid) = cmd.get("sgid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing sgid")));
            };
            match parse_perm_del_id(cmd) {
                Ok(pid) => Some(
                    engine
                        .del_perm(actor, PermScope::ServerGroup(sgid), pid)
                        .await
                        .map(|()| Vec::new()),
                ),
                Err(e) => Some(Err(e)),
            }
        }
        "servergrouppermlist" => {
            let Some(sgid) = cmd.get("sgid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing sgid")));
            };
            let use_sid = cmd.options.iter().any(|o| o == "permsid");
            let list = engine.list_perms(PermScope::ServerGroup(sgid)).await;
            if list.is_empty() {
                Some(Err(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET)))
            } else {
                Some(Ok(list.into_iter().map(|e| perm_row(e, use_sid)).collect()))
            }
        }
        "channelgroupaddperm" => {
            let Some(cgid) = cmd.get("cgid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing cgid")));
            };
            match parse_perm_scope_and_entry(cmd) {
                Ok((pid, val, neg, skip)) => Some(
                    engine
                        .add_perm(actor, PermScope::ChannelGroup(cgid), pid, val, neg, skip)
                        .await
                        .map(|()| Vec::new()),
                ),
                Err(e) => Some(Err(e)),
            }
        }
        "channelgroupdelperm" => {
            let Some(cgid) = cmd.get("cgid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing cgid")));
            };
            match parse_perm_del_id(cmd) {
                Ok(pid) => Some(
                    engine
                        .del_perm(actor, PermScope::ChannelGroup(cgid), pid)
                        .await
                        .map(|()| Vec::new()),
                ),
                Err(e) => Some(Err(e)),
            }
        }
        "channelclientaddperm" => {
            let Some(cid) = cmd.get("cid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing cid")));
            };
            let Some(cldbid) = cmd.get("cldbid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing cldbid")));
            };
            match parse_perm_scope_and_entry(cmd) {
                Ok((pid, val, neg, skip)) => Some(
                    engine
                        .add_perm(
                            actor,
                            PermScope::ChannelClient { cid, cldbid },
                            pid,
                            val,
                            neg,
                            skip,
                        )
                        .await
                        .map(|()| Vec::new()),
                ),
                Err(e) => Some(Err(e)),
            }
        }
        "channelclientdelperm" => {
            let Some(cid) = cmd.get("cid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing cid")));
            };
            let Some(cldbid) = cmd.get("cldbid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing cldbid")));
            };
            match parse_perm_del_id(cmd) {
                Ok(pid) => Some(
                    engine
                        .del_perm(actor, PermScope::ChannelClient { cid, cldbid }, pid)
                        .await
                        .map(|()| Vec::new()),
                ),
                Err(e) => Some(Err(e)),
            }
        }
        "permissionlist" => {
            let rows: Vec<Row> = all_perm_defs()
                .iter()
                .map(|d| {
                    vec![
                        ("permid".into(), d.id.to_string()),
                        ("permname".into(), d.name.to_string()),
                        ("permdesc".into(), d.desc.to_string()),
                    ]
                })
                .collect();
            Some(Ok(rows))
        }
        "banadd" => {
            let ip = cmd.get("ip");
            let name = cmd.get("name");
            let uid = cmd.get("uid");
            let dur = cmd.get("time").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            let reason = cmd.get("banreason").unwrap_or("");
            Some(
                engine
                    .ban_add(actor, ip, name, uid, dur, reason)
                    .await
                    .map(|b| vec![vec![("banid".into(), b.banid.to_string())]]),
            )
        }
        "banclient" => {
            let Some(clid) = cmd.get("clid").and_then(|v| v.parse::<u16>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing clid")));
            };
            let dur = cmd.get("time").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            let reason = cmd.get("banreason").unwrap_or("");
            Some(
                engine
                    .ban_client(actor, clid, dur, reason)
                    .await
                    .map(|b| vec![vec![("banid".into(), b.banid.to_string())]]),
            )
        }
        "bandel" => {
            let Some(banid) = cmd.get("banid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing banid")));
            };
            Some(engine.ban_del(actor, banid).await.map(|()| Vec::new()))
        }
        "bandelall" => Some(engine.ban_del_all(actor).await.map(|()| Vec::new())),
        "complainadd" => {
            let Some(tcldbid) = cmd.get("tcldbid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing tcldbid")));
            };
            let msg = cmd.get("message").unwrap_or("");
            Some(
                engine
                    .complain_add(actor, tcldbid, msg)
                    .await
                    .map(|()| Vec::new()),
            )
        }
        "complaindel" => {
            let Some(tcldbid) = cmd.get("tcldbid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing tcldbid")));
            };
            let Some(fcldbid) = cmd.get("fcldbid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing fcldbid")));
            };
            Some(
                engine
                    .complain_del(actor, tcldbid, fcldbid)
                    .await
                    .map(|()| Vec::new()),
            )
        }
        "messageadd" => {
            let Some(uid) = cmd.get("cluid") else {
                return Some(Err(ServerError::invalid_param("missing cluid")));
            };
            let subject = cmd.get("subject").unwrap_or("");
            let msg = cmd.get("message").unwrap_or("");
            Some(
                engine
                    .message_add(actor, uid, subject, msg)
                    .await
                    .map(|_| Vec::new()),
            )
        }
        "messagedel" => {
            let Some(msgid) = cmd.get("msgid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing msgid")));
            };
            Some(engine.message_del(actor, msgid).await.map(|()| Vec::new()))
        }
        "messageupdateflag" => {
            let Some(msgid) = cmd.get("msgid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing msgid")));
            };
            let flag = cmd.get("flag") == Some("1");
            Some(
                engine
                    .message_update_flag(actor, msgid, flag)
                    .await
                    .map(|()| Vec::new()),
            )
        }
        "servertemppasswordadd" => {
            let Some(pw) = cmd.get("pw") else {
                return Some(Err(ServerError::invalid_param("missing pw")));
            };
            let desc = cmd.get("desc").unwrap_or("");
            let dur = cmd
                .get("duration")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            let tcid = cmd.get("tcid").and_then(|v| v.parse::<u64>().ok()).unwrap_or(1);
            let tcpw = cmd.get("tcpw").unwrap_or("");
            Some(
                engine
                    .temp_password_add(actor, pw, desc, dur, tcid, tcpw)
                    .await
                    .map(|_| Vec::new()),
            )
        }
        "servertemppassworddel" => {
            let Some(pw) = cmd.get("pw") else {
                return Some(Err(ServerError::invalid_param("missing pw")));
            };
            Some(
                engine
                    .temp_password_del(actor, pw)
                    .await
                    .map(|()| Vec::new()),
            )
        }
        "privilegekeyadd" => {
            let ttype = cmd
                .get("tokentype")
                .and_then(|v| v.parse::<u8>().ok())
                .unwrap_or(0);
            let id1 = cmd
                .get("tokenid1")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            let id2 = cmd
                .get("tokenid2")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            let desc = cmd.get("tokendescription").unwrap_or("");
            Some(
                engine
                    .privilege_key_add(actor, ttype, id1, id2, desc)
                    .await
                    .map(|k| vec![vec![("token".into(), k.token)]]),
            )
        }
        "privilegekeylist" => match engine.privilege_key_list(actor).await {
            Ok(keys) if keys.is_empty() => {
                Some(Err(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET)))
            }
            Ok(keys) => Some(Ok(keys.iter().map(privilege_key_row).collect())),
            Err(e) => Some(Err(e)),
        },
        "privilegekeydelete" => {
            let Some(tok) = cmd.get("token") else {
                return Some(Err(ServerError::invalid_param("missing token")));
            };
            Some(
                engine
                    .privilege_key_del(actor, tok)
                    .await
                    .map(|()| Vec::new()),
            )
        }
        "clientdbinfo" => {
            let Some(cldbid) = cmd.get("cldbid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing cldbid")));
            };
            Some(
                engine
                    .client_db_info(actor, cldbid)
                    .await
                    .map(|r| vec![client_db_info_row(&r)]),
            )
        }
        "clientdbedit" => {
            let Some(cldbid) = cmd.get("cldbid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing cldbid")));
            };
            let desc = cmd.get("client_description").unwrap_or("");
            Some(
                engine
                    .client_db_edit(actor, cldbid, desc)
                    .await
                    .map(|()| Vec::new()),
            )
        }
        "clientdbdelete" => {
            let Some(cldbid) = cmd.get("cldbid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing cldbid")));
            };
            Some(
                engine
                    .client_db_delete(actor, cldbid)
                    .await
                    .map(|()| Vec::new()),
            )
        }
        "custominfo" => {
            let Some(cldbid) = cmd.get("cldbid").and_then(|v| v.parse::<u64>().ok()) else {
                return Some(Err(ServerError::invalid_param("missing cldbid")));
            };
            Some(engine.custom_info(cldbid).await.map(|map| {
                if map.is_empty() {
                    Vec::new()
                } else {
                    vec![map
                        .into_iter()
                        .map(|(k, v)| (format!("custom_{k}"), v))
                        .collect()]
                }
            }))
        }
        "customsearch" => {
            let ident = cmd.get("ident").unwrap_or("");
            let pattern = cmd.get("pattern").unwrap_or("");
            Some(engine.custom_search(ident, pattern).await.and_then(|rows| {
                if rows.is_empty() {
                    Err(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET))
                } else {
                    Ok(rows
                        .into_iter()
                        .map(|(cldbid, k, v)| {
                            vec![
                                ("cldbid".into(), cldbid.to_string()),
                                ("ident".into(), k),
                                ("value".into(), v),
                            ]
                        })
                        .collect())
                }
            }))
        }
        "serversnapshotcreate" => Some(
            engine
                .server_snapshot_create(actor)
                .await
                .map(|data| vec![vec![("version".into(), "3".into()), ("data".into(), data)]]),
        ),
        "serversnapshotdeploy" => {
            let Some(data) = cmd.get("data") else {
                return Some(Err(ServerError::invalid_param("missing data")));
            };
            Some(
                engine
                    .server_snapshot_deploy(actor, data)
                    .await
                    .map(|()| Vec::new()),
            )
        }
        "univox_rtmp_publish_init" => {
            let cid = cmd
                .get("cid")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(actor.cid);
            let title = cmd.get("title").unwrap_or("");
            let password = cmd.get("password");
            Some(
                engine
                    .rtmp_publish_init(actor, cid, title, password)
                    .await
                    .map(|t| {
                        vec![vec![
                            ("stream_id".into(), t.stream_id),
                            ("cid".into(), t.cid.to_string()),
                            ("app".into(), t.app),
                            ("stream_key".into(), t.stream_key),
                            ("rtmp_host".into(), t.rtmp_host),
                            ("rtmp_port".into(), t.rtmp_port.to_string()),
                            ("rtmp_url".into(), t.rtmp_url),
                            ("has_password".into(), u8::from(t.has_password).to_string()),
                        ]]
                    }),
            )
        }
        "univox_rtmp_play_init" => {
            let cid = cmd
                .get("cid")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(actor.cid);
            let password = cmd.get("password");
            Some(
                engine
                    .rtmp_play_init(actor, cid, password)
                    .await
                    .map(|t| {
                        vec![vec![
                            ("stream_id".into(), t.stream_id),
                            ("cid".into(), t.cid.to_string()),
                            ("app".into(), t.app),
                            ("stream_key".into(), t.stream_key),
                            ("rtmp_host".into(), t.rtmp_host),
                            ("rtmp_port".into(), t.rtmp_port.to_string()),
                            ("rtmp_url".into(), t.rtmp_url),
                            ("publisher_clid".into(), t.publisher_clid.to_string()),
                            ("publisher_nickname".into(), t.publisher_nickname),
                            ("title".into(), t.title),
                            ("has_password".into(), u8::from(t.has_password).to_string()),
                        ]]
                    }),
            )
        }
        "univox_rtmp_stop" => {
            let cid = cmd
                .get("cid")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(actor.cid);
            let reason = cmd.get("reason").unwrap_or("stopped");
            Some(
                engine
                    .rtmp_stop(actor, cid, reason)
                    .await
                    .map(|()| Vec::new()),
            )
        }
        "univox_rtmp_list" => {
            let cid = cmd.get("cid").and_then(|v| v.parse::<u64>().ok());
            let streams = engine.rtmp_list(cid).await;
            Some(Ok(streams.iter().map(rtmp_stream_row).collect()))
        }
        _ => None,
    }
}
