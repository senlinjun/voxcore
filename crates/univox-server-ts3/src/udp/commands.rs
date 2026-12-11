//! TS3 UDP client command dispatch and `DomainEvent` -> `notify*` projection.

use std::collections::BTreeMap;

use univox_server_core::{
    base64_hash_client_uid, permid, Channel, ClientConnectionStats, ClientUpdateParams, DomainEvent,
    InvokerInfo, OnlineClient, PermScope, Permanence, ServerEngine, ServerInfo, TextTargetMode,
};
use univox_ts3_proto::{Command, ReasonId, Row, Ts3Error};

pub use crate::commands_common::{
    ban_row, build_client_row, channel_group_row, channel_row, complain_row, error_command,
    join_u64s, offline_message_row, ok_command, perm_row, server_err_command, server_group_row,
    temp_password_row,
};
use crate::commands_common::{exec_shared_command, unix_now};
use crate::filetransfer::FileTransferManager;

/// Build the initial `initserver` command sent after `clientinit`.
pub fn build_initserver(
    client: &OnlineClient,
    server: &ServerInfo,
    server_uid: &str,
    online_count: usize,
) -> Command {
    let mut cmd = Command::new("initserver")
        .param("virtualserver_id", server.id)
        .param("virtualserver_name", &server.name)
        .param("virtualserver_welcomemessage", &server.welcome_message)
        .param("virtualserver_maxclients", server.max_clients)
        .param("virtualserver_clientsonline", online_count)
        .param("virtualserver_version", "3.13.8 [Build: 1700000000]")
        .param("virtualserver_platform", "Linux")
        .param("virtualserver_unique_identifier", server_uid)
        .param("virtualserver_hostmessage", &server.hostmessage)
        .param("virtualserver_hostmessage_mode", server.hostmessage_mode)
        .param("virtualserver_hostbanner_url", &server.hostbanner_url)
        .param("virtualserver_hostbanner_gfx_url", &server.hostbanner_gfx_url)
        .param(
            "virtualserver_hostbanner_gfx_interval",
            server.hostbanner_gfx_interval,
        )
        .param("virtualserver_hostbanner_mode", server.hostbanner_mode)
        .param(
            "virtualserver_flag_password",
            u8::from(!server.password_hash.is_empty()),
        )
        .param(
            "virtualserver_needed_identity_security_level",
            server.needed_identity_security_level,
        )
        .param("virtualserver_codec_encryption_mode", server.codec_encryption_mode)
        .param("virtualserver_default_server_group", server.default_server_group)
        .param("virtualserver_default_channel_group", server.default_channel_group)
        .param(
            "virtualserver_default_channel_admin_group",
            server.default_channel_admin_group,
        )
        .param("virtualserver_icon_id", server.icon_id)
        .param("virtualserver_created", server.created_at)
        .param("virtualserver_ask_for_privilegekey", 0)
        .param(
            "virtualserver_priority_speaker_dimm_modificator",
            "-18.0000",
        )
        .param("virtualserver_antiflood_points_tick_reduce", 5)
        .param("virtualserver_antiflood_points_needed_command_block", 150)
        .param("virtualserver_antiflood_points_needed_ip_block", 250)
        .param("virtualserver_antiflood_points_needed_plugin_block", 150)
        .param("virtualserver_hostbutton_tooltip", "")
        .param("virtualserver_hostbutton_url", "")
        .param("virtualserver_hostbutton_gfx_url", "")
        .param("virtualserver_complain_autoban_count", 5)
        .param("virtualserver_complain_autoban_time", 1200)
        .param("virtualserver_complain_remove_time", 3600)
        .param(
            "virtualserver_min_clients_in_channel_before_forced_silence",
            100,
        )
        .param("virtualserver_log_client", 0)
        .param("virtualserver_log_query", 0)
        .param("virtualserver_log_channel", 0)
        .param("virtualserver_log_permissions", 0)
        .param("virtualserver_log_server", 0)
        .param("virtualserver_log_filetransfer", 0)
        .param("virtualserver_min_client_version", 1400000000)
        .param("virtualserver_min_android_version", 1400000000)
        .param("virtualserver_min_ios_version", 1400000000)
        .param("virtualserver_temp_channel_default_delete_delay", 0)
        .param("virtualserver_channel_temp_delete_delay_default", 0)
        .param(
            "virtualserver_max_download_total_bandwidth",
            "18446744073709551615",
        )
        .param(
            "virtualserver_max_upload_total_bandwidth",
            "18446744073709551615",
        )
        .param("virtualserver_download_quota", "18446744073709551615")
        .param("virtualserver_upload_quota", "18446744073709551615")
        .param("virtualserver_nickname", "")
        .param("aclid", client.clid)
        .param("acn", &client.nickname)
        .param("pv", 6)
        .param("client_nickname", &client.nickname)
        .param("client_channel_id", client.cid)
        .param("client_database_id", client.cldbid)
        .param("client_servergroups", join_u64s(&client.server_groups));
    if client.input_muted {
        cmd = cmd.param("client_input_muted", 1);
    }
    if client.output_muted {
        cmd = cmd.param("client_output_muted", 1);
    }
    cmd
}

/// Build `channellist` commands (chunked so packets stay concise).
pub fn build_channellist_dumps(channels: &[Channel]) -> Vec<Command> {
    if channels.is_empty() {
        return Vec::new();
    }
    let mut cmds = Vec::new();
    for chunk in channels.chunks(8) {
        let mut cmd = Command::new("channellist");
        cmd.params = chunk.iter().map(|c| channel_row(c, false)).collect();
        cmds.push(cmd);
    }
    cmds
}

pub fn build_notify_enterview(c: &OnlineClient) -> Command {
    let mut cmd = Command::new("notifycliententerview");
    cmd.params.push(build_client_row(c, true, unix_now()));
    cmd
}

pub fn build_notify_clientupdated(c: &OnlineClient, changed_keys: &[String]) -> Command {
    // Always include full MemberState fields so book.rs's `parse_member_state`
    // does not reset sibling flags to false on incremental updates.
    let mut cmd = Command::new("notifyclientupdated")
        .param("clid", c.clid)
        .param("client_input_muted", u8::from(c.input_muted))
        .param("client_output_muted", u8::from(c.output_muted))
        .param("client_away", u8::from(c.away))
        .param("client_away_message", &c.away_message)
        .param("client_talk_power", c.talk_power)
        .param("client_is_channel_commander", u8::from(c.is_channel_commander))
        .param("client_is_priority_speaker", u8::from(c.is_priority_speaker))
        .param("client_is_recording", u8::from(c.is_recording))
        .param("client_talk_request", u8::from(c.talk_request_time > 0))
        .param("client_talk_request_msg", &c.talk_request_msg);

    for key in changed_keys {
        match key.as_str() {
            "client_nickname" => cmd = cmd.param("client_nickname", &c.nickname),
            "client_badges" => cmd = cmd.param("client_badges", &c.badges),
            "client_meta_data" => cmd = cmd.param("client_meta_data", &c.meta_data),
            "client_description" => cmd = cmd.param("client_description", &c.description),
            "client_flag_avatar" => cmd = cmd.param("client_flag_avatar", &c.avatar_md5),
            "client_icon_id" => cmd = cmd.param("client_icon_id", c.icon_id),
            "client_servergroups" => {
                cmd = cmd.param("client_servergroups", join_u64s(&c.server_groups))
            }
            "client_channel_group_id" => {
                cmd = cmd.param("client_channel_group_id", c.channel_group)
            }
            _ => {}
        }
    }
    cmd
}

/// Convert a [`DomainEvent`] into zero or more TS3 `notify*` commands for `viewer`.
/// Returns `(commands, should_close_session)`.
pub fn project_event_for_client(
    ev: &DomainEvent,
    viewer: &OnlineClient,
) -> (Vec<Command>, bool) {
    match ev {
        DomainEvent::ClientJoined { client, cid } => {
            if client.clid == viewer.clid || !viewer.subscribed_channels.contains(cid) {
                return (Vec::new(), false);
            }
            (vec![build_notify_enterview(client)], false)
        }
        DomainEvent::ClientLeft {
            clid,
            cid,
            reason_id,
            reason_msg,
            invoker,
            ..
        } => {
            if *clid == viewer.clid {
                let cmd = build_leftview(*clid, *cid, *reason_id, reason_msg, invoker.as_ref());
                return (vec![cmd], true);
            }
            if !viewer.subscribed_channels.contains(cid) {
                return (Vec::new(), false);
            }
            (
                vec![build_leftview(*clid, *cid, *reason_id, reason_msg, invoker.as_ref())],
                false,
            )
        }
        DomainEvent::ClientMoved {
            clid,
            from_cid,
            to_cid,
            reason_id,
            reason_msg,
            invoker,
        } => {
            let is_self = *clid == viewer.clid;
            let knows_from = viewer.subscribed_channels.contains(from_cid);
            let knows_to = viewer.subscribed_channels.contains(to_cid);
            if !is_self && !knows_from && !knows_to {
                return (Vec::new(), false);
            }
            let mut cmd = Command::new("notifyclientmoved")
                .param("ctid", *to_cid)
                .param("reasonid", *reason_id)
                .param("clid", *clid);
            if !reason_msg.is_empty() {
                cmd = cmd.param("reasonmsg", reason_msg);
            }
            if let Some(inv) = invoker {
                cmd = cmd
                    .param("invokerid", inv.clid)
                    .param("invokername", &inv.nickname)
                    .param("invokeruid", &inv.uid);
            }
            (vec![cmd], false)
        }
        DomainEvent::ClientUpdated {
            client,
            changed_keys,
        } => {
            if client.clid != viewer.clid && !viewer.subscribed_channels.contains(&client.cid) {
                return (Vec::new(), false);
            }
            (vec![build_notify_clientupdated(client, changed_keys)], false)
        }
        DomainEvent::ChannelCreated { channel, invoker } => {
            let mut cmd = Command::new("notifychannelcreated");
            cmd.params.push(channel_row(channel, true));
            if let Some(inv) = invoker {
                cmd = cmd
                    .param("invokerid", inv.clid)
                    .param("invokername", &inv.nickname)
                    .param("invokeruid", &inv.uid);
            }
            (vec![cmd], false)
        }
        DomainEvent::ChannelEdited {
            channel,
            changed_keys,
            invoker,
        } => {
            let mut row = Vec::new();
            row.push(("cid".into(), channel.cid.to_string()));
            row.push(("cpid".into(), channel.pid.to_string()));
            for k in changed_keys {
                match k.as_str() {
                    "channel_name" => row.push(("channel_name".into(), channel.name.clone())),
                    "channel_order" => row.push(("channel_order".into(), channel.order.to_string())),
                    "channel_topic" => row.push(("channel_topic".into(), channel.topic.clone())),
                    "channel_description" => {
                        row.push(("channel_description".into(), channel.description.clone()))
                    }
                    "channel_flag_password" => row.push((
                        "channel_flag_password".into(),
                        u8::from(!channel.password_hash.is_empty()).to_string(),
                    )),
                    "channel_flag_permanent" => {
                        row.push((
                            "channel_flag_permanent".into(),
                            u8::from(channel.permanence == Permanence::Permanent).to_string(),
                        ));
                        row.push((
                            "channel_flag_semi_permanent".into(),
                            u8::from(channel.permanence == Permanence::SemiPermanent).to_string(),
                        ));
                    }
                    "channel_flag_default" => row.push((
                        "channel_flag_default".into(),
                        u8::from(channel.is_default).to_string(),
                    )),
                    "channel_codec" => row.push(("channel_codec".into(), channel.codec.to_string())),
                    "channel_codec_quality" => row.push((
                        "channel_codec_quality".into(),
                        channel.codec_quality.to_string(),
                    )),
                    "channel_maxclients" => {
                        row.push(("channel_maxclients".into(), channel.max_clients.to_string()))
                    }
                    "channel_maxfamilyclients" => row.push((
                        "channel_maxfamilyclients".into(),
                        channel.max_family_clients.to_string(),
                    )),
                    "channel_needed_talk_power" => row.push((
                        "channel_needed_talk_power".into(),
                        channel.needed_talk_power.to_string(),
                    )),
                    "channel_delete_delay" => {
                        row.push(("channel_delete_delay".into(), channel.delete_delay.to_string()))
                    }
                    "channel_name_phonetic" => {
                        row.push(("channel_name_phonetic".into(), channel.phonetic_name.clone()))
                    }
                    "channel_icon_id" => {
                        row.push(("channel_icon_id".into(), channel.icon_id.to_string()))
                    }
                    _ => {}
                }
            }
            if let Some(inv) = invoker {
                row.push(("invokerid".into(), inv.clid.to_string()));
                row.push(("invokername".into(), inv.nickname.clone()));
                row.push(("invokeruid".into(), inv.uid.clone()));
            }
            let mut cmd = Command::new("notifychanneledited");
            cmd.params.push(row);
            (vec![cmd], false)
        }
        DomainEvent::ChannelDeleted { cid, invoker } => {
            let mut cmd = Command::new("notifychanneldeleted").param("cid", *cid);
            if let Some(inv) = invoker {
                cmd = cmd
                    .param("invokerid", inv.clid)
                    .param("invokername", &inv.nickname)
                    .param("invokeruid", &inv.uid);
            }
            (vec![cmd], false)
        }
        DomainEvent::ChannelMoved {
            cid,
            new_pid,
            new_order,
            invoker,
        } => {
            let mut cmd = Command::new("notifychannelmoved")
                .param("cid", *cid)
                .param("cpid", *new_pid)
                .param("order", *new_order);
            if let Some(inv) = invoker {
                cmd = cmd
                    .param("invokerid", inv.clid)
                    .param("invokername", &inv.nickname)
                    .param("invokeruid", &inv.uid);
            }
            (vec![cmd], false)
        }
        DomainEvent::TextMessage {
            target_mode,
            target_id,
            invoker,
            msg,
        } => {
            let deliver = match target_mode {
                TextTargetMode::Client => {
                    *target_id == viewer.clid as u64 || invoker.clid == viewer.clid
                }
                TextTargetMode::Channel => *target_id == viewer.cid,
                TextTargetMode::Server => true,
            };
            if !deliver {
                return (Vec::new(), false);
            }
            let mut cmd = Command::new("notifytextmessage")
                .param("targetmode", *target_mode as u8)
                .param("msg", msg)
                .param("invokerid", invoker.clid)
                .param("invokername", &invoker.nickname)
                .param("invokeruid", &invoker.uid);
            if *target_mode == TextTargetMode::Client {
                cmd = cmd.param("target", *target_id);
            }
            (vec![cmd], false)
        }
        DomainEvent::ClientPoked {
            target_clid,
            invoker,
            msg,
        } => {
            if *target_clid != viewer.clid {
                return (Vec::new(), false);
            }
            let cmd = Command::new("notifyclientpoke")
                .param("invokerid", invoker.clid)
                .param("invokername", &invoker.nickname)
                .param("invokeruid", &invoker.uid)
                .param("msg", msg);
            (vec![cmd], false)
        }
        DomainEvent::ServerEdited {
            server,
            changed_keys,
            invoker,
        } => {
            let mut cmd = Command::new("notifyserveredited");
            for k in changed_keys {
                match k.as_str() {
                    "virtualserver_name" => cmd = cmd.param("virtualserver_name", &server.name),
                    "virtualserver_welcomemessage" => {
                        cmd = cmd.param("virtualserver_welcomemessage", &server.welcome_message)
                    }
                    "virtualserver_maxclients" => {
                        cmd = cmd.param("virtualserver_maxclients", server.max_clients)
                    }
                    "virtualserver_flag_password" => {
                        cmd = cmd.param(
                            "virtualserver_flag_password",
                            u8::from(!server.password_hash.is_empty()),
                        )
                    }
                    "virtualserver_needed_identity_security_level" => {
                        cmd = cmd.param(
                            "virtualserver_needed_identity_security_level",
                            server.needed_identity_security_level,
                        )
                    }
                    "virtualserver_codec_encryption_mode" => {
                        cmd = cmd.param(
                            "virtualserver_codec_encryption_mode",
                            server.codec_encryption_mode,
                        )
                    }
                    "virtualserver_hostmessage" => {
                        cmd = cmd.param("virtualserver_hostmessage", &server.hostmessage)
                    }
                    "virtualserver_hostmessage_mode" => {
                        cmd = cmd.param(
                            "virtualserver_hostmessage_mode",
                            server.hostmessage_mode,
                        )
                    }
                    "virtualserver_hostbanner_url" => {
                        cmd = cmd.param("virtualserver_hostbanner_url", &server.hostbanner_url)
                    }
                    "virtualserver_hostbanner_gfx_url" => {
                        cmd = cmd.param(
                            "virtualserver_hostbanner_gfx_url",
                            &server.hostbanner_gfx_url,
                        )
                    }
                    "virtualserver_hostbanner_gfx_interval" => {
                        cmd = cmd.param(
                            "virtualserver_hostbanner_gfx_interval",
                            server.hostbanner_gfx_interval,
                        )
                    }
                    "virtualserver_hostbanner_mode" => {
                        cmd = cmd.param("virtualserver_hostbanner_mode", server.hostbanner_mode)
                    }
                    "virtualserver_icon_id" => {
                        cmd = cmd.param("virtualserver_icon_id", server.icon_id)
                    }
                    _ => {}
                }
            }
            if let Some(inv) = invoker {
                cmd = cmd
                    .param("invokerid", inv.clid)
                    .param("invokername", &inv.nickname)
                    .param("invokeruid", &inv.uid);
            }
            (vec![cmd], false)
        }
        DomainEvent::PluginCommand {
            target_mode,
            target_clids,
            target_cid,
            invoker,
            name,
            data,
        } => {
            if invoker.clid == viewer.clid {
                return (Vec::new(), false);
            }
            let deliver = match target_mode {
                0 | 2 => target_clids.contains(&viewer.clid),
                1 => *target_cid == Some(viewer.cid),
                _ => true,
            };
            if !deliver {
                return (Vec::new(), false);
            }
            let cmd = Command::new("notifyplugincmd")
                .param("name", name)
                .param("data", data)
                .param("targetmode", *target_mode)
                .param("invokerid", invoker.clid)
                .param("invokername", &invoker.nickname)
                .param("invokeruid", &invoker.uid);
            (vec![cmd], false)
        }
        DomainEvent::RtmpStreamStarted { stream } => {
            if !viewer.subscribed_channels.contains(&stream.cid) {
                return (Vec::new(), false);
            }
            let cmd = Command::new("notifyunivoxrtmpstarted")
                .param("stream_id", &stream.stream_id)
                .param("cid", stream.cid)
                .param("publisher_clid", stream.publisher_clid)
                .param("publisher_cldbid", stream.publisher_cldbid)
                .param("publisher_uid", &stream.publisher_uid)
                .param("publisher_nickname", &stream.publisher_nickname)
                .param("title", &stream.title)
                .param("has_password", u8::from(stream.has_password))
                .param("viewer_count", stream.viewer_count)
                .param("started_at", stream.started_at);
            (vec![cmd], false)
        }
        DomainEvent::RtmpStreamStopped {
            cid,
            stream_id,
            publisher_clid,
            reason,
            forced_by,
        } => {
            if !viewer.subscribed_channels.contains(cid) {
                return (Vec::new(), false);
            }
            let mut cmd = Command::new("notifyunivoxrtmpstopped")
                .param("cid", *cid)
                .param("stream_id", stream_id)
                .param("publisher_clid", *publisher_clid)
                .param("reason", reason);
            if let Some(inv) = forced_by {
                cmd = cmd
                    .param("invokerid", inv.clid)
                    .param("invokername", &inv.nickname)
                    .param("invokeruid", &inv.uid);
            }
            (vec![cmd], false)
        }
        DomainEvent::ServerShutdown { reason } => {
            let cmd = build_leftview(
                viewer.clid,
                viewer.cid,
                ReasonId::ServerShutdown.as_u8(),
                reason,
                None,
            );
            (vec![cmd], true)
        }
    }
}

fn build_leftview(
    clid: u16,
    cid: u64,
    reason_id: u8,
    reason_msg: &str,
    invoker: Option<&InvokerInfo>,
) -> Command {
    let mut cmd = Command::new("notifyclientleftview")
        .param("cfid", cid)
        .param("ctid", 0)
        .param("reasonid", reason_id)
        .param("clid", clid);
    if !reason_msg.is_empty() {
        cmd = cmd.param("reasonmsg", reason_msg);
    }
    if let Some(inv) = invoker {
        cmd = cmd
            .param("invokerid", inv.clid)
            .param("invokername", &inv.nickname)
            .param("invokeruid", &inv.uid);
    }
    cmd
}

fn push_chunked_notify(out: &mut Vec<Command>, notify_name: &str, rows: Vec<Row>) {
    for chunk in rows.chunks(8) {
        let mut cmd = Command::new(notify_name);
        cmd.params = chunk.to_vec();
        out.push(cmd);
    }
}

fn push_chunked_nameless(out: &mut Vec<Command>, rows: Vec<Row>) {
    for chunk in rows.chunks(8) {
        let mut cmd = Command::default();
        cmd.params = chunk.to_vec();
        out.push(cmd);
    }
}

fn emit_exec_list(
    out: &mut Vec<Command>,
    return_code: Option<&str>,
    notify_name: &str,
    finished_name: &str,
    rows: Vec<Row>,
) {
    out.push(ok_command(return_code));
    push_chunked_notify(out, notify_name, rows);
    out.push(Command::new(finished_name));
}

/// Handle one post-connect TS3 client command and return `(response_commands, should_disconnect)`.
pub async fn handle_client_command(
    engine: &ServerEngine,
    ft_manager: Option<&FileTransferManager>,
    clid: u16,
    cmd: &Command,
) -> (Vec<Command>, bool) {
    let return_code = cmd.get("return_code");
    let mut out = Vec::new();

    if cmd.name == "clientdisconnect" {
        let reason_id = cmd
            .get("reasonid")
            .and_then(|v| v.parse::<u8>().ok())
            .unwrap_or(ReasonId::Quit.as_u8());
        let reason_msg = cmd.get("reasonmsg").unwrap_or("");
        engine.client_disconnect(clid, reason_id, reason_msg).await;
        return (Vec::new(), true);
    }

    let actor = match engine.actor_for_clid(clid).await {
        Ok(a) => a,
        Err(e) => {
            out.push(server_err_command(&e, return_code));
            return (out, false);
        }
    };

    match cmd.name.as_str() {
        "whoami" => {
            if let Some(c) = engine.client(clid).await {
                let mut row_cmd = Command::default();
                row_cmd.params.push(vec![
                    ("virtualserver_id".into(), "1".into()),
                    ("virtualserver_status".into(), "online".into()),
                    ("client_id".into(), c.clid.to_string()),
                    ("client_channel_id".into(), c.cid.to_string()),
                    ("client_nickname".into(), c.nickname),
                    ("client_database_id".into(), c.cldbid.to_string()),
                    ("client_unique_identifier".into(), c.uid),
                ]);
                out.push(row_cmd);
                out.push(ok_command(return_code));
            } else {
                out.push(error_command(
                    Ts3Error::CLIENT_INVALID_ID,
                    "invalid clientID",
                    None,
                    return_code,
                ));
            }
        }
        "channellist" => {
            let channels = engine.channels().await;
            out.extend(build_channellist_dumps(&channels));
            out.push(ok_command(return_code));
        }
        "channelinfo" => {
            let Some(cid) = cmd.get("cid").and_then(|v| v.parse::<u64>().ok()) else {
                out.push(error_command(
                    Ts3Error::PARAMETER_INVALID,
                    "missing cid",
                    None,
                    return_code,
                ));
                return (out, false);
            };
            match engine.channel(cid).await {
                Some(ch) => {
                    let mut row_cmd = Command::default();
                    row_cmd.params.push(channel_row(&ch, false));
                    out.push(row_cmd);
                    out.push(ok_command(return_code));
                }
                None => out.push(error_command(
                    Ts3Error::CHANNEL_INVALID_ID,
                    "invalid channelID",
                    None,
                    return_code,
                )),
            }
        }
        "channelsubscribe" => {
            let cids: Vec<u64> = cmd
                .rows()
                .iter()
                .filter_map(|r| {
                    r.iter()
                        .find(|(k, _)| k == "cid")
                        .and_then(|(_, v)| v.parse::<u64>().ok())
                })
                .collect();
            match engine.channel_subscribe(clid, &cids).await {
                Ok(newly_visible) => {
                    for c in newly_visible {
                        out.push(build_notify_enterview(&c));
                    }
                    out.push(ok_command(return_code));
                }
                Err(e) => out.push(server_err_command(&e, return_code)),
            }
        }
        "channelsubscribeall" => match engine.channel_subscribe_all(clid).await {
            Ok(newly_visible) => {
                for c in newly_visible {
                    out.push(build_notify_enterview(&c));
                }
                out.push(ok_command(return_code));
            }
            Err(e) => out.push(server_err_command(&e, return_code)),
        },
        "channelunsubscribe" => {
            let cids: Vec<u64> = cmd
                .rows()
                .iter()
                .filter_map(|r| {
                    r.iter()
                        .find(|(k, _)| k == "cid")
                        .and_then(|(_, v)| v.parse::<u64>().ok())
                })
                .collect();
            match engine.channel_unsubscribe(clid, &cids).await {
                Ok(hidden) => {
                    for (other_clid, other_cid) in hidden {
                        out.push(build_leftview(
                            other_clid,
                            other_cid,
                            ReasonId::Unsubscribed.as_u8(),
                            "",
                            None,
                        ));
                    }
                    out.push(ok_command(return_code));
                }
                Err(e) => out.push(server_err_command(&e, return_code)),
            }
        }
        "channelunsubscribeall" => match engine.channel_unsubscribe_all(clid).await {
            Ok(hidden) => {
                for (other_clid, other_cid) in hidden {
                    out.push(build_leftview(
                        other_clid,
                        other_cid,
                        ReasonId::Unsubscribed.as_u8(),
                        "",
                        None,
                    ));
                }
                out.push(ok_command(return_code));
            }
            Err(e) => out.push(server_err_command(&e, return_code)),
        },
        "clientupdate" => {
            let talk_req_time = cmd
                .get("client_talk_request_time")
                .and_then(|v| v.parse::<u64>().ok());
            let talk_req_clear = cmd.get("client_talk_request") == Some("0");
            if cmd
                .get("client_talk_request")
                .is_some_and(|v| v != "0")
                || cmd.get("client_description").is_some()
            {
                // Matches ts3server 3.13.8 quirk documented in TS3_PROTOCOL_NOTES §4/§9.
                out.push(error_command(
                    Ts3Error::PARAMETER_INVALID,
                    "invalid parameter",
                    None,
                    return_code,
                ));
                return (out, false);
            }
            let bool_opt = |k: &str| {
                cmd.get(k)
                    .and_then(|v| v.parse::<u8>().ok())
                    .map(|v| v != 0)
            };
            let params = ClientUpdateParams {
                nickname: cmd.get("client_nickname").map(String::from),
                input_muted: bool_opt("client_input_muted"),
                output_muted: bool_opt("client_output_muted"),
                away: bool_opt("client_away"),
                away_message: cmd.get("client_away_message").map(String::from),
                is_channel_commander: bool_opt("client_is_channel_commander"),
                is_priority_speaker: bool_opt("client_is_priority_speaker"),
                is_recording: bool_opt("client_is_recording"),
                badges: cmd.get("client_badges").map(String::from),
                meta_data: cmd.get("client_meta_data").map(String::from),
                avatar_md5: cmd.get("client_flag_avatar").map(String::from),
                talk_request_time: talk_req_time,
                talk_request_msg: cmd.get("client_talk_request_msg").map(String::from),
                talk_request_clear: talk_req_clear,
            };
            match engine.client_update(clid, params).await {
                Ok(()) => out.push(ok_command(return_code)),
                Err(e) => out.push(server_err_command(&e, return_code)),
            }
        }
        "privilegekeyuse" => {
            let token = cmd.get("token").unwrap_or("");
            match engine.privilege_key_use(clid, token).await {
                Ok(()) => out.push(ok_command(return_code)),
                Err(e) => out.push(server_err_command(&e, return_code)),
            }
        }
        "clientmute" | "clientunmute" => {
            let muted = cmd.name == "clientmute";
            let targets: Vec<u16> = cmd
                .rows()
                .iter()
                .filter_map(|r| {
                    r.iter()
                        .find(|(k, _)| k == "clid")
                        .and_then(|(_, v)| v.parse::<u16>().ok())
                })
                .collect();
            match engine.set_local_mute(clid, &targets, muted).await {
                Ok(()) => out.push(ok_command(return_code)),
                Err(e) => out.push(server_err_command(&e, return_code)),
            }
        }
        "plugincmd" => {
            let target_mode = cmd
                .get("targetmode")
                .and_then(|v| v.parse::<u8>().ok())
                .unwrap_or(3);
            if target_mode > 3 {
                out.push(error_command(
                    Ts3Error::PARAMETER_INVALID,
                    "invalid targetmode",
                    None,
                    return_code,
                ));
                return (out, false);
            }
            let name = cmd.get("name").unwrap_or("");
            let data = cmd.get("data").unwrap_or("");
            let target_clids: Vec<u16> = cmd
                .rows()
                .iter()
                .filter_map(|r| {
                    r.iter()
                        .find(|(k, _)| k == "clid" || k == "target")
                        .and_then(|(_, v)| v.parse::<u16>().ok())
                })
                .collect();
            match engine
                .send_plugin_command(clid, target_mode, target_clids, name, data)
                .await
            {
                Ok(()) => out.push(ok_command(return_code)),
                Err(e) => out.push(server_err_command(&e, return_code)),
            }
        }
        // ---- `exec_list`-style commands (error id=0 FIRST, then notify* + finished) ----
        "servergrouplist" => {
            let rows: Vec<Row> = engine
                .server_groups()
                .await
                .iter()
                .map(server_group_row)
                .collect();
            emit_exec_list(
                &mut out,
                return_code,
                "notifyservergrouplist",
                "notifyservergrouplistfinished",
                rows,
            );
        }
        "channelgrouplist" => {
            let rows: Vec<Row> = engine
                .channel_groups()
                .await
                .iter()
                .map(channel_group_row)
                .collect();
            emit_exec_list(
                &mut out,
                return_code,
                "notifychannelgrouplist",
                "notifychannelgrouplistfinished",
                rows,
            );
        }
        "clientpermlist" => {
            let Some(cldbid) = cmd.get("cldbid").and_then(|v| v.parse::<u64>().ok()) else {
                out.push(error_command(
                    Ts3Error::PARAMETER_INVALID,
                    "missing cldbid",
                    None,
                    return_code,
                ));
                return (out, false);
            };
            let use_sid = cmd.options.iter().any(|o| o == "permsid");
            let list = engine.list_perms(PermScope::Client(cldbid)).await;
            if list.is_empty() {
                out.push(error_command(
                    Ts3Error::DATABASE_EMPTY_RESULT_SET,
                    "database empty result set",
                    None,
                    return_code,
                ));
            } else {
                let rows = list.into_iter().map(|e| perm_row(e, use_sid)).collect();
                emit_exec_list(
                    &mut out,
                    return_code,
                    "notifyclientpermlist",
                    "notifyclientpermlistfinished",
                    rows,
                );
            }
        }
        "servertemppasswordlist" => match engine.temp_password_list(&actor).await {
            Ok(list) if list.is_empty() => {
                out.push(error_command(
                    Ts3Error::DATABASE_EMPTY_RESULT_SET,
                    "database empty result set",
                    None,
                    return_code,
                ));
            }
            Ok(list) => {
                let rows = list.iter().map(temp_password_row).collect();
                emit_exec_list(
                    &mut out,
                    return_code,
                    "notifyservertemppasswordlist",
                    "notifyservertemppasswordlistfinished",
                    rows,
                );
            }
            Err(e) => out.push(server_err_command(&e, return_code)),
        },
        // ---- File Transfer commands ----
        "ftinitupload" => {
            let Some(ft) = ft_manager else {
                out.push(error_command(
                    Ts3Error::NOT_IMPLEMENTED,
                    "file transfer not configured",
                    None,
                    return_code,
                ));
                return (out, false);
            };
            let clientftfid = cmd
                .get("clientftfid")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
            let cid = cmd.get("cid").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            let raw_name = cmd.get("name").unwrap_or("");
            let size = cmd.get("size").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            let overwrite = cmd.get("overwrite") == Some("1");
            let own_avatar_name = format!("/avatar_{}", base64_hash_client_uid(&actor.uid));
            let name = if cid == 0 && raw_name == "/avatar" {
                own_avatar_name.as_str()
            } else {
                raw_name
            };
            let is_own_avatar = cid == 0 && name == own_avatar_name;
            let perm_ok = if is_own_avatar {
                Ok(())
            } else {
                engine
                    .check_ft_permission(
                        &actor,
                        cid,
                        permid::I_FT_FILE_UPLOAD_POWER,
                        permid::I_FT_NEEDED_FILE_UPLOAD_POWER,
                    )
                    .await
            };
            out.push(ok_command(return_code));
            match perm_ok.and_then(|()| ft.init_upload(cid, name, size, overwrite)) {
                Ok(start) => {
                    out.push(
                        Command::new("notifystartupload")
                            .param("clientftfid", clientftfid)
                            .param("serverftfid", start.serverftfid)
                            .param("ftkey", start.ftkey)
                            .param("port", start.port)
                            .param("ip", start.ip)
                            .param("seekpos", 0)
                            .param("proto", 1),
                    );
                }
                Err(e) => {
                    out.push(
                        Command::new("notifystatusfiletransfer")
                            .param("clientftfid", clientftfid)
                            .param("status", e.code)
                            .param("msg", e.msg),
                    );
                }
            }
        }
        "ftinitdownload" => {
            let Some(ft) = ft_manager else {
                out.push(error_command(
                    Ts3Error::NOT_IMPLEMENTED,
                    "file transfer not configured",
                    None,
                    return_code,
                ));
                return (out, false);
            };
            let clientftfid = cmd
                .get("clientftfid")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
            let cid = cmd.get("cid").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            let name = cmd.get("name").unwrap_or("");
            let seekpos = cmd
                .get("seekpos")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            let perm_ok = if cid == 0 && (name.starts_with("/avatar_") || name.starts_with("/icon_")) {
                Ok(())
            } else {
                engine
                    .check_ft_permission(
                        &actor,
                        cid,
                        permid::I_FT_FILE_DOWNLOAD_POWER,
                        permid::I_FT_NEEDED_FILE_DOWNLOAD_POWER,
                    )
                    .await
            };
            out.push(ok_command(return_code));
            match perm_ok.and_then(|()| ft.init_download(cid, name, seekpos)) {
                Ok(start) => {
                    out.push(
                        Command::new("notifystartdownload")
                            .param("clientftfid", clientftfid)
                            .param("serverftfid", start.serverftfid)
                            .param("ftkey", start.ftkey)
                            .param("port", start.port)
                            .param("ip", start.ip)
                            .param("size", start.size)
                            .param("proto", 1),
                    );
                }
                Err(e) => {
                    out.push(
                        Command::new("notifystatusfiletransfer")
                            .param("clientftfid", clientftfid)
                            .param("status", e.code)
                            .param("msg", e.msg),
                    );
                }
            }
        }
        "ftgetfilelist" => {
            let Some(ft) = ft_manager else {
                out.push(error_command(
                    Ts3Error::NOT_IMPLEMENTED,
                    "file transfer not configured",
                    None,
                    return_code,
                ));
                return (out, false);
            };
            let cid = cmd.get("cid").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            let path = cmd.get("path").unwrap_or("/");
            let perm_ok = if cid == 0 {
                Ok(())
            } else {
                engine
                    .check_ft_permission(
                        &actor,
                        cid,
                        permid::I_FT_FILE_BROWSE_POWER,
                        permid::I_FT_NEEDED_FILE_BROWSE_POWER,
                    )
                    .await
            };
            match perm_ok.and_then(|()| ft.list_files(cid, path)) {
                Ok(entries) => {
                    out.push(ok_command(return_code));
                    if !entries.is_empty() {
                        let rows: Vec<Row> = entries
                            .into_iter()
                            .enumerate()
                            .map(|(idx, e)| {
                                let mut row = Vec::new();
                                if idx == 0 {
                                    row.push(("cid".into(), cid.to_string()));
                                    row.push(("path".into(), path.to_string()));
                                }
                                row.push(("name".into(), e.name));
                                row.push(("size".into(), e.size.to_string()));
                                row.push(("datetime".into(), e.datetime.to_string()));
                                row.push(("type".into(), e.entry_type.to_string()));
                                row
                            })
                            .collect();
                        push_chunked_notify(&mut out, "notifyfilelist", rows);
                    }
                    out.push(
                        Command::new("notifyfilelistfinished")
                            .param("cid", cid)
                            .param("path", path),
                    );
                }
                Err(e) => out.push(server_err_command(&e, return_code)),
            }
        }
        "ftcreatedir" => {
            let Some(ft) = ft_manager else {
                out.push(error_command(
                    Ts3Error::NOT_IMPLEMENTED,
                    "file transfer not configured",
                    None,
                    return_code,
                ));
                return (out, false);
            };
            let cid = cmd.get("cid").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            let dirname = cmd.get("dirname").unwrap_or("");
            match engine
                .check_ft_permission(
                    &actor,
                    cid,
                    permid::I_FT_DIRECTORY_CREATE_POWER,
                    permid::I_FT_NEEDED_DIRECTORY_CREATE_POWER,
                )
                .await
                .and_then(|()| ft.create_dir(cid, dirname))
            {
                Ok(()) => out.push(ok_command(return_code)),
                Err(e) => out.push(server_err_command(&e, return_code)),
            }
        }
        "ftdeletefile" => {
            let Some(ft) = ft_manager else {
                out.push(error_command(
                    Ts3Error::NOT_IMPLEMENTED,
                    "file transfer not configured",
                    None,
                    return_code,
                ));
                return (out, false);
            };
            let cid = cmd.get("cid").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            let names: Vec<&str> = cmd
                .rows()
                .iter()
                .filter_map(|r| r.iter().find(|(k, _)| k == "name").map(|(_, v)| v.as_str()))
                .collect();
            let res = async {
                engine
                    .check_ft_permission(
                        &actor,
                        cid,
                        permid::I_FT_FILE_DELETE_POWER,
                        permid::I_FT_NEEDED_FILE_DELETE_POWER,
                    )
                    .await?;
                for name in names {
                    ft.delete_file(cid, name)?;
                }
                Ok(())
            }
            .await;
            match res {
                Ok(()) => out.push(ok_command(return_code)),
                Err(e) => out.push(server_err_command(&e, return_code)),
            }
        }
        "ftrenamefile" => {
            let Some(ft) = ft_manager else {
                out.push(error_command(
                    Ts3Error::NOT_IMPLEMENTED,
                    "file transfer not configured",
                    None,
                    return_code,
                ));
                return (out, false);
            };
            let cid = cmd.get("cid").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            let tcid = cmd.get("tcid").and_then(|v| v.parse::<u64>().ok()).unwrap_or(cid);
            let oldname = cmd.get("oldname").unwrap_or("");
            let newname = cmd.get("newname").unwrap_or("");
            match engine
                .check_ft_permission(
                    &actor,
                    cid,
                    permid::I_FT_FILE_RENAME_POWER,
                    permid::I_FT_NEEDED_FILE_RENAME_POWER,
                )
                .await
                .and_then(|()| ft.rename_file(cid, oldname, tcid, newname))
            {
                Ok(()) => out.push(ok_command(return_code)),
                Err(e) => out.push(server_err_command(&e, return_code)),
            }
        }
        "ftstop" => {
            let Some(ft) = ft_manager else {
                out.push(error_command(
                    Ts3Error::NOT_IMPLEMENTED,
                    "file transfer not configured",
                    None,
                    return_code,
                ));
                return (out, false);
            };
            let serverftfid = cmd
                .get("serverftfid")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
            let delete = cmd.get("delete") == Some("1");
            ft.stop_transfer(serverftfid, delete);
            out.push(ok_command(return_code));
        }
        // ---- Before `error id=0` (`is_response_name` matching) ----
        "clientgetuidfromclid" => {
            let Some(target_clid) = cmd.get("clid").and_then(|v| v.parse::<u16>().ok()) else {
                out.push(error_command(
                    Ts3Error::PARAMETER_INVALID,
                    "missing clid",
                    None,
                    return_code,
                ));
                return (out, false);
            };
            match engine.client(target_clid).await {
                Some(c) => {
                    out.push(
                        Command::new("notifyclientuidfromclid")
                            .param("clid", c.clid)
                            .param("cluid", c.uid)
                            .param("nickname", c.nickname),
                    );
                    out.push(ok_command(return_code));
                }
                None => out.push(error_command(
                    Ts3Error::CLIENT_INVALID_ID,
                    "invalid clientID",
                    None,
                    return_code,
                )),
            }
        }
        "clientgetdbidfromuid" => {
            let Some(uid) = cmd.get("cluid") else {
                out.push(error_command(
                    Ts3Error::PARAMETER_INVALID,
                    "missing cluid",
                    None,
                    return_code,
                ));
                return (out, false);
            };
            match engine.client_get_db_by_uid(uid).await {
                Ok(rec) => {
                    out.push(
                        Command::new("notifyclientdbidfromuid")
                            .param("cluid", rec.uid)
                            .param("cldbid", rec.cldbid),
                    );
                    out.push(ok_command(return_code));
                }
                Err(e) => out.push(server_err_command(&e, return_code)),
            }
        }
        "clientgetnamefromuid" => {
            let Some(uid) = cmd.get("cluid") else {
                out.push(error_command(
                    Ts3Error::PARAMETER_INVALID,
                    "missing cluid",
                    None,
                    return_code,
                ));
                return (out, false);
            };
            match engine.client_get_db_by_uid(uid).await {
                Ok(rec) => {
                    out.push(
                        Command::new("notifyclientnamefromuid")
                            .param("cluid", rec.uid)
                            .param("cldbid", rec.cldbid)
                            .param("name", rec.nickname),
                    );
                    out.push(ok_command(return_code));
                }
                Err(e) => out.push(server_err_command(&e, return_code)),
            }
        }
        "clientgetnamefromdbid" => {
            let Some(cldbid) = cmd.get("cldbid").and_then(|v| v.parse::<u64>().ok()) else {
                out.push(error_command(
                    Ts3Error::PARAMETER_INVALID,
                    "missing cldbid",
                    None,
                    return_code,
                ));
                return (out, false);
            };
            match engine.client_get_db_by_id(cldbid).await {
                Ok(rec) => {
                    out.push(
                        Command::new("notifyclientnamefromdbid")
                            .param("cluid", rec.uid)
                            .param("cldbid", rec.cldbid)
                            .param("name", rec.nickname),
                    );
                    out.push(ok_command(return_code));
                }
                Err(e) => out.push(server_err_command(&e, return_code)),
            }
        }
        "clientdblist" => {
            let start = cmd.get("start").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            let duration = cmd
                .get("duration")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(100);
            match engine.client_db_list(&actor, start, duration).await {
                Ok(list) if list.is_empty() => out.push(error_command(
                    Ts3Error::DATABASE_EMPTY_RESULT_SET,
                    "database empty result set",
                    None,
                    return_code,
                )),
                Ok(list) => {
                    let rows: Vec<Row> = list
                        .into_iter()
                        .map(|rec| {
                            vec![
                                ("cldbid".into(), rec.cldbid.to_string()),
                                ("client_unique_identifier".into(), rec.uid),
                                ("client_nickname".into(), rec.nickname),
                                ("client_created".into(), rec.created_at.to_string()),
                                ("client_lastconnected".into(), rec.last_connected.to_string()),
                                (
                                    "client_totalconnections".into(),
                                    rec.total_connections.to_string(),
                                ),
                                ("client_description".into(), rec.description),
                                ("client_lastip".into(), rec.last_ip),
                            ]
                        })
                        .collect();
                    push_chunked_notify(&mut out, "notifyclientdblist", rows);
                    out.push(ok_command(return_code));
                }
                Err(e) => out.push(server_err_command(&e, return_code)),
            }
        }
        "banlist" => match engine.ban_list(&actor).await {
            Ok(list) if list.is_empty() => out.push(error_command(
                Ts3Error::DATABASE_EMPTY_RESULT_SET,
                "database empty result set",
                None,
                return_code,
            )),
            Ok(list) => {
                let rows = list.iter().map(ban_row).collect();
                push_chunked_notify(&mut out, "notifybanlist", rows);
                out.push(ok_command(return_code));
            }
            Err(e) => out.push(server_err_command(&e, return_code)),
        },
        "complainlist" => {
            let tcldbid = cmd.get("tcldbid").and_then(|v| v.parse::<u64>().ok());
            match engine.complain_list(&actor, tcldbid).await {
                Ok(list) if list.is_empty() => out.push(error_command(
                    Ts3Error::DATABASE_EMPTY_RESULT_SET,
                    "database empty result set",
                    None,
                    return_code,
                )),
                Ok(list) => {
                    let rows = list.iter().map(complain_row).collect();
                    push_chunked_notify(&mut out, "notifycomplainlist", rows);
                    out.push(ok_command(return_code));
                }
                Err(e) => out.push(server_err_command(&e, return_code)),
            }
        }
        "messagelist" => {
            let list = engine.message_list(&actor).await;
            if list.is_empty() {
                out.push(error_command(
                    Ts3Error::DATABASE_EMPTY_RESULT_SET,
                    "database empty result set",
                    None,
                    return_code,
                ));
            } else {
                let rows = list.iter().map(|m| offline_message_row(m, false)).collect();
                push_chunked_notify(&mut out, "notifymessagelist", rows);
                out.push(ok_command(return_code));
            }
        }
        "messageget" => {
            let Some(msgid) = cmd.get("msgid").and_then(|v| v.parse::<u64>().ok()) else {
                out.push(error_command(
                    Ts3Error::PARAMETER_INVALID,
                    "missing msgid",
                    None,
                    return_code,
                ));
                return (out, false);
            };
            match engine.message_get(&actor, msgid).await {
                Ok(m) => {
                    let mut reply = Command::new("notifymessage");
                    reply.params.push(offline_message_row(&m, true));
                    out.push(reply);
                    out.push(ok_command(return_code));
                }
                Err(e) => out.push(server_err_command(&e, return_code)),
            }
        }
        "getconnectioninfo" => {
            let target_clid = cmd
                .get("clid")
                .and_then(|v| v.parse::<u16>().ok())
                .unwrap_or(clid);
            match engine.get_connection_info(target_clid).await {
                Ok((client, stats)) => {
                    let now = unix_now();
                    let idle_ms = now.saturating_sub(client.last_active_at).saturating_mul(1000);
                    let conn_ms = now.saturating_sub(client.connected_at).saturating_mul(1000);
                    let mut row_cmd = Command::default();
                    row_cmd.params.push(vec![
                        ("connection_ping".into(), stats.ping.to_string()),
                        (
                            "connection_ping_deviation".into(),
                            stats.ping_deviation.to_string(),
                        ),
                        ("connection_idle_time".into(), idle_ms.to_string()),
                        ("connection_connected_time".into(), conn_ms.to_string()),
                        (
                            "connection_packets_sent_total".into(),
                            stats.packets_sent_total.to_string(),
                        ),
                        (
                            "connection_packets_received_total".into(),
                            stats.packets_received_total.to_string(),
                        ),
                        (
                            "connection_bytes_sent_total".into(),
                            stats.bytes_sent_total.to_string(),
                        ),
                        (
                            "connection_bytes_received_total".into(),
                            stats.bytes_received_total.to_string(),
                        ),
                        (
                            "connection_server2client_packetloss_speech".into(),
                            stats.loss_speech_down.to_string(),
                        ),
                        (
                            "connection_server2client_packetloss_total".into(),
                            stats.loss_total_down.to_string(),
                        ),
                        (
                            "connection_client2server_packetloss_speech".into(),
                            stats.loss_speech_up.to_string(),
                        ),
                        (
                            "connection_client2server_packetloss_total".into(),
                            stats.loss_total_up.to_string(),
                        ),
                        (
                            "connection_bandwidth_received_last_second_total".into(),
                            stats.bw_recv_last_second.to_string(),
                        ),
                        (
                            "connection_bandwidth_sent_last_second_total".into(),
                            stats.bw_sent_last_second.to_string(),
                        ),
                    ]);
                    out.push(row_cmd);
                    out.push(ok_command(return_code));
                }
                Err(e) => out.push(server_err_command(&e, return_code)),
            }
        }
        "setconnectioninfo" => {
            let f32_or = |k: &str| cmd.get(k).and_then(|v| v.parse::<f32>().ok()).unwrap_or(0.0);
            let u64_or = |k: &str| cmd.get(k).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            let stats = ClientConnectionStats {
                ping: f32_or("connection_ping"),
                ping_deviation: f32_or("connection_ping_deviation"),
                packets_sent_total: u64_or("connection_packets_sent_total"),
                packets_received_total: u64_or("connection_packets_received_total"),
                bytes_sent_total: u64_or("connection_bytes_sent_total"),
                bytes_received_total: u64_or("connection_bytes_received_total"),
                loss_speech_up: f32_or("connection_client2server_packetloss_speech"),
                loss_total_up: f32_or("connection_client2server_packetloss_total"),
                loss_speech_down: f32_or("connection_server2client_packetloss_speech"),
                loss_total_down: f32_or("connection_server2client_packetloss_total"),
                bw_sent_last_second: u64_or("connection_bandwidth_sent_last_second_total"),
                bw_recv_last_second: u64_or("connection_bandwidth_received_last_second_total"),
            };
            engine.set_connection_info(clid, stats).await;
            out.push(ok_command(return_code));
        }
        other => {
            if let Some(shared_res) = exec_shared_command(engine, &actor, cmd).await {
                match shared_res {
                    Ok(rows) => {
                        if !rows.is_empty() {
                            push_chunked_nameless(&mut out, rows);
                        }
                        out.push(ok_command(return_code));
                    }
                    Err(e) => out.push(server_err_command(&e, return_code)),
                }
            } else {
                let mut map = BTreeMap::new();
                if let Some(row) = cmd.rows().first() {
                    for (k, v) in row {
                        map.insert(k.clone(), v.clone());
                    }
                }
                if let Some(hook_res) = engine.invoke_custom_command(clid, other, &map).await {
                    match hook_res {
                        Ok(rows) => {
                            if !rows.is_empty() {
                                push_chunked_nameless(&mut out, rows);
                            }
                            out.push(ok_command(return_code));
                        }
                        Err(e) => out.push(server_err_command(&e, return_code)),
                    }
                } else {
                    out.push(error_command(
                        Ts3Error::COMMAND_NOT_FOUND,
                        "command not found",
                        None,
                        return_code,
                    ));
                }
            }
        }
    }

    (out, false)
}
