use std::fmt::Write as _;
use std::sync::Arc;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, watch};
use univox_server_core::{
    ActorContext, DomainEvent, PermScope, Permanence, ServerEngine, ServerError, TextTargetMode,
    CGID_GUEST, SGID_GUEST,
};
use univox_ts3_proto::command::escape;
use univox_ts3_proto::{Command, Row, Ts3Error};

use crate::commands_common::{
    ban_row, build_client_row, channel_group_row, channel_row, complain_row, exec_shared_command,
    offline_message_row, perm_row, server_err_command, server_group_row, temp_password_row,
    unix_now,
};
use crate::query::Ts3QueryConfig;

const GREETING: &str = "TS3\n\rWelcome to the TeamSpeak 3 ServerQuery interface, type \"help\" for a list of commands and \"help <command>\" for information on a specific command.\n\r";

#[derive(Debug, Default)]
struct NotifySub {
    server: bool,
    channel: bool,
    channel_cid: u64,
    text_server: bool,
    text_channel: bool,
    text_private: bool,
}

fn guest_query_actor() -> ActorContext {
    ActorContext {
        clid: 0,
        cldbid: 0,
        uid: String::new(),
        nickname: "ServerQuery".to_string(),
        cid: 1,
        server_groups: vec![SGID_GUEST],
        channel_group: CGID_GUEST,
        is_query: true,
    }
}

fn serialize_nameless_rows(rows: &[Row]) -> String {
    let mut out = String::new();
    for (i, row) in rows.iter().enumerate() {
        if row.is_empty() {
            continue;
        }
        if i > 0 && !out.is_empty() {
            out.push('|');
        }
        let mut first = true;
        for (k, v) in row {
            if !first {
                out.push(' ');
            }
            first = false;
            let _ = write!(out, "{}={}", escape(k), escape(v));
        }
    }
    out
}

async fn write_line(writer: &mut tokio::net::tcp::OwnedWriteHalf, line: &str) -> bool {
    let mut bytes = Vec::with_capacity(line.len() + 2);
    bytes.extend_from_slice(line.as_bytes());
    bytes.extend_from_slice(b"\n\r");
    writer.write_all(&bytes).await.is_ok()
}

pub async fn run_query_session(
    stream: TcpStream,
    engine: Arc<ServerEngine>,
    config: Ts3QueryConfig,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let _ = stream.set_nodelay(true);
    let (read_half, mut write_half) = stream.into_split();
    if write_half.write_all(GREETING.as_bytes()).await.is_err() {
        return;
    }

    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    let mut actor = guest_query_actor();
    let mut logged_in = false;
    let mut selected_sid: Option<u64> = None;
    let mut subs = NotifySub::default();
    let mut event_rx = engine.subscribe_events();
    let started_at = unix_now();

    loop {
        line.clear();
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            ev = event_rx.recv() => {
                match ev {
                    Ok(event) => {
                        if selected_sid.is_some() {
                            for notify in event_to_query_notifications(&event, &subs) {
                                if !write_line(&mut write_half, &notify.serialize()).await {
                                    return;
                                }
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                }
            }
            res = reader.read_line(&mut line) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let trimmed = line.trim_end_matches(&['\r', '\n'][..]).trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if trimmed.len() > config.max_line_bytes {
                            let err = server_err_command(&ServerError::invalid_param("line too long"), None);
                            let _ = write_line(&mut write_half, &err.serialize()).await;
                            continue;
                        }
                        let cmd = match Command::parse(trimmed) {
                            Ok(c) => c,
                            Err(e) => {
                                let err = Command::new("error")
                                    .param("id", Ts3Error::COMMAND_NOT_FOUND)
                                    .param("msg", e.to_string());
                                let _ = write_line(&mut write_half, &err.serialize()).await;
                                continue;
                            }
                        };

                        let (rows, err_cmd, should_quit) = handle_query_command(
                            &engine,
                            &config,
                            started_at,
                            &mut actor,
                            &mut logged_in,
                            &mut selected_sid,
                            &mut subs,
                            &cmd,
                        )
                        .await;

                        if !rows.is_empty() {
                            let row_line = serialize_nameless_rows(&rows);
                            if !row_line.is_empty() && !write_line(&mut write_half, &row_line).await {
                                break;
                            }
                        }
                        if !write_line(&mut write_half, &err_cmd.serialize()).await {
                            break;
                        }
                        if should_quit {
                            break;
                        }
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_query_command(
    engine: &ServerEngine,
    config: &Ts3QueryConfig,
    started_at: u64,
    actor: &mut ActorContext,
    logged_in: &mut bool,
    selected_sid: &mut Option<u64>,
    subs: &mut NotifySub,
    cmd: &Command,
) -> (Vec<Row>, Command, bool) {
    let ok = || {
        Command::new("error")
            .param("id", Ts3Error::OK)
            .param("msg", "ok")
    };
    let fail = |err: ServerError| server_err_command(&err, None);

    match cmd.name.as_str() {
        "quit" => (Vec::new(), ok(), true),
        "logout" => {
            *actor = guest_query_actor();
            *logged_in = false;
            *subs = NotifySub::default();
            (Vec::new(), ok(), false)
        }
        "login" => {
            let username = cmd
                .get("client_login_name")
                .map(str::to_string)
                .or_else(|| cmd.options.first().cloned());
            let password = cmd
                .get("client_login_password")
                .map(str::to_string)
                .or_else(|| cmd.options.get(1).cloned());
            let (Some(user), Some(pw)) = (username, password) else {
                return (
                    Vec::new(),
                    fail(ServerError::invalid_param("missing login credentials")),
                    false,
                );
            };
            match engine.verify_query_login(&user, &pw).await {
                Ok(new_actor) => {
                    *actor = new_actor;
                    *logged_in = true;
                    (Vec::new(), ok(), false)
                }
                Err(e) => (Vec::new(), fail(e), false),
            }
        }
        "use" => {
            let sid_str = cmd
                .get("sid")
                .or_else(|| cmd.options.iter().find(|o| o.chars().all(|c| c.is_ascii_digit())).map(String::as_str));
            let sid = sid_str.and_then(|v| v.parse::<u64>().ok()).unwrap_or(1);
            if sid == 1 {
                *selected_sid = Some(1);
                (Vec::new(), ok(), false)
            } else {
                (
                    Vec::new(),
                    fail(ServerError::from_code(Ts3Error::SERVER_INVALID_ID)),
                    false,
                )
            }
        }
        "whoami" => {
            let boot = engine.bootstrap_info().await;
            let vs_id = selected_sid.unwrap_or(0);
            let vs_status = if selected_sid.is_some() {
                "online"
            } else {
                "unknown"
            };
            let vs_port = if selected_sid.is_some() {
                config.voice_port
            } else {
                0
            };
            let row = vec![
                ("virtualserver_status".into(), vs_status.into()),
                ("virtualserver_id".into(), vs_id.to_string()),
                ("virtualserver_unique_identifier".into(), boot.server_uid),
                ("virtualserver_port".into(), vs_port.to_string()),
                ("client_id".into(), actor.clid.to_string()),
                ("client_channel_id".into(), actor.cid.to_string()),
                ("client_nickname".into(), actor.nickname.clone()),
                ("client_database_id".into(), actor.cldbid.to_string()),
                ("client_login_name".into(), actor.nickname.clone()),
                ("client_unique_identifier".into(), actor.uid.clone()),
                ("client_origin_server_id".into(), vs_id.to_string()),
            ];
            (vec![row], ok(), false)
        }
        "version" => {
            let row = vec![
                ("version".into(), "3.13.7".into()),
                ("build".into(), "1655200000".into()),
                ("platform".into(), "Linux".into()),
            ];
            (vec![row], ok(), false)
        }
        "hostinfo" => {
            let now = unix_now();
            let info = engine.server_info().await;
            let online = engine.online_client_count().await;
            let row = vec![
                ("instance_uptime".into(), now.saturating_sub(started_at).to_string()),
                ("host_timestamp_utc".into(), now.to_string()),
                ("virtualservers_running_total".into(), "1".into()),
                ("virtualservers_total_maxclients".into(), info.max_clients.to_string()),
                ("virtualservers_total_clients_online".into(), online.to_string()),
                ("connection_filetransfer_bandwidth_sent".into(), "0".into()),
                ("connection_filetransfer_bandwidth_received".into(), "0".into()),
                ("connection_packets_sent_total".into(), "0".into()),
                ("connection_bytes_sent_total".into(), "0".into()),
                ("connection_packets_received_total".into(), "0".into()),
                ("connection_bytes_received_total".into(), "0".into()),
            ];
            (vec![row], ok(), false)
        }
        "instanceinfo" => {
            let row = vec![
                ("serverinstance_database_version".into(), "35".into()),
                (
                    "serverinstance_filetransfer_port".into(),
                    config.filetransfer_port.to_string(),
                ),
                (
                    "serverinstance_max_download_total_bandwidth".into(),
                    "18446744073709551615".into(),
                ),
                (
                    "serverinstance_max_upload_total_bandwidth".into(),
                    "18446744073709551615".into(),
                ),
                ("serverinstance_guest_serverquery_group".into(), "1".into()),
                ("serverinstance_serverquery_flood_commands".into(), "50".into()),
                ("serverinstance_serverquery_flood_time".into(), "3".into()),
                ("serverinstance_serverquery_ban_time".into(), "600".into()),
                ("serverinstance_template_serveradmin_group".into(), "3".into()),
                ("serverinstance_template_serverdefault_group".into(), "5".into()),
                ("serverinstance_template_channeladmin_group".into(), "1".into()),
                ("serverinstance_template_channeldefault_group".into(), "4".into()),
                ("serverinstance_permissions_version".into(), "24".into()),
            ];
            (vec![row], ok(), false)
        }
        "instanceedit" => {
            if !*logged_in {
                return (
                    Vec::new(),
                    fail(ServerError::from_code(Ts3Error::INSUFFICIENT_CLIENT_PERMISSIONS)),
                    false,
                );
            }
            (Vec::new(), ok(), false)
        }
        "bindinglist" => {
            let ip = if config.advertise_ip.is_empty() {
                "0.0.0.0".to_string()
            } else {
                config.advertise_ip.clone()
            };
            (vec![vec![("ip".into(), ip)]], ok(), false)
        }
        "serverlist" => {
            let now = unix_now();
            let info = engine.server_info().await;
            let online = engine.online_client_count().await;
            let row = vec![
                ("virtualserver_id".into(), "1".into()),
                ("virtualserver_port".into(), config.voice_port.to_string()),
                ("virtualserver_status".into(), "online".into()),
                ("virtualserver_clientsonline".into(), online.to_string()),
                ("virtualserver_queryclientsonline".into(), "1".into()),
                ("virtualserver_maxclients".into(), info.max_clients.to_string()),
                (
                    "virtualserver_uptime".into(),
                    now.saturating_sub(started_at).to_string(),
                ),
                ("virtualserver_name".into(), info.name),
                ("virtualserver_autostart".into(), "1".into()),
                ("virtualserver_machine_id".into(), String::new()),
            ];
            (vec![row], ok(), false)
        }
        "serveridgetbyport" => {
            let port = cmd
                .get("virtualserver_port")
                .and_then(|v| v.parse::<u16>().ok())
                .unwrap_or(0);
            if port == config.voice_port {
                (vec![vec![("server_id".into(), "1".into())]], ok(), false)
            } else {
                (
                    Vec::new(),
                    fail(ServerError::from_code(Ts3Error::SERVER_INVALID_ID)),
                    false,
                )
            }
        }
        "servercreate" | "serverdelete" => (
            Vec::new(),
            fail(ServerError::from_code(Ts3Error::NOT_IMPLEMENTED)),
            false,
        ),
        "serverstart" | "serverstop" => {
            let sid = cmd.get("sid").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            if sid == 1 {
                (Vec::new(), ok(), false)
            } else {
                (
                    Vec::new(),
                    fail(ServerError::from_code(Ts3Error::SERVER_INVALID_ID)),
                    false,
                )
            }
        }
        "help" => {
            let row = vec![(
                "help".into(),
                "Univox ServerQuery interface (login, use, whoami, version, hostinfo, instanceinfo, bindinglist, serverlist, serverinfo, channellist, clientlist, ...)"
                    .into(),
            )];
            (vec![row], ok(), false)
        }
        "queryloginadd" => {
            let Some(name) = cmd.get("client_login_name") else {
                return (
                    Vec::new(),
                    fail(ServerError::invalid_param("missing client_login_name")),
                    false,
                );
            };
            let cldbid = cmd.get("cldbid").and_then(|v| v.parse::<u64>().ok());
            match engine.query_login_add(actor, name, cldbid).await {
                Ok((login_name, password, dbid)) => (
                    vec![vec![
                        ("client_login_name".into(), login_name),
                        ("client_login_password".into(), password),
                        ("cldbid".into(), dbid.to_string()),
                    ]],
                    ok(),
                    false,
                ),
                Err(e) => (Vec::new(), fail(e), false),
            }
        }
        "queryloginlist" => match engine.query_login_list(actor).await {
            Ok(list) if list.is_empty() => (
                Vec::new(),
                fail(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET)),
                false,
            ),
            Ok(list) => (
                list.into_iter()
                    .map(|q| {
                        vec![
                            ("cldbid".into(), q.cldbid.to_string()),
                            ("client_login_name".into(), q.login_name),
                            ("client_unique_identifier".into(), q.uid),
                        ]
                    })
                    .collect(),
                ok(),
                false,
            ),
            Err(e) => (Vec::new(), fail(e), false),
        },
        "querylogindel" => {
            let Some(cldbid) = cmd.get("cldbid").and_then(|v| v.parse::<u64>().ok()) else {
                return (
                    Vec::new(),
                    fail(ServerError::invalid_param("missing cldbid")),
                    false,
                );
            };
            match engine.query_login_del(actor, cldbid).await {
                Ok(()) => (Vec::new(), ok(), false),
                Err(e) => (Vec::new(), fail(e), false),
            }
        }
        "clientupdate" => {
            if let Some(nick) = cmd.get("client_nickname") {
                actor.nickname = nick.to_string();
            }
            (Vec::new(), ok(), false)
        }
        "gm" => {
            if selected_sid.is_none() {
                // Allowed globally in TS3 ServerQuery as well
            }
            let msg = cmd.get("msg").unwrap_or("");
            match engine
                .send_text_message(actor, TextTargetMode::Server as u8, 0, msg)
                .await
            {
                Ok(()) => (Vec::new(), ok(), false),
                Err(e) => (Vec::new(), fail(e), false),
            }
        }
        _ => {
            if selected_sid.is_none() {
                return (
                    Vec::new(),
                    fail(ServerError::from_code(Ts3Error::SERVER_INVALID_ID)),
                    false,
                );
            }
            match cmd.name.as_str() {
                "servernotifyregister" => {
                    let event = cmd.get("event").unwrap_or("");
                    match event {
                        "server" => subs.server = true,
                        "channel" => {
                            subs.channel = true;
                            subs.channel_cid = cmd
                                .get("id")
                                .and_then(|v| v.parse::<u64>().ok())
                                .unwrap_or(0);
                        }
                        "textserver" => subs.text_server = true,
                        "textchannel" => subs.text_channel = true,
                        "textprivate" => subs.text_private = true,
                        _ => {
                            return (
                                Vec::new(),
                                fail(ServerError::invalid_param("invalid notify event")),
                                false,
                            )
                        }
                    }
                    (Vec::new(), ok(), false)
                }
                "servernotifyunregister" => {
                    *subs = NotifySub::default();
                    (Vec::new(), ok(), false)
                }
                "channelinfo" => {
                    let Some(cid) = cmd.get("cid").and_then(|v| v.parse::<u64>().ok()) else {
                        return (Vec::new(), fail(ServerError::invalid_param("missing cid")), false);
                    };
                    match engine.channel(cid).await {
                        Some(ch) => (vec![channel_row(&ch, false)], ok(), false),
                        None => (
                            Vec::new(),
                            fail(ServerError::from_code(Ts3Error::CHANNEL_INVALID_ID)),
                            false,
                        ),
                    }
                }
                "clientinfo" => {
                    let Some(clid) = cmd.get("clid").and_then(|v| v.parse::<u16>().ok()) else {
                        return (Vec::new(), fail(ServerError::invalid_param("missing clid")), false);
                    };
                    match engine.client(clid).await {
                        Some(c) => (vec![build_client_row(&c, false, unix_now())], ok(), false),
                        None => (
                            Vec::new(),
                            fail(ServerError::from_code(Ts3Error::CLIENT_INVALID_ID)),
                            false,
                        ),
                    }
                }
                "clientgetuidfromclid" => {
                    let Some(clid) = cmd.get("clid").and_then(|v| v.parse::<u16>().ok()) else {
                        return (Vec::new(), fail(ServerError::invalid_param("missing clid")), false);
                    };
                    match engine.client(clid).await {
                        Some(c) => (
                            vec![vec![
                                ("clid".into(), c.clid.to_string()),
                                ("cluid".into(), c.uid),
                                ("nickname".into(), c.nickname),
                            ]],
                            ok(),
                            false,
                        ),
                        None => (
                            Vec::new(),
                            fail(ServerError::from_code(Ts3Error::CLIENT_INVALID_ID)),
                            false,
                        ),
                    }
                }
                "clientgetdbidfromuid" => {
                    let Some(uid) = cmd.get("cluid") else {
                        return (Vec::new(), fail(ServerError::invalid_param("missing cluid")), false);
                    };
                    match engine.client_get_db_by_uid(uid).await {
                        Ok(rec) => (
                            vec![vec![
                                ("cluid".into(), rec.uid),
                                ("cldbid".into(), rec.cldbid.to_string()),
                            ]],
                            ok(),
                            false,
                        ),
                        Err(e) => (Vec::new(), fail(e), false),
                    }
                }
                "clientgetnamefromuid" => {
                    let Some(uid) = cmd.get("cluid") else {
                        return (Vec::new(), fail(ServerError::invalid_param("missing cluid")), false);
                    };
                    match engine.client_get_db_by_uid(uid).await {
                        Ok(rec) => (
                            vec![vec![
                                ("cluid".into(), rec.uid),
                                ("cldbid".into(), rec.cldbid.to_string()),
                                ("name".into(), rec.nickname),
                            ]],
                            ok(),
                            false,
                        ),
                        Err(e) => (Vec::new(), fail(e), false),
                    }
                }
                "clientgetnamefromdbid" => {
                    let Some(cldbid) = cmd.get("cldbid").and_then(|v| v.parse::<u64>().ok()) else {
                        return (Vec::new(), fail(ServerError::invalid_param("missing cldbid")), false);
                    };
                    match engine.client_get_db_by_id(cldbid).await {
                        Ok(rec) => (
                            vec![vec![
                                ("cluid".into(), rec.uid),
                                ("cldbid".into(), rec.cldbid.to_string()),
                                ("name".into(), rec.nickname),
                            ]],
                            ok(),
                            false,
                        ),
                        Err(e) => (Vec::new(), fail(e), false),
                    }
                }
                "clientdblist" => {
                    let start = cmd.get("start").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
                    let duration = cmd
                        .get("duration")
                        .and_then(|v| v.parse::<u64>().ok())
                        .unwrap_or(100);
                    match engine.client_db_list(actor, start, duration).await {
                        Ok(list) if list.is_empty() => (
                            Vec::new(),
                            fail(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET)),
                            false,
                        ),
                        Ok(list) => (
                            list.into_iter()
                                .map(|rec| {
                                    vec![
                                        ("cldbid".into(), rec.cldbid.to_string()),
                                        ("client_unique_identifier".into(), rec.uid),
                                        ("client_nickname".into(), rec.nickname),
                                        ("client_created".into(), rec.created_at.to_string()),
                                        ("client_lastconnected".into(), rec.last_connected.to_string()),
                                        ("client_totalconnections".into(), rec.total_connections.to_string()),
                                        ("client_description".into(), rec.description),
                                        ("client_lastip".into(), rec.last_ip),
                                    ]
                                })
                                .collect(),
                            ok(),
                            false,
                        ),
                        Err(e) => (Vec::new(), fail(e), false),
                    }
                }
                "clientdbfind" => {
                    let pat = cmd.get("pattern").unwrap_or("").to_lowercase();
                    let by_uid = cmd.options.iter().any(|o| o == "uid");
                    match engine.client_db_list(actor, 0, 10_000).await {
                        Ok(list) => {
                            let rows: Vec<Row> = list
                                .into_iter()
                                .filter(|rec| {
                                    if by_uid {
                                        rec.uid == cmd.get("pattern").unwrap_or("")
                                    } else {
                                        rec.nickname.to_lowercase().contains(&pat)
                                    }
                                })
                                .map(|rec| vec![("cldbid".into(), rec.cldbid.to_string())])
                                .collect();
                            if rows.is_empty() {
                                (
                                    Vec::new(),
                                    fail(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET)),
                                    false,
                                )
                            } else {
                                (rows, ok(), false)
                            }
                        }
                        Err(e) => (Vec::new(), fail(e), false),
                    }
                }
                "servergrouplist" => {
                    let rows = engine
                        .server_groups()
                        .await
                        .iter()
                        .map(server_group_row)
                        .collect();
                    (rows, ok(), false)
                }
                "channelgrouplist" => {
                    let rows = engine
                        .channel_groups()
                        .await
                        .iter()
                        .map(channel_group_row)
                        .collect();
                    (rows, ok(), false)
                }
                "clientpermlist" => {
                    let Some(cldbid) = cmd.get("cldbid").and_then(|v| v.parse::<u64>().ok()) else {
                        return (Vec::new(), fail(ServerError::invalid_param("missing cldbid")), false);
                    };
                    let use_sid = cmd.options.iter().any(|o| o == "permsid");
                    let list = engine.list_perms(PermScope::Client(cldbid)).await;
                    if list.is_empty() {
                        (
                            Vec::new(),
                            fail(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET)),
                            false,
                        )
                    } else {
                        (list.into_iter().map(|e| perm_row(e, use_sid)).collect(), ok(), false)
                    }
                }
                "channelgrouppermlist" => {
                    let Some(cgid) = cmd.get("cgid").and_then(|v| v.parse::<u64>().ok()) else {
                        return (Vec::new(), fail(ServerError::invalid_param("missing cgid")), false);
                    };
                    let use_sid = cmd.options.iter().any(|o| o == "permsid");
                    let list = engine.list_perms(PermScope::ChannelGroup(cgid)).await;
                    if list.is_empty() {
                        (
                            Vec::new(),
                            fail(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET)),
                            false,
                        )
                    } else {
                        (list.into_iter().map(|e| perm_row(e, use_sid)).collect(), ok(), false)
                    }
                }
                "channelclientpermlist" => {
                    let Some(cid) = cmd.get("cid").and_then(|v| v.parse::<u64>().ok()) else {
                        return (Vec::new(), fail(ServerError::invalid_param("missing cid")), false);
                    };
                    let Some(cldbid) = cmd.get("cldbid").and_then(|v| v.parse::<u64>().ok()) else {
                        return (Vec::new(), fail(ServerError::invalid_param("missing cldbid")), false);
                    };
                    let use_sid = cmd.options.iter().any(|o| o == "permsid");
                    let list = engine
                        .list_perms(PermScope::ChannelClient { cid, cldbid })
                        .await;
                    if list.is_empty() {
                        (
                            Vec::new(),
                            fail(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET)),
                            false,
                        )
                    } else {
                        (list.into_iter().map(|e| perm_row(e, use_sid)).collect(), ok(), false)
                    }
                }
                "banlist" => match engine.ban_list(actor).await {
                    Ok(list) if list.is_empty() => (
                        Vec::new(),
                        fail(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET)),
                        false,
                    ),
                    Ok(list) => (list.iter().map(ban_row).collect(), ok(), false),
                    Err(e) => (Vec::new(), fail(e), false),
                },
                "complainlist" => {
                    let tcldbid = cmd.get("tcldbid").and_then(|v| v.parse::<u64>().ok());
                    match engine.complain_list(actor, tcldbid).await {
                        Ok(list) if list.is_empty() => (
                            Vec::new(),
                            fail(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET)),
                            false,
                        ),
                        Ok(list) => (list.iter().map(complain_row).collect(), ok(), false),
                        Err(e) => (Vec::new(), fail(e), false),
                    }
                }
                "messagelist" => {
                    let list = engine.message_list(actor).await;
                    if list.is_empty() {
                        (
                            Vec::new(),
                            fail(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET)),
                            false,
                        )
                    } else {
                        (
                            list.iter().map(|m| offline_message_row(m, false)).collect(),
                            ok(),
                            false,
                        )
                    }
                }
                "messageget" => {
                    let Some(msgid) = cmd.get("msgid").and_then(|v| v.parse::<u64>().ok()) else {
                        return (Vec::new(), fail(ServerError::invalid_param("missing msgid")), false);
                    };
                    match engine.message_get(actor, msgid).await {
                        Ok(m) => (vec![offline_message_row(&m, true)], ok(), false),
                        Err(e) => (Vec::new(), fail(e), false),
                    }
                }
                "servertemppasswordlist" => match engine.temp_password_list(actor).await {
                    Ok(list) if list.is_empty() => (
                        Vec::new(),
                        fail(ServerError::from_code(Ts3Error::DATABASE_EMPTY_RESULT_SET)),
                        false,
                    ),
                    Ok(list) => (list.iter().map(temp_password_row).collect(), ok(), false),
                    Err(e) => (Vec::new(), fail(e), false),
                },
                _ => match exec_shared_command(engine, actor, cmd).await {
                    Some(Ok(rows)) => (rows, ok(), false),
                    Some(Err(e)) => (Vec::new(), fail(e), false),
                    None => (
                        Vec::new(),
                        fail(ServerError::from_code(Ts3Error::COMMAND_NOT_FOUND)),
                        false,
                    ),
                },
            }
        }
    }
}

fn event_to_query_notifications(event: &DomainEvent, subs: &NotifySub) -> Vec<Command> {
    let mut out = Vec::new();
    let now = unix_now();
    match event {
        DomainEvent::ClientJoined { client, cid } if subs.server => {
            let mut row = build_client_row(client, true, now);
            if let Some(pos) = row.iter().position(|(k, _)| k == "ctid") {
                row[pos].1 = cid.to_string();
            }
            let mut cmd = Command::new("notifycliententerview");
            cmd.params.push(row);
            out.push(cmd);
        }
        DomainEvent::ClientLeft {
            clid,
            cid,
            reason_id,
            reason_msg,
            invoker,
            ..
        } if subs.server => {
            let mut cmd = Command::new("notifyclientleftview")
                .param("cfid", cid)
                .param("ctid", 0)
                .param("reasonid", reason_id)
                .param("reasonmsg", reason_msg)
                .param("clid", clid);
            if let Some(inv) = invoker {
                cmd = cmd
                    .param("invokerid", inv.clid)
                    .param("invokername", &inv.nickname)
                    .param("invokeruid", &inv.uid);
            }
            out.push(cmd);
        }
        DomainEvent::ClientMoved {
            clid,
            from_cid,
            to_cid,
            reason_id,
            reason_msg,
            invoker,
        } if subs.channel
            && (subs.channel_cid == 0
                || subs.channel_cid == *from_cid
                || subs.channel_cid == *to_cid) =>
        {
            let mut cmd = Command::new("notifyclientmoved")
                .param("ctid", to_cid)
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
            out.push(cmd);
        }
        DomainEvent::TextMessage {
            target_mode,
            target_id,
            invoker,
            msg,
        } => {
            let wanted = match target_mode {
                TextTargetMode::Client => subs.text_private,
                TextTargetMode::Channel => subs.text_channel,
                TextTargetMode::Server => subs.text_server,
            };
            if wanted {
                out.push(
                    Command::new("notifytextmessage")
                        .param("targetmode", *target_mode as u8)
                        .param("msg", msg)
                        .param("target", target_id)
                        .param("invokerid", invoker.clid)
                        .param("invokername", &invoker.nickname)
                        .param("invokeruid", &invoker.uid),
                );
            }
        }
        DomainEvent::ChannelCreated { channel, invoker } if subs.channel => {
            let mut cmd = Command::new("notifychannelcreated")
                .param("cid", channel.cid)
                .param("cpid", channel.pid)
                .param("channel_name", &channel.name);
            if let Some(inv) = invoker {
                cmd = cmd
                    .param("invokerid", inv.clid)
                    .param("invokername", &inv.nickname)
                    .param("invokeruid", &inv.uid);
            }
            out.push(cmd);
        }
        DomainEvent::ChannelDeleted { cid, invoker } if subs.channel => {
            let mut cmd = Command::new("notifychanneldeleted").param("cid", cid);
            if let Some(inv) = invoker {
                cmd = cmd
                    .param("invokerid", inv.clid)
                    .param("invokername", &inv.nickname)
                    .param("invokeruid", &inv.uid);
            }
            out.push(cmd);
        }
        DomainEvent::ChannelEdited {
            channel,
            changed_keys,
            invoker,
        } if subs.channel => {
            let mut cmd = Command::new("notifychanneledited")
                .param("cid", channel.cid)
                .param("cpid", channel.pid);
            for k in changed_keys {
                match k.as_str() {
                    "channel_name" => cmd = cmd.param("channel_name", &channel.name),
                    "channel_order" => cmd = cmd.param("channel_order", channel.order),
                    "channel_topic" => cmd = cmd.param("channel_topic", &channel.topic),
                    "channel_description" => {
                        cmd = cmd.param("channel_description", &channel.description)
                    }
                    "channel_flag_permanent" => {
                        cmd = cmd.param(
                            "channel_flag_permanent",
                            u8::from(channel.permanence == Permanence::Permanent),
                        );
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
            out.push(cmd);
        }
        DomainEvent::ChannelMoved {
            cid,
            new_pid,
            new_order,
            invoker,
        } if subs.channel => {
            let mut cmd = Command::new("notifychannelmoved")
                .param("cid", cid)
                .param("cpid", new_pid)
                .param("order", new_order);
            if let Some(inv) = invoker {
                cmd = cmd
                    .param("invokerid", inv.clid)
                    .param("invokername", &inv.nickname)
                    .param("invokeruid", &inv.uid);
            }
            out.push(cmd);
        }
        DomainEvent::RtmpStreamStarted { stream } if subs.channel || subs.server => {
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
            out.push(cmd);
        }
        DomainEvent::RtmpStreamStopped {
            cid,
            stream_id,
            publisher_clid,
            reason,
            forced_by,
        } if subs.channel || subs.server => {
            let mut cmd = Command::new("notifyunivoxrtmpstopped")
                .param("cid", cid)
                .param("stream_id", stream_id)
                .param("publisher_clid", publisher_clid)
                .param("reason", reason);
            if let Some(inv) = forced_by {
                cmd = cmd
                    .param("invokerid", inv.clid)
                    .param("invokername", &inv.nickname)
                    .param("invokeruid", &inv.uid);
            }
            out.push(cmd);
        }
        _ => {}
    }
    out
}
