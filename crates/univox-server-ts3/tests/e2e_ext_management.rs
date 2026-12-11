//! E2E tests for TS3 extended management commands (`Ts3Ext`):
//! ID mapping, ClientDB, offline messages, bans + reconnect blocking,
//! complaints, temporary passwords, talk power, hostbanner, plugincmd,
//! connection stats, and server snapshots.

use std::sync::Arc;
use std::time::Duration;

use tokio::time::timeout;
use univox_core::event::{Event, PluginCommandTarget};
use univox_core::id::{ChannelId, MemberId};
use univox_core::model::Permanence;
use univox_core::session::Session;
use univox_core::{BookkeepingConfig, ChannelOptions, ConnectOptions, Credential, InitialState};
use univox_server_core::{BootstrapDefaults, MemoryStore, ServerEngine};
use univox_server_ts3::{SelfSignedLicenseProvider, Ts3UdpConfig, Ts3UdpServer};
use univox_ts3::client::{spawn_once, HandshakeOptions};
use univox_ts3::{Ts3ConnectOptions, Ts3Ext, Ts3Session};
use univox_ts3_proto::{Command, Identity, RowExt};

struct UdpTestServer {
    engine: Arc<ServerEngine>,
    udp: Option<Ts3UdpServer>,
    addr: String,
    admin_token: String,
}

impl UdpTestServer {
    async fn start() -> Self {
        let engine = ServerEngine::start(
            Arc::new(MemoryStore::new()),
            BootstrapDefaults::default(),
        )
        .await
        .expect("engine start");
        let boot = engine.bootstrap_info().await;
        let lp = Arc::new(
            SelfSignedLicenseProvider::from_base64(
                &boot.license_root_priv_b64,
                &boot.license_root_pub_b64,
                "UnivoxTest",
            )
            .unwrap(),
        );
        let udp = Ts3UdpServer::bind(
            "127.0.0.1:0",
            engine.clone(),
            lp,
            Ts3UdpConfig {
                rsa_puzzle_level: 100,
                ..Default::default()
            },
        )
        .await
        .expect("udp bind");
        let addr = udp.local_addr().to_string();
        Self {
            engine,
            udp: Some(udp),
            addr,
            admin_token: boot.initial_admin_token.unwrap_or_default(),
        }
    }

    async fn stop(mut self) {
        self.engine.shutdown("test shutdown").await;
        if let Some(udp) = self.udp.take() {
            udp.shutdown().await;
        }
    }
}

async fn connect_with_identity(
    addr: &str,
    nickname: &str,
    token: Option<&str>,
    server_pw: Option<&str>,
    identity: Identity,
) -> Arc<Ts3Session> {
    let mut opts = ConnectOptions::new(addr)
        .nickname(nickname)
        .credential(Credential::Anonymous)
        .bookkeeping(BookkeepingConfig {
            enabled: true,
            member_states: true,
        });
    opts.initial_state = InitialState::default();
    if token.is_some() || server_pw.is_some() {
        let mut ext = Ts3ConnectOptions::default();
        ext.privilege_key = token.map(String::from);
        ext.server_password = server_pw.map(String::from);
        opts = opts.with_extension(ext);
    }
    Ts3Session::connect(opts, identity)
        .await
        .expect("ts3 session connect")
}

async fn connect_client(addr: &str, nickname: &str, token: Option<&str>) -> Arc<Ts3Session> {
    connect_with_identity(addr, nickname, token, None, Identity::create()).await
}

#[tokio::test]
async fn id_mapping_clientdb_and_offline_messages() {
    let srv = UdpTestServer::start().await;
    let admin = connect_client(&srv.addr, "DbAdmin", Some(&srv.admin_token)).await;
    let bob = connect_client(&srv.addr, "BobTarget", None).await;

    let bob_clid: u64 = bob.exec(Command::new("whoami")).await.unwrap()[0]
        .get("client_id")
        .unwrap()
        .parse()
        .unwrap();
    let bob_member = MemberId::from_u64(bob_clid);
    let bob_uid = admin.uid_from_clid(&bob_member).await.expect("uid_from_clid");
    assert_eq!(bob_uid, bob.own_uid().await.unwrap());

    let bob_db = admin
        .dbid_from_uid(&bob_uid)
        .await
        .expect("dbid_from_uid")
        .expect("bob dbid exists");
    assert_eq!(
        admin.name_from_uid(&bob_uid).await.unwrap().as_deref(),
        Some("BobTarget")
    );
    assert_eq!(
        admin.name_from_dbid(&bob_db).await.unwrap().as_deref(),
        Some("BobTarget")
    );

    let matches = admin.find_clients("BobT").await.expect("find_clients");
    assert!(matches.iter().any(|m| m.uid == bob_uid));

    let dblist = admin.client_db_list(0, 50).await.expect("client_db_list");
    assert!(dblist.iter().any(|e| e.uid == bob_uid));

    admin
        .client_db_edit(&bob_db, "verified member")
        .await
        .expect("client_db_edit");
    let info = admin.client_db_info(&bob_db).await.expect("client_db_info");
    assert_eq!(info.get("client_description"), Some("verified member"));

    // Offline messages: Admin sends -> Bob lists, reads body, deletes.
    admin
        .send_offline_message(&bob_uid, "Meeting", "Meet at 8pm")
        .await
        .expect("send_offline_message");

    let inbox = bob.offline_messages().await.expect("offline_messages");
    assert_eq!(inbox.len(), 1);
    let full = bob
        .offline_message(&inbox[0].id)
        .await
        .expect("offline_message");
    assert_eq!(full.content, "Meet at 8pm");

    bob.delete_offline_message(&inbox[0].id)
        .await
        .expect("delete_offline_message");
    let inbox_after = bob.offline_messages().await.expect("inbox empty");
    assert!(inbox_after.is_empty());

    let _ = bob.disconnect(None).await;
    let _ = admin.disconnect(None).await;
    srv.stop().await;
}

#[tokio::test]
async fn bans_block_reconnect_and_complaints() {
    let srv = UdpTestServer::start().await;
    let admin = connect_client(&srv.addr, "BanAdmin", Some(&srv.admin_token)).await;
    let trouble_id = Identity::create();
    let trouble = connect_with_identity(&srv.addr, "Trouble", None, None, trouble_id.clone()).await;
    let trouble_uid = trouble.own_uid().await.unwrap();
    let trouble_db = admin.dbid_from_uid(&trouble_uid).await.unwrap().unwrap();

    // Complaints workflow before banning (`SGID_NORMAL` = 7 has `i_client_complain_power`).
    let reporter = connect_client(&srv.addr, "Reporter", None).await;
    let reporter_uid = reporter.own_uid().await.unwrap();
    let reporter_db = admin.dbid_from_uid(&reporter_uid).await.unwrap().unwrap();
    admin
        .exec(
            Command::new("servergroupaddclient")
                .param("sgid", 7)
                .param("cldbid", reporter_db.as_u64().unwrap()),
        )
        .await
        .expect("promote reporter to Normal group");

    reporter
        .add_complaint(&trouble_db, "mic spam")
        .await
        .expect("add_complaint");
    let complaints = admin.complaints().await.expect("complaints");
    assert_eq!(complaints.len(), 1);
    admin
        .delete_complaint(
            trouble_db.as_u64().unwrap(),
            reporter_db.as_u64().unwrap(),
        )
        .await
        .expect("delete_complaint");
    assert!(admin.complaints().await.unwrap().is_empty());

    // Add ban for trouble_uid, disconnect trouble, verify reconnect fails with 3329.
    admin
        .add_ban(
            None,
            None,
            Some(&trouble_uid),
            Some(Duration::from_secs(120)),
            Some("test ban"),
        )
        .await
        .expect("add_ban");
    let bans = admin.bans().await.expect("bans");
    assert_eq!(bans.len(), 1);
    let ban_id: u64 = bans[0].get("banid").unwrap().parse().unwrap();

    let _ = trouble.disconnect(None).await;
    tokio::time::sleep(Duration::from_millis(40)).await;

    let addr: std::net::SocketAddr = srv.addr.parse().unwrap();
    let hs = HandshakeOptions {
        nickname: "Trouble".into(),
        omega: trouble_id.key().to_pub().to_tomcrypt(),
        ..Default::default()
    };
    match spawn_once(addr, &trouble_id, hs.clone()).await {
        Err(banned_err) => assert!(
            banned_err.is_server_err(3329),
            "expected ban error 3329, got {banned_err:?}"
        ),
        Ok(_) => panic!("banned client must be rejected"),
    }

    admin.remove_ban(ban_id).await.expect("remove_ban");
    let (conn_ok, _clid) = spawn_once(addr, &trouble_id, hs)
        .await
        .expect("unbanned client reconnects");
    drop(conn_ok);

    let _ = reporter.disconnect(None).await;
    let _ = admin.disconnect(None).await;
    srv.stop().await;
}

#[tokio::test]
async fn temp_passwords_and_talk_power() {
    let srv = UdpTestServer::start().await;
    let admin = connect_client(&srv.addr, "TpAdmin", Some(&srv.admin_token)).await;

    let target_ch = admin
        .create_channel(ChannelOptions {
            name: "SecretRoom".into(),
            permanence: Permanence::Permanent,
            ..Default::default()
        })
        .await
        .expect("create target channel");
    let target_cid = target_ch.as_u64().unwrap();

    admin
        .add_temp_password(
            &target_ch,
            "letmein99",
            "event guest",
            Some(Duration::from_secs(120)),
            None,
        )
        .await
        .expect("add_temp_password");

    let list = admin.temp_passwords().await.expect("temp_passwords");
    assert!(list
        .iter()
        .any(|tp| tp.password == "letmein99" && tp.channel == target_ch));

    // Visitor joins using the temp password and lands directly inside target_ch.
    let visitor = connect_with_identity(
        &srv.addr,
        "TempVisitor",
        None,
        Some("letmein99"),
        Identity::create(),
    )
    .await;
    let who = visitor.exec(Command::new("whoami")).await.unwrap();
    assert_eq!(
        who[0].get("client_channel_id"),
        Some(target_cid.to_string().as_str())
    );

    admin
        .remove_temp_password("letmein99")
        .await
        .expect("remove_temp_password");
    assert!(admin.temp_passwords().await.unwrap().is_empty());

    // Talk power request & cancel + auto-revoking grant.
    visitor
        .request_talk_power(Some("question"))
        .await
        .expect("request_talk_power");
    let clients_after_req = admin.exec(Command::new("clientlist")).await.unwrap();
    assert!(clients_after_req
        .iter()
        .any(|r| r.get("client_nickname") == Some("TempVisitor")
            && r.get("client_talk_request") == Some("1")));

    visitor
        .cancel_talk_power_request()
        .await
        .expect("cancel_talk_power_request");

    let sg_rows = admin
        .exec(
            Command::new("servergroupadd")
                .param("name", "TempTalker")
                .param("type", 1),
        )
        .await
        .unwrap();
    let talker_sgid: u64 = sg_rows[0].get("sgid").unwrap().parse().unwrap();
    admin
        .exec(
            Command::new("servergroupaddperm")
                .param("sgid", talker_sgid)
                .param("permsid", "b_client_is_talker")
                .param("permvalue", 1)
                .param("permnegated", 0)
                .param("permskip", 0),
        )
        .await
        .unwrap();

    let visitor_clid: u64 = visitor.exec(Command::new("whoami")).await.unwrap()[0]
        .get("client_id")
        .unwrap()
        .parse()
        .unwrap();
    let visitor_member = MemberId::from_u64(visitor_clid);
    admin
        .grant_talk_power(
            &visitor_member,
            talker_sgid,
            Some(Duration::from_millis(150)),
        )
        .await
        .expect("grant_talk_power");

    tokio::time::sleep(Duration::from_millis(350)).await;
    let visitor_uid = visitor.own_uid().await.unwrap();
    let visitor_db = admin.dbid_from_uid(&visitor_uid).await.unwrap().unwrap();
    let groups_after = admin
        .exec(
            Command::new("servergroupsbyclientid")
                .param("cldbid", visitor_db.as_u64().unwrap()),
        )
        .await
        .unwrap();
    assert!(
        !groups_after
            .iter()
            .any(|r| r.get("sgid") == Some(&talker_sgid.to_string())),
        "talker group should be auto-revoked: {groups_after:?}"
    );

    let _ = visitor.disconnect(None).await;
    let _ = admin.disconnect(None).await;
    srv.stop().await;
}

#[tokio::test]
async fn hostbanner_plugincmd_stats_and_snapshot() {
    let srv = UdpTestServer::start().await;
    let admin = connect_client(&srv.addr, "OpsAdmin", Some(&srv.admin_token)).await;
    let peer = connect_client(&srv.addr, "OpsPeer", None).await;
    let mut peer_events = peer.events();

    // Hostbanner update.
    admin
        .set_host_banner(
            "https://univox.example",
            Some("https://univox.example/banner.png"),
            Some(60),
            Some(1),
        )
        .await
        .expect("set_host_banner");
    let sinfo = admin.exec(Command::new("serverinfo")).await.unwrap();
    assert_eq!(
        sinfo[0].get("virtualserver_hostbanner_url"),
        Some("https://univox.example")
    );

    // Plugin command relay.
    admin
        .send_plugin_command(PluginCommandTarget::All, "univox:ping", "pong42", None)
        .await
        .expect("send_plugin_command");
    let plugin_ev = timeout(Duration::from_secs(3), async {
        loop {
            match peer_events.next().await {
                Some(ev) if matches!(&*ev, Event::PluginCommandReceived { .. }) => break ev,
                Some(_) => continue,
                None => panic!("event stream closed"),
            }
        }
    })
    .await
    .expect("peer receives PluginCommandReceived");
    match &*plugin_ev {
        Event::PluginCommandReceived { payload, .. } => {
            assert!(!payload.is_empty());
        }
        other => panic!("unexpected event {other:?}"),
    }

    // Idle time and pushed connection stats.
    let peer_clid: u64 = peer.exec(Command::new("whoami")).await.unwrap()[0]
        .get("client_id")
        .unwrap()
        .parse()
        .unwrap();
    let peer_member = MemberId::from_u64(peer_clid);
    let _idle = admin
        .member_idle_time(&peer_member)
        .await
        .expect("member_idle_time");

    peer.exec(
        Command::new("setconnectioninfo")
            .param("connection_ping", "14.5")
            .param("connection_ping_deviation", "1.2")
            .param("connection_packets_sent_total", 100)
            .param("connection_packets_received_total", 95)
            .param("connection_bytes_sent_total", 4096)
            .param("connection_bytes_received_total", 3800)
            .param("connection_bandwidth_sent_last_second_total", 512)
            .param("connection_bandwidth_received_last_second_total", 256),
    )
    .await
    .expect("setconnectioninfo");

    let m_ci = admin
        .member_connection_info(&peer_member)
        .await
        .expect("member_connection_info");
    assert_eq!(m_ci.upstream_bandwidth_last_second, Some(512));
    let _s_ci = peer
        .server_connection_info()
        .await
        .expect("server_connection_info");

    // Server snapshot create -> mutate -> deploy restore.
    let kept = admin
        .create_channel(ChannelOptions {
            name: "SnapshotKept".into(),
            permanence: Permanence::Permanent,
            ..Default::default()
        })
        .await
        .expect("create kept channel");
    let snapshot = admin.server_snapshot().await.expect("server_snapshot");

    let _transient = admin
        .create_channel(ChannelOptions {
            name: "PostSnapshotTemp".into(),
            permanence: Permanence::Permanent,
            ..Default::default()
        })
        .await
        .expect("create transient channel");

    admin
        .deploy_server_snapshot(&snapshot)
        .await
        .expect("deploy_server_snapshot");

    let ch_rows = admin.exec(Command::new("channellist")).await.unwrap();
    assert!(ch_rows
        .iter()
        .any(|r| r.get("cid") == Some(&kept.as_u64().unwrap().to_string())));
    assert!(!ch_rows
        .iter()
        .any(|r| r.get("channel_name") == Some("PostSnapshotTemp")));

    let _ = ChannelId::from_u64(1);
    let _ = peer.disconnect(None).await;
    let _ = admin.disconnect(None).await;
    srv.stop().await;
}
