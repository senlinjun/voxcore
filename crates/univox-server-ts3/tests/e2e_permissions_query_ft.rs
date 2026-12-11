//! E2E tests for 5-tier TS3 permissions, FileTransfer TCP 30033,
//! avatars/icons, and ServerQuery TCP 10011.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::timeout;
use univox_core::id::{DbId, MemberId};
use univox_core::model::Permanence;
use univox_core::session::Session;
use univox_core::{BookkeepingConfig, ChannelOptions, ConnectOptions, Credential, InitialState};
use univox_server_core::{BootstrapDefaults, MemoryStore, ServerEngine};
use univox_server_ts3::{
    FileTransferManager, SelfSignedLicenseProvider, Ts3FileTransferServer, Ts3QueryConfig,
    Ts3QueryServer, Ts3UdpConfig, Ts3UdpServer,
};
use univox_ts3::query::{QueryOptions, QuerySession};
use univox_ts3::{Ts3ConnectOptions, Ts3Ext, Ts3Session};
use univox_ts3_proto::{Command, Identity, RowExt};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("{prefix}-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct FullTestServer {
    engine: Arc<ServerEngine>,
    udp: Option<Ts3UdpServer>,
    ft: Option<Ts3FileTransferServer>,
    query: Option<Ts3QueryServer>,
    udp_addr: String,
    query_port: u16,
    admin_token: String,
    serveradmin_password: String,
    _files_dir: TempDirGuard,
}

impl FullTestServer {
    async fn start() -> Self {
        let files_dir = TempDirGuard::new("univox-p2-ft");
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
        let ft_mgr = Arc::new(FileTransferManager::new(&files_dir.0, "127.0.0.1"));
        let ft = Ts3FileTransferServer::bind("127.0.0.1:0", ft_mgr.clone())
            .await
            .expect("ft bind");
        let ft_port = ft.local_addr().port();

        let udp = Ts3UdpServer::bind_with_ft(
            "127.0.0.1:0",
            engine.clone(),
            lp,
            Ts3UdpConfig {
                rsa_puzzle_level: 100,
                ..Default::default()
            },
            Some(ft_mgr),
        )
        .await
        .expect("udp bind");
        let udp_addr = udp.local_addr().to_string();
        let voice_port = udp.local_addr().port();

        let query = Ts3QueryServer::bind(
            "127.0.0.1:0",
            engine.clone(),
            Ts3QueryConfig {
                voice_port,
                filetransfer_port: ft_port,
                advertise_ip: "127.0.0.1".into(),
                ..Default::default()
            },
        )
        .await
        .expect("query bind");
        let query_port = query.local_addr().port();

        Self {
            engine,
            udp: Some(udp),
            ft: Some(ft),
            query: Some(query),
            udp_addr,
            query_port,
            admin_token: boot.initial_admin_token.unwrap_or_default(),
            serveradmin_password: boot.serveradmin_password,
            _files_dir: files_dir,
        }
    }

    async fn stop(mut self) {
        self.engine.shutdown("test shutdown").await;
        if let Some(udp) = self.udp.take() {
            udp.shutdown().await;
        }
        if let Some(query) = self.query.take() {
            query.shutdown().await;
        }
        if let Some(ft) = self.ft.take() {
            ft.shutdown().await;
        }
    }
}

async fn connect_udp(addr: &str, nickname: &str, token: Option<&str>) -> Arc<Ts3Session> {
    let mut opts = ConnectOptions::new(addr)
        .nickname(nickname)
        .credential(Credential::Anonymous)
        .bookkeeping(BookkeepingConfig {
            enabled: true,
            member_states: true,
        });
    opts.initial_state = InitialState::default();
    if let Some(tok) = token {
        let mut ext = Ts3ConnectOptions::default();
        ext.privilege_key = Some(tok.to_string());
        opts = opts.with_extension(ext);
    }
    Ts3Session::connect(opts, Identity::create())
        .await
        .expect("ts3 session connect")
}

#[tokio::test]
async fn permissions_5_tier_and_privilege_key() {
    let srv = FullTestServer::start().await;

    let guest = connect_udp(&srv.udp_addr, "GuestUser", None).await;
    let err = guest
        .create_channel(ChannelOptions {
            name: "ShouldFail".into(),
            permanence: Permanence::Permanent,
            ..Default::default()
        })
        .await
        .expect_err("guest cannot create permanent channel");
    assert!(
        matches!(err, univox_core::Error::Permission { .. }),
        "expected Permission error (2568), got {err}"
    );

    let admin = connect_udp(&srv.udp_addr, "AdminUser", Some(&srv.admin_token)).await;
    let perm_ch = admin
        .create_channel(ChannelOptions {
            name: "AdminRoom".into(),
            permanence: Permanence::Permanent,
            ..Default::default()
        })
        .await
        .expect("admin creates channel");

    let sgroups = admin.server_groups().await.expect("server_groups");
    assert!(sgroups.iter().any(|g| g.name.contains("Admin")));
    let cgroups = admin.channel_groups().await.expect("channel_groups");
    assert!(cgroups.iter().any(|g| g.name.contains("Guest")));

    // Add a custom server group granting temporary channel creation, assign GuestUser.
    let guest_uid = guest.own_uid().await.unwrap();
    let guest_db = admin.dbid_from_uid(&guest_uid).await.unwrap().unwrap();
    let sg_rows = admin
        .exec(
            Command::new("servergroupadd")
                .param("name", "TempBuilders")
                .param("type", 1),
        )
        .await
        .expect("servergroupadd");
    let custom_sgid: u64 = sg_rows[0].get("sgid").unwrap().parse().unwrap();

    admin
        .exec(
            Command::new("servergroupaddperm")
                .param("sgid", custom_sgid)
                .param("permsid", "b_channel_create_temporary")
                .param("permvalue", 1)
                .param("permnegated", 0)
                .param("permskip", 0),
        )
        .await
        .expect("servergroupaddperm");
    admin
        .exec(
            Command::new("servergroupaddclient")
                .param("sgid", custom_sgid)
                .param("cldbid", guest_db.as_u64().unwrap()),
        )
        .await
        .expect("servergroupaddclient");

    let tmp_ch = guest
        .create_channel(ChannelOptions {
            name: "GuestTemp".into(),
            permanence: Permanence::Temporary,
            ..Default::default()
        })
        .await
        .expect("guest in TempBuilders creates temporary channel");
    assert_ne!(tmp_ch.as_u64().unwrap_or(0), 0);

    // Tier 5 (Client permission) overrides server group to deny temporary creation.
    admin
        .exec(
            Command::new("clientaddperm")
                .param("cldbid", guest_db.as_u64().unwrap())
                .param("permsid", "b_channel_create_temporary")
                .param("permvalue", 0)
                .param("permnegated", 0)
                .param("permskip", 0),
        )
        .await
        .expect("clientaddperm override");

    let denied_again = guest
        .create_channel(ChannelOptions {
            name: "DeniedByTier5".into(),
            permanence: Permanence::Temporary,
            ..Default::default()
        })
        .await;
    assert!(denied_again.is_err());

    let own_perms = guest.own_permissions().await.expect("own_permissions");
    assert!(
        own_perms
            .iter()
            .any(|(k, v)| (k == "b_channel_create_temporary" || k == "209") && *v == 0),
        "expected client override perm in own_permissions: {own_perms:?}"
    );

    // Channel group assignment round-trip.
    let guest_clid: u64 = guest.exec(Command::new("whoami")).await.unwrap()[0]
        .get("client_id")
        .unwrap()
        .parse()
        .unwrap();
    let guest_member = MemberId::from_u64(guest_clid);
    let target_cgid = cgroups[0].id;
    admin
        .set_member_channel_group(&guest_member, &perm_ch, target_cgid)
        .await
        .expect("set_member_channel_group");
    let cgm = admin
        .channel_group_members(Some(&perm_ch))
        .await
        .expect("channel_group_members");
    assert!(cgm
        .iter()
        .any(|a| a.member_db == guest_db && a.group == target_cgid && a.channel == perm_ch));

    let _ = guest.disconnect(None).await;
    let _ = admin.disconnect(None).await;
    srv.stop().await;
}

#[tokio::test]
async fn filetransfer_crud_and_abort() {
    let srv = FullTestServer::start().await;
    let admin = connect_udp(&srv.udp_addr, "FtAdmin", Some(&srv.admin_token)).await;

    let ch = admin
        .create_channel(ChannelOptions {
            name: "FileHub".into(),
            permanence: Permanence::Permanent,
            ..Default::default()
        })
        .await
        .expect("create channel");

    admin.create_dir(&ch, "/docs", None).await.expect("mkdir");
    let payload = b"Univox native TS3 filetransfer TCP 30033 payload - 1234567890!";
    admin
        .upload_file(&ch, "/docs/hello.txt", payload, true)
        .await
        .expect("upload_file");

    let listing = admin.list_files(&ch, "/docs", None).await.expect("list_files");
    assert!(
        listing.iter().any(|r| r.get("name") == Some("hello.txt")),
        "expected hello.txt in {listing:?}"
    );

    let downloaded = admin
        .download_file(&ch, "/docs/hello.txt")
        .await
        .expect("download_file");
    assert_eq!(downloaded, payload);

    // Streaming upload followed by abort (`ftstop delete=1`).
    let mut up = admin
        .upload_file_stream(&ch, "/docs/aborted.bin", 2048, None)
        .await
        .expect("upload_file_stream");
    up.write_chunk(b"partial-bytes-that-must-vanish")
        .await
        .expect("write_chunk");
    up.abort().await.expect("abort transfer");
    tokio::time::sleep(Duration::from_millis(80)).await;

    let listing_after_abort = admin.list_files(&ch, "/docs", None).await.unwrap();
    assert!(
        !listing_after_abort
            .iter()
            .any(|r| r.get("name") == Some("aborted.bin")),
        "aborted upload should not exist: {listing_after_abort:?}"
    );

    admin
        .delete_file(&ch, "/docs/hello.txt", None)
        .await
        .expect("delete_file");
    let listing_after_del = admin.list_files(&ch, "/docs", None).await.unwrap();
    assert!(!listing_after_del
        .iter()
        .any(|r| r.get("name") == Some("hello.txt")));

    let _ = admin.disconnect(None).await;
    srv.stop().await;
}

#[tokio::test]
async fn avatar_and_icons() {
    let srv = FullTestServer::start().await;
    let admin = connect_udp(&srv.udp_addr, "IconAdmin", Some(&srv.admin_token)).await;
    let alice = connect_udp(&srv.udp_addr, "AvatarAlice", None).await;

    let alice_uid = alice.own_uid().await.unwrap();
    let alice_db: DbId = admin.dbid_from_uid(&alice_uid).await.unwrap().unwrap();

    assert_eq!(
        admin.download_avatar(&alice_db).await.unwrap(),
        None,
        "fresh user should have no avatar"
    );

    let avatar_bytes = b"\x89PNG\r\n\x1a\nUNIVOX_AVATAR_BYTES".to_vec();
    alice.upload_avatar(&avatar_bytes).await.expect("upload_avatar");
    let fetched = admin
        .download_avatar_by_uid(&alice_uid)
        .await
        .expect("download_avatar_by_uid");
    assert_eq!(fetched.as_deref(), Some(avatar_bytes.as_slice()));

    let ch = admin
        .create_channel(ChannelOptions {
            name: "IconChannel".into(),
            permanence: Permanence::Permanent,
            ..Default::default()
        })
        .await
        .expect("create channel");

    let icon_bytes = b"\x89PNG\r\n\x1a\nUNIVOX_ICON_BYTES".to_vec();
    let icon_id = admin.upload_icon(&icon_bytes).await.expect("upload_icon");
    let fetched_icon = admin.download_icon(icon_id).await.expect("download_icon");
    assert_eq!(fetched_icon, icon_bytes);

    admin
        .set_channel_icon(&ch, icon_id)
        .await
        .expect("set_channel_icon");
    let member_icon_id = admin
        .set_member_icon(&icon_bytes)
        .await
        .expect("set_member_icon");
    assert_eq!(member_icon_id, icon_id);

    let _ = alice.disconnect(None).await;
    let _ = admin.disconnect(None).await;
    srv.stop().await;
}

#[tokio::test]
async fn serverquery_full_lifecycle_and_live_events() {
    let srv = FullTestServer::start().await;

    let qs = QuerySession::connect(QueryOptions {
        host: "127.0.0.1".into(),
        port: srv.query_port,
        username: Some("serveradmin".into()),
        password: Some(srv.serveradmin_password.clone()),
        server: Some(1),
        use_virtual: false,
        ..Default::default()
    })
    .await
    .expect("query connect");

    let ver = qs.version().await.expect("version");
    assert!(ver.get("version").is_some());

    let me = qs.whoami().await.expect("whoami");
    assert_eq!(me.get("virtualserver_id"), Some("1"));
    assert_eq!(me.get("client_login_name"), Some("serveradmin"));

    let hostinfo = qs.exec_one(Command::new("hostinfo")).await.expect("hostinfo");
    assert_eq!(hostinfo.get("virtualservers_running_total"), Some("1"));

    let inst = qs
        .exec_one(Command::new("instanceinfo"))
        .await
        .expect("instanceinfo");
    assert!(inst.get("serverinstance_filetransfer_port").is_some());

    let bindings = qs.exec(Command::new("bindinglist")).await.expect("bindinglist");
    assert!(!bindings.is_empty());

    let servers = qs.exec(Command::new("serverlist")).await.expect("serverlist");
    assert_eq!(servers[0].get("virtualserver_id"), Some("1"));

    // Create, inspect, find, and delete a channel via ServerQuery.
    let created = qs
        .exec_one(
            Command::new("channelcreate")
                .param("channel_name", "QueryCreated")
                .param("channel_flag_permanent", 1),
        )
        .await
        .expect("channelcreate");
    let cid: u64 = created.get("cid").unwrap().parse().unwrap();

    let ch_info = qs
        .exec_one(Command::new("channelinfo").param("cid", cid))
        .await
        .expect("channelinfo");
    assert_eq!(ch_info.get("channel_name"), Some("QueryCreated"));

    let found = qs
        .exec(Command::new("channelfind").param("pattern", "Query"))
        .await
        .expect("channelfind");
    assert!(found.iter().any(|r| r.get("cid") == Some(&cid.to_string())));

    qs.exec(Command::new("channeldelete").param("cid", cid).param("force", 1))
        .await
        .expect("channeldelete");

    // Bans CRUD via ServerQuery.
    let ban = qs
        .exec_one(
            Command::new("banadd")
                .param("uid", "FAKE_UID_FOR_BAN_TEST=")
                .param("time", 60)
                .param("banreason", "query test"),
        )
        .await
        .expect("banadd");
    let banid: u64 = ban.get("banid").unwrap().parse().unwrap();
    let bans = qs.exec(Command::new("banlist")).await.expect("banlist");
    assert!(bans.iter().any(|r| r.get("banid") == Some(&banid.to_string())));
    qs.exec(Command::new("bandel").param("banid", banid))
        .await
        .expect("bandel");

    // Live notifications over ServerQuery when a UDP client joins and sends server chat.
    qs.notify_register("server", None)
        .await
        .expect("notify server");
    qs.notify_register("textserver", None)
        .await
        .expect("notify textserver");
    let mut notify_rx = qs.notifications();

    let udp_user = connect_udp(&srv.udp_addr, "QueryWatcher", Some(&srv.admin_token)).await;
    let joined_notif = timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(cmd) = notify_rx.recv().await {
                if cmd.name == "notifycliententerview" {
                    break cmd;
                }
            }
        }
    })
    .await
    .expect("expected notifycliententerview on ServerQuery");
    assert_eq!(joined_notif.get("client_nickname"), Some("QueryWatcher"));

    // Query login management (`queryloginadd`, `queryloginlist`, `querylogindel`).
    let udp_uid = udp_user.own_uid().await.unwrap();
    let udp_db = udp_user.dbid_from_uid(&udp_uid).await.unwrap().unwrap();
    let udp_db_num = udp_db.as_u64().unwrap();
    let added = qs
        .exec_one(
            Command::new("queryloginadd")
                .param("client_login_name", "watcher_bot")
                .param("cldbid", udp_db_num),
        )
        .await
        .expect("queryloginadd");
    assert_eq!(added.get("client_login_name"), Some("watcher_bot"));
    assert!(added.get("client_login_password").is_some());

    let logins = qs
        .exec(Command::new("queryloginlist"))
        .await
        .expect("queryloginlist");
    assert!(logins
        .iter()
        .any(|r| r.get("client_login_name") == Some("watcher_bot")));
    qs.exec(Command::new("querylogindel").param("cldbid", udp_db_num))
        .await
        .expect("querylogindel");

    // Send global server message via UDP client and assert ServerQuery receives `notifytextmessage`.
    udp_user
        .exec(
            Command::new("sendtextmessage")
                .param("targetmode", 3)
                .param("target", 0)
                .param("msg", "hello query listener"),
        )
        .await
        .expect("send server chat");

    let text_notif = timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(cmd) = notify_rx.recv().await {
                if cmd.name == "notifytextmessage" {
                    break cmd;
                }
            }
        }
    })
    .await
    .expect("expected notifytextmessage on ServerQuery");
    assert_eq!(text_notif.get("msg"), Some("hello query listener"));

    let _ = udp_user.disconnect(None).await;
    let _ = qs.quit().await;
    srv.stop().await;
}
