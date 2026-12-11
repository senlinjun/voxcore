//! End-to-end integration tests: `univox-ts3` client connecting to
//! embedded `univox-server-ts3` over real localhost UDP.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use univox_core::audio::{AudioPacket, AudioSink};
use univox_core::connect::SessionRequest;
use univox_core::event::Event;
use univox_core::id::{ChannelId, MemberId};
use univox_core::message::MessageContent;
use univox_core::model::{MessageTarget, Permanence};
use univox_core::session::{Session, SessionManager};
use univox_core::{BookkeepingConfig, ChannelOptions, ConnectOptions, Credential, InitialState};
use univox_server_core::{BootstrapDefaults, MemoryStore, ServerEngine, SqliteStore, Storage};
use univox_server_ts3::{SelfSignedLicenseProvider, Ts3UdpConfig, Ts3UdpServer};
use univox_ts3::ext::{SelfUpdate, WhisperTarget};
use univox_ts3::{Ts3ConnectOptions, Ts3Driver, Ts3Ext, Ts3Session};
use univox_ts3_proto::{hash_password, Identity};
use univox_voice::{OpusEncoder, SineSource};

struct TestServer {
    engine: Arc<ServerEngine>,
    udp: Option<Ts3UdpServer>,
    addr: String,
    admin_token: String,
}

impl TestServer {
    async fn start_with_store(
        store: Arc<dyn Storage>,
        defaults: BootstrapDefaults,
    ) -> Self {
        let engine = ServerEngine::start(store, defaults).await.expect("engine start");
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

    async fn start_memory() -> Self {
        Self::start_with_store(Arc::new(MemoryStore::new()), BootstrapDefaults::default()).await
    }

    async fn stop(mut self) {
        self.engine.shutdown("test shutdown").await;
        if let Some(udp) = self.udp.take() {
            udp.shutdown().await;
        }
    }
}

async fn connect_client(addr: &str, nickname: &str, token: Option<&str>) -> Arc<Ts3Session> {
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

struct CollectSink {
    packets: Arc<Mutex<Vec<Vec<f32>>>>,
}

#[async_trait]
impl AudioSink for CollectSink {
    async fn write(&mut self, packet: AudioPacket) -> univox_core::error::Result<()> {
        self.packets.lock().unwrap().push(packet.samples);
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn handshake_and_book_sync() {
    let srv = TestServer::start_memory().await;

    let manager = SessionManager::new();
    manager.register_driver(Arc::new(Ts3Driver));
    let opts = ConnectOptions::new(&srv.addr)
        .nickname("SmokeClient")
        .credential(Credential::Anonymous);
    let session = manager
        .connect(SessionRequest::new(
            univox_core::platform::Platform::Ts3,
            opts,
        ))
        .await
        .expect("manager connect");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline && session.book().channels().is_empty() {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let srv_info = session.book().server().expect("server in book");
    assert_eq!(srv_info.name, "Univox Server");
    let channels = session.book().channels();
    assert_eq!(channels.len(), 1);
    assert_eq!(channels[0].name, "Default Channel");
    assert!(channels[0].is_default);
    assert!(session
        .book()
        .with(|b| b.self_member.member_id.is_some())
        .unwrap_or(false));

    session.disconnect(Some("bye".into())).await.unwrap();
    srv.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_clients_chat_poke_update_kick_and_channel_crud() {
    let srv = TestServer::start_memory().await;

    let admin = connect_client(&srv.addr, "AdminBot", Some(&srv.admin_token)).await;
    let mut admin_events = admin.events();
    let guest = connect_client(&srv.addr, "GuestBot", None).await;
    let mut guest_events = guest.events();

    // Wait for both clients to see each other.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline
        && (admin.book().members().len() < 2 || guest.book().members().len() < 2)
    {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let guest_id = admin
        .book()
        .find_member("GuestBot")
        .expect("admin sees guest")
        .id;

    // 1. Admin creates two permanent channels + subchannel; checks channelmove 770 vs channeledit reorder.
    let lobby_cid = admin
        .create_channel(ChannelOptions {
            name: "Lobby".into(),
            permanence: Permanence::Permanent,
            topic: Some("General talk".into()),
            ..Default::default()
        })
        .await
        .expect("create Lobby");
    let sub_cid = admin
        .create_channel(ChannelOptions {
            name: "Sub".into(),
            permanence: Permanence::Permanent,
            ..Default::default()
        })
        .await
        .expect("create Sub");

    // Same-parent channelmove (0 -> 0) should return 770.
    let err = admin
        .move_channel(&sub_cid, &ChannelId::from_u64(0), 10, None)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("770") || err.to_string().contains("already"),
        "expected 770, got {err}"
    );

    // Move Sub under Lobby, then reorder via edit_channel.
    admin
        .move_channel(&sub_cid, &lobby_cid, 0, None)
        .await
        .expect("move Sub under Lobby");
    let mut edit_opts = ChannelOptions {
        name: "SubRenamed".into(),
        topic: Some("Updated topic".into()),
        ..Default::default()
    };
    edit_opts
        .extra
        .insert("channel_order".into(), "1".into());
    admin
        .edit_channel(&sub_cid, edit_opts)
        .await
        .expect("edit Sub");

    // 2. Guest subscribes all, joins Lobby, sends channel & direct messages, admin pokes guest.
    guest.subscribe_all().await.expect("subscribe all");
    guest.join_voice(&lobby_cid, None).await.expect("guest join Lobby");
    admin.join_voice(&lobby_cid, None).await.expect("admin join Lobby");

    // Wait a moment for both to settle in Lobby.
    tokio::time::sleep(Duration::from_millis(150)).await;

    guest
        .send_message(
            MessageTarget::Channel(lobby_cid.clone()),
            &MessageContent::Plain("hello lobby".into()),
        )
        .await
        .expect("channel msg");

    let mut got_channel_msg = false;
    let msg_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < msg_deadline {
        if let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_millis(200), admin_events.next()).await
        {
            if let Event::MessageCreated { message } = &*ev {
                if message.content == "hello lobby" {
                    got_channel_msg = true;
                    break;
                }
            }
        }
    }
    assert!(got_channel_msg, "admin never received channel text message");

    admin
        .poke(&guest_id, "wake up")
        .await
        .expect("poke guest");
    let mut got_poke = false;
    let poke_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < poke_deadline {
        if let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_millis(200), guest_events.next()).await
        {
            if let Event::MessageCreated { message } = &*ev {
                if matches!(message.target, Some(MessageTarget::Poke(_)))
                    && message.content == "wake up"
                {
                    got_poke = true;
                    break;
                }
            }
        }
    }
    assert!(got_poke, "guest never received poke");

    // 3. Self state update (away + channel commander) propagates.
    guest
        .update_self(SelfUpdate {
            away: Some(true),
            away_message: Some("brb".into()),
            is_channel_commander: Some(true),
            ..Default::default()
        })
        .await
        .expect("update_self");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let g_state = admin
        .book()
        .with(|b| b.member_states.get(&guest_id).cloned())
        .flatten()
        .expect("guest state in admin book");
    assert!(g_state.away);
    assert_eq!(g_state.away_message.as_deref(), Some("brb"));
    assert!(g_state.channel_commander);

    // 4. Admin kicks guest from channel -> guest moves to Default Channel (cid=1).
    admin
        .kick_member(&guest_id, true, Some("channel kick"))
        .await
        .expect("channel kick");
    let kick_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < kick_deadline {
        if guest
            .book()
            .with(|b| b.self_member.channel_id.clone())
            .flatten()
            == Some(ChannelId::from_u64(1))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        guest
            .book()
            .with(|b| b.self_member.channel_id.clone())
            .flatten(),
        Some(ChannelId::from_u64(1))
    );

    // 5. Admin kicks guest from server.
    admin
        .kick_member(&guest_id, false, Some("server kick"))
        .await
        .expect("server kick");
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(admin.book().find_member("GuestBot").is_none());

    // 6. Admin deletes SubRenamed & Lobby.
    admin.delete_channel(&sub_cid, true).await.expect("delete Sub");
    admin.delete_channel(&lobby_cid, true).await.expect("delete Lobby");

    admin.disconnect(None).await.ok();
    srv.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn voice_and_whisper_roundtrip() {
    let srv = TestServer::start_memory().await;
    let sender = connect_client(&srv.addr, "VoiceSender", Some(&srv.admin_token)).await;
    let listener = connect_client(&srv.addr, "VoiceListener", None).await;
    let bystander = connect_client(&srv.addr, "Bystander", None).await;

    // Move bystander to a separate channel so we verify channel voice isolation.
    let other_cid = sender
        .create_channel(ChannelOptions {
            name: "OtherRoom".into(),
            permanence: Permanence::Permanent,
            ..Default::default()
        })
        .await
        .expect("create OtherRoom");
    // Creating a channel auto-moves creator into it; move sender back to Default (1).
    sender
        .join_voice(&ChannelId::from_u64(1), None)
        .await
        .expect("sender back to default");
    bystander
        .join_voice(&other_cid, None)
        .await
        .expect("bystander join OtherRoom");

    let listener_frames = Arc::new(Mutex::new(Vec::new()));
    let bystander_frames = Arc::new(Mutex::new(Vec::new()));
    listener
        .start_receiving(Box::new(CollectSink {
            packets: listener_frames.clone(),
        }))
        .await
        .unwrap();
    bystander
        .start_receiving(Box::new(CollectSink {
            packets: bystander_frames.clone(),
        }))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Normal channel voice: listener hears, bystander does not.
    sender
        .start_sending(Box::new(SineSource::new(440.0)))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(900)).await;
    sender.stop_sending().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    let audible_listener = listener_frames
        .lock()
        .unwrap()
        .iter()
        .filter(|p| p.iter().any(|s| s.abs() > 0.05))
        .count();
    let audible_bystander = bystander_frames
        .lock()
        .unwrap()
        .iter()
        .filter(|p| p.iter().any(|s| s.abs() > 0.05))
        .count();
    assert!(
        audible_listener >= 20,
        "expected >=20 audible channel voice frames, got {audible_listener}"
    );
    assert_eq!(audible_bystander, 0, "bystander in other channel heard normal voice");

    // Whisper to OtherRoom (channel whisper): bystander hears it!
    let mut bystander_events = bystander.events();
    let codec = OpusEncoder::new().unwrap();
    let mut src = SineSource::new(440.0);
    for _ in 0..30 {
        let pkt = codec.encode(&src.next_frame()).unwrap();
        sender
            .send_whisper_to_channel(&other_cid, &pkt)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;

    let whisper_bystander = bystander_frames
        .lock()
        .unwrap()
        .iter()
        .filter(|p| p.iter().any(|s| s.abs() > 0.05))
        .count();
    assert!(
        whisper_bystander >= 15,
        "bystander expected >=15 channel whisper frames, got {whisper_bystander}"
    );

    let mut saw_whisper_event = false;
    while let Ok(Some(ev)) =
        tokio::time::timeout(Duration::from_millis(100), bystander_events.next()).await
    {
        if let Event::SpeakingStarted { whispering, .. } = &*ev {
            if *whispering {
                saw_whisper_event = true;
                break;
            }
        }
    }
    assert!(saw_whisper_event, "SpeakingStarted(whispering=true) not emitted");

    // Legacy member-list whisper to bystander's clid.
    bystander_frames.lock().unwrap().clear();
    let bystander_id: MemberId = sender
        .book()
        .find_member("Bystander")
        .map(|m| m.id)
        .unwrap_or_else(|| MemberId::from_u64(3));
    for _ in 0..25 {
        let pkt = codec.encode(&src.next_frame()).unwrap();
        sender
            .send_whisper(&[WhisperTarget::Member(bystander_id.clone())], &pkt)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(250)).await;
    let direct_whisper = bystander_frames
        .lock()
        .unwrap()
        .iter()
        .filter(|p| p.iter().any(|s| s.abs() > 0.05))
        .count();
    assert!(
        direct_whisper >= 10,
        "expected >=10 direct whisper frames, got {direct_whisper}"
    );

    listener.stop_receiving().await.ok();
    bystander.stop_receiving().await.ok();
    sender.disconnect(None).await.ok();
    listener.disconnect(None).await.ok();
    bystander.disconnect(None).await.ok();
    srv.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sqlite_persistence_across_restart() {
    let dir = std::env::temp_dir().join(format!(
        "univox-e2e-sqlite-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let db_path = dir.join("univox.db");

    {
        let store = Arc::new(SqliteStore::open(&db_path).unwrap());
        let srv = TestServer::start_with_store(store, BootstrapDefaults::default()).await;
        let admin = connect_client(&srv.addr, "Persister", Some(&srv.admin_token)).await;
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("channel_topic".into(), "Saved in SQLite".into());
        admin
            .create_channel(ChannelOptions {
                name: "PermanentHall".into(),
                permanence: Permanence::Permanent,
                extra,
                ..Default::default()
            })
            .await
            .unwrap();
        admin
            .exec(
                univox_ts3_proto::Command::new("serveredit")
                    .param("virtualserver_name", "Saved Univox"),
            )
            .await
            .unwrap();
        admin.disconnect(None).await.ok();
        srv.stop().await;
    }

    {
        let store = Arc::new(SqliteStore::open(&db_path).unwrap());
        let srv = TestServer::start_with_store(store, BootstrapDefaults::default()).await;
        let viewer = connect_client(&srv.addr, "Viewer", None).await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline && viewer.book().channels().len() < 2 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(viewer.book().server().unwrap().name, "Saved Univox");
        assert!(viewer
            .book()
            .channels()
            .iter()
            .any(|c| c.name == "PermanentHall" && c.topic.as_deref() == Some("Saved in SQLite")));
        viewer.disconnect(None).await.ok();
        srv.stop().await;
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn security_level_and_password_enforcement() {
    let defaults = BootstrapDefaults {
        security_level: 10,
        password_hash: hash_password("secret123"),
        ..Default::default()
    };
    let srv = TestServer::start_with_store(Arc::new(MemoryStore::new()), defaults).await;

    let addr: std::net::SocketAddr = srv.addr.parse().unwrap();

    // 1. Wrong server password rejected with 520.
    let mut id_good = Identity::create();
    id_good.upgrade_level(10);
    let hs_wrong_pw = univox_ts3::HandshakeOptions {
        nickname: "BadPw".into(),
        server_password: hash_password("wrong"),
        ..Default::default()
    };
    let err = univox_ts3::client::spawn_once(addr, &id_good, hs_wrong_pw)
        .await
        .err()
        .expect("wrong password must fail");
    assert!(
        err.to_string().contains("520") || err.to_string().to_lowercase().contains("password"),
        "expected 520 invalid password, got {err}"
    );

    // 2. Insufficient identity security level rejected with 519.
    let low_id = Identity::new(univox_ts3_proto::EccKeyPrivP256::create(), 0);
    let hs_low_id = univox_ts3::HandshakeOptions {
        nickname: "LowSec".into(),
        server_password: hash_password("secret123"),
        ..Default::default()
    };
    let err = univox_ts3::client::spawn_once(addr, &low_id, hs_low_id)
        .await
        .err()
        .expect("low security level must fail");
    assert!(
        err.to_string().contains("519") || err.to_string().to_lowercase().contains("identity"),
        "expected 519 identity error, got {err}"
    );

    // 3. Valid level + valid password connects cleanly via Ts3Session.
    let opts_ok = ConnectOptions::new(&srv.addr)
        .nickname("GoodUser")
        .credential(Credential::Anonymous)
        .with_extension(Ts3ConnectOptions {
            server_password: Some("secret123".into()),
            ..Default::default()
        });
    let session = Ts3Session::connect(opts_ok, id_good)
        .await
        .expect("valid credentials connect");
    session.disconnect(None).await.ok();

    srv.stop().await;
}
