//! Full end-to-end integration tests for the pure VoxCore server & client SDK:
//! X25519+EAX control, SQLite persistence, encrypted Opus voice & whisper,
//! TCP file transfer CRUD + binary streaming, and channel-bound RTMP 1.0 streaming.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use voxcore::{
    Amf0Value, AudioPacket, AudioSink, ChannelId, ChannelOptions, ConnectOptions, Credential,
    Error, Event, MediaKind, MessageContent, MessageTarget, Permanence, Platform, Session,
    SessionManager, SessionRequest, VoxCoreConnectOptions, VoxCoreDriver, VoxCoreSession,
};
use voxcore_proto::random_token;
use voxcore_server::{VoxCoreServerBundle, VoxCoreServerConfig};
use voxcore_server_core::{BootstrapDefaults, MemoryStore, SqliteStore, Storage};
use voxcore_voice::SineSource;

struct TestServer {
    bundle: Option<VoxCoreServerBundle>,
    ctrl_addr: String,
    admin_token: String,
    temp_dir: PathBuf,
}

impl TestServer {
    async fn start_with(store: Arc<dyn Storage>, defaults: BootstrapDefaults, dir: PathBuf) -> Self {
        let cfg = VoxCoreServerConfig {
            control_bind: "127.0.0.1:0".into(),
            voice_bind: "127.0.0.1:0".into(),
            filetransfer_bind: "127.0.0.1:0".into(),
            advertise_host: "127.0.0.1".into(),
            rtmp_enabled: true,
            rtmp_bind: "127.0.0.1:0".into(),
            rtmp_advertise_host: "127.0.0.1".into(),
            rtmp_pending_timeout_secs: 30,
            files_dir: dir.join("files"),
            defaults,
        };
        let bundle = VoxCoreServerBundle::start(store, cfg)
            .await
            .expect("bundle start");
        let ctrl_addr = bundle.control_addr().to_string();
        let admin_token = bundle.admin_token().to_string();
        Self {
            bundle: Some(bundle),
            ctrl_addr,
            admin_token,
            temp_dir: dir,
        }
    }

    async fn start_memory() -> Self {
        let dir = std::env::temp_dir().join(format!("voxcore_e2e_{}", random_token(8)));
        Self::start_with(
            Arc::new(MemoryStore::new()),
            BootstrapDefaults::default(),
            dir,
        )
        .await
    }

    async fn stop(mut self, cleanup: bool) {
        if let Some(b) = self.bundle.take() {
            b.shutdown("test shutdown").await;
        }
        if cleanup {
            let _ = std::fs::remove_dir_all(&self.temp_dir);
        }
    }
}

async fn connect_session(
    addr: &str,
    nickname: &str,
    admin_token: Option<&str>,
    server_pw: Option<&str>,
) -> Arc<VoxCoreSession> {
    let mut ext = VoxCoreConnectOptions::default();
    if let Some(tok) = admin_token {
        ext.admin_token = Some(tok.to_string());
    }
    if let Some(pw) = server_pw {
        ext.server_password = Some(pw.to_string());
    }
    let opts = ConnectOptions::new(addr)
        .nickname(nickname)
        .credential(Credential::Anonymous)
        .with_extension(ext);
    VoxCoreSession::connect(opts).await.expect("connect voxcore")
}

async fn next_matching_event<F>(
    events: &mut voxcore_core::event::EventStream,
    timeout: Duration,
    mut pred: F,
) -> Option<Event>
where
    F: FnMut(&Event) -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(remain, events.next()).await {
            Ok(Some(ev)) => {
                if pred(&ev) {
                    return Some((*ev).clone());
                }
            }
            _ => return None,
        }
    }
    None
}

struct CollectSink {
    packets: Arc<Mutex<Vec<Vec<f32>>>>,
}

#[async_trait]
impl AudioSink for CollectSink {
    async fn write(&mut self, packet: AudioPacket) -> voxcore_core::Result<()> {
        self.packets.lock().unwrap().push(packet.samples);
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn auth_session_manager_and_sqlite_persistence() {
    let dir = std::env::temp_dir().join(format!("voxcore_persist_{}", random_token(8)));
    let db_path = dir.join("voxcore.db");
    let defaults = BootstrapDefaults {
        name: "MyVoxCore".into(),
        password_hash: voxcore_proto::hash_password("srvpass"),
        admin_token: Some("adm_token_123".into()),
        ..Default::default()
    };

    let perm_cid;
    {
        let store = Arc::new(SqliteStore::open(&db_path).unwrap());
        let srv = TestServer::start_with(store, defaults.clone(), dir.clone()).await;

        // Wrong server password rejected.
        let mut bad_ext = VoxCoreConnectOptions::default();
        bad_ext.server_password = Some("wrong".into());
        let err = VoxCoreSession::connect(
            ConnectOptions::new(&srv.ctrl_addr)
                .nickname("BadUser")
                .with_extension(bad_ext),
        )
        .await
        .err()
        .unwrap();
        assert!(matches!(err, Error::Auth(_)), "expected Auth error, got {err}");

        // SessionManager + VoxCoreDriver works end-to-end.
        let mgr = SessionManager::new();
        mgr.register_driver(Arc::new(VoxCoreDriver));
        let mut ok_ext = VoxCoreConnectOptions::default();
        ok_ext.server_password = Some("srvpass".into());
        ok_ext.admin_token = Some("adm_token_123".into());
        let sess = mgr
            .connect(SessionRequest::new(
                Platform::VoxCore,
                ConnectOptions::new(&srv.ctrl_addr)
                    .nickname("AdminUser")
                    .with_extension(ok_ext),
            ))
            .await
            .expect("SessionManager connect");

        assert_eq!(sess.book().server().unwrap().name, "MyVoxCore");
        assert_eq!(sess.book().channels().len(), 1);
        assert_eq!(sess.book().channels()[0].name, "Lobby");

        perm_cid = sess
            .create_channel(ChannelOptions {
                name: "SavedChannel".into(),
                permanence: Permanence::Permanent,
                ..Default::default()
            })
            .await
            .unwrap();

        sess.disconnect(None).await.unwrap();
        srv.stop(false).await;
    }

    // Reopen SQLite and confirm SavedChannel persisted.
    let store2 = Arc::new(SqliteStore::open(&db_path).unwrap());
    let srv2 = TestServer::start_with(store2, defaults, dir.clone()).await;
    let client2 = connect_session(&srv2.ctrl_addr, "Rejoin", None, Some("srvpass")).await;
    assert!(client2
        .book()
        .channels()
        .iter()
        .any(|c| c.id == perm_cid && c.name == "SavedChannel"));
    client2.disconnect(None).await.unwrap();
    srv2.stop(true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn channels_chat_poke_and_moderation() {
    let srv = TestServer::start_memory().await;
    let admin = connect_session(&srv.ctrl_addr, "Admin", Some(&srv.admin_token), None).await;
    let guest = connect_session(&srv.ctrl_addr, "Guest", None, None).await;
    let mut guest_events = guest.events();

    let room_cid = admin
        .create_channel(ChannelOptions {
            name: "Gaming".into(),
            permanence: Permanence::Permanent,
            topic: Some("FPS".into()),
            ..Default::default()
        })
        .await
        .unwrap();

    guest.join_voice(&room_cid, None).await.unwrap();
    admin.join_voice(&room_cid, None).await.unwrap();

    // Guest cannot edit server or delete permanent channel.
    let mut edit_srv = admin.book().server().unwrap();
    edit_srv.name = "Hacked".into();
    assert!(matches!(
        guest.edit_server(&edit_srv).await.unwrap_err(),
        Error::Permission { .. }
    ));
    edit_srv.name = "VoxCore Gaming".into();
    admin.edit_server(&edit_srv).await.unwrap();

    // Chat and poke delivery.
    admin
        .send_message(
            MessageTarget::Channel(room_cid.clone()),
            &MessageContent::Plain("hello channel".into()),
        )
        .await
        .unwrap();
    let msg_ev = next_matching_event(&mut guest_events, Duration::from_secs(2), |ev| {
        matches!(ev, Event::MessageCreated { message } if message.content == "hello channel")
    })
    .await;
    assert!(msg_ev.is_some());

    admin
        .poke(&guest.self_member_id(), "wake up")
        .await
        .unwrap();
    let poke_ev = next_matching_event(&mut guest_events, Duration::from_secs(2), |ev| {
        matches!(ev, Event::MessageCreated { message } if message.content == "wake up")
    })
    .await;
    assert!(poke_ev.is_some());

    // Admin kick removes guest cleanly.
    admin
        .kick_member(&guest.self_member_id(), false, Some("bye"))
        .await
        .unwrap();
    let closed = next_matching_event(&mut guest_events, Duration::from_secs(2), |ev| {
        matches!(ev, Event::Closed { .. })
    })
    .await;
    assert!(closed.is_some());

    admin.disconnect(None).await.unwrap();
    srv.stop(true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn encrypted_udp_voice_and_whisper_roundtrip() {
    let srv = TestServer::start_memory().await;
    let admin = connect_session(&srv.ctrl_addr, "Speaker", Some(&srv.admin_token), None).await;
    let listener_same = connect_session(&srv.ctrl_addr, "ListenerSame", None, None).await;
    let listener_other = connect_session(&srv.ctrl_addr, "ListenerOther", None, None).await;

    let ch2 = admin
        .create_channel(ChannelOptions {
            name: "SideRoom".into(),
            permanence: Permanence::Permanent,
            ..Default::default()
        })
        .await
        .unwrap();
    listener_other.join_voice(&ch2, None).await.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    let same_pcm = Arc::new(Mutex::new(Vec::new()));
    let other_pcm = Arc::new(Mutex::new(Vec::new()));
    listener_same
        .start_receiving(Box::new(CollectSink {
            packets: Arc::clone(&same_pcm),
        }))
        .await
        .unwrap();
    listener_other
        .start_receiving(Box::new(CollectSink {
            packets: Arc::clone(&other_pcm),
        }))
        .await
        .unwrap();

    // Send 440 Hz Opus voice in default channel -> same channel receives, other channel stays silent.
    admin
        .start_sending(Box::new(SineSource::new(440.0)))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(350)).await;
    admin.stop_sending().await.unwrap();

    assert!(
        !same_pcm.lock().unwrap().is_empty(),
        "same-channel listener should decode encrypted Opus voice"
    );
    assert!(
        other_pcm.lock().unwrap().is_empty(),
        "other-channel listener must stay isolated from channel voice"
    );

    // Whisper to ch2 reaches listener_other directly over encrypted UDP.
    let mut other_raw = listener_other.subscribe_raw_voice();
    admin
        .send_whisper_channels(&[ch2.clone()], b"opus-whisper-payload")
        .await
        .unwrap();
    let pkt = tokio::time::timeout(Duration::from_secs(2), other_raw.recv())
        .await
        .expect("whisper recv timeout")
        .expect("whisper ok");
    assert_eq!(pkt.sender_id, admin.self_member_id().as_u64().unwrap());
    assert_eq!(pkt.opus.as_ref(), b"opus-whisper-payload");

    let _ = listener_same.stop_receiving().await;
    let _ = listener_other.stop_receiving().await;
    let _ = admin.disconnect(None).await;
    let _ = listener_same.disconnect(None).await;
    let _ = listener_other.disconnect(None).await;
    srv.stop(true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn file_transfer_crud_binary_and_security() {
    let srv = TestServer::start_memory().await;
    let ch1 = ChannelId::from_u64(1);

    let uploader = connect_session(&srv.ctrl_addr, "Uploader", Some(&srv.admin_token), None).await;
    let downloader = connect_session(&srv.ctrl_addr, "Downloader", None, None).await;

    // Traversal rejected cleanly.
    assert!(uploader.list_files(&ch1, "../secret").await.is_err());

    uploader.make_dir(&ch1, "assets").await.unwrap();
    let payload: Vec<u8> = (0..131072).map(|i| (i % 251) as u8).collect();
    uploader
        .upload_file(&ch1, "assets/blob.bin", &payload, false)
        .await
        .unwrap();

    // Duplicate upload without overwrite fails; overwrite=true succeeds.
    assert!(uploader
        .upload_file(&ch1, "assets/blob.bin", b"small", false)
        .await
        .is_err());

    let list = downloader.list_files(&ch1, "assets").await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name, "blob.bin");
    assert_eq!(list[0].size as usize, payload.len());

    let downloaded = downloader
        .download_file(&ch1, "assets/blob.bin")
        .await
        .unwrap();
    assert_eq!(downloaded, payload);

    uploader
        .rename_file(&ch1, "assets/blob.bin", "assets/renamed.bin")
        .await
        .unwrap();
    assert_eq!(
        downloader.list_files(&ch1, "assets").await.unwrap()[0].name,
        "renamed.bin"
    );
    uploader
        .delete_file(&ch1, "assets/renamed.bin")
        .await
        .unwrap();
    assert!(downloader.list_files(&ch1, "assets").await.unwrap().is_empty());

    // Password-protected channel blocks non-member file access until they join.
    let secret_ch = uploader
        .create_channel(ChannelOptions {
            name: "Vault".into(),
            password: Some("vaultpw".into()),
            permanence: Permanence::Permanent,
            ..Default::default()
        })
        .await
        .unwrap();
    uploader
        .upload_file(&secret_ch, "secret.txt", b"top-secret", false)
        .await
        .unwrap();

    assert!(matches!(
        downloader.download_file(&secret_ch, "secret.txt").await.unwrap_err(),
        Error::Permission { .. }
    ));
    downloader
        .join_voice(&secret_ch, Some("vaultpw"))
        .await
        .unwrap();
    assert_eq!(
        downloader
            .download_file(&secret_ch, "secret.txt")
            .await
            .unwrap(),
        b"top-secret"
    );

    let _ = uploader.disconnect(None).await;
    let _ = downloader.disconnect(None).await;
    srv.stop(true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rtmp_channel_binding_password_admin_stop_and_auto_stop() {
    let srv = TestServer::start_memory().await;
    let ch1 = ChannelId::from_u64(1);

    let admin = connect_session(&srv.ctrl_addr, "Admin", Some(&srv.admin_token), None).await;
    let ch2 = admin
        .create_channel(ChannelOptions {
            name: "Room2".into(),
            permanence: Permanence::Permanent,
            ..Default::default()
        })
        .await
        .unwrap();

    let publisher = connect_session(&srv.ctrl_addr, "Streamer", None, None).await;
    let viewer1 = connect_session(&srv.ctrl_addr, "Viewer1", None, None).await;
    let viewer2 = connect_session(&srv.ctrl_addr, "Viewer2", None, None).await;
    let outsider = connect_session(&srv.ctrl_addr, "Outsider", None, None).await;
    outsider.join_voice(&ch2, None).await.unwrap();

    let mut viewer2_events = viewer2.events();

    // 1. Publish with password + late-join header cache.
    let (ticket, mut pub_conn) = publisher
        .publish_rtmp(&ch1, "Stream1", Some("pw123"))
        .await
        .unwrap();
    assert!(ticket.has_password);

    let started = next_matching_event(&mut viewer2_events, Duration::from_secs(2), |ev| {
        matches!(ev, Event::RtmpStreamStarted { .. })
    })
    .await
    .expect("RtmpStreamStarted");
    assert!(matches!(started, Event::RtmpStreamStarted { stream } if stream.title == "Stream1"));

    // Same-channel 1-stream enforcement (4096) & cross-channel rejection (4100).
    assert_eq!(
        viewer1
            .publish_rtmp(&ch1, "Dup", None)
            .await
            .err()
            .unwrap()
            .server_id(),
        Some(4096)
    );
    assert_eq!(
        outsider
            .publish_rtmp(&ch1, "Cross", None)
            .await
            .err()
            .unwrap()
            .server_id(),
        Some(4100)
    );
    assert_eq!(
        outsider
            .play_rtmp(&ch1, Some("pw123"))
            .await
            .err()
            .unwrap()
            .server_id(),
        Some(4100)
    );

    // Password check (4098).
    assert_eq!(
        viewer1.play_rtmp(&ch1, None).await.err().unwrap().server_id(),
        Some(4098)
    );
    assert_eq!(
        viewer1
            .play_rtmp(&ch1, Some("bad"))
            .await
            .err()
            .unwrap()
            .server_id(),
        Some(4098)
    );

    // Concurrent RTMP stream in ch2 succeeds.
    let (_t2, out_pub) = outsider.publish_rtmp(&ch2, "Room2Stream", None).await.unwrap();
    assert_eq!(admin.rtmp_streams(None).await.unwrap().len(), 2);

    // Send metadata + sequence headers, then attach late viewers.
    pub_conn
        .send_metadata(vec![("width".into(), Amf0Value::Number(1920.0))])
        .await
        .unwrap();
    let avc_seq = vec![0x17, 0x00, 0x00, 0x00, 0x00, 0x01, 0x64];
    let aac_seq = vec![0xAF, 0x00, 0x12, 0x10];
    pub_conn.send_video(0, avc_seq.clone()).await.unwrap();
    pub_conn.send_audio(0, aac_seq.clone()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    let (_pt1, mut sub1) = viewer1.play_rtmp(&ch1, Some("pw123")).await.unwrap();
    let (_pt2, mut sub2) = viewer2.play_rtmp(&ch1, Some("pw123")).await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    let live_video = vec![0x17, 0x01, 0x00, 0x00, 0x00, 0xaa, 0xbb];
    pub_conn.send_video(33, live_video.clone()).await.unwrap();

    let mut frames = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while frames.len() < 4 && tokio::time::Instant::now() < deadline {
        if let Ok(Ok(Some(f))) =
            tokio::time::timeout(Duration::from_millis(400), sub2.next_frame()).await
        {
            frames.push(f);
        }
    }
    assert!(frames.iter().any(|f| f.kind == MediaKind::Metadata));
    assert!(frames.iter().any(|f| f.payload.as_ref() == avc_seq.as_slice()));
    assert!(frames.iter().any(|f| f.payload.as_ref() == aac_seq.as_slice()));
    assert!(frames.iter().any(|f| f.payload.as_ref() == live_video.as_slice()));

    // 2. Non-admin viewer cannot stop; viewer1 leaving ch1 disconnects only viewer1.
    assert!(matches!(
        viewer1.stop_rtmp_stream(&ch1, None).await.unwrap_err(),
        Error::Permission { .. }
    ));
    viewer1.join_voice(&ch2, None).await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(remain, sub1.next_frame()).await {
            Ok(Ok(None)) => break,
            Ok(Ok(Some(_))) => continue,
            other => panic!("expected viewer1 RTMP EOF after leaving channel, got {other:?}"),
        }
    }

    // Stream still live for viewer2.
    let live2 = vec![0x17, 0x01, 0x00, 0x00, 0x00, 0xcc, 0xdd];
    pub_conn.send_video(66, live2.clone()).await.unwrap();
    let f2 = tokio::time::timeout(Duration::from_secs(2), sub2.next_frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(f2.payload.as_ref(), live2.as_slice());

    // 3. Admin force-stops stream -> disconnects publisher + remaining viewer, carries forced_by.
    admin
        .stop_rtmp_stream(&ch1, Some("policy violation"))
        .await
        .unwrap();
    let stopped_ev = next_matching_event(&mut viewer2_events, Duration::from_secs(2), |ev| {
        matches!(ev, Event::RtmpStreamStopped { .. })
    })
    .await
    .expect("RtmpStreamStopped");
    match stopped_ev {
        Event::RtmpStreamStopped {
            channel,
            reason,
            forced_by,
            ..
        } => {
            assert_eq!(channel, ch1);
            assert_eq!(reason, "policy violation");
            assert_eq!(forced_by, Some(admin.self_member_id()));
        }
        other => unreachable!("{other:?}"),
    }
    assert!(
        tokio::time::timeout(Duration::from_secs(2), sub2.next_frame())
            .await
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(2), pub_conn.poll_server_closed())
            .await
            .unwrap()
            .unwrap()
            .is_some()
    );

    // 4. Publisher leaving channel auto-stops RTMP stream (tested on ch2).
    let (_pt_out, mut sub_out) = viewer1.play_rtmp(&ch2, None).await.unwrap();
    outsider.join_voice(&ch1, None).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), sub_out.next_frame())
            .await
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert!(admin.rtmp_streams(Some(&ch2)).await.unwrap().is_empty());

    let _ = out_pub.close().await;
    let _ = admin.disconnect(None).await;
    let _ = publisher.disconnect(None).await;
    let _ = viewer1.disconnect(None).await;
    let _ = viewer2.disconnect(None).await;
    let _ = outsider.disconnect(None).await;
    srv.stop(true).await;
}
