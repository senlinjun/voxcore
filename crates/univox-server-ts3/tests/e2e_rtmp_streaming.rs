//! End-to-end tests for Univox RTMP 1.0 channel streaming over TS3 control +
//! pure-Rust RTMP 1.0 TCP server (`univox-server-core` + `univox-server-ts3` +
//! `univox-rtmp` + `univox` client SDK).

use std::sync::Arc;
use std::time::Duration;

use univox_core::error::Error;
use univox_core::event::Event;
use univox_core::id::{ChannelId, MemberId};
use univox_core::model::Permanence;
use univox_core::session::Session;
use univox_core::{BookkeepingConfig, ChannelOptions, ConnectOptions, Credential, InitialState};
use univox_rtmp::{Amf0Value, MediaKind, RtmpServer};
use univox_server_core::{BootstrapDefaults, MemoryStore, ServerEngine};
use univox_server_ts3::{SelfSignedLicenseProvider, Ts3UdpConfig, Ts3UdpServer};
use univox_ts3::ext::Ts3Ext;
use univox_ts3::{Ts3ConnectOptions, Ts3Session};
use univox_ts3_proto::Identity;

struct TestRtmpServer {
    engine: Arc<ServerEngine>,
    udp: Option<Ts3UdpServer>,
    rtmp: Option<RtmpServer>,
    udp_addr: String,
    admin_token: String,
}

impl TestRtmpServer {
    async fn start() -> Self {
        let engine = ServerEngine::start(Arc::new(MemoryStore::new()), BootstrapDefaults::default())
            .await
            .expect("engine start");
        let boot = engine.bootstrap_info().await;
        let lp = Arc::new(
            SelfSignedLicenseProvider::from_base64(
                &boot.license_root_priv_b64,
                &boot.license_root_pub_b64,
                "UnivoxRtmpTest",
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

        let rtmp = RtmpServer::bind("127.0.0.1:0", engine.rtmp_manager().clone())
            .await
            .expect("rtmp bind");
        let rtmp_port = rtmp.local_addr().port();
        engine
            .rtmp_manager()
            .configure(true, "127.0.0.1", rtmp_port, 30);

        let udp_addr = udp.local_addr().to_string();
        Self {
            engine,
            udp: Some(udp),
            rtmp: Some(rtmp),
            udp_addr,
            admin_token: boot.initial_admin_token.unwrap_or_default(),
        }
    }

    async fn stop(mut self) {
        self.engine.shutdown("test shutdown").await;
        if let Some(udp) = self.udp.take() {
            udp.shutdown().await;
        }
        if let Some(rtmp) = self.rtmp.take() {
            rtmp.shutdown().await;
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
    let session = Ts3Session::connect(opts, Identity::create())
        .await
        .expect("ts3 session connect");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline && session.book().channels().is_empty() {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    session
}

async fn next_matching_event<F>(
    events: &mut univox_core::event::EventStream,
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

#[tokio::test(flavor = "multi_thread")]
async fn rtmp_publish_play_password_and_late_join_headers() {
    let srv = TestRtmpServer::start().await;
    let ch1 = ChannelId::from_u64(1);

    let publisher = connect_client(&srv.udp_addr, "Streamer", None).await;
    let viewer = connect_client(&srv.udp_addr, "Viewer", None).await;
    let mut viewer_events = viewer.events();

    let (ticket, mut pub_conn) = publisher
        .publish_rtmp(&ch1, "Gaming Stream", Some("secret123"))
        .await
        .expect("publish_rtmp");
    assert_eq!(ticket.channel, ch1);
    assert!(ticket.has_password);

    let started = next_matching_event(&mut viewer_events, Duration::from_secs(3), |ev| {
        matches!(ev, Event::RtmpStreamStarted { .. })
    })
    .await
    .expect("viewer receives RtmpStreamStarted");
    match started {
        Event::RtmpStreamStarted { stream } => {
            assert_eq!(stream.stream_id, ticket.stream_id);
            assert_eq!(stream.channel, ch1);
            assert_eq!(stream.title, "Gaming Stream");
            assert!(stream.has_password);
            assert_eq!(stream.publisher_nickname, "Streamer");
        }
        other => unreachable!("{other:?}"),
    }

    let list = viewer.rtmp_streams(Some(&ch1)).await.expect("rtmp_streams");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].stream_id, ticket.stream_id);

    // Send metadata + AVC sequence header + AAC sequence header before viewer connects.
    pub_conn
        .send_metadata(vec![
            ("width".into(), Amf0Value::Number(1280.0)),
            ("height".into(), Amf0Value::Number(720.0)),
        ])
        .await
        .unwrap();
    let avc_seq = vec![0x17, 0x00, 0x00, 0x00, 0x00, 0x01, 0x64, 0x00, 0x1f];
    let aac_seq = vec![0xAF, 0x00, 0x12, 0x10];
    pub_conn.send_video(0, avc_seq.clone()).await.unwrap();
    pub_conn.send_audio(0, aac_seq.clone()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Missing or wrong password must be rejected with RTMP_INVALID_PASSWORD (4098).
    let no_pw_err = viewer.play_rtmp(&ch1, None).await.err().unwrap();
    assert_eq!(no_pw_err.server_id(), Some(4098), "got {no_pw_err}");
    let bad_pw_err = viewer.play_rtmp(&ch1, Some("wrong")).await.err().unwrap();
    assert_eq!(bad_pw_err.server_id(), Some(4098), "got {bad_pw_err}");

    // Correct password connects late-joining viewer and replays cached headers + live frames.
    let (play_ticket, mut sub_conn) = viewer
        .play_rtmp(&ch1, Some("secret123"))
        .await
        .expect("play_rtmp");
    assert_eq!(play_ticket.stream_id, ticket.stream_id);

    let live_video = vec![0x17, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x65, 0x88];
    let live_audio = vec![0xAF, 0x01, 0xde, 0xad, 0xbe, 0xef];
    tokio::time::sleep(Duration::from_millis(40)).await;
    pub_conn.send_video(33, live_video.clone()).await.unwrap();
    pub_conn.send_audio(44, live_audio.clone()).await.unwrap();

    let mut received = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while received.len() < 5 && tokio::time::Instant::now() < deadline {
        if let Ok(Ok(Some(frame))) =
            tokio::time::timeout(Duration::from_millis(500), sub_conn.next_frame()).await
        {
            received.push(frame);
        }
    }
    assert!(
        received.iter().any(|f| f.kind == MediaKind::Metadata),
        "missing cached metadata: {received:?}"
    );
    assert!(
        received
            .iter()
            .any(|f| f.kind == MediaKind::Video && f.payload.as_ref() == avc_seq.as_slice()),
        "missing cached AVC sequence header"
    );
    assert!(
        received
            .iter()
            .any(|f| f.kind == MediaKind::Audio && f.payload.as_ref() == aac_seq.as_slice()),
        "missing cached AAC sequence header"
    );
    assert!(
        received
            .iter()
            .any(|f| f.kind == MediaKind::Video && f.payload.as_ref() == live_video.as_slice()),
        "missing live video frame"
    );
    assert!(
        received
            .iter()
            .any(|f| f.kind == MediaKind::Audio && f.payload.as_ref() == live_audio.as_slice()),
        "missing live audio frame"
    );

    pub_conn.close().await.unwrap();
    let stopped = next_matching_event(&mut viewer_events, Duration::from_secs(3), |ev| {
        matches!(ev, Event::RtmpStreamStopped { .. })
    })
    .await
    .expect("viewer receives RtmpStreamStopped after publisher close");
    assert!(matches!(stopped, Event::RtmpStreamStopped { channel, .. } if channel == ch1));

    let _ = sub_conn.close().await;
    let _ = publisher.disconnect(None).await;
    let _ = viewer.disconnect(None).await;
    srv.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rtmp_single_stream_per_channel_and_same_channel_binding() {
    let srv = TestRtmpServer::start().await;
    let ch1 = ChannelId::from_u64(1);

    let admin = connect_client(&srv.udp_addr, "Admin", Some(&srv.admin_token)).await;
    let ch2 = admin
        .create_channel(ChannelOptions {
            name: "Room2".into(),
            permanence: Permanence::Permanent,
            ..Default::default()
        })
        .await
        .expect("create Room2");

    let pub1 = connect_client(&srv.udp_addr, "Pub1", None).await;
    let other_same_ch = connect_client(&srv.udp_addr, "OtherInCh1", None).await;
    let pub2 = connect_client(&srv.udp_addr, "Pub2", None).await;
    pub2.join_voice(&ch2, None).await.expect("pub2 join ch2");

    // 1. Pub1 takes ch1's single RTMP slot.
    let (_t1, pub1_conn) = pub1
        .publish_rtmp(&ch1, "Ch1 Stream", None)
        .await
        .expect("pub1 publish ch1");

    // 2. Another client in ch1 cannot open a second stream in ch1 (4096).
    let dup_err = other_same_ch
        .publish_rtmp(&ch1, "Second", None)
        .await
        .err()
        .unwrap();
    assert_eq!(dup_err.server_id(), Some(4096), "got {dup_err}");

    // 3. Pub2 (in ch2) cannot publish OR play ch1's stream (4100: same-channel required).
    let cross_pub_err = pub2
        .publish_rtmp(&ch1, "Cross", None)
        .await
        .err()
        .unwrap();
    assert_eq!(cross_pub_err.server_id(), Some(4100), "got {cross_pub_err}");
    let cross_play_err = pub2.play_rtmp(&ch1, None).await.err().unwrap();
    assert_eq!(cross_play_err.server_id(), Some(4100), "got {cross_play_err}");

    // 4. Pub2 CAN start a concurrent stream in ch2.
    let (_t2, pub2_conn) = pub2
        .publish_rtmp(&ch2, "Ch2 Stream", None)
        .await
        .expect("pub2 publish ch2");

    let all = admin.rtmp_streams(None).await.expect("list all streams");
    assert_eq!(all.len(), 2);

    pub1_conn.close().await.unwrap();
    pub2_conn.close().await.unwrap();
    let _ = admin.disconnect(None).await;
    let _ = pub1.disconnect(None).await;
    let _ = other_same_ch.disconnect(None).await;
    let _ = pub2.disconnect(None).await;
    srv.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rtmp_admin_force_stop_disconnects_publisher_and_viewer() {
    let srv = TestRtmpServer::start().await;
    let ch1 = ChannelId::from_u64(1);

    let admin = connect_client(&srv.udp_addr, "Admin", Some(&srv.admin_token)).await;
    let pub_user = connect_client(&srv.udp_addr, "Pub", None).await;
    let viewer = connect_client(&srv.udp_addr, "Viewer", None).await;
    let mut viewer_events = viewer.events();
    let admin_id: MemberId = admin
        .book()
        .with(|b| b.self_member.member_id.clone())
        .flatten()
        .expect("admin self id");

    let (_t, mut pub_conn) = pub_user
        .publish_rtmp(&ch1, "RuleTest", None)
        .await
        .expect("publish");
    let (_pt, mut sub_conn) = viewer.play_rtmp(&ch1, None).await.expect("play");

    // Non-admin viewer cannot stop someone else's stream.
    let deny = viewer
        .stop_rtmp_stream(&ch1, Some("unauthorized"))
        .await
        .unwrap_err();
    assert!(
        matches!(deny, Error::Permission { .. }) || deny.server_id() == Some(2568),
        "expected permission denied, got {deny}"
    );

    // Admin force-stops stream.
    admin
        .stop_rtmp_stream(&ch1, Some("admin force stop"))
        .await
        .expect("admin stop_rtmp_stream");

    // Viewer sees RtmpStreamStopped with forced_by = admin and reason.
    let ev = next_matching_event(&mut viewer_events, Duration::from_secs(3), |ev| {
        matches!(ev, Event::RtmpStreamStopped { .. })
    })
    .await
    .expect("RtmpStreamStopped event");
    match ev {
        Event::RtmpStreamStopped {
            channel,
            reason,
            forced_by,
            ..
        } => {
            assert_eq!(channel, ch1);
            assert_eq!(reason, "admin force stop");
            assert_eq!(forced_by, Some(admin_id));
        }
        other => unreachable!("{other:?}"),
    }

    // Both subscriber and publisher TCP RTMP streams terminate immediately.
    let sub_eof = tokio::time::timeout(Duration::from_secs(2), sub_conn.next_frame())
        .await
        .expect("sub EOF timeout")
        .expect("sub read ok");
    assert!(sub_eof.is_none(), "expected subscriber EOF, got {sub_eof:?}");

    let pub_closed = tokio::time::timeout(Duration::from_secs(2), pub_conn.poll_server_closed())
        .await
        .expect("pub close timeout")
        .expect("pub poll ok");
    assert!(pub_closed.is_some(), "expected publisher unpublish/close notification");

    // Channel slot is immediately free again.
    let (_t2, new_pub) = viewer
        .publish_rtmp(&ch1, "NewAfterStop", None)
        .await
        .expect("republish after admin stop");
    new_pub.close().await.unwrap();

    let _ = admin.disconnect(None).await;
    let _ = pub_user.disconnect(None).await;
    let _ = viewer.disconnect(None).await;
    srv.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rtmp_auto_stop_and_viewer_disconnect_on_channel_leave() {
    let srv = TestRtmpServer::start().await;
    let ch1 = ChannelId::from_u64(1);

    let admin = connect_client(&srv.udp_addr, "Admin", Some(&srv.admin_token)).await;
    let ch2 = admin
        .create_channel(ChannelOptions {
            name: "OtherRoom".into(),
            permanence: Permanence::Permanent,
            ..Default::default()
        })
        .await
        .expect("create OtherRoom");

    let pub_user = connect_client(&srv.udp_addr, "Streamer", None).await;
    let viewer1 = connect_client(&srv.udp_addr, "Viewer1", None).await;
    let viewer2 = connect_client(&srv.udp_addr, "Viewer2", None).await;
    let mut viewer2_events = viewer2.events();

    let (_t, mut pub_conn) = pub_user
        .publish_rtmp(&ch1, "AutoStopTest", None)
        .await
        .expect("publish");
    let (_pt1, mut sub1) = viewer1.play_rtmp(&ch1, None).await.expect("play1");
    let (_pt2, mut sub2) = viewer2.play_rtmp(&ch1, None).await.expect("play2");

    // 1. Viewer1 leaves ch1 -> viewer1's RTMP play stops, but stream stays live for viewer2.
    viewer1.join_voice(&ch2, None).await.expect("viewer1 move to ch2");
    let sub1_eof = tokio::time::timeout(Duration::from_secs(2), sub1.next_frame())
        .await
        .expect("sub1 EOF timeout")
        .expect("sub1 read ok");
    assert!(sub1_eof.is_none(), "viewer1 should be disconnected when leaving channel");

    let frame_after_v1_left = vec![0x17, 0x01, 0x00, 0x00, 0x00, 0x11, 0x22, 0x33];
    pub_conn
        .send_video(100, frame_after_v1_left.clone())
        .await
        .unwrap();
    let v2_frame = tokio::time::timeout(Duration::from_secs(2), sub2.next_frame())
        .await
        .expect("sub2 frame timeout")
        .expect("sub2 read ok")
        .expect("expected live frame for viewer2");
    assert_eq!(v2_frame.payload.as_ref(), frame_after_v1_left.as_slice());

    // 2. Publisher leaves ch1 -> stream auto-stops, remaining viewer2 disconnects, slot frees.
    pub_user.join_voice(&ch2, None).await.expect("publisher move to ch2");

    let sub2_eof = tokio::time::timeout(Duration::from_secs(2), sub2.next_frame())
        .await
        .expect("sub2 EOF timeout")
        .expect("sub2 read ok");
    assert!(sub2_eof.is_none(), "viewer2 should disconnect on publisher leave");

    let stopped = next_matching_event(&mut viewer2_events, Duration::from_secs(3), |ev| {
        matches!(ev, Event::RtmpStreamStopped { .. })
    })
    .await
    .expect("RtmpStreamStopped after publisher left channel");
    assert!(matches!(stopped, Event::RtmpStreamStopped { channel, .. } if channel == ch1));

    let active = viewer2.rtmp_streams(Some(&ch1)).await.expect("list streams");
    assert!(active.is_empty(), "stream slot must be freed after publisher leaves");

    // Viewer2 in ch1 can immediately take the freed slot.
    let (_t2, new_pub) = viewer2
        .publish_rtmp(&ch1, "Viewer2TakesOver", None)
        .await
        .expect("viewer2 publish after auto-stop");
    new_pub.close().await.unwrap();

    let _ = admin.disconnect(None).await;
    let _ = pub_user.disconnect(None).await;
    let _ = viewer1.disconnect(None).await;
    let _ = viewer2.disconnect(None).await;
    srv.stop().await;
}
