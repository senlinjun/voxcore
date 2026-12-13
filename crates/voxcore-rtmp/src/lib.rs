//! Pure-Rust RTMP 1.0 server and client media transport for VoxCore.

pub mod amf0;
pub mod chunk;
pub mod client;
pub mod error;
pub mod handshake;
pub mod media;
pub mod server;

pub use amf0::Amf0Value;
pub use client::{RtmpPublisher, RtmpSubscriber};
pub use error::{Result, RtmpError};
pub use media::{MediaKind, RtmpMediaFrame, StreamHeaderCache, StreamHub};
pub use server::{PlayGrant, PublishGrant, RtmpAuthHandler, RtmpServer};

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;
    use bytes::Bytes;
    use tokio::sync::watch;

    use super::*;

    #[test]
    fn amf0_roundtrip() {
        let vals = vec![
            Amf0Value::String("connect".into()),
            Amf0Value::Number(1.0),
            Amf0Value::Object(vec![
                ("app".into(), Amf0Value::String("live".into())),
                ("flag".into(), Amf0Value::Boolean(true)),
                ("n".into(), Amf0Value::Number(42.5)),
            ]),
            Amf0Value::Null,
            Amf0Value::EcmaArray(vec![("width".into(), Amf0Value::Number(1920.0))]),
        ];
        let encoded = amf0::encode_values(&vals);
        let decoded = amf0::decode_values(&encoded).unwrap();
        assert_eq!(decoded, vals);
    }

    #[tokio::test]
    async fn chunk_fragmentation_and_extended_ts() {
        let (c, s) = tokio::io::duplex(64 * 1024);
        let mut writer = chunk::ChunkWriter::new(c);
        let mut reader = chunk::ChunkReader::new(s);
        let big_payload = vec![0xABu8; 5000];
        let ext_ts = 0x0102_0304u32;

        let payload_clone = big_payload.clone();
        let write_task = tokio::spawn(async move {
            writer.write_set_chunk_size(512).await.unwrap();
            writer
                .write_message(6, chunk::MSG_VIDEO, ext_ts, 1, &payload_clone)
                .await
                .unwrap();
        });

        let m1 = reader.read_message().await.unwrap();
        assert_eq!(m1.msg_type_id, chunk::MSG_SET_CHUNK_SIZE);
        let m2 = reader.read_message().await.unwrap();
        assert_eq!(m2.msg_type_id, chunk::MSG_VIDEO);
        assert_eq!(m2.timestamp, ext_ts);
        assert_eq!(m2.payload.as_ref(), big_payload.as_slice());
        write_task.await.unwrap();
    }

    struct DummyAuth {
        hub: Arc<StreamHub>,
        ended: Mutex<bool>,
    }

    #[async_trait]
    impl RtmpAuthHandler for DummyAuth {
        async fn authorize_publish(
            &self,
            _app: &str,
            stream_key: &str,
        ) -> std::result::Result<PublishGrant, String> {
            if stream_key != "pub_ok" {
                return Err("bad pub key".into());
            }
            Ok(PublishGrant {
                stream_id: "s1".into(),
                hub: Arc::clone(&self.hub),
            })
        }

        async fn authorize_play(
            &self,
            _app: &str,
            stream_key: &str,
        ) -> std::result::Result<PlayGrant, String> {
            if stream_key != "play_ok" {
                return Err("bad play key".into());
            }
            let (_tx, rx) = watch::channel(None);
            Ok(PlayGrant {
                stream_id: "s1".into(),
                viewer_id: 1,
                hub: Arc::clone(&self.hub),
                viewer_cancel_rx: rx,
            })
        }

        async fn on_publish_ended(&self, _stream_id: &str, _reason: &str) {
            *self.ended.lock().unwrap() = true;
        }

        async fn on_play_ended(&self, _stream_id: &str, _viewer_id: u64) {}
    }

    #[tokio::test]
    async fn rtmp_server_pub_sub_and_force_cancel() {
        let hub = Arc::new(StreamHub::new());
        let auth = Arc::new(DummyAuth {
            hub: Arc::clone(&hub),
            ended: Mutex::new(false),
        });
        let srv = RtmpServer::bind("127.0.0.1:0", auth.clone()).await.unwrap();
        let addr = srv.local_addr().to_string();

        assert!(RtmpPublisher::connect(&addr, "live", "wrong").await.is_err());

        let mut pub_client = RtmpPublisher::connect(&addr, "live", "pub_ok").await.unwrap();
        pub_client
            .send_metadata(vec![("width".into(), Amf0Value::Number(1280.0))])
            .await
            .unwrap();
        let avc_seq = Bytes::from_static(&[0x17, 0x00, 0x00, 0x00, 0x00, 0x01, 0x64]);
        let aac_seq = Bytes::from_static(&[0xAF, 0x00, 0x12, 0x10]);
        pub_client.send_video(0, avc_seq.clone()).await.unwrap();
        pub_client.send_audio(0, aac_seq.clone()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        let mut sub_client = RtmpSubscriber::connect(&addr, "live", "play_ok").await.unwrap();
        let f_meta = sub_client.next_frame().await.unwrap().unwrap();
        assert_eq!(f_meta.kind, MediaKind::Metadata);
        let f_vseq = sub_client.next_frame().await.unwrap().unwrap();
        assert_eq!(f_vseq.kind, MediaKind::Video);
        assert_eq!(f_vseq.payload, avc_seq);
        let f_aseq = sub_client.next_frame().await.unwrap().unwrap();
        assert_eq!(f_aseq.kind, MediaKind::Audio);
        assert_eq!(f_aseq.payload, aac_seq);

        let live_video = Bytes::from(vec![0x17, 0x01, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF]);
        pub_client.send_video(33, live_video.clone()).await.unwrap();
        let f_live = sub_client.next_frame().await.unwrap().unwrap();
        assert_eq!(f_live.timestamp, 33);
        assert_eq!(f_live.payload, live_video);

        hub.cancel("admin kicked stream");
        let eof = tokio::time::timeout(Duration::from_secs(2), sub_client.next_frame())
            .await
            .expect("subscriber should close promptly")
            .unwrap();
        assert!(eof.is_none());

        srv.shutdown().await;
    }
}
