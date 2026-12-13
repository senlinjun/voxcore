//! Pure VoxCore wire protocol: X25519+AES-128-EAX control framing, UDP
//! encrypted voice framing, TCP file-transfer framing, and typed RPC messages.

pub mod crypto;
pub mod error;
pub mod filetransfer;
pub mod messages;
pub mod voice;

pub use crypto::{
    client_handshake, hash_password, random_token, read_encrypted_frame, server_handshake,
    write_encrypted_frame, EphemeralKeypair, FrameCipher, SessionKeys,
};
pub use error::{ErrorCode, ProtoError, Result};
pub use filetransfer::{
    read_ft_handshake, read_ft_status, write_ft_handshake, write_ft_status, FT_MAGIC,
};
pub use messages::{
    ClientFrame, ClientOp, MemberRole, ResponsePayload, RpcResult, ServerEvent, ServerFrame,
    WireChannelInfo, WireFileEntry, WireFileTicket, WireMemberInfo, WireMessageTarget,
    WireRtmpStreamInfo, WireRtmpTicket, WireServerInfo,
};
pub use voice::{
    decode_c2s_voice, decode_s2c_voice, encode_c2s_voice, encode_s2c_voice, parse_voice_header,
    DecodedC2sVoice, DecodedS2cVoice, VoiceTargetKind, VOICE_FLAG_BIND, VOICE_FLAG_EOS,
    VOICE_HEADER_LEN, VOICE_MAGIC,
};

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn x25519_handshake_and_encrypted_frames_roundtrip() {
        let (mut client_io, mut server_io) = duplex(8192);
        let srv_task = tokio::spawn(async move {
            let (mut s_tx, mut s_rx, s_keys) = server_handshake(&mut server_io).await.unwrap();
            let req = read_encrypted_frame(&mut server_io, &mut s_rx)
                .await
                .unwrap();
            let parsed: ClientFrame = serde_json::from_slice(&req).unwrap();
            let resp = ServerFrame::Pong { ts: 42 };
            let raw = serde_json::to_vec(&resp).unwrap();
            write_encrypted_frame(&mut server_io, &mut s_tx, &raw)
                .await
                .unwrap();
            (parsed, s_keys)
        });

        let (mut c_tx, mut c_rx, c_keys) = client_handshake(&mut client_io).await.unwrap();
        let req = ClientFrame::Ping { ts: 42 };
        write_encrypted_frame(&mut client_io, &mut c_tx, &serde_json::to_vec(&req).unwrap())
            .await
            .unwrap();
        let resp_raw = read_encrypted_frame(&mut client_io, &mut c_rx)
            .await
            .unwrap();
        let resp: ServerFrame = serde_json::from_slice(&resp_raw).unwrap();
        assert_eq!(resp, ServerFrame::Pong { ts: 42 });

        let (parsed, s_keys) = srv_task.await.unwrap();
        assert_eq!(parsed, ClientFrame::Ping { ts: 42 });
        assert_eq!(c_keys.c2s_voice, s_keys.c2s_voice);
        assert_eq!(c_keys.s2c_voice, s_keys.s2c_voice);
    }

    #[test]
    fn voice_encrypt_decrypt_and_tamper_rejection() {
        let c2s = [7u8; 16];
        let s2c = [9u8; 16];
        let mut pkt = encode_c2s_voice(
            &c2s,
            100,
            5,
            VOICE_FLAG_BIND,
            VoiceTargetKind::WhisperMembers,
            &[11, 22],
            b"opus-frame",
        )
        .unwrap();
        let dec = decode_c2s_voice(&c2s, &pkt).unwrap();
        assert_eq!(dec.session_id, 100);
        assert_eq!(dec.seq, 5);
        assert_eq!(dec.target_kind, VoiceTargetKind::WhisperMembers);
        assert_eq!(dec.targets, vec![11, 22]);
        assert_eq!(dec.opus.as_ref(), b"opus-frame");

        // Tampering with AAD session_id must fail EAX authentication.
        pkt[1] ^= 0xff;
        assert!(decode_c2s_voice(&c2s, &pkt).is_err());

        let s2c_pkt = encode_s2c_voice(&s2c, 100, 12, 0, 55, b"hello").unwrap();
        let sdec = decode_s2c_voice(&s2c, &s2c_pkt).unwrap();
        assert_eq!(sdec.sender_id, 55);
        assert_eq!(sdec.opus.as_ref(), b"hello");
    }

    #[tokio::test]
    async fn filetransfer_handshake_and_status_roundtrip() {
        let (mut cli, mut srv) = duplex(1024);
        let t = tokio::spawn(async move {
            let tok = read_ft_handshake(&mut srv).await.unwrap();
            assert_eq!(tok, "tok_abc123");
            write_ft_status(&mut srv, true, Ok(1024)).await.unwrap();
        });
        write_ft_handshake(&mut cli, "tok_abc123").await.unwrap();
        let res = read_ft_status(&mut cli).await.unwrap();
        assert_eq!(res, Ok(1024));
        t.await.unwrap();
    }
}
