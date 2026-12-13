# VoxCore Pure Wire Protocol (`UVX1`)

VoxCore uses a clean, self-contained protocol stack with zero legacy third-party voice protocol dependencies:

| Plane | Transport | Security & Framing | Crate |
|---|---|---|---|
| Control & RPC | TCP (default `9987`) | X25519 key exchange (`UVX1` + 32B pubkey), HKDF-SHA256 key derivation, AES-128-EAX `[u32 len][ciphertext+tag]` JSON `ClientFrame` / `ServerFrame` | `voxcore-proto` |
| Voice & Whisper | UDP (default `9987`) | Clear 9B AAD header `[0x55][u32 session_id][u32 seq]` + AES-128-EAX Opus payload (supports Channel, WhisperMembers, WhisperChannels) | `voxcore-proto`, `voxcore-voice` |
| File Transfer | TCP (default `30033`) | One-time ticket token handshake (`UVFT` + token) -> `[status][u64 size/err]` binary stream, atomic temp-file upload commit | `voxcore-proto`, `voxcore-server-core` |
| Live Video/Audio | TCP (default `1935`) | Standard RTMP 1.0 + AMF0 with one-time `live/<stream_key>` publish/play tickets bound per channel | `voxcore-rtmp` |

## Channel-Bound RTMP Rules
- **1 active stream per channel**: Reservation fails with `4096` if a pending/live stream already exists in `cid`.
- **Same-channel binding**: Both publishing and playing require `actor.cid == cid` (`4100` otherwise).
- **Auto-stop**: Moving channels, kicking, disconnecting, or channel deletion immediately cancels the publisher's stream and disconnects viewers.
- **Stream password & admin stop**: Optional password verified (`4098`); publisher or `MemberRole::Admin` can force-stop (`stop_rtmp_stream`), immediately terminating TCP RTMP sessions and emitting `RtmpStreamStopped`.
