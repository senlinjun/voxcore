# VoxCore

Pure-Rust self-developed real-time voice, file transfer, and channel-bound RTMP 1.0 live streaming server & client SDK.

## Workspace Crates

| Crate | Purpose |
|---|---|
| `voxcore` | Facade SDK re-exporting `core`, `proto`, `client`, `rtmp`, and optional `voice` |
| `voxcore-core` | Unified session trait, events, bookkeeping mirror, and audio abstractions |
| `voxcore-proto` | Pure VoxCore wire protocol (`X25519 + HKDF-SHA256 + AES-128-EAX` framing, voice datagrams, file transfer handshake) |
| `voxcore-voice` | Opus encoder/decoder, per-member jitter buffer, and optional 3D mixer (`voice` feature) |
| `voxcore-rtmp` | Pure-Rust async RTMP 1.0 server, publisher, subscriber, and sequence-header stream hub |
| `voxcore-client` | Async client SDK (`VoxCoreDriver`, `VoxCoreSession`) |
| `voxcore-server-core` | Single-instance engine (SQLite WAL / memory storage, channel voice/files/RTMP managers) |
| `voxcore-server` | Server library & `voxcored` daemon binary |

## Quick Start

Run the server daemon:

```bash
cargo run -p voxcore-server -- --memory
```

Default ports:
- Control TCP: `0.0.0.0:9987`
- Voice UDP: `0.0.0.0:9987`
- File Transfer TCP: `0.0.0.0:30033`
- RTMP 1.0 TCP: `0.0.0.0:1935`

Run the echo bot example:

```bash
cargo run -p voxcore --example echo_bot -- 127.0.0.1:9987 VoxCoreBot
```

Build without static `libopus` (`audiopus`):

```bash
cargo check -p voxcore --no-default-features
```
