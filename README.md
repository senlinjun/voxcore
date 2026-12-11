# Univox

Pure-Rust self-developed real-time voice, file transfer, and channel-bound RTMP 1.0 live streaming server & client SDK.

## Workspace Crates

| Crate | Purpose |
|---|---|
| `univox` | Facade SDK re-exporting `core`, `proto`, `client`, `rtmp`, and optional `voice` |
| `univox-core` | Unified session trait, events, bookkeeping mirror, and audio abstractions |
| `univox-proto` | Pure Univox wire protocol (`X25519 + HKDF-SHA256 + AES-128-EAX` framing, voice datagrams, file transfer handshake) |
| `univox-voice` | Opus encoder/decoder, per-member jitter buffer, and optional 3D mixer (`voice` feature) |
| `univox-rtmp` | Pure-Rust async RTMP 1.0 server, publisher, subscriber, and sequence-header stream hub |
| `univox-client` | Async client SDK (`UnivoxDriver`, `UnivoxSession`) |
| `univox-server-core` | Single-instance engine (SQLite WAL / memory storage, channel voice/files/RTMP managers) |
| `univox-server` | Server library & `univoxd` daemon binary |

## Quick Start

Run the server daemon:

```bash
cargo run -p univox-server -- --memory
```

Default ports:
- Control TCP: `0.0.0.0:9987`
- Voice UDP: `0.0.0.0:9987`
- File Transfer TCP: `0.0.0.0:30033`
- RTMP 1.0 TCP: `0.0.0.0:1935`

Run the echo bot example:

```bash
cargo run -p univox --example echo_bot -- 127.0.0.1:9987 UnivoxBot
```

Build without static `libopus` (`audiopus`):

```bash
cargo check -p univox --no-default-features
```
