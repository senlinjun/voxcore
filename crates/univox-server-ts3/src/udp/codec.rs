//! Server-side TS3 UDP packet codec: PId/generation tracking, fragmentation,
//! QuickLZ compression, EAX/Fake-EAX encryption, selective repeat & acking.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use univox_ts3_proto as proto;
use proto::{
    Command, Direction, Error, Flags, Header, KeyCache, PacketType, Result, MAX_FRAGMENTS_LENGTH,
    MAX_S2C_COMMAND_DATA, PACKET_TYPE_COUNT, S2C_HEADER_LEN,
};

/// Crypto session state once `clientek` completes.
#[derive(Clone)]
pub struct CryptoParams {
    pub voice_encryption: bool,
    pub shared_iv: Vec<u8>,
    pub shared_mac: [u8; 8],
    pub key_cache: KeyCache,
}

pub struct PendingOut {
    pub datagrams: VecDeque<Vec<u8>>,
    pub p_type: PacketType,
    pub p_id: u16,
    pub last_sent: Instant,
    pub resends: u32,
}

pub struct ServerCodec {
    outgoing_p_ids: [u16; PACKET_TYPE_COUNT],
    outgoing_generations: [u32; PACKET_TYPE_COUNT],
    incoming_p_ids: [u16; PACKET_TYPE_COUNT],
    incoming_command_generation: u32,
    receive_queue: [VecDeque<Vec<u8>>; 2],
    fragmented_queue: [Option<Vec<u8>>; 2],
    pub pending: Vec<PendingOut>,
}

impl ServerCodec {
    pub fn new() -> Self {
        let mut incoming_p_ids = [0u16; PACKET_TYPE_COUNT];
        // Client's embedded clientinitiv consumes Command id 0; clientek is id 1.
        incoming_p_ids[PacketType::Command as usize] = 1;
        Self {
            outgoing_p_ids: [0u16; PACKET_TYPE_COUNT],
            outgoing_generations: [0u32; PACKET_TYPE_COUNT],
            incoming_p_ids,
            incoming_command_generation: 0,
            receive_queue: Default::default(),
            fragmented_queue: [None, None],
            pending: Vec::new(),
        }
    }

    pub fn next_out(&mut self, p_type: PacketType) -> (u16, u32) {
        let t = p_type as usize;
        let id = self.outgoing_p_ids[t];
        let (next, wrapped) = id.overflowing_add(1);
        self.outgoing_p_ids[t] = next;
        if wrapped {
            self.outgoing_generations[t] += 1;
        }
        (id, self.outgoing_generations[t])
    }

    pub fn in_receive_window(&self, p_type: PacketType, p_id: u16) -> bool {
        let cur_next = self.incoming_p_ids[p_type as usize];
        let (limit, wrapped) = cur_next.overflowing_add(u16::MAX / 2);
        (!wrapped && p_id >= cur_next && p_id < limit)
            || (wrapped && (p_id >= cur_next || p_id < limit))
    }

    pub fn advance_incoming(&mut self, p_type: PacketType, p_id: u16) {
        let (next, wrapped) = p_id.overflowing_add(1);
        self.incoming_p_ids[p_type as usize] = next;
        if wrapped && p_type.is_command() {
            self.incoming_command_generation += 1;
        }
    }

    pub fn decrypt_c2s(
        &mut self,
        params: Option<&mut CryptoParams>,
        data: &[u8],
        p_type: PacketType,
        p_id: u16,
        allow_fake: bool,
    ) -> Option<Vec<u8>> {
        if let Some(p) = params {
            let gen = if p_type.is_command() {
                self.incoming_command_generation
            } else {
                0
            };
            let mut buf = data.to_vec();
            if let Ok(plain) = proto::decrypt(
                &mut buf,
                Direction::C2S,
                p_type,
                p_id,
                gen,
                &p.shared_iv,
                &mut p.key_cache,
            ) {
                return Some(plain);
            }
        }
        if allow_fake {
            proto::decrypt_fake(&mut data.to_vec(), Direction::C2S).ok()
        } else {
            None
        }
    }

    /// Reassemble and parse incoming C2S Command / CommandLow packets.
    /// Returns `(consumed_pids, parsed_commands)`.
    pub fn push_incoming_command(
        &mut self,
        raw: &[u8],
        p_type: PacketType,
        p_id: u16,
    ) -> Result<(Vec<u16>, Vec<Command>)> {
        let cmd_i = if p_type == PacketType::Command { 0 } else { 1 };
        let cur_next = self.incoming_p_ids[p_type as usize];
        if cur_next != p_id {
            self.receive_queue[cmd_i].push_back(raw.to_vec());
            return Ok((Vec::new(), Vec::new()));
        }

        let header_len = Direction::C2S.header_len();
        let mut consumed_pids = Vec::new();
        let mut out = Vec::new();
        let mut data = raw.to_vec();
        let mut consumed_pid = p_id;

        loop {
            let flags = Header::new(Direction::C2S, &data)?.flags()?;
            let has_queue = self.fragmented_queue[cmd_i].is_some();

            if flags.contains(Flags::FRAGMENTED) && !has_queue {
                self.fragmented_queue[cmd_i] = Some(data.clone());
                self.advance_incoming(p_type, consumed_pid);
                consumed_pids.push(consumed_pid);
            } else if !flags.contains(Flags::FRAGMENTED) && has_queue {
                if let Some(frag) = self.fragmented_queue[cmd_i].as_mut() {
                    frag.extend_from_slice(&data[header_len..]);
                }
                if self.fragmented_queue[cmd_i].as_ref().unwrap().len() > MAX_FRAGMENTS_LENGTH {
                    self.fragmented_queue[cmd_i] = None;
                    return Err(Error::Protocol("c2s fragment queue overflow".into()));
                }
                self.advance_incoming(p_type, consumed_pid);
                consumed_pids.push(consumed_pid);
            } else {
                let full = if has_queue {
                    let mut full = self.fragmented_queue[cmd_i].take().unwrap();
                    full.extend_from_slice(&data[header_len..]);
                    full
                } else {
                    data.clone()
                };
                let flags_complete = Header::new(Direction::C2S, &full)?.flags()?;
                let payload = if flags_complete.contains(Flags::COMPRESSED) {
                    proto::decompress_command(&full[header_len..], 2 * 1024 * 1024)?
                } else {
                    full[header_len..].to_vec()
                };
                let line = String::from_utf8_lossy(&payload);
                let cmd = Command::parse(&line)?;
                self.advance_incoming(p_type, consumed_pid);
                consumed_pids.push(consumed_pid);
                out.push(cmd);
            }

            let next_pid = consumed_pid.wrapping_add(1);
            let next_pos = self.receive_queue[cmd_i].iter().position(|p| {
                Header::new(Direction::C2S, p)
                    .map(|h| h.packet_type().ok() == Some(p_type) && h.packet_id() == next_pid)
                    .unwrap_or(false)
            });
            match next_pos {
                Some(pos) => {
                    data = self.receive_queue[cmd_i].remove(pos).unwrap();
                    consumed_pid = next_pid;
                }
                None => break,
            }
        }

        Ok((consumed_pids, out))
    }

    /// Encode an S2C command (with optional QuickLZ compression & fragmentation),
    /// encrypt it, enqueue it for selective repeat, and return the datagrams to send now.
    pub fn encode_s2c_command(
        &mut self,
        params: Option<&mut CryptoParams>,
        p_type: PacketType,
        cmd: &Command,
        force_fake: bool,
    ) -> Vec<Vec<u8>> {
        let raw_text = cmd.serialize();
        let raw_bytes = raw_text.as_bytes();

        let (payload, compressed) = if raw_bytes.len() > MAX_S2C_COMMAND_DATA {
            let comp = proto::compress_command(raw_bytes);
            if comp.len() < raw_bytes.len() {
                (comp, true)
            } else {
                (raw_bytes.to_vec(), false)
            }
        } else {
            (raw_bytes.to_vec(), false)
        };

        let mut chunks: Vec<&[u8]> = payload.chunks(MAX_S2C_COMMAND_DATA).collect();
        if chunks.is_empty() {
            chunks.push(&[]);
        }

        let is_multi = chunks.len() > 1;
        let mut datagrams = Vec::with_capacity(chunks.len());
        let mut params = params;

        for (idx, chunk) in chunks.iter().enumerate() {
            let mut flags = Flags::empty();
            if is_multi && (idx == 0 || idx + 1 == chunks.len()) {
                flags |= Flags::FRAGMENTED;
            }
            if compressed && idx == 0 {
                flags |= Flags::COMPRESSED;
            }
            let (p_id, gen) = self.next_out(p_type);
            let mut pkt = proto::build_packet(Direction::S2C, flags, p_type, p_id, 0, chunk);
            match params.as_deref_mut() {
                Some(p) if !force_fake => {
                    let _ = proto::encrypt(
                        &mut pkt,
                        Direction::S2C,
                        p_type,
                        false,
                        p_id,
                        gen,
                        &p.shared_iv,
                        &mut p.key_cache,
                    );
                }
                _ => {
                    let _ = proto::encrypt_fake(&mut pkt, Direction::S2C);
                }
            }
            let mut q = VecDeque::with_capacity(1);
            q.push_back(pkt.clone());
            self.pending.push(PendingOut {
                datagrams: q,
                p_type,
                p_id,
                last_sent: Instant::now(),
                resends: 0,
            });
            datagrams.push(pkt);
        }

        datagrams
    }

    /// Encode an S2C Ack or AckLow packet.
    /// Per TS3_PROTOCOL_NOTES §1.3: only Ack PId=0 (for `clientek`) is fake-encrypted;
    /// all subsequent S2C Acks are `Flags::UNENCRYPTED` with `MAC = SharedMac`.
    pub fn encode_s2c_ack(
        &mut self,
        params: Option<&CryptoParams>,
        for_type: PacketType,
        acked_pid: u16,
    ) -> Vec<u8> {
        let ack_type = if for_type == PacketType::Command {
            PacketType::Ack
        } else {
            PacketType::AckLow
        };
        let (ack_id, _) = self.next_out(ack_type);
        let mut pkt = proto::build_packet(
            Direction::S2C,
            Flags::empty(),
            ack_type,
            ack_id,
            0,
            &acked_pid.to_be_bytes(),
        );
        if ack_type == PacketType::Ack && ack_id == 0 {
            let _ = proto::encrypt_fake(&mut pkt, Direction::S2C);
        } else {
            pkt[S2C_HEADER_LEN - 1] |= Flags::UNENCRYPTED.bits();
            if let Some(p) = params {
                pkt[..8].copy_from_slice(&p.shared_mac);
            }
        }
        pkt
    }

    /// Encode an unencrypted S2C Ping or Pong packet with `MAC = SharedMac`.
    pub fn encode_s2c_ping_or_pong(
        &mut self,
        params: Option<&CryptoParams>,
        p_type: PacketType,
        p_id: Option<u16>,
    ) -> Vec<u8> {
        let (out_id, payload) = match p_type {
            PacketType::Ping => (self.next_out(PacketType::Ping).0, Vec::new()),
            PacketType::Pong => (
                self.next_out(PacketType::Pong).0,
                p_id.unwrap_or(0).to_be_bytes().to_vec(),
            ),
            _ => (0, Vec::new()),
        };
        let mut pkt = proto::build_packet(
            Direction::S2C,
            Flags::UNENCRYPTED,
            p_type,
            out_id,
            0,
            &payload,
        );
        if let Some(p) = params {
            pkt[..8].copy_from_slice(&p.shared_mac);
        }
        pkt
    }

    /// Encode an S2C Voice or VoiceWhisper packet.
    pub fn encode_s2c_voice(
        &mut self,
        params: Option<&mut CryptoParams>,
        from_clid: u16,
        codec: u8,
        is_whisper: bool,
        data: &[u8],
    ) -> Vec<u8> {
        let p_type = if is_whisper {
            PacketType::VoiceWhisper
        } else {
            PacketType::Voice
        };
        let (p_id, gen) = self.next_out(p_type);
        let payload = proto::build_s2c_voice(p_id, from_clid, codec, data);
        let mut pkt = proto::build_packet(Direction::S2C, Flags::empty(), p_type, p_id, 0, &payload);
        if let Some(p) = params {
            if p.voice_encryption {
                let _ = proto::encrypt(
                    &mut pkt,
                    Direction::S2C,
                    p_type,
                    false,
                    p_id,
                    gen,
                    &p.shared_iv,
                    &mut p.key_cache,
                );
            } else {
                pkt[S2C_HEADER_LEN - 1] |= Flags::UNENCRYPTED.bits();
                pkt[..8].copy_from_slice(&p.shared_mac);
            }
        }
        pkt
    }

    pub fn remove_pending(&mut self, p_type: PacketType, p_id: u16) {
        self.pending
            .retain(|p| !(p.p_type == p_type && p.p_id == p_id));
    }

    /// Collect packets due for selective-repeat retransmission.
    /// Returns `Err(())` if any packet exceeded 12 retries.
    pub fn collect_resends(&mut self, now: Instant) -> std::result::Result<Vec<Vec<u8>>, ()> {
        let mut to_send = Vec::new();
        for p in &mut self.pending {
            let delay = Duration::from_millis(350u64 << p.resends.min(6));
            if now.duration_since(p.last_sent) >= delay {
                p.resends += 1;
                if p.resends >= 12 {
                    return Err(());
                }
                to_send.extend(p.datagrams.iter().cloned());
                p.last_sent = now;
            }
        }
        Ok(to_send)
    }
}

impl Default for ServerCodec {
    fn default() -> Self {
        Self::new()
    }
}
