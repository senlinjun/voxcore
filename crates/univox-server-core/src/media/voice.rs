//! Protocol-agnostic real-time voice and whisper router.
//!
//! Uses a read-mostly `RwLock` snapshot map so UDP / QUIC / WebRTC media tasks
//! fan out Opus frames without acquiring engine locks or touching storage.

use std::collections::{HashMap, HashSet};
use std::sync::RwLock;

use tokio::sync::mpsc;

/// Maximum whisper destinations allowed per packet (TS3 hard limit).
pub const WHISPER_MAX_TARGETS: usize = 65;

/// Target specification decoded by any transport adapter.
#[derive(Debug, Clone)]
pub enum VoiceTarget {
    Channel,
    WhisperList {
        channels: Vec<u64>,
        clients: Vec<u16>,
    },
    WhisperGroup {
        whisper_type: u8,
        target: u8,
        target_id: u64,
    },
}

/// Outbound voice/whisper frame queued to a receiving client's transport actor.
#[derive(Debug, Clone)]
pub struct OutboundVoiceFrame {
    pub inner_id: u16,
    pub from_clid: u16,
    pub codec: u8,
    pub is_whisper: bool,
    pub data: Vec<u8>,
}

/// Snapshot of a connected peer's voice routing attributes.
#[derive(Debug, Clone)]
pub struct VoicePeerSnapshot {
    pub clid: u16,
    pub cid: u64,
    pub input_hardware: bool,
    pub output_hardware: bool,
    pub input_muted: bool,
    pub output_muted: bool,
    pub talk_power: i32,
    pub whisper_power: i32,
    pub needed_whisper_power: i32,
    pub is_channel_commander: bool,
    pub server_groups: Vec<u64>,
    pub channel_group: u64,
    pub local_muted: HashSet<u16>,
    pub tx: mpsc::Sender<OutboundVoiceFrame>,
}

#[derive(Debug, Clone, Copy)]
pub struct ChannelVoiceMeta {
    pub cid: u64,
    pub pid: u64,
    pub needed_talk_power: i32,
}

#[derive(Default)]
struct VoiceState {
    peers: HashMap<u16, VoicePeerSnapshot>,
    channels: HashMap<u64, ChannelVoiceMeta>,
}

/// Lock-light real-time audio router shared by TS3 and future media transports.
#[derive(Default)]
pub struct VoiceRouter {
    state: RwLock<VoiceState>,
}

impl VoiceRouter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert_peer(&self, peer: VoicePeerSnapshot) {
        self.state.write().unwrap().peers.insert(peer.clid, peer);
    }

    pub fn remove_peer(&self, clid: u16) {
        self.state.write().unwrap().peers.remove(&clid);
    }

    pub fn upsert_channel(&self, meta: ChannelVoiceMeta) {
        self.state.write().unwrap().channels.insert(meta.cid, meta);
    }

    pub fn remove_channel(&self, cid: u64) {
        self.state.write().unwrap().channels.remove(&cid);
    }

    pub fn replace_channels(&self, channels: impl IntoIterator<Item = ChannelVoiceMeta>) {
        let mut st = self.state.write().unwrap();
        st.channels.clear();
        for ch in channels {
            st.channels.insert(ch.cid, ch);
        }
    }

    /// Route an incoming voice/whisper frame to authorized recipients.
    /// Returns the number of peers queued to.
    pub fn route_voice(
        &self,
        sender_clid: u16,
        inner_id: u16,
        codec: u8,
        target: VoiceTarget,
        data: Vec<u8>,
    ) -> usize {
        let st = self.state.read().unwrap();
        let Some(sender) = st.peers.get(&sender_clid) else {
            return 0;
        };

        // Empty payload is an end-of-stream marker: allow it through even if
        // the client toggled mute on the same tick so listeners finish cleanly.
        let is_eos = data.is_empty();
        if !sender.input_hardware || (sender.input_muted && !is_eos) {
            return 0;
        }

        match target {
            VoiceTarget::Channel => {
                let needed_talk = st
                    .channels
                    .get(&sender.cid)
                    .map(|c| c.needed_talk_power)
                    .unwrap_or(0);
                if sender.talk_power < needed_talk && !is_eos {
                    return 0;
                }
                let mut sent = 0usize;
                for peer in st.peers.values() {
                    if peer.clid == sender_clid
                        || peer.cid != sender.cid
                        || !can_receive_from(peer, sender_clid)
                    {
                        continue;
                    }
                    let frame = OutboundVoiceFrame {
                        inner_id,
                        from_clid: sender_clid,
                        codec,
                        is_whisper: false,
                        data: data.clone(),
                    };
                    if peer.tx.try_send(frame).is_ok() {
                        sent += 1;
                    }
                }
                sent
            }
            VoiceTarget::WhisperList { channels, clients } => {
                if channels.len() + clients.len() > WHISPER_MAX_TARGETS {
                    return 0;
                }
                let chan_set: HashSet<u64> = channels.into_iter().collect();
                let client_set: HashSet<u16> = clients.into_iter().collect();
                let mut sent = 0usize;
                for peer in st.peers.values() {
                    if peer.clid == sender_clid || !can_receive_from(peer, sender_clid) {
                        continue;
                    }
                    let targeted =
                        client_set.contains(&peer.clid) || chan_set.contains(&peer.cid);
                    if !targeted {
                        continue;
                    }
                    if sender.whisper_power < peer.needed_whisper_power {
                        continue;
                    }
                    let frame = OutboundVoiceFrame {
                        inner_id,
                        from_clid: sender_clid,
                        codec,
                        is_whisper: true,
                        data: data.clone(),
                    };
                    if peer.tx.try_send(frame).is_ok() {
                        sent += 1;
                    }
                }
                sent
            }
            VoiceTarget::WhisperGroup {
                whisper_type,
                target,
                target_id,
            } => {
                let allowed_cids = resolve_group_target_channels(
                    &st.channels,
                    sender.cid,
                    target,
                );
                let mut sent = 0usize;
                for peer in st.peers.values() {
                    if peer.clid == sender_clid || !can_receive_from(peer, sender_clid) {
                        continue;
                    }
                    if let Some(ref cids) = allowed_cids {
                        if !cids.contains(&peer.cid) {
                            continue;
                        }
                    }
                    let type_match = match whisper_type {
                        0 => peer.server_groups.contains(&target_id), // ServerGroup
                        1 => peer.channel_group == target_id,          // ChannelGroup
                        2 => peer.is_channel_commander,                // ChannelCommander
                        3 => true,                                     // AllClients
                        _ => false,
                    };
                    if !type_match {
                        continue;
                    }
                    if sender.whisper_power < peer.needed_whisper_power {
                        continue;
                    }
                    let frame = OutboundVoiceFrame {
                        inner_id,
                        from_clid: sender_clid,
                        codec,
                        is_whisper: true,
                        data: data.clone(),
                    };
                    if peer.tx.try_send(frame).is_ok() {
                        sent += 1;
                    }
                }
                sent
            }
        }
    }
}

fn can_receive_from(peer: &VoicePeerSnapshot, sender_clid: u16) -> bool {
    peer.output_hardware && !peer.output_muted && !peer.local_muted.contains(&sender_clid)
}

/// Resolve channel filter for TS3 `GroupWhisperTarget`:
/// 0=AllChannels, 1=CurrentChannel, 2=ParentChannel, 3=AllParentChannel,
/// 4=ChannelFamily, 5=CompleteChannelFamily, 6=Subchannels.
fn resolve_group_target_channels(
    channels: &HashMap<u64, ChannelVoiceMeta>,
    sender_cid: u64,
    target: u8,
) -> Option<HashSet<u64>> {
    match target {
        0 => None, // AllChannels
        1 => Some([sender_cid].into_iter().collect()),
        2 => {
            let pid = channels.get(&sender_cid).map(|c| c.pid).unwrap_or(0);
            Some(if pid != 0 { [pid].into_iter().collect() } else { HashSet::new() })
        }
        3 => {
            let mut set = HashSet::new();
            let mut cur = channels.get(&sender_cid).map(|c| c.pid).unwrap_or(0);
            while cur != 0 && set.insert(cur) {
                cur = channels.get(&cur).map(|c| c.pid).unwrap_or(0);
            }
            Some(set)
        }
        4 | 5 => {
            let mut set = HashSet::new();
            let root = if target == 5 {
                let mut cur = sender_cid;
                let mut guard = 0;
                while let Some(meta) = channels.get(&cur) {
                    if meta.pid == 0 || guard > 64 {
                        break;
                    }
                    cur = meta.pid;
                    guard += 1;
                }
                cur
            } else {
                sender_cid
            };
            collect_subtree(channels, root, &mut set);
            Some(set)
        }
        6 => {
            let mut set = HashSet::new();
            collect_subtree(channels, sender_cid, &mut set);
            set.remove(&sender_cid);
            Some(set)
        }
        _ => Some(HashSet::new()),
    }
}

fn collect_subtree(
    channels: &HashMap<u64, ChannelVoiceMeta>,
    root: u64,
    out: &mut HashSet<u64>,
) {
    if !out.insert(root) {
        return;
    }
    for ch in channels.values() {
        if ch.pid == root {
            collect_subtree(channels, ch.cid, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(clid: u16, cid: u64) -> (VoicePeerSnapshot, mpsc::Receiver<OutboundVoiceFrame>) {
        let (tx, rx) = mpsc::channel(16);
        (
            VoicePeerSnapshot {
                clid,
                cid,
                input_hardware: true,
                output_hardware: true,
                input_muted: false,
                output_muted: false,
                talk_power: 0,
                whisper_power: 50,
                needed_whisper_power: 0,
                is_channel_commander: false,
                server_groups: vec![7],
                channel_group: 8,
                local_muted: HashSet::new(),
                tx,
            },
            rx,
        )
    }

    #[test]
    fn channel_voice_isolates_channels_and_respects_talk_power() {
        let router = VoiceRouter::new();
        router.upsert_channel(ChannelVoiceMeta {
            cid: 1,
            pid: 0,
            needed_talk_power: 0,
        });
        router.upsert_channel(ChannelVoiceMeta {
            cid: 2,
            pid: 0,
            needed_talk_power: 25,
        });

        let (p1, mut rx1) = peer(1, 1);
        let (p2, mut rx2) = peer(2, 1);
        let (p3, mut rx3) = peer(3, 2);
        router.upsert_peer(p1);
        router.upsert_peer(p2);
        router.upsert_peer(p3);

        assert_eq!(router.route_voice(1, 10, 4, VoiceTarget::Channel, vec![1, 2, 3]), 1);
        assert!(rx1.try_recv().is_err()); // self excluded
        assert_eq!(rx2.try_recv().unwrap().from_clid, 1);
        assert!(rx3.try_recv().is_err()); // other channel isolated

        // Peer 3 in channel 2 needs talk_power >= 25.
        assert_eq!(router.route_voice(3, 1, 4, VoiceTarget::Channel, vec![9]), 0);
    }

    #[test]
    fn whisper_list_reaches_across_channels_and_respects_needed_power() {
        let router = VoiceRouter::new();
        let (p1, _rx1) = peer(1, 1);
        let (p2, mut rx2) = peer(2, 2);
        let (mut p3, mut rx3) = peer(3, 2);
        p3.needed_whisper_power = 75;
        router.upsert_peer(p1);
        router.upsert_peer(p2);
        router.upsert_peer(p3);

        let delivered = router.route_voice(
            1,
            5,
            4,
            VoiceTarget::WhisperList {
                channels: vec![2],
                clients: vec![],
            },
            vec![4, 5],
        );
        assert_eq!(delivered, 1);
        assert!(rx2.try_recv().unwrap().is_whisper);
        assert!(rx3.try_recv().is_err());
    }
}
