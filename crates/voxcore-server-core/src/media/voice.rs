//! Real-time voice & whisper routing table for [`crate::ServerEngine`].

use std::collections::HashMap;
use std::sync::RwLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoiceTarget {
    Channel,
    WhisperMembers(Vec<u64>),
    WhisperChannels(Vec<u64>),
}

#[derive(Debug, Clone)]
pub struct VoicePeerSnapshot {
    pub member_id: u64,
    pub session_id: u32,
    pub cid: u64,
    pub input_muted: bool,
    pub output_muted: bool,
}

#[derive(Default)]
pub struct VoiceRouter {
    peers: RwLock<HashMap<u64, VoicePeerSnapshot>>,
}

impl VoiceRouter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert_peer(&self, peer: VoicePeerSnapshot) {
        self.peers.write().unwrap().insert(peer.member_id, peer);
    }

    pub fn remove_peer(&self, member_id: u64) {
        self.peers.write().unwrap().remove(&member_id);
    }

    /// Resolve recipients `(member_id, session_id)` for a voice/whisper packet from `sender_id`.
    pub fn recipients(
        &self,
        sender_id: u64,
        target: &VoiceTarget,
        is_eos: bool,
    ) -> Vec<(u64, u32)> {
        let guard = self.peers.read().unwrap();
        let Some(sender) = guard.get(&sender_id) else {
            return Vec::new();
        };
        if sender.input_muted && !is_eos {
            return Vec::new();
        }
        let sender_cid = sender.cid;
        let mut out = Vec::new();
        for peer in guard.values() {
            if peer.member_id == sender_id || peer.output_muted {
                continue;
            }
            let matched = match target {
                VoiceTarget::Channel => peer.cid == sender_cid,
                VoiceTarget::WhisperMembers(ids) => ids.contains(&peer.member_id),
                VoiceTarget::WhisperChannels(cids) => cids.contains(&peer.cid),
            };
            if matched {
                out.push((peer.member_id, peer.session_id));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(id: u64, cid: u64, in_mute: bool, out_mute: bool) -> VoicePeerSnapshot {
        VoicePeerSnapshot {
            member_id: id,
            session_id: id as u32 + 100,
            cid,
            input_muted: in_mute,
            output_muted: out_mute,
        }
    }

    #[test]
    fn channel_and_whisper_routing_respects_mutes() {
        let router = VoiceRouter::new();
        router.upsert_peer(peer(1, 10, false, false));
        router.upsert_peer(peer(2, 10, false, false));
        router.upsert_peer(peer(3, 10, false, true)); // output_muted
        router.upsert_peer(peer(4, 20, false, false));

        let ch_recips = router.recipients(1, &VoiceTarget::Channel, false);
        assert_eq!(ch_recips, vec![(2, 102)]);

        let wh_recips = router.recipients(1, &VoiceTarget::WhisperChannels(vec![20]), false);
        assert_eq!(wh_recips, vec![(4, 104)]);

        let wh_members = router.recipients(1, &VoiceTarget::WhisperMembers(vec![2, 3, 4]), false);
        let ids: Vec<u64> = wh_members.into_iter().map(|(id, _)| id).collect();
        assert!(ids.contains(&2) && ids.contains(&4) && !ids.contains(&3));
    }
}
