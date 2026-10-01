// SPDX-License-Identifier: Apache-2.0
//! What went under a pair and waits for its proof (`plans/pq-pair-envelope.md`
//! §7.3; TASK-170 step 5): B that lost the pair cannot name the sender of a
//! one-packet envelope, so A has to learn it from a message left unproven.
//! An entry is a message: the fragments of a cut are one entry, proved by
//! `need` of its packets. Memory only.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use min_identity::ADDRESS_LEN;
use tokio::time::Instant;

use crate::pair_wait::{SharedBytes, WaitPayload};

type Address = [u8; ADDRESS_LEN];
type PacketHash = [u8; min_identity::TRUNCATED_HASH_LEN];

/// How long an entry lives from its first send, verdict or not.
pub(crate) const PAIR_RESEND_HORIZON: Duration = crate::pair_wait::NEEDS_BUNDLE_TTL;

/// Unproven messages per peer; the oldest gives way.
pub(crate) const PAIR_UNPROVEN_PER_PEER: usize = 16;

/// Peers with unproven messages.
pub(crate) const PAIR_UNPROVEN_PEERS_MAX: usize = 4096;

/// Unique resend payload bytes, all peers together.
pub(crate) const PAIR_UNPROVEN_BYTES_MAX: usize = crate::pair_wait::NEEDS_BUNDLE_BYTES_MAX;

/// A message sent under a pair.
struct Unproven {
    /// The message: a hash of its signed LXMF.
    key: [u8; 32],
    /// Its packets not proved yet.
    packets: Vec<PacketHash>,
    /// Proofs still needed: every packet, or `n_data` of a cut with parity.
    need: usize,
    sent_at: Instant,
    /// What a dead pair sends again (§5 step 5 classes).
    resend: Option<WaitPayload>,
}

/// What [`ProofWait::record`] and [`ProofWait::attach_resend`] gave way.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Recorded {
    /// Entries pushed out by the peer's cap.
    pub(crate) evicted: usize,
    /// Entries pushed out by the byte ceiling.
    pub(crate) evicted_bytes: usize,
    /// The peer was refused: [`PAIR_UNPROVEN_PEERS_MAX`] hold entries.
    pub(crate) overflow: bool,
}

/// The unproven messages of this node, by peer.
#[derive(Default)]
pub(crate) struct ProofWait {
    peers: HashMap<Address, VecDeque<Unproven>>,
    by_packet: HashMap<PacketHash, Address>,
    shared: SharedBytes,
}

impl ProofWait {
    /// `key` went to `peer` at `now` in `packets`, proved by `need` of them.
    pub(crate) fn record(
        &mut self,
        peer: Address,
        key: [u8; 32],
        packets: Vec<PacketHash>,
        need: usize,
        now: Instant,
    ) -> Recorded {
        let mut out = Recorded::default();
        if !self.peers.contains_key(&peer) && self.peers.len() >= PAIR_UNPROVEN_PEERS_MAX {
            out.overflow = true;
            return out;
        }
        let entries = self.peers.entry(peer).or_default();
        let mut gone = Vec::new();
        while entries.len() >= PAIR_UNPROVEN_PER_PEER {
            gone.extend(entries.pop_front());
            out.evicted += 1;
        }
        for packet in &packets {
            self.by_packet.insert(*packet, peer);
        }
        entries.push_back(Unproven {
            key,
            packets,
            need: need.max(1),
            sent_at: now,
            resend: None,
        });
        for entry in gone {
            self.forget(entry);
        }
        out
    }

    /// What a dead pair sends again for `key` to `peer`, if it waits. The
    /// oldest entries holding a payload give way to the byte ceiling.
    pub(crate) fn attach_resend(
        &mut self,
        peer: &Address,
        key: &[u8; 32],
        payload: WaitPayload,
    ) -> Recorded {
        let mut out = Recorded::default();
        let waits = |p: &Self| {
            p.peers
                .get(peer)
                .is_some_and(|e| e.iter().any(|u| u.key == *key && u.resend.is_none()))
        };
        while waits(self) && !self.shared.fits(payload.shared(), PAIR_UNPROVEN_BYTES_MAX) {
            if !self.evict_oldest_payload() {
                return out;
            }
            out.evicted_bytes += 1;
        }
        let Some(entry) = self
            .peers
            .get_mut(peer)
            .and_then(|e| e.iter_mut().find(|u| u.key == *key && u.resend.is_none()))
        else {
            return out;
        };
        self.shared.hold(payload.shared());
        entry.resend = Some(payload);
        out
    }

    /// The peer `hash` was sent to, so its proof can be checked against it.
    pub(crate) fn peer_of(&self, hash: &PacketHash) -> Option<Address> {
        self.by_packet.get(hash).copied()
    }

    /// A checked proof of `hash` came. `true` when it proved its message.
    pub(crate) fn on_proof(&mut self, hash: &PacketHash) -> bool {
        let Some(peer) = self.by_packet.remove(hash) else {
            return false;
        };
        let Some(entries) = self.peers.get_mut(&peer) else {
            return false;
        };
        let Some(at) = entries.iter().position(|u| u.packets.contains(hash)) else {
            return false;
        };
        let entry = &mut entries[at];
        entry.packets.retain(|p| p != hash);
        entry.need -= 1;
        if entry.need > 0 {
            return false;
        }
        let entry = entries.remove(at).expect("found");
        if entries.is_empty() {
            self.peers.remove(&peer);
        }
        self.forget(entry);
        true
    }

    /// Drop what is past [`PAIR_RESEND_HORIZON`] at `now`, without a
    /// verdict. The number of entries dropped.
    pub(crate) fn expire(&mut self, now: Instant) -> usize {
        let mut gone = Vec::new();
        self.peers.retain(|_, entries| {
            while entries
                .front()
                .is_some_and(|u| now.saturating_duration_since(u.sent_at) >= PAIR_RESEND_HORIZON)
            {
                gone.extend(entries.pop_front());
            }
            !entries.is_empty()
        });
        let dropped = gone.len();
        for entry in gone {
            self.forget(entry);
        }
        dropped
    }

    /// Unique resend payload bytes held.
    pub(crate) fn bytes(&self) -> usize {
        self.shared.bytes()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    /// Unproven messages to `peer`.
    #[cfg(test)]
    pub(crate) fn unproven(&self, peer: &Address) -> usize {
        self.peers.get(peer).map_or(0, VecDeque::len)
    }

    fn evict_oldest_payload(&mut self) -> bool {
        let oldest = self
            .peers
            .iter()
            .flat_map(|(peer, entries)| {
                entries
                    .iter()
                    .enumerate()
                    .filter(|(_, u)| u.resend.is_some())
                    .map(move |(at, u)| (u.sent_at, *peer, at))
            })
            .min_by_key(|(sent_at, _, _)| *sent_at);
        let Some((_, peer, at)) = oldest else {
            return false;
        };
        let entries = self.peers.get_mut(&peer).expect("found");
        let entry = entries.remove(at).expect("found");
        if entries.is_empty() {
            self.peers.remove(&peer);
        }
        self.forget(entry);
        true
    }

    fn forget(&mut self, entry: Unproven) {
        for packet in &entry.packets {
            self.by_packet.remove(packet);
        }
        if let Some(payload) = &entry.resend {
            self.shared.release(payload.shared());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    const PEER: Address = [0xB0; ADDRESS_LEN];
    const OTHER: Address = [0xC0; ADDRESS_LEN];

    fn key(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn packet(n: u8) -> PacketHash {
        [n; 16]
    }

    fn body(len: usize) -> WaitPayload {
        WaitPayload::Wire(Arc::from(vec![0x5A; len]))
    }

    #[test]
    fn a_message_is_proved_by_its_proof() {
        let mut proofs = ProofWait::default();
        let now = Instant::now();
        assert_eq!(
            proofs.record(PEER, key(1), vec![packet(1)], 1, now),
            Recorded::default()
        );
        assert_eq!(proofs.peer_of(&packet(1)), Some(PEER));
        assert_eq!(proofs.peer_of(&packet(2)), None);
        assert!(!proofs.on_proof(&packet(2)), "not ours");
        assert!(proofs.on_proof(&packet(1)));
        assert!(proofs.is_empty());
        assert!(!proofs.on_proof(&packet(1)), "once");
    }

    /// A cut with parity is proved by `n_data` of its parts: a part the
    /// receiver rebuilt from parity sends no proof.
    #[test]
    fn a_cut_is_proved_by_need_of_its_parts() {
        let mut proofs = ProofWait::default();
        let parts = vec![packet(1), packet(2), packet(3)];
        proofs.record(PEER, key(1), parts, 2, Instant::now());
        assert!(!proofs.on_proof(&packet(3)));
        assert_eq!(proofs.unproven(&PEER), 1);
        assert!(proofs.on_proof(&packet(1)));
        assert!(proofs.is_empty());
        assert_eq!(proofs.peer_of(&packet(2)), None, "the rest forgotten");
    }

    #[test]
    fn a_peer_holds_its_newest_up_to_the_cap() {
        let mut proofs = ProofWait::default();
        let now = Instant::now();
        for n in 0..PAIR_UNPROVEN_PER_PEER as u8 {
            proofs.record(PEER, key(n), vec![packet(n)], 1, now);
        }
        let out = proofs.record(PEER, key(0xFF), vec![packet(0xFF)], 1, now);
        assert_eq!(out.evicted, 1);
        assert_eq!(proofs.unproven(&PEER), PAIR_UNPROVEN_PER_PEER);
        assert_eq!(proofs.peer_of(&packet(0)), None, "the oldest went");
        assert_eq!(proofs.peer_of(&packet(1)), Some(PEER));
    }

    #[test]
    fn a_new_peer_past_the_cap_is_refused() {
        let mut proofs = ProofWait::default();
        let now = Instant::now();
        for n in 0..PAIR_UNPROVEN_PEERS_MAX {
            let mut peer = [0; ADDRESS_LEN];
            peer[..8].copy_from_slice(&(n as u64).to_be_bytes());
            proofs.record(peer, key(1), vec![], 1, now);
        }
        assert!(proofs.record(PEER, key(1), vec![], 1, now).overflow);
        assert_eq!(proofs.unproven(&PEER), 0);
    }

    #[test]
    fn the_oldest_payload_gives_way_to_the_byte_ceiling() {
        let mut proofs = ProofWait::default();
        let start = Instant::now();
        let big = body(PAIR_UNPROVEN_BYTES_MAX / 2 + 1);
        proofs.record(PEER, key(1), vec![packet(1)], 1, start);
        proofs.record(OTHER, key(1), vec![packet(2)], 1, start);
        assert_eq!(
            proofs.attach_resend(&PEER, &key(1), big.clone()),
            Recorded::default()
        );
        assert_eq!(
            proofs.attach_resend(&OTHER, &key(1), big.clone()),
            Recorded::default(),
            "shared, counted once"
        );
        proofs.record(
            PEER,
            key(2),
            vec![packet(3)],
            1,
            start + Duration::from_secs(1),
        );
        let out = proofs.attach_resend(&PEER, &key(2), body(PAIR_UNPROVEN_BYTES_MAX / 2));
        assert_eq!(out.evicted_bytes, 2, "both holders of the big one");
        assert_eq!(proofs.bytes(), PAIR_UNPROVEN_BYTES_MAX / 2);
        assert_eq!(proofs.peer_of(&packet(1)), None);
        assert_eq!(proofs.peer_of(&packet(3)), Some(PEER));
    }

    #[test]
    fn a_proof_frees_its_payload() {
        let mut proofs = ProofWait::default();
        proofs.record(PEER, key(1), vec![packet(1)], 1, Instant::now());
        proofs.attach_resend(&PEER, &key(1), body(10));
        assert_eq!(proofs.bytes(), 10);
        assert!(proofs.on_proof(&packet(1)));
        assert_eq!(proofs.bytes(), 0);
    }

    #[test]
    fn an_entry_goes_at_the_horizon_from_its_first_send() {
        let mut proofs = ProofWait::default();
        let start = Instant::now();
        proofs.record(PEER, key(1), vec![packet(1)], 1, start);
        proofs.record(
            PEER,
            key(2),
            vec![packet(2)],
            1,
            start + PAIR_RESEND_HORIZON / 2,
        );
        proofs.attach_resend(&PEER, &key(1), body(10));
        assert_eq!(proofs.expire(start + PAIR_RESEND_HORIZON / 2), 0);
        assert_eq!(proofs.expire(start + PAIR_RESEND_HORIZON), 1);
        assert_eq!((proofs.unproven(&PEER), proofs.bytes()), (1, 0));
        assert_eq!(proofs.peer_of(&packet(1)), None);
    }
}
