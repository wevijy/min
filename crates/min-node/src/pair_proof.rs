// SPDX-License-Identifier: Apache-2.0
//! What went under a pair and waits for its proof (`plans/pq-pair-envelope.md`
//! §7.3; TASK-170 step 5): B that lost the pair cannot name the sender of a
//! one-packet envelope, so A has to learn it from a message left unproven.
//! An entry is a message: the fragments of a cut are one entry, proved by
//! `need` of its packets. Memory only.
//!
//! Silence alone does not tell a lost pair from a peer offline. A pair is
//! dead only when a message to B stays unproven past [`PAIR_PROOF_WAIT`]
//! while B shows life after it was sent; then the pair is dropped and what
//! the classes of §5 step 5 keep is sent again, no more often than the
//! peer's backoff allows.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use min_identity::ADDRESS_LEN;
use tokio::time::Instant;

use crate::pair_wait::{SharedBytes, WaitPayload};

type Address = [u8; ADDRESS_LEN];
type PacketHash = [u8; min_identity::TRUNCATED_HASH_LEN];

/// How long a proof is waited for: a later one is dropped at the relay
/// (`relay::REVERSE_PATH_TTL`). The first step of the resend backoff.
pub(crate) const PAIR_PROOF_WAIT: Duration = crate::relay::REVERSE_PATH_TTL;

/// The longest step of the resend backoff.
pub(crate) const PAIR_RESEND_BACKOFF_MAX: Duration = Duration::from_secs(3600);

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
    /// The newest announce stamp of B seen before `sent_at`; pinned by the
    /// first announce after it, which the table had not recorded yet.
    stamp_before: Option<u64>,
    /// B showed life after `sent_at`.
    alive: bool,
    /// What a dead pair sends again (§5 step 5 classes).
    resend: Option<WaitPayload>,
}

/// A pair found dead: what it sends again, and how many messages it lost
/// with no payload to resend (1-1 resends from its outbox).
#[derive(Debug)]
pub(crate) struct Dead {
    pub(crate) peer: Address,
    pub(crate) resend: Vec<WaitPayload>,
    pub(crate) lost: usize,
}

/// What the dead-pair verdict counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResendCounter {
    /// A pair found dead (`pair_dead`).
    Dead,
    /// Messages sent again (`pair_resent`).
    Resent,
    /// A resend for a group this node no longer holds.
    DroppedGroup,
    /// A resend to a peer no longer a member.
    DroppedMember,
}

/// The resend backoff of a peer: the step taken last and when the next
/// resend may go.
struct Backoff {
    step: Duration,
    until: Instant,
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
    backoff: HashMap<Address, Backoff>,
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
            stamp_before: None,
            alive: false,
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
        // A proof of a later send is B's sign of life for the earlier ones.
        let proved_sent_at = entries[at].sent_at;
        for earlier in entries.iter_mut().take(at) {
            if earlier.sent_at < proved_sent_at {
                earlier.alive = true;
            }
        }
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

    /// B was heard live at `at` — a packet or a Link message, not one a
    /// propagation node kept: a sign of life for what went before.
    pub(crate) fn note_life(&mut self, peer: &Address, at: Instant) {
        for entry in self.peers.get_mut(peer).into_iter().flatten() {
            if entry.sent_at <= at {
                entry.alive = true;
            }
        }
    }

    /// An announce of B went through the path table, whose stamp of B was
    /// `before` it and is `after`. A stamp newer than any seen before a send
    /// is a sign of life for it; a cached announce carries one already seen.
    /// Compared with B's own stamps, not A's clock, which B's may trail.
    pub(crate) fn note_announce(
        &mut self,
        peer: &Address,
        before: Option<u64>,
        after: Option<u64>,
    ) {
        for entry in self.peers.get_mut(peer).into_iter().flatten() {
            // The table moves only on announces, so one unpinned since the
            // send still holds the stamp the send saw.
            let seen = *entry.stamp_before.get_or_insert(before.unwrap_or(0));
            if after.is_some_and(|stamp| stamp > seen) {
                entry.alive = true;
            }
        }
    }

    /// B acked a pair: its resend backoff starts over.
    pub(crate) fn note_ack(&mut self, peer: &Address) {
        self.backoff.remove(peer);
    }

    /// The pairs dead at `now`: a message unproven past [`PAIR_PROOF_WAIT`]
    /// while B showed life. Each takes every entry of its peer, and the
    /// peer's backoff steps. A suspect pair (no sign of life) and one inside
    /// its backoff stay as they are.
    pub(crate) fn verdict(&mut self, now: Instant) -> Vec<Dead> {
        let mut peers: Vec<Address> =
            self.peers
                .iter()
                .filter(|(peer, entries)| {
                    entries.iter().any(|u| {
                        u.alive && now.saturating_duration_since(u.sent_at) >= PAIR_PROOF_WAIT
                    }) && !self.backoff.get(*peer).is_some_and(|b| now < b.until)
                })
                .map(|(peer, _)| *peer)
                .collect();
        peers.sort_unstable();
        let mut dead = Vec::with_capacity(peers.len());
        for peer in peers {
            let entries = self.peers.remove(&peer).expect("listed");
            let mut out = Dead {
                peer,
                resend: Vec::new(),
                lost: 0,
            };
            for entry in entries {
                match &entry.resend {
                    Some(payload) => out.resend.push(payload.clone()),
                    None => out.lost += 1,
                }
                self.forget(entry);
            }
            let step = self.backoff.get(&peer).map_or(PAIR_PROOF_WAIT, |b| {
                (b.step * 2).min(PAIR_RESEND_BACKOFF_MAX)
            });
            self.backoff.insert(
                peer,
                Backoff {
                    step,
                    until: now + step,
                },
            );
            dead.push(out);
        }
        dead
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
        // A backoff quiet for a horizon past its step is forgotten.
        self.backoff
            .retain(|_, b| now.saturating_duration_since(b.until) < PAIR_RESEND_HORIZON);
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
        self.peers.is_empty() && self.backoff.is_empty()
    }

    /// Resends to `peer` wait for its backoff.
    #[cfg(test)]
    pub(crate) fn backs_off(&self, peer: &Address) -> bool {
        self.backoff.contains_key(peer)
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

    /// A pair whose message went unproven: a dead verdict needs both the
    /// wait and a sign of life. Silence alone is an offline peer.
    #[test]
    fn silence_is_no_verdict_and_life_is() {
        let mut proofs = ProofWait::default();
        let start = Instant::now();
        proofs.record(PEER, key(1), vec![packet(1)], 1, start);
        let past_wait = start + PAIR_PROOF_WAIT;
        assert!(proofs.verdict(past_wait).is_empty(), "suspect, not dead");
        proofs.note_life(&PEER, start + Duration::from_secs(1));
        assert!(
            proofs
                .verdict(past_wait - Duration::from_secs(1))
                .is_empty(),
            "inside the wait"
        );
        let dead = proofs.verdict(past_wait);
        assert_eq!(dead.len(), 1);
        assert_eq!((dead[0].peer, dead[0].lost), (PEER, 1));
        assert_eq!(proofs.unproven(&PEER), 0);
        assert_eq!(proofs.peer_of(&packet(1)), None);
    }

    #[test]
    fn life_before_the_send_does_not_count() {
        let mut proofs = ProofWait::default();
        let start = Instant::now();
        proofs.note_life(&PEER, start);
        proofs.record(
            PEER,
            key(1),
            vec![packet(1)],
            1,
            start + Duration::from_secs(1),
        );
        proofs.note_life(&PEER, start);
        assert!(proofs.verdict(start + PAIR_PROOF_WAIT * 2).is_empty());
    }

    /// A proof of a later send is a sign of life for the earlier one.
    #[test]
    fn a_later_proof_is_life_for_the_earlier() {
        let mut proofs = ProofWait::default();
        let start = Instant::now();
        proofs.record(PEER, key(1), vec![packet(1)], 1, start);
        proofs.record(
            PEER,
            key(2),
            vec![packet(2)],
            1,
            start + Duration::from_secs(1),
        );
        assert!(proofs.on_proof(&packet(2)));
        let dead = proofs.verdict(start + PAIR_PROOF_WAIT);
        assert_eq!(dead.len(), 1, "the earlier one is lost");
    }

    /// An announce counts only with a stamp newer than any seen before the
    /// send; a replay or a cached one carries a stamp already seen.
    #[test]
    fn an_announce_counts_past_the_stamps_seen_before() {
        let mut proofs = ProofWait::default();
        let start = Instant::now();
        proofs.record(PEER, key(1), vec![packet(1)], 1, start);
        let past_wait = start + PAIR_PROOF_WAIT;
        proofs.note_announce(&PEER, Some(100), Some(100));
        assert!(proofs.verdict(past_wait).is_empty(), "seen before");
        proofs.note_announce(&PEER, Some(100), Some(100));
        assert!(proofs.verdict(past_wait).is_empty(), "pinned at 100");
        proofs.note_announce(&PEER, Some(100), Some(101));
        assert_eq!(proofs.verdict(past_wait).len(), 1);
    }

    /// B's clock may trail A's: a stamp in A's past still counts when it is
    /// newer than B's earlier ones.
    #[test]
    fn a_stamp_is_compared_with_b_stamps_not_a_clock() {
        let mut proofs = ProofWait::default();
        let start = Instant::now();
        proofs.record(PEER, key(1), vec![packet(1)], 1, start);
        proofs.note_announce(&PEER, Some(5), Some(6));
        assert_eq!(proofs.verdict(start + PAIR_PROOF_WAIT).len(), 1);
    }

    /// The dead pair hands back its payloads and frees their bytes.
    #[test]
    fn a_dead_pair_hands_back_its_payloads() {
        let mut proofs = ProofWait::default();
        let start = Instant::now();
        proofs.record(PEER, key(1), vec![packet(1)], 1, start);
        proofs.record(PEER, key(2), vec![packet(2)], 1, start);
        proofs.attach_resend(&PEER, &key(2), body(10));
        proofs.record(OTHER, key(3), vec![packet(3)], 1, start);
        proofs.note_life(&PEER, start);
        let dead = proofs.verdict(start + PAIR_PROOF_WAIT);
        assert_eq!(dead.len(), 1, "OTHER showed no life");
        assert_eq!((dead[0].resend.len(), dead[0].lost), (1, 1));
        assert_eq!(proofs.bytes(), 0);
        assert_eq!(proofs.unproven(&OTHER), 1);
    }

    /// Resends to one peer back off from the wait to the hour; an ack
    /// starts over.
    #[test]
    fn resends_back_off_and_an_ack_starts_over() {
        let mut proofs = ProofWait::default();
        let t0 = Instant::now();
        // A message to PEER sent at `at` with life, judged at `judged`.
        let die = |proofs: &mut ProofWait, at: Instant, judged: Instant| {
            proofs.record(PEER, key(1), vec![packet(1)], 1, at);
            proofs.note_life(&PEER, at);
            proofs.verdict(judged).len()
        };
        assert_eq!(die(&mut proofs, t0, t0 + PAIR_PROOF_WAIT), 1);
        let until = t0 + PAIR_PROOF_WAIT * 2;
        assert_eq!(
            die(&mut proofs, t0, until - Duration::from_secs(1)),
            0,
            "inside the first step, past the wait"
        );
        assert_eq!(proofs.verdict(until).len(), 1, "the step passed");
        let mut until = until;
        let mut steps = Vec::new();
        for _ in 0..10 {
            let step = proofs.backoff[&PEER].step;
            steps.push(step);
            until += step;
            assert_eq!(die(&mut proofs, until - PAIR_PROOF_WAIT, until), 1);
        }
        assert_eq!(steps[0], PAIR_PROOF_WAIT * 2, "doubles");
        assert_eq!(*steps.last().unwrap(), PAIR_RESEND_BACKOFF_MAX, "capped");
        proofs.note_ack(&PEER);
        assert!(!proofs.backoff.contains_key(&PEER));
    }

    #[test]
    fn a_quiet_backoff_is_forgotten() {
        let mut proofs = ProofWait::default();
        let start = Instant::now();
        proofs.record(PEER, key(1), vec![packet(1)], 1, start);
        proofs.note_life(&PEER, start);
        assert_eq!(proofs.verdict(start + PAIR_PROOF_WAIT).len(), 1);
        assert!(!proofs.is_empty(), "the backoff is held");
        proofs.expire(start + PAIR_PROOF_WAIT * 2 + PAIR_RESEND_HORIZON);
        assert!(proofs.is_empty());
    }
}
