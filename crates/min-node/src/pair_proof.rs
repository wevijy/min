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
//!
//! A carrying envelope (a transfer) has no packet to prove; B's ack proves
//! it. Transfers on one SPK unacked while B shows life make that SPK stale
//! (§7.3 "dead SPK"): B lost the slot and a cache still serves its part B.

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

/// Unacked transfers on one SPK, with life, that make it stale.
pub(crate) const PAIR_SPK_SUSPECT_AFTER: usize = 2;

/// The cap the threshold doubles to when B gives the same part B again.
pub(crate) const PAIR_SPK_SUSPECT_MAX: usize = 8;

type Spk = [u8; 32];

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
    /// When B first showed life after `sent_at`: the wait for its proof
    /// runs from then, so a peer back from a long absence has the whole
    /// wait to prove what it finds held for it.
    alive_at: Option<Instant>,
    /// What a dead pair sends again (§5 step 5 classes).
    resend: Option<WaitPayload>,
    /// A transfer, on this SPK of B: no packet proves it, B's ack does.
    spk: Option<Spk>,
    /// TASK-231: a transfer found dead and sent again. It holds no payload
    /// and is not judged again; it stays as a miss on its SPK, so the next
    /// miss there makes the SPK stale.
    missed: bool,
    /// TASK-236: B said a transfer on this SPK opened, so this one is no
    /// miss of the SPK, whether B acks it or not.
    opened: bool,
    /// TASK-245: a group copy B showed no life for went to the storage
    /// node once; the entry stays for a verdict if B shows life later.
    parked: bool,
}

impl Unproven {
    /// B showed life after the send and its proof is past the wait at `now`.
    fn unproven_past_wait(&self, now: Instant) -> bool {
        self.alive_at
            .is_some_and(|life| now.saturating_duration_since(life) >= PAIR_PROOF_WAIT)
    }

    /// The entry of `key` that waits for its resend payload; a miss takes
    /// none.
    fn waits_payload(&self, key: &[u8; 32]) -> bool {
        self.key == *key && self.resend.is_none() && !self.missed
    }

    /// TASK-245: a group copy to park on the storage node at `now` — a
    /// message under a pair, unproven [`PAIR_PROOF_WAIT`] after its send,
    /// with no sign of life from B since, not parked yet.
    fn to_park(&self, now: Instant) -> bool {
        !self.parked
            && self.spk.is_none()
            && self.alive_at.is_none()
            && matches!(self.resend, Some(WaitPayload::GroupApp { .. }))
            && now.saturating_duration_since(self.sent_at) >= PAIR_PROOF_WAIT
    }
}

/// TASK-245: the group copies to `peer` that go to the storage node.
#[derive(Debug)]
pub(crate) struct Parked {
    pub(crate) peer: Address,
    pub(crate) resend: Vec<WaitPayload>,
}

/// A pair found dead: what it sends again, and how many messages it lost
/// with no payload to resend (1-1 resends from its outbox).
#[derive(Debug)]
pub(crate) struct Dead {
    pub(crate) peer: Address,
    pub(crate) resend: Vec<WaitPayload>,
    pub(crate) lost: usize,
}

/// An SPK found stale: what its transfers send again once B gives part B.
#[derive(Debug)]
pub(crate) struct Stale {
    pub(crate) peer: Address,
    pub(crate) resend: Vec<WaitPayload>,
}

/// The dead-SPK suspicion of a peer: the SPK found stale, and the threshold
/// that doubles when B gives the same part B again.
struct SpkSuspicion {
    stale: Option<Spk>,
    threshold: usize,
}

/// What the dead-pair and dead-SPK verdicts count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResendCounter {
    /// A pair found dead (`pair_dead`).
    Dead,
    /// Messages sent again (`pair_resent`).
    Resent,
    /// An SPK found stale (`pair_spk_stale`).
    SpkStale,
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
    /// Peers with a stale SPK or a doubled threshold.
    suspicion: HashMap<Address, SpkSuspicion>,
    /// TASK-245: group copies proved since [`Self::take_proved`] last ran.
    proved: Vec<(Address, WaitPayload)>,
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
        self.push(peer, key, packets, need, None, now)
    }

    /// `key` went to `peer` at `now` in a carrying envelope on `spk`.
    pub(crate) fn record_transfer(
        &mut self,
        peer: Address,
        key: [u8; 32],
        spk: Spk,
        now: Instant,
    ) -> Recorded {
        self.push(peer, key, Vec::new(), 1, Some(spk), now)
    }

    fn push(
        &mut self,
        peer: Address,
        key: [u8; 32],
        packets: Vec<PacketHash>,
        need: usize,
        spk: Option<Spk>,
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
            alive_at: None,
            resend: None,
            spk,
            missed: false,
            opened: false,
            parked: false,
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
                .is_some_and(|e| e.iter().any(|u| u.waits_payload(key)))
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
            .and_then(|e| e.iter_mut().find(|u| u.waits_payload(key)))
        else {
            return out;
        };
        self.shared.hold(payload.shared());
        entry.resend = Some(payload);
        out
    }

    /// The packets of `key` to `peer` not proved yet.
    pub(crate) fn packets_of(&self, peer: &Address, key: &[u8; 32]) -> Vec<PacketHash> {
        self.peers
            .get(peer)
            .into_iter()
            .flatten()
            .filter(|u| &u.key == key)
            .flat_map(|u| u.packets.iter().copied())
            .collect()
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
        // A proof of a later send is B's sign of life for the earlier ones,
        // no later than that send.
        let proved_sent_at = entries[at].sent_at;
        for earlier in entries.iter_mut().take(at) {
            if earlier.sent_at < proved_sent_at {
                earlier.alive_at.get_or_insert(proved_sent_at);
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
        if let Some(payload @ WaitPayload::GroupApp { .. }) = &entry.resend {
            self.proved.push((peer, payload.clone()));
        }
        self.forget(entry);
        true
    }

    /// TASK-245: the group copies proved since the last call, by peer.
    pub(crate) fn take_proved(&mut self) -> Vec<(Address, WaitPayload)> {
        std::mem::take(&mut self.proved)
    }

    /// TASK-245: the group copies to park on the storage node at `now`
    /// ([`Unproven::to_park`]), each once. The entries stay: B back within
    /// the horizon still gets the dead-pair resend, and dedup drops the
    /// second copy.
    pub(crate) fn park(&mut self, now: Instant) -> Vec<Parked> {
        let mut parked: Vec<Parked> = Vec::new();
        for (peer, entries) in &mut self.peers {
            let resend: Vec<WaitPayload> = entries
                .iter_mut()
                .filter(|u| u.to_park(now))
                .filter_map(|u| {
                    u.parked = true;
                    u.resend.clone()
                })
                .collect();
            if !resend.is_empty() {
                parked.push(Parked {
                    peer: *peer,
                    resend,
                });
            }
        }
        parked.sort_unstable_by_key(|p| p.peer);
        parked
    }

    /// B was heard live at `at` — a packet or a Link message, not one a
    /// propagation node kept: a sign of life for what went before.
    pub(crate) fn note_life(&mut self, peer: &Address, at: Instant) {
        for entry in self.peers.get_mut(peer).into_iter().flatten() {
            if entry.sent_at <= at {
                entry.alive_at.get_or_insert(at);
            }
        }
    }

    /// An announce of B went through the path table at `at`, whose stamp of
    /// B was `before` it and is `after`. A stamp newer than any seen before a send
    /// is a sign of life for it; a cached announce carries one already seen.
    /// Compared with B's own stamps, not A's clock, which B's may trail.
    pub(crate) fn note_announce(
        &mut self,
        peer: &Address,
        before: Option<u64>,
        after: Option<u64>,
        at: Instant,
    ) {
        for entry in self.peers.get_mut(peer).into_iter().flatten() {
            // The table moves only on announces, so one unpinned since the
            // send still holds the stamp the send saw.
            let seen = *entry.stamp_before.get_or_insert(before.unwrap_or(0));
            if after.is_some_and(|stamp| stamp > seen) {
                entry.alive_at.get_or_insert(at);
            }
        }
    }

    /// B acked a pair: its resend backoff starts over, and B opens what
    /// went on its SPK, so the transfers are proved.
    pub(crate) fn note_ack(&mut self, peer: &Address) {
        self.backoff.remove(peer);
        self.take_transfers(peer);
    }

    /// Part B came from B itself and holds `spk`. It ends the suspicion and
    /// the count starts over; the SPK found stale given again doubles the
    /// peer's threshold, so lost acks do not pull part B in a loop.
    pub(crate) fn note_part_b(&mut self, peer: &Address, spk: &Spk) {
        self.take_transfers(peer);
        let Some(suspicion) = self.suspicion.get_mut(peer) else {
            return;
        };
        if suspicion.stale == Some(*spk) {
            suspicion.threshold = (suspicion.threshold * 2).min(PAIR_SPK_SUSPECT_MAX);
        }
        suspicion.stale = None;
        if suspicion.threshold == PAIR_SPK_SUSPECT_AFTER {
            self.suspicion.remove(peer);
        }
    }

    /// TASK-236: B opened a transfer on `spk` but could not check the
    /// sender, and said so instead of acking. The transfers on `spk` so far
    /// are no misses of it, and a suspicion of `spk` ends; its threshold
    /// stays, since it guards against lost acks, not dead slots. The
    /// transfers themselves stay unproven: their messages may be lost.
    pub(crate) fn note_alive(&mut self, peer: &Address, spk: &Spk) {
        for entry in self.peers.get_mut(peer).into_iter().flatten() {
            if entry.spk == Some(*spk) {
                entry.opened = true;
            }
        }
        let Some(suspicion) = self.suspicion.get_mut(peer) else {
            return;
        };
        if suspicion.stale == Some(*spk) {
            suspicion.stale = None;
        }
        if suspicion.stale.is_none() && suspicion.threshold == PAIR_SPK_SUSPECT_AFTER {
            self.suspicion.remove(peer);
        }
    }

    /// The SPKs `peer`'s unacked transfers went on, each once, oldest
    /// first: the candidates a receipt from B may name.
    pub(crate) fn transfer_spks(&self, peer: &Address) -> Vec<Spk> {
        let mut spks = Vec::new();
        for spk in self
            .peers
            .get(peer)
            .into_iter()
            .flatten()
            .filter_map(|u| u.spk)
        {
            if !spks.contains(&spk) {
                spks.push(spk);
            }
        }
        spks
    }

    /// `spk` of `peer` was found stale and no part B from B came since.
    pub(crate) fn spk_stale(&self, peer: &Address, spk: &Spk) -> bool {
        self.suspicion
            .get(peer)
            .is_some_and(|s| s.stale == Some(*spk))
    }

    /// The SPKs stale at `now`: the peer's threshold of transfers on one
    /// SPK unacked [`PAIR_PROOF_WAIT`] past B's first sign of life after it. Each takes
    /// every transfer of its peer. A peer past [`PAIR_UNPROVEN_PEERS_MAX`]
    /// suspicions is not judged.
    pub(crate) fn stale_spks(&mut self, now: Instant) -> Vec<Stale> {
        let mut found: Vec<(Address, Spk)> = self
            .peers
            .iter()
            .filter_map(|(peer, entries)| {
                let threshold = self
                    .suspicion
                    .get(peer)
                    .map_or(PAIR_SPK_SUSPECT_AFTER, |s| s.threshold);
                let unacked = |spk: &Spk| {
                    entries
                        .iter()
                        .filter(|u| u.spk == Some(*spk) && !u.opened && u.unproven_past_wait(now))
                        .count()
                };
                entries
                    .iter()
                    .filter_map(|u| u.spk)
                    .find(|spk| unacked(spk) >= threshold)
                    .map(|spk| (*peer, spk))
            })
            .filter(|(peer, _)| {
                self.suspicion.contains_key(peer) || self.suspicion.len() < PAIR_UNPROVEN_PEERS_MAX
            })
            .collect();
        found.sort_unstable();
        let mut stale = Vec::with_capacity(found.len());
        for (peer, spk) in found {
            self.suspicion
                .entry(peer)
                .or_insert(SpkSuspicion {
                    stale: None,
                    threshold: PAIR_SPK_SUSPECT_AFTER,
                })
                .stale = Some(spk);
            stale.push(Stale {
                peer,
                resend: self.take_transfers(&peer),
            });
        }
        stale
    }

    /// The pairs dead at `now`: a message unproven [`PAIR_PROOF_WAIT`] past
    /// B's first sign of life after it. Each takes every entry of its peer, and the
    /// peer's backoff steps. A suspect pair (no sign of life) and one inside
    /// its backoff stay as they are.
    ///
    /// TASK-231: a transfer is judged too, after [`Self::stale_spks`] took
    /// the SPKs past their threshold: one transfer the transport lost — on
    /// a Link B forgot by restarting — was waited for forever. A judged
    /// transfer hands back its payload and stays as a miss on its SPK; the
    /// transfers still inside the wait stay as they are.
    pub(crate) fn verdict(&mut self, now: Instant) -> Vec<Dead> {
        let judged = |u: &Unproven| !u.missed && u.unproven_past_wait(now);
        let mut peers: Vec<Address> = self
            .peers
            .iter()
            .filter(|(peer, entries)| {
                entries.iter().any(judged)
                    && !self.backoff.get(*peer).is_some_and(|b| now < b.until)
            })
            .map(|(peer, _)| *peer)
            .collect();
        peers.sort_unstable();
        let mut dead = Vec::with_capacity(peers.len());
        for peer in peers {
            let Some(entries) = self.peers.get_mut(&peer) else {
                continue;
            };
            let mut kept = VecDeque::new();
            let mut taken = Vec::new();
            for mut entry in entries.drain(..) {
                match entry.spk {
                    None => taken.push(entry),
                    Some(_) if judged(&entry) => {
                        taken.push(Unproven {
                            key: entry.key,
                            packets: Vec::new(),
                            need: entry.need,
                            sent_at: entry.sent_at,
                            stamp_before: entry.stamp_before,
                            alive_at: entry.alive_at,
                            resend: entry.resend.take(),
                            spk: None,
                            missed: false,
                            opened: false,
                            parked: entry.parked,
                        });
                        entry.missed = true;
                        kept.push_back(entry);
                    }
                    Some(_) => kept.push_back(entry),
                }
            }
            if kept.is_empty() {
                self.peers.remove(&peer);
            } else {
                self.peers.insert(peer, kept);
            }
            let mut out = Dead {
                peer,
                resend: Vec::new(),
                lost: 0,
            };
            for entry in taken {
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

    /// Unproven messages to `peer`, transfers too.
    #[cfg(test)]
    pub(crate) fn unproven(&self, peer: &Address) -> usize {
        self.peers.get(peer).map_or(0, VecDeque::len)
    }

    /// Unacked transfers to `peer`.
    #[cfg(test)]
    pub(crate) fn transfers(&self, peer: &Address) -> usize {
        self.peers
            .get(peer)
            .map_or(0, |e| e.iter().filter(|u| u.spk.is_some()).count())
    }

    /// Take the transfers of `peer`: their payloads.
    fn take_transfers(&mut self, peer: &Address) -> Vec<WaitPayload> {
        let Some(entries) = self.peers.get_mut(peer) else {
            return Vec::new();
        };
        let (transfers, rest): (VecDeque<_>, VecDeque<_>) =
            entries.drain(..).partition(|u| u.spk.is_some());
        if rest.is_empty() {
            self.peers.remove(peer);
        } else {
            *entries = rest;
        }
        let mut resend = Vec::new();
        for entry in transfers {
            resend.extend(entry.resend.clone());
            self.forget(entry);
        }
        resend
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

    #[test]
    fn the_packets_of_a_message_are_known_until_it_is_proved() {
        let mut proofs = ProofWait::default();
        proofs.record(PEER, key(1), vec![packet(1), packet(2)], 1, Instant::now());
        assert_eq!(
            proofs.packets_of(&PEER, &key(1)),
            vec![packet(1), packet(2)]
        );
        assert!(
            proofs.packets_of(&OTHER, &key(1)).is_empty(),
            "another peer"
        );
        assert!(
            proofs.packets_of(&PEER, &key(2)).is_empty(),
            "another message"
        );
        assert!(proofs.on_proof(&packet(2)));
        assert!(proofs.packets_of(&PEER, &key(1)).is_empty(), "proved");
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

    /// TASK-170 (e′): a group message to 1100 members waits for 1100
    /// proofs, and its plaintext is one payload shared by all: neither cap
    /// is touched, and the byte ceiling counts the plaintext once.
    #[test]
    fn a_message_to_1100_members_holds_its_plaintext_once() {
        let mut proofs = ProofWait::default();
        let now = Instant::now();
        let plaintext = WaitPayload::Wire(Arc::from(vec![
            0x5A;
            min_lxmf::MAX_GROUP_MSG_BYTES as usize
        ]));
        for n in 0..1100u64 {
            let mut peer = [0; ADDRESS_LEN];
            peer[..8].copy_from_slice(&n.to_be_bytes());
            let recorded = proofs.record(peer, key(1), vec![], 1, now);
            assert_eq!(
                recorded,
                Recorded::default(),
                "peer {n}: no overflow, no eviction"
            );
            let attached = proofs.attach_resend(&peer, &key(1), plaintext.clone());
            assert_eq!(attached, Recorded::default(), "peer {n}: nothing gave way");
        }
        assert_eq!(proofs.bytes(), min_lxmf::MAX_GROUP_MSG_BYTES as usize);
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
        let life = start + Duration::from_secs(1);
        proofs.note_life(&PEER, life);
        assert!(
            proofs.verdict(past_wait).is_empty(),
            "inside the wait from the life"
        );
        let dead = proofs.verdict(life + PAIR_PROOF_WAIT);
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
        let dead = proofs.verdict(start + Duration::from_secs(1) + PAIR_PROOF_WAIT);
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
        proofs.note_announce(&PEER, Some(100), Some(100), start);
        assert!(proofs.verdict(past_wait).is_empty(), "seen before");
        proofs.note_announce(&PEER, Some(100), Some(100), start);
        assert!(proofs.verdict(past_wait).is_empty(), "pinned at 100");
        proofs.note_announce(&PEER, Some(100), Some(101), start);
        assert_eq!(proofs.verdict(past_wait).len(), 1);
    }

    /// B's clock may trail A's: a stamp in A's past still counts when it is
    /// newer than B's earlier ones.
    #[test]
    fn a_stamp_is_compared_with_b_stamps_not_a_clock() {
        let mut proofs = ProofWait::default();
        let start = Instant::now();
        proofs.record(PEER, key(1), vec![packet(1)], 1, start);
        proofs.note_announce(&PEER, Some(5), Some(6), start);
        assert_eq!(proofs.verdict(start + PAIR_PROOF_WAIT).len(), 1);
    }

    /// A peer back from a long absence gets the whole wait from its first
    /// sign of life: a message sent while it was away is not found dead the
    /// moment it returns, before the copy the storage node held for it is
    /// proved. A later sign of life does not push the wait on.
    #[test]
    fn the_wait_runs_from_the_first_sign_of_life() {
        let mut proofs = ProofWait::default();
        let start = Instant::now();
        proofs.record(PEER, key(1), vec![packet(1)], 1, start);
        proofs.record(OTHER, key(2), vec![packet(2)], 1, start);
        let back = start + PAIR_PROOF_WAIT * 7;
        proofs.note_life(&PEER, back);
        proofs.note_announce(&OTHER, Some(5), Some(6), back);
        assert!(proofs.verdict(back).is_empty(), "just back");
        proofs.note_life(&PEER, back + Duration::from_secs(10));
        let inside = back + PAIR_PROOF_WAIT - Duration::from_secs(1);
        assert!(
            proofs.verdict(inside).is_empty(),
            "inside the wait from the return"
        );
        assert_eq!(proofs.verdict(back + PAIR_PROOF_WAIT).len(), 2);
    }

    /// The same wait holds a dead-SPK suspicion: transfers sent while B was
    /// away are not unacked the moment it returns.
    #[test]
    fn a_returning_peer_gets_the_wait_before_its_spk_is_stale() {
        let mut proofs = ProofWait::default();
        let start = Instant::now();
        proofs.record_transfer(PEER, key(1), SPK, start);
        proofs.record_transfer(PEER, key(2), SPK, start);
        let back = start + PAIR_PROOF_WAIT * 7;
        proofs.note_life(&PEER, back);
        assert!(proofs.stale_spks(back).is_empty(), "just back");
        assert_eq!(proofs.stale_spks(back + PAIR_PROOF_WAIT).len(), 1);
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

    const SPK: [u8; 32] = [0x51; 32];
    const NEW_SPK: [u8; 32] = [0x52; 32];

    /// Two transfers to PEER on `spk` at `at`, B alive right after.
    fn two_transfers(proofs: &mut ProofWait, spk: [u8; 32], at: Instant) {
        proofs.record_transfer(PEER, key(1), spk, at);
        proofs.record_transfer(PEER, key(2), spk, at);
        proofs.note_life(&PEER, at);
    }

    /// §7.3 dead SPK: two transfers on one SPK unacked past the wait while
    /// B shows life make the SPK stale; their payloads go back to wait.
    #[test]
    fn two_unacked_transfers_with_life_make_the_spk_stale() {
        let mut proofs = ProofWait::default();
        let start = Instant::now();
        proofs.record_transfer(PEER, key(1), SPK, start);
        proofs.attach_resend(&PEER, &key(1), body(10));
        proofs.note_life(&PEER, start);
        assert!(
            proofs.stale_spks(start + PAIR_PROOF_WAIT).is_empty(),
            "one is not enough"
        );
        proofs.record_transfer(PEER, key(2), SPK, start);
        proofs.note_life(&PEER, start);
        assert!(
            proofs
                .stale_spks(start + PAIR_PROOF_WAIT - Duration::from_secs(1))
                .is_empty(),
            "inside the wait"
        );
        let stale = proofs.stale_spks(start + PAIR_PROOF_WAIT);
        assert_eq!(stale.len(), 1);
        assert_eq!((stale[0].peer, stale[0].resend.len()), (PEER, 1));
        assert!(proofs.spk_stale(&PEER, &SPK));
        assert!(!proofs.spk_stale(&PEER, &NEW_SPK), "only that SPK");
        assert_eq!((proofs.transfers(&PEER), proofs.bytes()), (0, 0));
    }

    /// Silence is an offline peer, not a dead SPK.
    #[test]
    fn transfers_without_life_leave_the_spk() {
        let mut proofs = ProofWait::default();
        let start = Instant::now();
        proofs.record_transfer(PEER, key(1), SPK, start);
        proofs.record_transfer(PEER, key(2), SPK, start);
        assert!(proofs.stale_spks(start + PAIR_PROOF_WAIT * 4).is_empty());
        assert!(!proofs.spk_stale(&PEER, &SPK));
    }

    /// Transfers on two SPKs are not two on one.
    #[test]
    fn transfers_count_by_spk() {
        let mut proofs = ProofWait::default();
        let start = Instant::now();
        proofs.record_transfer(PEER, key(1), SPK, start);
        proofs.record_transfer(PEER, key(2), NEW_SPK, start);
        proofs.note_life(&PEER, start);
        assert!(proofs.stale_spks(start + PAIR_PROOF_WAIT).is_empty());
    }

    #[test]
    fn an_ack_clears_the_transfers() {
        let mut proofs = ProofWait::default();
        let start = Instant::now();
        two_transfers(&mut proofs, SPK, start);
        proofs.attach_resend(&PEER, &key(1), body(10));
        proofs.note_ack(&PEER);
        assert_eq!((proofs.transfers(&PEER), proofs.bytes()), (0, 0));
        assert!(proofs.stale_spks(start + PAIR_PROOF_WAIT).is_empty());
    }

    /// TASK-231: a transfer unacked past the wait while B lives goes dead
    /// like a message — with its payload — and stays as a miss on its SPK.
    /// The miss is not judged again; the next miss there makes the SPK
    /// stale. A transfer inside the wait stays as it is.
    #[test]
    fn a_lone_transfer_goes_dead_and_stays_as_a_miss() {
        let mut proofs = ProofWait::default();
        let start = Instant::now();
        proofs.record_transfer(PEER, key(1), SPK, start);
        proofs.attach_resend(&PEER, &key(1), body(10));
        proofs.note_life(&PEER, start);
        let late = start + Duration::from_secs(10);
        proofs.record_transfer(PEER, key(2), SPK, late);
        let dead = proofs.verdict(start + PAIR_PROOF_WAIT);
        assert_eq!(dead.len(), 1);
        assert_eq!((dead[0].resend.len(), dead[0].lost), (1, 0));
        assert_eq!(proofs.transfers(&PEER), 2, "the miss and the late one");
        assert_eq!(proofs.bytes(), 0, "the payload went with the verdict");
        assert!(
            proofs.verdict(start + PAIR_PROOF_WAIT * 10).is_empty(),
            "a miss is not judged again, nor the late one without life"
        );

        let resent = start + PAIR_PROOF_WAIT * 10;
        proofs.record_transfer(PEER, key(1), SPK, resent);
        assert_eq!(
            proofs.attach_resend(&PEER, &key(1), body(10)),
            Recorded::default()
        );
        assert_eq!(proofs.bytes(), 10, "the resend holds the payload");
        proofs.note_life(&PEER, resent);
        let stale = proofs.stale_spks(resent + PAIR_PROOF_WAIT);
        assert_eq!(stale.len(), 1, "the miss and the resend: two on one SPK");
        assert_eq!(stale[0].resend.len(), 1);
    }

    /// The same part B from B itself makes the SPK fit again and doubles
    /// the peer's threshold, up to the cap; lost acks then do not pull part
    /// B in a loop.
    #[test]
    fn the_same_part_b_from_b_doubles_the_threshold() {
        let mut proofs = ProofWait::default();
        let mut at = Instant::now();
        let mut thresholds = Vec::new();
        for _ in 0..4 {
            let mut sent = 0u8;
            loop {
                proofs.record_transfer(PEER, key(sent), SPK, at);
                proofs.note_life(&PEER, at);
                sent += 1;
                at += PAIR_PROOF_WAIT;
                if !proofs.stale_spks(at).is_empty() {
                    break;
                }
            }
            thresholds.push(sent);
            proofs.note_part_b(&PEER, &SPK);
            assert!(!proofs.spk_stale(&PEER, &SPK), "fit again");
            assert_eq!(proofs.transfers(&PEER), 0, "the count starts over");
        }
        assert_eq!(
            thresholds,
            [
                PAIR_SPK_SUSPECT_AFTER as u8,
                PAIR_SPK_SUSPECT_AFTER as u8 * 2,
                PAIR_SPK_SUSPECT_MAX as u8,
                PAIR_SPK_SUSPECT_MAX as u8,
            ]
        );
    }

    /// TASK-236: B opened a transfer on SPK but could not check A, so it
    /// sent a receipt that the SPK lives instead of an ack. The transfers
    /// on that SPK are no misses of it; they still go dead and resend.
    #[test]
    fn transfers_b_said_it_opened_do_not_make_their_spk_stale() {
        let mut proofs = ProofWait::default();
        let start = Instant::now();
        two_transfers(&mut proofs, SPK, start);
        proofs.record_transfer(PEER, key(3), NEW_SPK, start);
        proofs.attach_resend(&PEER, &key(1), body(10));
        assert_eq!(proofs.transfer_spks(&PEER), vec![SPK, NEW_SPK]);
        proofs.note_alive(&PEER, &SPK);
        assert!(proofs.stale_spks(start + PAIR_PROOF_WAIT).is_empty());
        assert!(!proofs.spk_stale(&PEER, &SPK));
        let dead = proofs.verdict(start + PAIR_PROOF_WAIT);
        assert_eq!(dead.len(), 1, "an opened transfer is still unproven");
        assert_eq!((dead[0].resend.len(), dead[0].lost), (1, 1));

        // Misses after the receipt count again: B may lose the slot later.
        let later = start + PAIR_PROOF_WAIT * 2;
        two_transfers(&mut proofs, SPK, later);
        assert_eq!(proofs.stale_spks(later + PAIR_PROOF_WAIT).len(), 1);
    }

    /// TASK-236: a receipt for the SPK found stale ends the suspicion; it
    /// does not double the threshold, which guards against lost acks.
    #[test]
    fn a_receipt_ends_the_suspicion_of_its_spk_only() {
        let mut proofs = ProofWait::default();
        let start = Instant::now();
        two_transfers(&mut proofs, SPK, start);
        assert_eq!(proofs.stale_spks(start + PAIR_PROOF_WAIT).len(), 1);
        proofs.note_alive(&PEER, &NEW_SPK);
        assert!(proofs.spk_stale(&PEER, &SPK), "another SPK says nothing");
        proofs.note_alive(&PEER, &SPK);
        assert!(!proofs.spk_stale(&PEER, &SPK));
        assert!(proofs.is_empty(), "the threshold did not move");
    }

    /// A new SPK from B ends the suspicion without doubling it.
    #[test]
    fn a_new_part_b_from_b_does_not_double() {
        let mut proofs = ProofWait::default();
        let start = Instant::now();
        two_transfers(&mut proofs, SPK, start);
        assert_eq!(proofs.stale_spks(start + PAIR_PROOF_WAIT).len(), 1);
        proofs.note_part_b(&PEER, &NEW_SPK);
        assert!(!proofs.spk_stale(&PEER, &SPK));
        let later = start + PAIR_PROOF_WAIT;
        two_transfers(&mut proofs, NEW_SPK, later);
        assert_eq!(
            proofs.stale_spks(later + PAIR_PROOF_WAIT).len(),
            1,
            "still two"
        );
        assert!(proofs.is_empty(), "a stale SPK needs no tick");
    }

    fn group_copy(ts: i64) -> WaitPayload {
        WaitPayload::GroupApp {
            group_id: Arc::from(vec![0x6A; 16]),
            msg_ts_ms: ts,
            body: Arc::from(vec![0x5A; 10]),
        }
    }

    /// TASK-245: a group copy B shows no life for goes to the storage node
    /// once, and stays for the dead-pair resend if B comes back.
    #[test]
    fn a_silent_group_copy_is_parked_once() {
        let mut proofs = ProofWait::default();
        let start = Instant::now();
        proofs.record(PEER, key(1), vec![packet(1)], 1, start);
        proofs.attach_resend(&PEER, &key(1), group_copy(7));
        assert!(
            proofs
                .park(start + PAIR_PROOF_WAIT - Duration::from_millis(1))
                .is_empty(),
            "inside the wait"
        );
        let parked = proofs.park(start + PAIR_PROOF_WAIT);
        assert_eq!(parked.len(), 1);
        assert_eq!(parked[0].peer, PEER);
        assert!(matches!(
            parked[0].resend.as_slice(),
            [WaitPayload::GroupApp { msg_ts_ms: 7, .. }]
        ));
        assert!(proofs.park(start + PAIR_PROOF_WAIT * 2).is_empty(), "once");
        assert_eq!(proofs.unproven(&PEER), 1, "the entry stays");
        let life = start + PAIR_PROOF_WAIT * 2;
        proofs.note_life(&PEER, life);
        let dead = proofs.verdict(life + PAIR_PROOF_WAIT);
        assert_eq!(dead.len(), 1);
        assert_eq!(dead[0].resend.len(), 1, "B back gets the resend too");
    }

    /// TASK-245: only a group copy is parked, and only while B is silent.
    #[test]
    fn only_a_silent_group_copy_is_parked() {
        let mut proofs = ProofWait::default();
        let start = Instant::now();
        proofs.record(PEER, key(1), vec![packet(1)], 1, start);
        proofs.attach_resend(&PEER, &key(1), body(10));
        proofs.record(PEER, key(2), vec![packet(2)], 1, start);
        proofs.record(OTHER, key(3), vec![packet(3)], 1, start);
        proofs.attach_resend(&OTHER, &key(3), group_copy(3));
        proofs.note_life(&OTHER, start + Duration::from_secs(1));
        assert!(
            proofs.park(start + PAIR_PROOF_WAIT).is_empty(),
            "a 1-1 copy, a bare entry, and a peer with life"
        );
    }

    /// TASK-245: a proved group copy is told once, with its peer.
    #[test]
    fn a_proved_group_copy_is_told_once() {
        let mut proofs = ProofWait::default();
        let start = Instant::now();
        proofs.record(PEER, key(1), vec![packet(1)], 1, start);
        proofs.attach_resend(&PEER, &key(1), group_copy(9));
        proofs.record(PEER, key(2), vec![packet(2)], 1, start);
        proofs.attach_resend(&PEER, &key(2), body(10));
        assert!(proofs.on_proof(&packet(1)));
        assert!(proofs.on_proof(&packet(2)));
        let proved = proofs.take_proved();
        assert_eq!(proved.len(), 1, "the 1-1 copy is not told");
        assert_eq!(proved[0].0, PEER);
        assert!(matches!(
            proved[0].1,
            WaitPayload::GroupApp { msg_ts_ms: 9, .. }
        ));
        assert!(proofs.take_proved().is_empty());
    }
}
