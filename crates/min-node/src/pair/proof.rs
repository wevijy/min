// SPDX-License-Identifier: Apache-2.0
//! What went under a pair and waits for its proof (`plans/pq-pair-envelope.md`
//! §7.3; TASK-170 step 5): B that lost the pair cannot name the sender of a
//! one-packet envelope, so A has to learn it from a message left unproven.
//! An entry is a message: the fragments of a cut are one entry, proved by
//! `need` of its packets. Memory only.
//!
//! Silence alone does not tell a lost pair from a peer offline. A pair is
//! dead only when a message to B stays unproven past [`pair_proof_wait`]
//! while B shows life after it was sent; then the pair is dropped and what
//! the classes of §5 step 5 keep is sent again, no more often than the
//! peer's backoff allows.
//!
//! TASK-866: an owed service packet (a mark, a reaction) is no entry — it
//! waits for its proof in the owed rows — but it judges the pair the same
//! way, or a peer that only gets marks is sealed to under a lost pair for
//! ever. One [`ServiceProbe`] a peer does that, outside the entry cap.
//!
//! A carrying envelope (a transfer) has no packet to prove; B's ack proves
//! it. Transfers on one SPK unacked while B shows life make that SPK stale
//! (§7.3 "dead SPK"): B lost the slot and a cache still serves its part B.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Duration;

use min_identity::ADDRESS_LEN;
use tokio::time::Instant;

use crate::pair::wait::{SharedBytes, WaitPayload};

type Address = [u8; ADDRESS_LEN];
type PacketHash = [u8; min_identity::TRUNCATED_HASH_LEN];

/// How long a proof is waited for: a later one is dropped at the relay
/// (`relay::REVERSE_PATH_TTL`). The first step of the resend backoff.
pub(crate) const PAIR_PROOF_WAIT: Duration = crate::relay::REVERSE_PATH_TTL;

/// TASK-478: the least a packet's proof is waited for, a neighbour's. Over Bluetooth
/// between two phones 74 proofs took 0.22 s at most; the rest is for a proof behind a
/// file on the same link, and the Link proof has the same floor.
pub(crate) const PAIR_PROOF_WAIT_NEAR: Duration = Duration::from_secs(10);

/// TASK-478: how long the proof of a packet to a peer `hops` away is waited for, as
/// [`crate::link::budget::link_proof_wait`] does for a Link: the least for a neighbour,
/// longer with the distance, [`PAIR_PROOF_WAIT`] at most and when the distance is not
/// known. `hops` comes from an announce anyone may forge: a false one moves the wait
/// within these bounds, and the peer's backoff bounds the resends.
pub(crate) fn pair_proof_wait(hops: Option<u8>) -> Duration {
    let Some(hops) = hops else {
        return PAIR_PROOF_WAIT;
    };
    (crate::link::budget::ESTABLISHMENT_TIMEOUT_PER_HOP * u32::from(hops))
        .clamp(PAIR_PROOF_WAIT_NEAR, PAIR_PROOF_WAIT)
}

/// The longest step of the resend backoff.
pub(crate) const PAIR_RESEND_BACKOFF_MAX: Duration = Duration::from_secs(3600);

/// How long an entry lives from its first send, verdict or not.
pub(crate) const PAIR_RESEND_HORIZON: Duration = crate::pair::wait::NEEDS_BUNDLE_TTL;

/// Unproven messages per peer; the oldest gives way.
pub(crate) const PAIR_UNPROVEN_PER_PEER: usize = 16;

/// Peers with unproven messages.
pub(crate) const PAIR_UNPROVEN_PEERS_MAX: usize = 4096;

/// Unique resend payload bytes, all peers together.
pub(crate) const PAIR_UNPROVEN_BYTES_MAX: usize = crate::pair::wait::NEEDS_BUNDLE_BYTES_MAX;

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
    /// TASK-653: the envelope of this transfer was lost on its way (the
    /// direct leg got no proof and no storage node took it), so it is not
    /// with B: an ack of a later pair does not prove it, and the verdict
    /// sends it again once B shows life.
    leg_lost: bool,
}

impl Unproven {
    /// B showed life after the send and its proof is past `wait` at `now`. A transfer
    /// has no packet to prove, and its ack takes as long as its bytes do: it always has
    /// the whole [`PAIR_PROOF_WAIT`].
    fn unproven_past_wait(&self, now: Instant, wait: Duration) -> bool {
        let wait = if self.spk.is_some() {
            PAIR_PROOF_WAIT
        } else {
            wait
        };
        self.alive_at
            .is_some_and(|life| now.saturating_duration_since(life) >= wait)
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

/// TASK-866: the first owed service packet to a peer since the last proof
/// that its pair works.
struct ServiceProbe {
    sent_at: Instant,
    /// As [`Unproven::stamp_before`].
    stamp_before: Option<u64>,
    /// As [`Unproven::alive_at`].
    alive_at: Option<Instant>,
}

impl ServiceProbe {
    fn unproven_past_wait(&self, now: Instant, wait: Duration) -> bool {
        self.alive_at
            .is_some_and(|life| now.saturating_duration_since(life) >= wait)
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
    /// TASK-866: an owed service packet was among what stayed unproven.
    pub(crate) service: bool,
    /// TASK-475: every message the verdict took, for its debug line.
    pub(crate) taken: Vec<Taken>,
}

/// TASK-475: one message a dead pair took, as the verdict names it.
#[derive(Debug)]
pub(crate) struct Taken {
    /// The message: a hash of its signed LXMF.
    pub(crate) key: [u8; 32],
    /// Its packets still unproven at the verdict.
    pub(crate) packets: Vec<PacketHash>,
    /// How long before the verdict it was sent.
    pub(crate) sent_ago: Duration,
    /// How long before the verdict B first showed life after it.
    pub(crate) life_ago: Option<Duration>,
    /// Past the wait itself, not only taken along with one that was.
    pub(crate) judged: bool,
}

/// An SPK found stale: what its transfers send again once B gives part B.
#[derive(Debug)]
pub(crate) struct Stale {
    pub(crate) peer: Address,
    pub(crate) resend: Vec<WaitPayload>,
    /// TASK-921: an owed service message went on it; its row goes again.
    pub(crate) service: bool,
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
    /// TASK-866: at most [`PAIR_UNPROVEN_PEERS_MAX`], one a peer.
    probes: HashMap<Address, ServiceProbe>,
    /// TASK-921: the owed service messages that went in a carrying envelope
    /// and are not acked, with the SPK they went on. At most
    /// [`PAIR_UNPROVEN_PEERS_MAX`] peers, [`PAIR_SPK_SUSPECT_MAX`] a peer.
    service_transfers: HashMap<Address, Vec<(Spk, ServiceProbe)>>,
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

    /// TASK-866: an owed service packet went to `peer` under its pair at
    /// `now`. The oldest unproven one stays the probe: a ladder that sends
    /// again must not put the verdict off.
    pub(crate) fn record_service(&mut self, peer: Address, now: Instant) {
        if self.probes.len() >= PAIR_UNPROVEN_PEERS_MAX && !self.probes.contains_key(&peer) {
            return;
        }
        self.probes.entry(peer).or_insert(ServiceProbe {
            sent_at: now,
            stamp_before: None,
            alive_at: None,
        });
    }

    /// TASK-866: a checked proof of an owed service packet to `peer` came:
    /// B holds the pair.
    pub(crate) fn on_service_proof(&mut self, peer: &Address) {
        self.probes.remove(peer);
    }

    /// TASK-921: an owed service message went to `peer` at `now` in a
    /// carrying envelope on `spk`. It is judged as a transfer is, by B's ack,
    /// and holds no entry of the peer's cap: its row sends it again. What
    /// goes within one wait is one sample, since one lost Link takes it all.
    pub(crate) fn record_service_transfer(&mut self, peer: Address, spk: Spk, now: Instant) {
        if self.service_transfers.len() >= PAIR_UNPROVEN_PEERS_MAX
            && !self.service_transfers.contains_key(&peer)
        {
            return;
        }
        let sent = self.service_transfers.entry(peer).or_default();
        sent.retain(|(on, _)| *on == spk);
        let same_wait = sent
            .last()
            .is_some_and(|(_, last)| now.duration_since(last.sent_at) < PAIR_PROOF_WAIT);
        if same_wait || sent.len() >= PAIR_SPK_SUSPECT_MAX {
            return;
        }
        sent.push((
            spk,
            ServiceProbe {
                sent_at: now,
                stamp_before: None,
                alive_at: None,
            },
        ));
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
            leg_lost: false,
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
        // It opened under the pair, so a service packet sent before it is
        // lost on the way, not for want of the pair.
        if self
            .probes
            .get(&peer)
            .is_some_and(|probe| probe.sent_at <= proved_sent_at)
        {
            self.probes.remove(&peer);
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

    /// What waits of the owed service messages to `peer`, however they went.
    fn service_probes(&mut self, peer: &Address) -> impl Iterator<Item = &mut ServiceProbe> {
        let carried = self.service_transfers.get_mut(peer).into_iter().flatten();
        self.probes
            .get_mut(peer)
            .into_iter()
            .chain(carried.map(|(_, probe)| probe))
    }

    /// B was heard live at `at` — a packet or a Link message, not one a
    /// propagation node kept: a sign of life for what went before.
    pub(crate) fn note_life(&mut self, peer: &Address, at: Instant) {
        for entry in self.peers.get_mut(peer).into_iter().flatten() {
            if entry.sent_at <= at {
                entry.alive_at.get_or_insert(at);
            }
        }
        for probe in self.service_probes(peer).filter(|p| p.sent_at <= at) {
            probe.alive_at.get_or_insert(at);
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
        let entries = self.peers.get_mut(peer).into_iter().flatten();
        let carried = self.service_transfers.get_mut(peer).into_iter().flatten();
        let probe = self
            .probes
            .get_mut(peer)
            .into_iter()
            .chain(carried.map(|(_, probe)| probe));
        for (stamp_before, alive_at) in entries
            .map(|e| (&mut e.stamp_before, &mut e.alive_at))
            .chain(probe.map(|p| (&mut p.stamp_before, &mut p.alive_at)))
        {
            // The table moves only on announces, so one unpinned since the
            // send still holds the stamp the send saw.
            let seen = *stamp_before.get_or_insert(before.unwrap_or(0));
            if after.is_some_and(|stamp| stamp > seen) {
                alive_at.get_or_insert(at);
            }
        }
    }

    /// B acked a pair: its resend backoff starts over, and B opens what
    /// went on its SPK, so the transfers are proved.
    pub(crate) fn note_ack(&mut self, peer: &Address) {
        self.backoff.remove(peer);
        self.probes.remove(peer);
        self.take_transfers(peer);
    }

    /// TASK-653: the direct leg to `peer` got no proof and no storage node
    /// took its envelopes. The transfers to `peer` not opened yet rode it,
    /// so they are not with B: an ack of a later pair must not prove them.
    /// They wait for the verdict, which sends them again once B shows life;
    /// a transfer that did reach B another way comes twice, and B's dedup
    /// drops the second.
    pub(crate) fn note_leg_lost(&mut self, peer: &Address) {
        for entry in self.peers.get_mut(peer).into_iter().flatten() {
            if entry.spk.is_some() && !entry.opened {
                entry.leg_lost = true;
            }
        }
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
        if let Some(sent) = self.service_transfers.get_mut(peer) {
            sent.retain(|(on, _)| on != spk);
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
            .chain(self.service_spks(peer))
        {
            if !spks.contains(&spk) {
                spks.push(spk);
            }
        }
        spks
    }

    /// The SPKs the owed service messages to `peer` went on.
    fn service_spks(&self, peer: &Address) -> impl Iterator<Item = Spk> + '_ {
        self.service_transfers
            .get(peer)
            .into_iter()
            .flatten()
            .map(|(spk, _)| *spk)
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
        let peers: HashSet<Address> = self
            .peers
            .keys()
            .chain(self.service_transfers.keys())
            .copied()
            .collect();
        let mut found: Vec<(Address, Spk)> = peers
            .into_iter()
            .filter_map(|peer| {
                let threshold = self
                    .suspicion
                    .get(&peer)
                    .map_or(PAIR_SPK_SUSPECT_AFTER, |s| s.threshold);
                let entries = || self.peers.get(&peer).into_iter().flatten();
                let service = || self.service_transfers.get(&peer).into_iter().flatten();
                let unacked = |spk: &Spk| {
                    entries()
                        .filter(|u| {
                            u.spk == Some(*spk)
                                && !u.opened
                                && !u.leg_lost
                                && u.unproven_past_wait(now, PAIR_PROOF_WAIT)
                        })
                        .count()
                        + service()
                            .filter(|(on, probe)| {
                                on == spk && probe.unproven_past_wait(now, PAIR_PROOF_WAIT)
                            })
                            .count()
                };
                entries()
                    .filter_map(|u| u.spk)
                    .chain(self.service_spks(&peer))
                    .find(|spk| unacked(spk) >= threshold)
                    .map(|spk| (peer, spk))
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
                service: self.service_transfers.contains_key(&peer),
                resend: self.take_transfers(&peer),
            });
        }
        stale
    }

    /// The pairs dead at `now`: a message unproven its wait past
    /// B's first sign of life after it. Each takes every entry of its peer, and the
    /// peer's backoff steps. A suspect pair (no sign of life) and one inside
    /// its backoff stay as they are.
    ///
    /// TASK-231: a transfer is judged too, after [`Self::stale_spks`] took
    /// the SPKs past their threshold: one transfer the transport lost — on
    /// a Link B forgot by restarting — was waited for forever. A judged
    /// transfer hands back its payload and stays as a miss on its SPK; the
    /// transfers still inside the wait stay as they are.
    ///
    /// TASK-478: `wait_for` gives the wait for a peer's proof ([`pair_proof_wait`]). It is
    /// asked only of peers past the shortest one.
    pub(crate) fn verdict(
        &mut self,
        now: Instant,
        wait_for: impl Fn(&Address) -> Duration,
    ) -> Vec<Dead> {
        let judged = |u: &Unproven, wait| !u.missed && u.unproven_past_wait(now, wait);
        let past = |peer: &Address, wait| {
            self.peers
                .get(peer)
                .is_some_and(|entries| entries.iter().any(|u| judged(u, wait)))
                || self
                    .probes
                    .get(peer)
                    .is_some_and(|probe| probe.unproven_past_wait(now, wait))
        };
        let mut peers: Vec<Address> = self
            .peers
            .keys()
            .chain(self.probes.keys())
            .copied()
            .filter(|peer| !self.backoff.get(peer).is_some_and(|b| now < b.until))
            .filter(|peer| past(peer, PAIR_PROOF_WAIT_NEAR))
            .collect();
        peers.sort_unstable();
        peers.dedup();
        let peers: Vec<(Address, Duration)> = peers
            .into_iter()
            .map(|peer| (peer, wait_for(&peer)))
            .filter(|(peer, wait)| past(peer, *wait))
            .collect();
        let mut dead = Vec::with_capacity(peers.len());
        for (peer, wait) in peers {
            let entries = self.peers.remove(&peer).unwrap_or_default();
            let mut kept = VecDeque::new();
            let mut taken = Vec::new();
            for mut entry in entries {
                match entry.spk {
                    None => taken.push(entry),
                    // TASK-653: a lost envelope is no miss of its SPK.
                    Some(_) if entry.leg_lost && judged(&entry, wait) => taken.push(entry),
                    Some(_) if judged(&entry, wait) => {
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
                            leg_lost: false,
                        });
                        entry.missed = true;
                        kept.push_back(entry);
                    }
                    Some(_) => kept.push_back(entry),
                }
            }
            if !kept.is_empty() {
                self.peers.insert(peer, kept);
            }
            let mut out = Dead {
                peer,
                resend: Vec::new(),
                lost: 0,
                service: self.probes.remove(&peer).is_some(),
                taken: Vec::with_capacity(taken.len()),
            };
            for entry in taken {
                out.taken.push(Taken {
                    key: entry.key,
                    packets: entry.packets.clone(),
                    sent_ago: now.saturating_duration_since(entry.sent_at),
                    life_ago: entry
                        .alive_at
                        .map(|life| now.saturating_duration_since(life)),
                    judged: entry.unproven_past_wait(now, wait),
                });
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
        self.probes
            .retain(|_, p| now.saturating_duration_since(p.sent_at) < PAIR_RESEND_HORIZON);
        self.service_transfers.retain(|_, sent| {
            sent.retain(|(_, p)| now.saturating_duration_since(p.sent_at) < PAIR_RESEND_HORIZON);
            !sent.is_empty()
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
        self.peers.is_empty()
            && self.probes.is_empty()
            && self.service_transfers.is_empty()
            && self.backoff.is_empty()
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

    /// Take the transfers of `peer`: their payloads. An owed service message
    /// has none here, its row keeps it.
    fn take_transfers(&mut self, peer: &Address) -> Vec<WaitPayload> {
        self.service_transfers.remove(peer);
        let Some(entries) = self.peers.get_mut(peer) else {
            return Vec::new();
        };
        let (transfers, rest): (VecDeque<_>, VecDeque<_>) = entries
            .drain(..)
            .partition(|u| u.spk.is_some() && !u.leg_lost);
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
mod tests;
