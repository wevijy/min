// SPDX-License-Identifier: Apache-2.0
//! The direct leg of a carrying envelope (`plans/pq-pair-envelope.md` §3.1,
//! §7.2; TASK-170 step 5): no Link to the peer is up, so a classic Link is
//! raised to carry it as a Resource. The envelope protects what it carries,
//! so the Link is not upgraded. Envelopes to a peer whose Link is still
//! being raised wait for the same Link, and a Link that proved carries the
//! peer's later envelopes while it lives. Past [`CARRY_LINKS_MAX`] Links
//! being raised, a peer's envelopes wait for a slot (TASK-256).

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Duration;

use min_identity::ADDRESS_LEN;
use tokio::time::Instant;

use crate::link::initiator::PendingLink;

type Address = [u8; ADDRESS_LEN];
type LinkId = [u8; 16];

/// How long a raised Link may wait for its proof before its envelopes go.
pub(crate) const CARRY_LINK_PROOF_WAIT: Duration = Duration::from_secs(30);

/// Envelopes one peer's Link may hold before it proves.
pub(crate) const CARRY_ENVELOPES_PER_PEER: usize = 8;

/// Links raised at once, all peers together.
pub(crate) const CARRY_LINKS_MAX: usize = 64;

/// TASK-256: bytes of envelopes waiting for a slot, all peers together, as
/// `NEEDS_BUNDLE_BYTES_MAX`. Past it an envelope is lost and counted.
pub(crate) const CARRY_WAITING_BYTES_MAX: usize = 4 * 1024 * 1024;

/// TASK-231: how long a dead verdict distrusts the Links A held to the
/// peer. Past it the watchdog has torn down any Link the peer forgot.
pub(crate) const CARRY_DISTRUST_TTL: Duration = Duration::from_secs(
    crate::link::state::STALE_TIME.as_secs() + crate::link::state::STALE_GRACE.as_secs(),
);

/// A classic Link raised to carry envelopes to `dest`, before its proof.
pub(crate) struct PendingCarry {
    pub(crate) dest: Address,
    pub(crate) link: PendingLink,
    pub(crate) envelopes: Vec<Vec<u8>>,
    pub(crate) raised_at: Instant,
}

/// TASK-256: envelopes to `dest` waiting for a slot to raise their Link.
pub(crate) struct WaitingCarry {
    pub(crate) dest: Address,
    /// The peer's long-term public key, which the Link request names.
    pub(crate) identity: [u8; 64],
    pub(crate) envelopes: Vec<Vec<u8>>,
}

/// What [`CarryLegs::enqueue`] did with an envelope.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Enqueued {
    /// It waits for the Link already being raised to its peer, or for a slot
    /// to raise one.
    Joined,
    /// That Link, or that wait, holds [`CARRY_ENVELOPES_PER_PEER`] already.
    Full,
    /// No Link is being raised or waits to be raised to its peer; the
    /// envelope is handed back.
    NoLink(Vec<u8>),
}

/// The direct legs of this node.
#[derive(Default)]
pub(crate) struct CarryLegs {
    pending: HashMap<LinkId, PendingCarry>,
    /// Links raised here that proved, by peer.
    open: HashMap<Address, LinkId>,
    /// TASK-231: peers found dead, since when. Their envelopes ride only a
    /// Link raised after the verdict: a restarted peer forgot the Links A
    /// holds, and A learns it only from the watchdog.
    distrusted: HashMap<Address, Instant>,
    /// TASK-839: Links held to a peer, not raised here, whose carry got no
    /// proof: the peer forgot them (a restart), and they carry no more.
    /// Kept while the Link lives ([`Self::prune_open`]).
    silent_held: HashSet<LinkId>,
    /// TASK-256: peers whose Link waits for a slot, oldest first.
    waiting: VecDeque<WaitingCarry>,
    waiting_bytes: usize,
}

impl CarryLegs {
    /// Put `envelope` behind the Link being raised to `dest`, or behind its
    /// wait for a slot, if there is one.
    pub(crate) fn enqueue(&mut self, dest: Address, envelope: Vec<u8>) -> Enqueued {
        if let Some(carry) = self.pending.values_mut().find(|c| c.dest == dest) {
            if carry.envelopes.len() >= CARRY_ENVELOPES_PER_PEER {
                return Enqueued::Full;
            }
            carry.envelopes.push(envelope);
            return Enqueued::Joined;
        }
        let Some(waiting) = self.waiting.iter_mut().find(|w| w.dest == dest) else {
            return Enqueued::NoLink(envelope);
        };
        if waiting.envelopes.len() >= CARRY_ENVELOPES_PER_PEER
            || self.waiting_bytes + envelope.len() > CARRY_WAITING_BYTES_MAX
        {
            return Enqueued::Full;
        }
        self.waiting_bytes += envelope.len();
        waiting.envelopes.push(envelope);
        Enqueued::Joined
    }

    /// A Link may be raised now: fewer than [`CARRY_LINKS_MAX`] are.
    pub(crate) fn has_slot(&self) -> bool {
        self.pending.len() < CARRY_LINKS_MAX
    }

    /// TASK-256: no slot for `dest`'s Link; `envelope` waits for one.
    /// `false` past [`CARRY_WAITING_BYTES_MAX`].
    pub(crate) fn wait(&mut self, dest: Address, identity: [u8; 64], envelope: Vec<u8>) -> bool {
        if self.waiting_bytes + envelope.len() > CARRY_WAITING_BYTES_MAX {
            return false;
        }
        self.waiting_bytes += envelope.len();
        self.waiting.push_back(WaitingCarry {
            dest,
            identity,
            envelopes: vec![envelope],
        });
        true
    }

    /// TASK-256: the oldest wait, once a slot is free to raise its Link.
    pub(crate) fn next_waiting(&mut self) -> Option<WaitingCarry> {
        if !self.has_slot() {
            return None;
        }
        let waiting = self.waiting.pop_front()?;
        let bytes: usize = waiting.envelopes.iter().map(Vec::len).sum();
        self.waiting_bytes -= bytes;
        Some(waiting)
    }

    /// Record a Link raised to `dest` for `envelope`. `false` when
    /// [`CARRY_LINKS_MAX`] are being raised already.
    pub(crate) fn raise(
        &mut self,
        dest: Address,
        link: PendingLink,
        envelope: Vec<u8>,
        now: Instant,
    ) -> bool {
        if !self.has_slot() {
            return false;
        }
        self.pending.insert(
            link.expected_link_id,
            PendingCarry {
                dest,
                link,
                envelopes: vec![envelope],
                raised_at: now,
            },
        );
        true
    }

    /// The handshake a proof of `link_id` must match.
    pub(crate) fn awaiting(&self, link_id: &LinkId) -> Option<&PendingLink> {
        self.pending.get(link_id).map(|c| &c.link)
    }

    /// The raised Link `link_id`, whose proof came.
    pub(crate) fn take(&mut self, link_id: &LinkId) -> Option<PendingCarry> {
        self.pending.remove(link_id)
    }

    /// `link_id` proved and carries `dest`'s later envelopes.
    pub(crate) fn note_open(&mut self, dest: Address, link_id: LinkId) {
        self.distrusted.remove(&dest);
        self.open.insert(dest, link_id);
    }

    /// `dest` was found dead at `now`: no Link held to it carries until one
    /// raised here proves.
    pub(crate) fn distrust(&mut self, dest: Address, now: Instant) {
        self.open.remove(&dest);
        self.distrusted.insert(dest, now);
    }

    /// The Links held to `dest` that this leg did not raise may carry.
    pub(crate) fn trusts_held(&self, dest: &Address) -> bool {
        !self.distrusted.contains_key(dest)
    }

    /// TASK-839: whether the held Link `link_id` may carry: none of its
    /// carries went unproved.
    pub(crate) fn trusts_held_link(&self, link_id: &LinkId) -> bool {
        !self.silent_held.contains(link_id)
    }

    /// TASK-839: a carry over the held Link `link_id` got no proof; it
    /// carries no more.
    pub(crate) fn distrust_held_link(&mut self, link_id: LinkId) {
        self.silent_held.insert(link_id);
    }

    /// The Link to `dest` raised here that proved.
    pub(crate) fn open_link(&self, dest: &Address) -> Option<LinkId> {
        self.open.get(dest).copied()
    }

    /// `dest`'s Link is gone.
    pub(crate) fn forget_open(&mut self, dest: &Address) {
        self.open.remove(dest);
    }

    /// Forget the proved Links that are gone (`live` says which are not),
    /// and the silent held ones (TASK-839).
    pub(crate) fn prune_open(&mut self, live: impl Fn(&LinkId) -> bool) {
        self.open.retain(|_, link_id| live(link_id));
        self.silent_held.retain(|link_id| live(link_id));
    }

    /// Take out the Links that waited [`CARRY_LINK_PROOF_WAIT`] for their
    /// proof, with the envelopes they hold.
    pub(crate) fn expire(&mut self, now: Instant) -> Vec<PendingCarry> {
        self.distrusted
            .retain(|_, at| now.saturating_duration_since(*at) < CARRY_DISTRUST_TTL);
        let expired: Vec<LinkId> = self
            .pending
            .iter()
            .filter(|(_, c)| now.saturating_duration_since(c.raised_at) >= CARRY_LINK_PROOF_WAIT)
            .map(|(link_id, _)| *link_id)
            .collect();
        expired
            .iter()
            .filter_map(|link_id| self.pending.remove(link_id))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEST: Address = [0xB0; ADDRESS_LEN];

    fn pending_link(dest: Address) -> PendingLink {
        let peer = min_identity::PrivateIdentity::generate();
        crate::link::initiator::build_direct_link_request(dest, peer.public().to_bytes()).pending
    }

    #[test]
    fn envelopes_to_a_peer_wait_for_one_link_up_to_the_cap() {
        let mut legs = CarryLegs::default();
        let now = Instant::now();
        assert_eq!(legs.enqueue(DEST, vec![1]), Enqueued::NoLink(vec![1]));
        assert!(legs.raise(DEST, pending_link(DEST), vec![1], now));
        for n in 1..CARRY_ENVELOPES_PER_PEER {
            assert_eq!(legs.enqueue(DEST, vec![n as u8]), Enqueued::Joined);
        }
        assert_eq!(legs.enqueue(DEST, vec![0xFF]), Enqueued::Full);
        let other = [0xC0; ADDRESS_LEN];
        assert_eq!(legs.enqueue(other, vec![2]), Enqueued::NoLink(vec![2]));
    }

    #[test]
    fn the_links_raised_at_once_are_capped() {
        let mut legs = CarryLegs::default();
        let now = Instant::now();
        for n in 0..CARRY_LINKS_MAX {
            let dest = [n as u8; ADDRESS_LEN];
            assert!(legs.raise(dest, pending_link(dest), vec![], now));
        }
        assert!(!legs.raise(DEST, pending_link(DEST), vec![], now));
    }

    /// TASK-256: past the cap a peer's envelopes wait for a slot, joined
    /// there like behind a Link, and come out oldest peer first once one
    /// is free.
    #[test]
    fn past_the_cap_envelopes_wait_for_a_slot() {
        let mut legs = CarryLegs::default();
        let now = Instant::now();
        let mut first = None;
        for n in 0..CARRY_LINKS_MAX {
            let dest = [n as u8; ADDRESS_LEN];
            let link = pending_link(dest);
            first.get_or_insert(link.expected_link_id);
            assert!(legs.raise(dest, link, vec![], now));
        }
        assert!(legs.wait(DEST, [7; 64], vec![1]));
        assert_eq!(legs.enqueue(DEST, vec![2]), Enqueued::Joined);
        assert!(legs.next_waiting().is_none(), "no slot yet");
        legs.take(&first.expect("raised")).expect("a slot frees");
        let waiting = legs.next_waiting().expect("its turn");
        assert_eq!(
            (waiting.dest, waiting.identity, waiting.envelopes),
            (DEST, [7; 64], vec![vec![1], vec![2]])
        );
        assert!(legs.next_waiting().is_none());
        assert_eq!(legs.waiting_bytes, 0);
    }

    #[test]
    fn the_wait_for_a_slot_is_capped_by_bytes() {
        let mut legs = CarryLegs::default();
        assert!(legs.wait(DEST, [7; 64], vec![0; CARRY_WAITING_BYTES_MAX]));
        assert_eq!(legs.enqueue(DEST, vec![1]), Enqueued::Full);
        assert!(!legs.wait([0xC0; ADDRESS_LEN], [7; 64], vec![1]));
    }

    #[test]
    fn a_link_without_proof_goes_with_its_envelopes_after_the_wait() {
        let mut legs = CarryLegs::default();
        let now = Instant::now();
        let link = pending_link(DEST);
        let link_id = link.expected_link_id;
        assert!(legs.raise(DEST, link, vec![1], now));
        assert_eq!(legs.enqueue(DEST, vec![2]), Enqueued::Joined);
        assert!(legs.expire(now + CARRY_LINK_PROOF_WAIT / 2).is_empty());
        assert!(legs.awaiting(&link_id).is_some());
        let [gone] = &legs.expire(now + CARRY_LINK_PROOF_WAIT)[..] else {
            panic!("one Link expired")
        };
        assert_eq!(
            (gone.dest, &gone.envelopes),
            (DEST, &vec![vec![1], vec![2]])
        );
        assert!(legs.awaiting(&link_id).is_none());
    }

    /// TASK-231: a dead verdict distrusts the Links held to the peer until
    /// a Link raised here proves, or the watchdog has had its time.
    #[test]
    fn a_distrusted_peer_trusts_a_new_link_or_the_watchdog() {
        let mut legs = CarryLegs::default();
        let now = Instant::now();
        legs.note_open(DEST, [0x11; 16]);
        legs.distrust(DEST, now);
        assert!(!legs.trusts_held(&DEST));
        assert_eq!(legs.open_link(&DEST), None, "the carry's own goes too");
        legs.note_open(DEST, [0x22; 16]);
        assert!(legs.trusts_held(&DEST), "a new Link proved");

        legs.distrust(DEST, now);
        legs.expire(now + CARRY_DISTRUST_TTL - Duration::from_secs(1));
        assert!(!legs.trusts_held(&DEST));
        legs.expire(now + CARRY_DISTRUST_TTL);
        assert!(legs.trusts_held(&DEST), "the watchdog had its time");
    }

    /// TASK-839: a held Link whose carry got no proof carries no more,
    /// whatever the peer's other Links do, until the Link is gone.
    #[test]
    fn a_silent_held_link_carries_no_more_while_it_lives() {
        let mut legs = CarryLegs::default();
        let (silent, other) = ([0x33; 16], [0x44; 16]);
        assert!(legs.trusts_held_link(&silent));
        legs.distrust_held_link(silent);
        assert!(!legs.trusts_held_link(&silent));
        assert!(legs.trusts_held_link(&other));
        assert!(
            legs.trusts_held(&DEST),
            "the peer's other Links still carry"
        );
        legs.note_open(DEST, other);
        assert!(
            !legs.trusts_held_link(&silent),
            "a new Link does not clear it"
        );
        legs.prune_open(|id| *id != silent);
        assert!(legs.trusts_held_link(&silent), "a gone Link is forgotten");
        assert_eq!(legs.open_link(&DEST), Some(other));
    }

    #[test]
    fn a_proved_link_is_taken_once_and_kept_for_the_peer() {
        let mut legs = CarryLegs::default();
        let link = pending_link(DEST);
        let link_id = link.expected_link_id;
        assert!(legs.raise(DEST, link, vec![1], Instant::now()));
        let carry = legs.take(&link_id).expect("raised");
        assert_eq!((carry.dest, carry.envelopes), (DEST, vec![vec![1]]));
        assert!(legs.take(&link_id).is_none());
        legs.note_open(DEST, link_id);
        assert_eq!(legs.open_link(&DEST), Some(link_id));
        legs.forget_open(&DEST);
        assert_eq!(legs.open_link(&DEST), None);
        legs.note_open(DEST, link_id);
        legs.prune_open(|id| *id != link_id);
        assert_eq!(legs.open_link(&DEST), None, "a gone Link is pruned");
    }
}
