// SPDX-License-Identifier: Apache-2.0
//! The direct leg of a carrying envelope (`plans/pq-pair-envelope.md` §3.1,
//! §7.2; TASK-170 step 5): no Link to the peer is up, so a classic Link is
//! raised to carry it as a Resource. The envelope protects what it carries,
//! so the Link is not upgraded. Envelopes to a peer whose Link is still
//! being raised wait for the same Link, and a Link that proved carries the
//! peer's later envelopes while it lives.

use std::collections::HashMap;
use std::time::Duration;

use min_identity::ADDRESS_LEN;
use tokio::time::Instant;

use crate::link_initiator::PendingLink;

type Address = [u8; ADDRESS_LEN];
type LinkId = [u8; 16];

/// How long a raised Link may wait for its proof before its envelopes go.
pub(crate) const CARRY_LINK_PROOF_WAIT: Duration = Duration::from_secs(30);

/// Envelopes one peer's Link may hold before it proves.
pub(crate) const CARRY_ENVELOPES_PER_PEER: usize = 8;

/// Links raised at once, all peers together.
pub(crate) const CARRY_LINKS_MAX: usize = 64;

/// TASK-231: how long a dead verdict distrusts the Links A held to the
/// peer. Past it the watchdog has torn down any Link the peer forgot.
pub(crate) const CARRY_DISTRUST_TTL: Duration = Duration::from_secs(
    crate::link_state::STALE_TIME.as_secs() + crate::link_state::STALE_GRACE.as_secs(),
);

/// A classic Link raised to carry envelopes to `dest`, before its proof.
pub(crate) struct PendingCarry {
    pub(crate) dest: Address,
    pub(crate) link: PendingLink,
    pub(crate) envelopes: Vec<Vec<u8>>,
    pub(crate) raised_at: Instant,
}

/// What [`CarryLegs::enqueue`] did with an envelope.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Enqueued {
    /// It waits for the Link already being raised to its peer.
    Joined,
    /// That Link holds [`CARRY_ENVELOPES_PER_PEER`] already.
    Full,
    /// No Link is being raised to its peer; the envelope is handed back.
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
}

impl CarryLegs {
    /// Put `envelope` behind the Link being raised to `dest`, if there is one.
    pub(crate) fn enqueue(&mut self, dest: Address, envelope: Vec<u8>) -> Enqueued {
        let Some(carry) = self.pending.values_mut().find(|c| c.dest == dest) else {
            return Enqueued::NoLink(envelope);
        };
        if carry.envelopes.len() >= CARRY_ENVELOPES_PER_PEER {
            return Enqueued::Full;
        }
        carry.envelopes.push(envelope);
        Enqueued::Joined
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
        if self.pending.len() >= CARRY_LINKS_MAX {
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

    /// The Link to `dest` raised here that proved.
    pub(crate) fn open_link(&self, dest: &Address) -> Option<LinkId> {
        self.open.get(dest).copied()
    }

    /// `dest`'s Link is gone.
    pub(crate) fn forget_open(&mut self, dest: &Address) {
        self.open.remove(dest);
    }

    /// Forget the proved Links that are gone (`live` says which are not).
    pub(crate) fn prune_open(&mut self, live: impl Fn(&LinkId) -> bool) {
        self.open.retain(|_, link_id| live(link_id));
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
        crate::link_initiator::build_direct_link_request(dest, peer.public().to_bytes()).pending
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
