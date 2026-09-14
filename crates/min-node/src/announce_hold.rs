//! Hold for announces refused by the per-source limiter
//! (`ANNOUNCE-LIMITER-DROPS-INSTEAD-OF-HOLDING`).
//!
//! [`crate::announce_rate::IncomingPerSourceLimiter`] bounds how many announces
//! one neighbour gets verified per window. A refused announce used to be
//! dropped, so a flood through a shared neighbour cost a new destination its
//! only announce: measured 2026-09-14 on `93798565`, one neighbour flooding at
//! 10/s, the path to a destination announced once through it was acquired in
//! 0 of 10 runs. The refused announce is now held and released later, one at a
//! time, into the same path an admitted announce takes.
//!
//! Reference: RNS 1.2.5 `Interface.hold_announce` / `process_held_announces`
//! (`Interface.py:228-257`): at most [`MAX_HELD_ANNOUNCES`] entries keyed by
//! destination, one release per [`HELD_ANNOUNCE_RELEASE_INTERVAL`], lowest hop
//! count first.
//!
//! Two deliberate differences from RNS:
//! * RNS validates the signature before holding (`Transport.py:1677-1692`), so
//!   a newer copy may replace the held one. Here the hold sits before verify —
//!   bounding verify work is the limiter's purpose — and the destination
//!   address is only the sender's claim. The FIRST held copy is kept: replacing
//!   it would let a forgery evict a genuine announce already waiting.
//! * RNS releases only while its burst detector is quiet. There is no detector
//!   here: the limiter is the admission, the hold only paces what it refused.
//!
//! Pure logic, no sockets and no tokio: the node loop polls
//! [`HeldAnnounces::release`] every [`HELD_ANNOUNCE_POLL_INTERVAL`].

use std::collections::HashMap;
use std::time::{Duration, Instant};

use min_identity::ADDRESS_LEN;
use min_packet::AnnouncePacket;
use min_transport::TransportAddr;

/// RNS `Interface.MAX_HELD_ANNOUNCES`.
pub const MAX_HELD_ANNOUNCES: usize = 256;

/// RNS `Interface.IC_HELD_RELEASE_INTERVAL`: at most one release per interval.
pub const HELD_ANNOUNCE_RELEASE_INTERVAL: Duration = Duration::from_secs(5);

/// How often the node loop asks the hold for a release.
///
/// Shorter than [`HELD_ANNOUNCE_RELEASE_INTERVAL`] on purpose: the pacing lives
/// in [`HeldAnnounces::release`], and a poll as long as the interval would turn
/// "one per 5 s" into "one per 10 s" whenever a tick runs a little early
/// relative to the previous release.
pub const HELD_ANNOUNCE_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// What [`HeldAnnounces::hold`] did with an announce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldOutcome {
    /// Held until a later release.
    Held,
    /// A copy for the same destination is already held; the new one is dropped.
    AlreadyHeld,
    /// The hold already has [`MAX_HELD_ANNOUNCES`] entries; the new one is dropped.
    Full,
}

struct HeldEntry {
    announce: AnnouncePacket,
    from: TransportAddr,
    /// Arrival order: the tie-break among equal hop counts.
    seq: u64,
}

/// Announces refused by the per-source limiter, waiting for a paced release.
#[derive(Default)]
pub struct HeldAnnounces {
    entries: HashMap<[u8; ADDRESS_LEN], HeldEntry>,
    next_seq: u64,
    last_release: Option<Instant>,
}

impl HeldAnnounces {
    /// Holds `announce` received from `from`, unless its destination is
    /// already held (the first copy is kept) or the hold is full.
    pub fn hold(&mut self, announce: AnnouncePacket, from: TransportAddr) -> HoldOutcome {
        if self.entries.contains_key(&announce.destination_hash) {
            return HoldOutcome::AlreadyHeld;
        }
        if self.entries.len() >= MAX_HELD_ANNOUNCES {
            return HoldOutcome::Full;
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.entries.insert(
            announce.destination_hash,
            HeldEntry {
                announce,
                from,
                seq,
            },
        );
        HoldOutcome::Held
    }

    /// Takes the next announce out of the hold, at most once per
    /// [`HELD_ANNOUNCE_RELEASE_INTERVAL`]: lowest hop count first, earliest held
    /// among equals.
    ///
    /// The entry leaves the hold here, before the caller verifies it, so an
    /// announce that fails verify frees its destination for a later copy.
    pub fn release(&mut self, now: Instant) -> Option<(AnnouncePacket, TransportAddr)> {
        if self.last_release.is_some_and(|last| {
            now.saturating_duration_since(last) < HELD_ANNOUNCE_RELEASE_INTERVAL
        }) {
            return None;
        }
        let destination = self
            .entries
            .iter()
            .min_by_key(|(_, entry)| (entry.announce.hops, entry.seq))
            .map(|(destination, _)| *destination)?;
        let entry = self.entries.remove(&destination)?;
        self.last_release = Some(now);
        Some((entry.announce, entry.from))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::{Destination, PrivateIdentity};

    fn neighbour(octet: u8) -> TransportAddr {
        use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
        TransportAddr::Tcp(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(192, 168, 0, octet),
            5000,
        )))
    }

    fn genuine_announce(random_tag: u8) -> AnnouncePacket {
        let identity = PrivateIdentity::generate();
        let destination = Destination::single_input(&identity.public(), "lxmf", &["delivery"])
            .expect("destination");
        AnnouncePacket::build(&identity, &destination, [random_tag; 10], b"")
    }

    /// `base` with its destination claim and hop count replaced. The hold never
    /// verifies, so the claim and the hop count are all it reads.
    fn claiming(base: &AnnouncePacket, destination: u64, hops: u8) -> AnnouncePacket {
        let mut announce = base.clone();
        announce.destination_hash = [0; ADDRESS_LEN];
        announce.destination_hash[..8].copy_from_slice(&destination.to_be_bytes());
        announce.hops = hops;
        announce
    }

    fn claimed_destination(announce: &AnnouncePacket) -> u64 {
        u64::from_be_bytes(
            announce.destination_hash[..8]
                .try_into()
                .expect("eight bytes"),
        )
    }

    /// Keep-first, unlike RNS's keep-last: the hold runs before verify, so a
    /// later copy for a held address may be a forgery, and replacing the held
    /// copy would let that forgery evict the genuine announce.
    #[test]
    fn a_later_copy_does_not_evict_the_held_one_because_before_verify_it_may_be_a_forgery() {
        let genuine = claiming(&genuine_announce(0xA1), 1, 1);
        let forgery = claiming(&genuine_announce(0xF0), 1, 1);
        let mut hold = HeldAnnounces::default();
        let t0 = Instant::now();

        assert_eq!(hold.hold(genuine, neighbour(1)), HoldOutcome::Held);
        assert_eq!(hold.hold(forgery, neighbour(2)), HoldOutcome::AlreadyHeld);

        let (released, from) = hold.release(t0).expect("one announce is held");
        assert_eq!(
            released.random_hash, [0xA1; 10],
            "the first copy is released"
        );
        assert_eq!(from, neighbour(1));
        assert!(
            hold.release(t0 + HELD_ANNOUNCE_RELEASE_INTERVAL).is_none(),
            "the later copy was dropped, not queued"
        );
    }

    #[test]
    fn the_hold_stops_at_max_held_announces() {
        let base = genuine_announce(0);
        let mut hold = HeldAnnounces::default();
        for destination in 0..MAX_HELD_ANNOUNCES as u64 {
            assert_eq!(
                hold.hold(claiming(&base, destination, 1), neighbour(1)),
                HoldOutcome::Held,
                "destination {destination}"
            );
        }
        assert_eq!(
            hold.hold(claiming(&base, u64::MAX, 1), neighbour(1)),
            HoldOutcome::Full
        );
        assert_eq!(hold.entries.len(), MAX_HELD_ANNOUNCES);
    }

    #[test]
    fn release_takes_the_lowest_hop_count_first_and_the_earliest_held_among_equals() {
        let base = genuine_announce(0);
        let mut hold = HeldAnnounces::default();
        let t0 = Instant::now();
        hold.hold(claiming(&base, 1, 3), neighbour(1));
        hold.hold(claiming(&base, 2, 1), neighbour(1));
        hold.hold(claiming(&base, 3, 1), neighbour(1));

        let order: Vec<u64> = (0..3u32)
            .map(|k| {
                let (announce, _) = hold
                    .release(t0 + HELD_ANNOUNCE_RELEASE_INTERVAL * k)
                    .expect("still held");
                claimed_destination(&announce)
            })
            .collect();
        assert_eq!(order, [2, 3, 1]);
    }

    #[test]
    fn release_is_paced_to_one_per_interval() {
        let base = genuine_announce(0);
        let mut hold = HeldAnnounces::default();
        let t0 = Instant::now();
        hold.hold(claiming(&base, 1, 1), neighbour(1));
        hold.hold(claiming(&base, 2, 1), neighbour(1));

        assert!(
            hold.release(t0).is_some(),
            "the first release is not delayed"
        );
        assert!(
            hold.release(t0 + HELD_ANNOUNCE_RELEASE_INTERVAL - Duration::from_millis(1))
                .is_none(),
            "a second release inside the interval"
        );
        assert!(
            hold.release(t0 + HELD_ANNOUNCE_RELEASE_INTERVAL).is_some(),
            "released once the interval has passed"
        );
    }

    /// The node verifies a released announce only after it left the hold, so a
    /// forgery that fails verify must not keep its address blocked.
    #[test]
    fn a_released_destination_can_be_held_again() {
        let base = genuine_announce(0);
        let mut hold = HeldAnnounces::default();
        hold.hold(claiming(&base, 1, 1), neighbour(1));
        assert!(hold.release(Instant::now()).is_some());
        assert_eq!(
            hold.hold(claiming(&base, 1, 1), neighbour(1)),
            HoldOutcome::Held
        );
    }

    #[test]
    fn a_release_from_an_empty_hold_does_not_start_the_interval() {
        let base = genuine_announce(0);
        let mut hold = HeldAnnounces::default();
        let t0 = Instant::now();
        assert!(hold.release(t0).is_none());
        hold.hold(claiming(&base, 1, 1), neighbour(1));
        assert!(
            hold.release(t0 + Duration::from_secs(1)).is_some(),
            "nothing was released at t0, so nothing is paced"
        );
    }
}
