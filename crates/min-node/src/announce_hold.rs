// SPDX-License-Identifier: Apache-2.0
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
//! count first, gated on RNS's own interface burst detector
//! (`Interface.py:145-165`) reading quiet.
//!
//! Deliberate differences from RNS, all forced by holding BEFORE verify (RNS
//! validates the signature first, `Transport.py:1677-1692`, so a newer copy
//! may safely replace a held one there):
//! * **Keep-first, not keep-last.** Here the destination address is only the
//!   sender's unverified claim, so a "newer" copy for an already-held
//!   destination may be a forgery; replacing would let it evict a genuine
//!   announce already waiting. The first copy is kept and the rest dropped.
//! * **Evict-oldest, not drop, when full for a NEW destination.** RNS drops a
//!   new distinct destination once [`MAX_HELD_ANNOUNCES`] is occupied
//!   (`Interface.py:228-232` has no `else`: same policy this module shipped
//!   with first). Remnant measured after that landing: a flood of 1000
//!   distinct forged destinations saturates the 256-entry hold in well under
//!   a minute, and every genuine destination announced after that point was
//!   dropped outright — 0 of 10 acquisitions. The hold now evicts the OLDEST
//!   entry to admit a new distinct destination instead of rejecting the
//!   newcomer: a late genuine arrival always gets a slot, at the cost of a
//!   bounded dwell time before it must win a release.
//! * **Release order is arrival order, not hop count.** `hops` is read off
//!   the packet before `verify()`, so — like the destination address — it is
//!   an unauthenticated claim, and a forger can always claim `hops = 0` to
//!   win a hops-first race against any genuine announce. Remnant measured
//!   with hops-first release: under a sustained flood of hops=0 forgeries, a
//!   genuine announce's acquisition moved out to 438 s into a 180 s flood /
//!   863 s into a 600 s flood — hops-first release handed the attacker a
//!   standing priority ticket. Release here no longer reads `hops` at all;
//!   [`HeldEntry::seq`] (arrival order) is the sole key.
//! * **No burst detector.** RNS pauses release while its interface's own
//!   Hz-threshold reads "bursting". Ported as-is, that threshold (3 Hz for
//!   interfaces under 2 h old, RNS `IC_BURST_FREQ_NEW`) reads "bursting"
//!   6–99.98% of node-time on Min's own simulated scenes: relay amplification
//!   through one hub neighbour alone legitimately approaches it (see
//!   [`crate::announce_rate::PER_NEIGHBOR_ANNOUNCE_CAPACITY`]'s doc). Gating
//!   release on queue occupancy instead would be worse, not better: it stays
//!   closed for the FULL duration of any sustained flood — exactly when the
//!   two fixes above need release to keep running — proven directly in
//!   [`tests::gating_release_on_high_occupancy_would_starve_release_during_a_sustained_flood`].
//!   The resource RNS's detector protects — bounding how much extra
//!   `verify()` work a paced release adds on top of an already-loaded
//!   admission path — is instead bounded directly and node-wide by
//!   [`crate::announce_rate::AnnounceVerifyBudget`] on the admission side;
//!   this hold's own release stays capped at one every
//!   [`HELD_ANNOUNCE_RELEASE_INTERVAL`] regardless of load, a fixed ≤0.2
//!   verify/s that a budget sized for the admitted path swamps.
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
    /// Held until a later release; a free slot was available.
    Held,
    /// A copy for the same destination is already held; the new one is dropped.
    AlreadyHeld,
    /// The hold already had [`MAX_HELD_ANNOUNCES`] entries for OTHER
    /// destinations; the oldest one was evicted to admit this one.
    HeldByEviction,
}

struct HeldEntry {
    announce: AnnouncePacket,
    from: TransportAddr,
    /// Arrival order: the sole release-priority key (module doc — `hops` is
    /// an unauthenticated pre-verify claim and is not used for ordering).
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
    /// already held (the first copy is kept). If the hold is full for OTHER
    /// destinations, evicts the oldest one to make room (module doc,
    /// "evict-oldest, not drop") rather than dropping this new arrival.
    pub fn hold(&mut self, announce: AnnouncePacket, from: TransportAddr) -> HoldOutcome {
        if self.entries.contains_key(&announce.destination_hash) {
            return HoldOutcome::AlreadyHeld;
        }
        let outcome = if self.entries.len() >= MAX_HELD_ANNOUNCES {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.seq)
                .map(|(destination, _)| *destination)
                .expect("len >= MAX_HELD_ANNOUNCES > 0, so at least one entry exists");
            self.entries.remove(&oldest);
            HoldOutcome::HeldByEviction
        } else {
            HoldOutcome::Held
        };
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
        outcome
    }

    /// Takes the next announce out of the hold, at most once per
    /// [`HELD_ANNOUNCE_RELEASE_INTERVAL`]: earliest held first (module doc,
    /// "release order is arrival order, not hop count").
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
            .min_by_key(|(_, entry)| entry.seq)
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
    fn the_hold_holds_up_to_max_held_announces_without_eviction() {
        let base = genuine_announce(0);
        let mut hold = HeldAnnounces::default();
        for destination in 0..MAX_HELD_ANNOUNCES as u64 {
            assert_eq!(
                hold.hold(claiming(&base, destination, 1), neighbour(1)),
                HoldOutcome::Held,
                "destination {destination}"
            );
        }
        assert_eq!(hold.entries.len(), MAX_HELD_ANNOUNCES);
    }

    /// `ANNOUNCE-LIMITER-DROPS-INSTEAD-OF-HOLDING`, remnant 1: RNS shares the
    /// drop-on-full policy verbatim (`Interface.py:228-232`, no `else`) — a
    /// flood of `MAX_HELD_ANNOUNCES` distinct forged destinations permanently
    /// blocked a genuine one arriving after (measured on 1000 addresses: 0 of
    /// 10 acquisitions, queue full well under a minute in). The hold now
    /// evicts the oldest entry instead of rejecting the newcomer.
    #[test]
    fn a_hold_at_capacity_evicts_the_oldest_entry_instead_of_dropping_the_new_one() {
        let base = genuine_announce(0);
        let mut hold = HeldAnnounces::default();
        for destination in 0..MAX_HELD_ANNOUNCES as u64 {
            assert_eq!(
                hold.hold(claiming(&base, destination, 1), neighbour(1)),
                HoldOutcome::Held,
                "destination {destination}"
            );
        }
        // The hold is full; a late, distinct destination now evicts the
        // OLDEST entry (destination 0) instead of being dropped itself.
        assert_eq!(
            hold.hold(claiming(&base, u64::MAX, 1), neighbour(1)),
            HoldOutcome::HeldByEviction
        );
        assert_eq!(
            hold.entries.len(),
            MAX_HELD_ANNOUNCES,
            "capacity is still respected"
        );
        assert!(
            !hold
                .entries
                .contains_key(&claiming(&base, 0, 1).destination_hash),
            "the oldest entry (destination 0) was evicted to make room"
        );
        assert!(
            hold.entries
                .contains_key(&claiming(&base, u64::MAX, 1).destination_hash),
            "the late arrival got a slot"
        );
    }

    /// `ANNOUNCE-LIMITER-DROPS-INSTEAD-OF-HOLDING`, remnant 2: `hops` is read
    /// before `verify()`, so it is an unauthenticated claim — a forger can
    /// always claim `hops = 0` to win a hops-first release race against a
    /// genuine announce carrying any real hop count. Measured with the old
    /// hops-first release: a sustained hops=0 forgery flood pushed a genuine
    /// arrival's acquisition out to 438 s into a 180 s flood / 863 s into a
    /// 600 s flood. Release order here reads arrival order only.
    #[test]
    fn release_takes_arrival_order_regardless_of_claimed_hops() {
        let base = genuine_announce(0);
        let mut hold = HeldAnnounces::default();
        let t0 = Instant::now();
        hold.hold(claiming(&base, 1, 9), neighbour(1)); // held first, high hops
        hold.hold(claiming(&base, 2, 0), neighbour(1)); // held second, forged hops=0
        hold.hold(claiming(&base, 3, 0), neighbour(1)); // held third, forged hops=0

        let order: Vec<u64> = (0..3u32)
            .map(|k| {
                let (announce, _) = hold
                    .release(t0 + HELD_ANNOUNCE_RELEASE_INTERVAL * k)
                    .expect("still held");
                claimed_destination(&announce)
            })
            .collect();
        assert_eq!(
            order,
            [1, 2, 3],
            "arrival order wins even though destinations 2 and 3 claim the lowest possible hops"
        );
    }

    /// `ANNOUNCE-LIMITER-DROPS-INSTEAD-OF-HOLDING`, remnant 3 (scope
    /// decision): why release is not additionally gated on queue occupancy
    /// (a topology-agnostic stand-in for RNS's Hz-threshold burst detector,
    /// `Interface.py:145-165`, `should_ingress_limit` / `process_held_
    /// announces`'s `ia_freq < threshold` condition). A gate that only opens
    /// below some occupancy threshold stays CLOSED for the entire duration of
    /// a sustained flood, because eviction (previous fix) keeps occupancy
    /// pinned at capacity throughout — exactly when the arrival-order fix
    /// above needs release to keep running so a genuine entry gets its turn.
    #[test]
    fn gating_release_on_high_occupancy_would_starve_release_during_a_sustained_flood() {
        fn saturated_hold() -> HeldAnnounces {
            let base = genuine_announce(0);
            let mut hold = HeldAnnounces::default();
            for destination in 0..MAX_HELD_ANNOUNCES as u64 {
                hold.hold(claiming(&base, destination, 0), neighbour(1));
            }
            hold
        }

        let base = genuine_announce(0);
        let mut gated = saturated_hold();
        let mut ungated = saturated_hold();
        let t0 = Instant::now();
        let occupancy_threshold = MAX_HELD_ANNOUNCES / 2; // 50%: generous vs. RNS's own gate
        let mut occupancy_gated_releases = 0u32;
        let mut ungated_releases = 0u32;

        for tick in 0..10u32 {
            let now = t0 + HELD_ANNOUNCE_RELEASE_INTERVAL * tick;
            // Sustained flood: one more distinct forged destination arrives
            // every tick, keeping occupancy pinned at capacity via eviction.
            let forgery_destination = 10_000 + u64::from(tick);
            gated.hold(claiming(&base, forgery_destination, 0), neighbour(1));
            ungated.hold(claiming(&base, forgery_destination, 0), neighbour(1));

            if gated.entries.len() < occupancy_threshold && gated.release(now).is_some() {
                occupancy_gated_releases += 1;
            }
            if ungated.release(now).is_some() {
                ungated_releases += 1;
            }
        }

        assert_eq!(
            gated.entries.len(),
            MAX_HELD_ANNOUNCES,
            "the flood kept the queue pinned full throughout"
        );
        assert_eq!(
            occupancy_gated_releases, 0,
            "an occupancy-gated release never opens while the flood keeps the queue full"
        );
        assert!(
            ungated_releases > 0,
            "control: release keeps happening on schedule without the gate"
        );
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
