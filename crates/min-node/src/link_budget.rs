// SPDX-License-Identifier: Apache-2.0
//! `PKT-F16`: the time budget for establishing a Link — **by the distance to the
//! destination, not one constant for everyone**.
//!
//! A packet travelling through ten relays needs to reach the destination and back
//! exactly ten times as much time as a neighbour's. The hop count for us lies in
//! the path table since the very first announce ([`min_path::PathEntry::hops`],
//! `known_destinations.hops`), but before `PKT-F16` no deadline read it:
//! `TIMEOUT_PER_HOP` produced zero hits across the whole workspace. Hence the failure
//! `SecureSessionFailed{"ratchet Link handshake timeout (no LinkProof)"}` for a
//! distant peer **by deadline, not by loss**.
//!
//! Reference: `RNS/Link.py:282-284` — the initiator computes
//! `establishment_timeout = first_hop_timeout(dest) + ESTABLISHMENT_TIMEOUT_PER_HOP
//! × max(1, Transport.hops_to(dest))`, where `ESTABLISHMENT_TIMEOUT_PER_HOP =
//! RNS.Reticulum.DEFAULT_PER_HOP_TIMEOUT = 6` (`Link.py:75`,
//! `Reticulum.py:141`).
//!
//! **Three divergences from RNS — deliberate, not unfinished work.**
//!
//! 1. **The `first_hop_timeout` term is absent.** In RNS it is derived from the interface bitrate;
//!    we have no bandwidth model at all (the same gap is logged as G9 in
//!    `docs/rns-diff/transport-routing.md`). Adding zero is more honest than
//!    substituting an invented number.
//! 2. **An unknown distance is NOT equal to `PATHFINDER_M`.** `Transport.hops_to`
//!    returns 128 when there is no path (`Transport.py:2630-2638`), and RNS
//!    can afford that: it **routes** LR and never even sends without an entry in
//!    the table. We flood LR (`SIM-FIND-1`), so "path unknown"
//!    is a working mode for us, not a refusal, and 6 × 128 = 768 s of waiting would not be
//!    generosity but a hang. If the distance is unknown, the previous flat
//!    basis remains.
//! 3. **The ceiling.** `hops` comes from a foreign announce, i.e. it is input
//!    from an adversary: an announce with `hops = 127` would buy them 762 s of our RAM on
//!    each pending-Link record. The ceiling is [`LINK_PROOF_WAIT_MAX`].

use std::time::Duration;

use min_identity::ADDRESS_LEN;
use min_path::PathTable;

/// How much time one hop adds to the Link establishment budget.
///
/// Reference: `RNS/Reticulum.py:141` `DEFAULT_PER_HOP_TIMEOUT = 6`, which
/// `RNS/Link.py:75` renames to `ESTABLISHMENT_TIMEOUT_PER_HOP`, and
/// `RNS/Transport.py:1574` uses for the transit `proof_timeout`.
pub(crate) const ESTABLISHMENT_TIMEOUT_PER_HOP: Duration = Duration::from_secs(6);

/// Ceiling of the `LinkProof` wait window.
///
/// Equal to [`crate::ratchet_session::RATCHET_PENDING_TTL`], and this is not a coincidence:
/// the whole handshake must fit within it, and `gc_expired` removes the record of the
/// registry exactly at that deadline. Waiting for LP longer than the handshake itself lives
/// means keeping a record that is known to be orphaned — the initiator would receive an LP
/// with nowhere left to arrive.
///
/// The Links of the Resource arm are bounded by the same value, and they have no session
/// registry: there the ceiling guards not consistency but RAM — `hops` reaches it from a
/// foreign announce (see divergence 3 in the module doc).
pub(crate) const LINK_PROOF_WAIT_MAX: Duration = crate::ratchet_session::RATCHET_PENDING_TTL;

/// Distance to the destination in hops — from the path table in RAM, then from the
/// `known_destinations` row on disk.
///
/// Mirror of `RNS/Transport.py:2630-2638 hops_to`, but `None` instead of
/// `PATHFINDER_M` for an unknown path (divergence 2 in the module doc).
///
/// The order "RAM, then disk" is the same as for
/// [`crate::pq_bundle_session::pq_readiness`], and for the same reason: both records are
/// written by the same announce intake (`handlers::handle_incoming_announce`),
/// but the RAM table has a cap `MAX_KNOWN_DESTINATIONS` — an evicted path
/// remains only on disk. `path_table = None` — for callers who have only the
/// store at hand (the Resource arm).
pub(crate) fn hops_to(
    dest: &[u8; ADDRESS_LEN],
    path_table: Option<&PathTable>,
    store: Option<&min_store::Store>,
) -> Option<u8> {
    path_table
        .and_then(|t| t.get(dest))
        .map(|e| e.hops)
        .or_else(|| {
            store
                .and_then(|s| {
                    s.known_dest_get(*dest)
                        .inspect_err(
                            |e| tracing::warn!(error = %e, "known_dest unreadable, hops unknown"),
                        )
                        .ok()
                        .flatten()
                })
                .map(|kd| kd.hops)
        })
}

/// How long to wait for a `LinkProof` from a destination `hops` hops away.
///
/// `base` — the caller's previous flat TTL; it remains the **floor** and is not
/// replaced. RNS has no retransmit of `LinkRequest` at all; we have one
/// (`SIM-FIND-6`, schedule 1 s / 2 s / 4 s), and all attempts must fit
/// within the window — otherwise the backoff would quietly become a single shot. Exactly
/// for that reason a nearby peer (`hops` 0 or 1) gets the same budget as before
/// `PKT-F16`: 6 × 1 = 6 s would turn out SHORTER than today's 10 s.
pub(crate) fn link_proof_wait(base: Duration, hops: Option<u8>) -> Duration {
    let scaled = ESTABLISHMENT_TIMEOUT_PER_HOP * u32::from(hops.unwrap_or(0).max(1));
    scaled.max(base).min(LINK_PROOF_WAIT_MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::PrivateIdentity;

    /// Basis for the callers (both arms of the Link live for 10 s).
    const BASE: Duration = Duration::from_secs(10);

    #[test]
    fn near_peer_budget_is_unchanged() {
        // We know neither the distance, nor a hop traversed, nor a single hop — all of this
        // is the former 10 s. The change has no right to touch the neighbour.
        for hops in [None, Some(0), Some(1)] {
            assert_eq!(link_proof_wait(BASE, hops), BASE, "hops = {hops:?}");
        }
    }

    #[test]
    fn far_peer_budget_grows_per_hop() {
        // 6 s/hop starts to override the floor from two hops.
        assert_eq!(link_proof_wait(BASE, Some(2)), Duration::from_secs(12));
        assert_eq!(link_proof_wait(BASE, Some(3)), Duration::from_secs(18));
        assert_eq!(link_proof_wait(BASE, Some(4)), Duration::from_secs(24));
    }

    #[test]
    fn budget_never_outlives_the_handshake_window() {
        // The ceiling holds ALL values, including hostile ones: `hops` arrives
        // from a foreign announce.
        for hops in 0u8..=u8::MAX {
            assert!(
                link_proof_wait(BASE, Some(hops)) <= crate::ratchet_session::RATCHET_PENDING_TTL,
                "hops = {hops}"
            );
        }
        assert_eq!(link_proof_wait(BASE, Some(127)), LINK_PROOF_WAIT_MAX);
    }

    /// `SIM-FIND-6` invariant: the whole LR backoff (1 + 2 + 4 = 7 s) must
    /// fit within the window at ANY distance — otherwise the retransmit would cease
    /// to be a retransmit.
    #[test]
    fn lr_retransmit_budget_fits_any_distance() {
        let backoff: Duration = crate::node::RATCHET_LR_RETRANSMIT_BASE * 7; // 1+2+4
        for hops in 0u8..=u8::MAX {
            assert!(
                link_proof_wait(BASE, Some(hops)) > backoff,
                "hops = {hops}: window {:?} does not fit backoff {backoff:?}",
                link_proof_wait(BASE, Some(hops))
            );
        }
    }

    #[test]
    fn hops_come_from_ram_first_then_disk() {
        let peer = PrivateIdentity::generate();
        let dest = peer.public().hash();
        let store = min_store::Store::open_in_memory().expect("store");
        let mut table = PathTable::new();

        // Neither there nor there — there is no distance (not "0" and not 128).
        assert_eq!(hops_to(&dest, Some(&table), Some(&store)), None);

        store
            .known_dest_upsert(&min_store::known_dest::KnownDest {
                dest_hash: dest,
                identity_pub: peer.public().stored_bytes(),
                next_hop: None,
                hops: 7,
                last_seen_ms: 0,
                prekey: None,
            })
            .expect("upsert");
        assert_eq!(hops_to(&dest, Some(&table), Some(&store)), Some(7));
        assert_eq!(hops_to(&dest, None, Some(&store)), Some(7));

        table.seed(
            dest,
            min_path::PathEntry {
                public_identity: peer.public(),
                hops: 3,
                transport_id: None,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
        assert_eq!(
            hops_to(&dest, Some(&table), Some(&store)),
            Some(3),
            "RAM is fresher than disk"
        );
    }
}
