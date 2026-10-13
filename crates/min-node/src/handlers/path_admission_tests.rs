// SPDX-License-Identifier: Apache-2.0
//! Path-acceptance rules we did not have, while RNS has them in one
//! condition with the table write (`Transport.py:1731-1740`).
use super::*;
use min_identity::Destination;
use min_packet::AnnouncePacket;
use min_store::known_dest::KnownDest;

fn announce_with_hops(id: &PrivateIdentity, hops: u8) -> (AnnouncePacket, Destination) {
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    let mut a = AnnouncePacket::build(id, &dest, crate::handlers::past_stamp(0x31), b"x");
    a.hops = hops;
    (a, dest)
}

/// `PATH-RECORD-HAS-NO-HOPS-CEILING`: the relay dropped at `MAX_HOPS`, while path
/// acceptance wrote the entry for any `hops` up to 255 — there was only one defence.
///
/// A counter-check on the same scene (`hops` exactly at the ceiling) passes, so the red
/// is about the ceiling, not about broken acceptance.
#[test]
fn announce_beyond_the_hop_ceiling_is_not_recorded() {
    let clock = Clock::real();
    let store = min_store::Store::open_in_memory().unwrap();
    let peer = PrivateIdentity::generate();

    let (over, over_dest) = announce_with_hops(&peer, u8::MAX);
    let mut table = PathTable::new();
    assert!(
        handle_incoming_announce(clock, &over, &mut table, Some(&store)).is_none(),
        "hops = 255 beyond the ceiling — the path must not be written"
    );
    assert!(table.get(&over_dest.hash).is_none());
    assert_eq!(
        store.known_dest_load_all().unwrap().len(),
        0,
        "such a record does not go to disk either"
    );

    let other = PrivateIdentity::generate();
    let (at_limit, at_dest) = announce_with_hops(&other, crate::relay::MAX_HOPS);
    assert!(
        handle_incoming_announce(clock, &at_limit, &mut table, Some(&store)).is_some(),
        "exactly at the ceiling — accepted"
    );
    assert!(table.get(&at_dest.hash).is_some());
}

/// `PATH-WARMUP-UNORDERED-OVER-CAP`: when there are more rows on disk than the RAM
/// ceiling, startup must keep the MOST RECENT ones, not arbitrary ones.
/// Before the fix every entry got the same `last_seen`, and
/// `min_by_key` picked among equals by the `HashMap` iteration order.
#[test]
fn warm_up_over_cap_keeps_the_freshest_paths() {
    let clock = Clock::real();
    let store = min_store::Store::open_in_memory().unwrap();
    let now_ms = clock.unix_ms_i64();
    // 6 entries, ages differ by minutes; the RAM ceiling is 4.
    let mut dests = Vec::new();
    for i in 0..6u8 {
        let peer = PrivateIdentity::generate();
        let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();
        let core_only = PublicIdentity::from_bytes(&peer.public().to_bytes()).unwrap();
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: dest.hash,
                identity_pub: core_only.stored_bytes(),
                next_hop: None,
                hops: i,
                // i = 0 is the oldest, i = 5 is the freshest.
                last_seen_ms: now_ms - (6 - i as i64) * 60_000,
                prekey: None,
            })
            .unwrap();
        dests.push(dest);
    }
    assert_eq!(
        store.known_dest_load_all().unwrap().len(),
        6,
        "execution proof: there really are six rows on disk"
    );

    let mut table = PathTable::with_cap(4);
    warm_up_path_table(clock, &store, &mut table);

    assert_eq!(table.len(), 4, "the ceiling is respected");
    for (i, dest) in dests.iter().enumerate() {
        let kept = table.get(&dest.hash).is_some();
        assert_eq!(
            kept,
            i >= 2,
            "record #{i} (age {} min) — kept = {kept}, but should be {}",
            6 - i,
            i >= 2
        );
    }
}

/// `KNOWN-DEST-NEVER-PURGED`: an expired row is now not only
/// skipped on read, but also removed from disk.
#[test]
fn warm_up_prunes_expired_rows_from_disk() {
    let clock = Clock::real();
    let store = min_store::Store::open_in_memory().unwrap();
    let now_ms = clock.unix_ms_i64();
    let ttl_ms = min_path::DEFAULT_PATH_TTL.as_millis() as i64;
    let stale_peer = PrivateIdentity::generate();
    let live_peer = PrivateIdentity::generate();
    for (peer, last_seen_ms) in [
        (&stale_peer, now_ms - ttl_ms - 60_000),
        (&live_peer, now_ms),
    ] {
        let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();
        let core_only = PublicIdentity::from_bytes(&peer.public().to_bytes()).unwrap();
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: dest.hash,
                identity_pub: core_only.stored_bytes(),
                next_hop: None,
                hops: 1,
                last_seen_ms,
                prekey: None,
            })
            .unwrap();
    }
    assert_eq!(store.known_dest_load_all().unwrap().len(), 2);

    let mut table = PathTable::new();
    warm_up_path_table(clock, &store, &mut table);

    let left = store.known_dest_load_all().unwrap();
    assert_eq!(left.len(), 1, "expired row deleted, not skipped");
    let live_dest = Destination::single_input(&live_peer.public(), "lxmf", &["delivery"]).unwrap();
    assert_eq!(left[0].dest_hash, live_dest.hash);
}
