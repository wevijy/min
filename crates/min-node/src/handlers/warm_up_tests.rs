// SPDX-License-Identifier: Apache-2.0
//! ANNOUNCE-A2: the path to a peer must survive a restart regardless of whether
//! its PQ bundle has already been received. Before A2, warm-up could only read hybrid
//! (2016 B) and silently lost the path on core-only entries.
use super::*;
use min_identity::Destination;
use min_store::known_dest::KnownDest;

/// Write to `known_destinations` a row about a peer for which only
/// the core keys are known (the PQ bundle has not been requested yet).
fn seed_core_only(store: &min_store::Store, clock: Clock, peer: &PrivateIdentity) -> Destination {
    let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();
    let core_only = PublicIdentity::from_bytes(&peer.public().to_bytes()).unwrap();
    assert!(!core_only.is_pq_bound());
    store
        .known_dest_upsert(&KnownDest {
            dest_hash: dest.hash,
            identity_pub: core_only.stored_bytes(),
            next_hop: Some([0x42; ADDRESS_LEN]),
            hops: 3,
            last_seen_ms: clock.unix_ms_i64(),
            prekey: None,
        })
        .unwrap();
    dest
}

/// A2 gate: a restart with a core-only entry does NOT lose the path.
#[test]
fn warm_up_restores_path_from_core_only_record() {
    let clock = Clock::real();
    let store = min_store::Store::open_in_memory().unwrap();
    let peer = PrivateIdentity::generate();
    let dest = seed_core_only(&store, clock, &peer);

    let mut table = PathTable::new();
    warm_up_path_table(clock, &store, &mut table);

    let entry = table
        .get(&dest.hash)
        .expect("path raised from a core-only record");
    assert_eq!(entry.hops, 3);
    // TASK-625: the warmed-up entry carries no next hop; the relay learns it
    // from the next card it hears.
    // The keys match ⇒ the classic path (encryption to the peer, signature check) is ready.
    assert_eq!(entry.public_identity.to_bytes(), peer.public().to_bytes());
    // There is no PQ key, and the table says so honestly — this is the input for A4.
    assert!(!entry.is_pq_bound());
    // The address cannot be recovered from such an identity: it commits to an ML-DSA
    // pub key that we do not have. The table key is the address from the announce, not hash().
    assert_eq!(entry.identity_hash(), None);
    assert_ne!(entry.public_identity.hash(), dest.identity_hash);
}

/// Regression: a bound entry is still brought up as bound, and its address
/// is recomputed from the identity (S8c).
#[test]
fn warm_up_restores_bound_record_as_bound() {
    let clock = Clock::real();
    let store = min_store::Store::open_in_memory().unwrap();
    let peer = PrivateIdentity::generate();
    let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();
    store
        .known_dest_upsert(&KnownDest {
            dest_hash: dest.hash,
            identity_pub: peer.public().stored_bytes(),
            next_hop: None,
            hops: 1,
            last_seen_ms: clock.unix_ms_i64(),
            prekey: None,
        })
        .unwrap();

    let mut table = PathTable::new();
    warm_up_path_table(clock, &store, &mut table);

    let entry = table.get(&dest.hash).expect("path raised");
    assert!(entry.is_pq_bound());
    assert_eq!(entry.identity_hash(), Some(dest.identity_hash));
}
