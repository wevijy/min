// SPDX-License-Identifier: Apache-2.0
//! `GROUP-FABRICATED-IN-OWNERS-NAME` §5.6, the third-round correction by the
//! refuter.
//!
//! The document justifies the safety of removing a slot with the phrase 'a verified
//! (hybrid) row is never removed by the method — the condition sits in the SQL itself'.
//! That is true of `known_dest_forget_unverified`; it is not true of `PathTable::remove`,
//! which is an unconditional `HashMap::remove`. For the refuter this was a reading of
//! two functions, not a run; here it becomes a run.
//!
//! **Pre-registration of both outcomes.** Both readings are printed, not a
//! verdict:
//!
//! | seeded | row after | path after |
//! |---|---|---|
//! | hybrid (`HYBRID_PUBLIC_LEN` = 2016 B) | stays | stays |
//! | core-only (`CORE_PUBLIC_LEN` = 64 B) | removed | removed |
//!
//! **Evidence of execution.** Both arms read the state BEFORE and AFTER, on
//! both carriers: 2 carriers × 2 moments × 2 arms = 8 readings, none of them 'did not fail'.
//! The core-only arm is not 'for completeness': without it the fix 'never remove anything'
//! would pass the hybrid arm entirely.

use super::*;
use min_identity::{CORE_PUBLIC_LEN, HYBRID_PUBLIC_LEN};
use min_store::known_dest::KnownDest;

/// Scene: a `known_destinations` row plus a `PathTable` entry for the same
/// address. `verified` selects the width of `identity_pub`.
fn scene(verified: bool) -> (min_store::Store, PathTable, [u8; ADDRESS_LEN]) {
    let peer = PrivateIdentity::generate();
    let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"])
        .expect("lxmf dest")
        .hash;
    let identity_pub = if verified {
        peer.public().stored_bytes()
    } else {
        peer.public().to_bytes().to_vec()
    };
    assert_eq!(
        identity_pub.len(),
        if verified {
            HYBRID_PUBLIC_LEN
        } else {
            CORE_PUBLIC_LEN
        },
        "scene not built: seeded record has the wrong verification level",
    );

    let store = min_store::Store::open_in_memory().expect("store");
    store
        .known_dest_upsert(&KnownDest {
            dest_hash: dest,
            identity_pub: identity_pub.clone(),
            next_hop: Some([0x11; ADDRESS_LEN]),
            hops: 1,
            last_seen_ms: 1_000,
            prekey: None,
        })
        .expect("known_dest_upsert");

    let mut table = PathTable::new();
    table.seed(
        dest,
        min_path::PathEntry {
            public_identity: PublicIdentity::from_stored_bytes(&identity_pub)
                .expect("stored bytes round-trip"),
            hops: 1,
            transport_id: Some([0x11; ADDRESS_LEN]),
            app_data: Vec::new(),
            last_seen: std::time::Instant::now(),
            announce_wire: None,
        },
    );
    (store, table, dest)
}

fn row_len(store: &min_store::Store, dest: [u8; ADDRESS_LEN]) -> Option<usize> {
    store
        .known_dest_get(dest)
        .expect("known_dest_get")
        .map(|kd| kd.identity_pub.len())
}

#[test]
fn an_unverified_slot_is_dropped_from_both_carriers() {
    let (store, mut table, dest) = scene(false);
    let before = (row_len(&store, dest), table.get(&dest).is_some());
    let verdict = drop_unverified_slot(&store, &mut table, dest);
    let after = (row_len(&store, dest), table.get(&dest).is_some());
    println!("core-only: before={before:?} verdict={verdict:?} after={after:?}");

    assert_eq!(
        before,
        (Some(CORE_PUBLIC_LEN), true),
        "scene not built: no unverified record on one of the carriers",
    );
    assert_eq!(verdict, (true, true));
    assert_eq!(after, (None, false), "unverified slot survived removal");
}

#[test]
fn a_verified_slot_keeps_both_its_row_and_its_path() {
    let (store, mut table, dest) = scene(true);
    let before = (row_len(&store, dest), table.get(&dest).is_some());
    let verdict = drop_unverified_slot(&store, &mut table, dest);
    let after = (row_len(&store, dest), table.get(&dest).is_some());
    println!("hybrid: before={before:?} verdict={verdict:?} after={after:?}");

    assert_eq!(
        before,
        (Some(HYBRID_PUBLIC_LEN), true),
        "scene not built: no verified record on one of the carriers",
    );
    assert_eq!(verdict, (false, false));
    assert_eq!(
        after,
        (Some(HYBRID_PUBLIC_LEN), true),
        "an address bound by a PQ bundle had its carrier removed — exactly what the rule \
                promises not to do",
    );
}
