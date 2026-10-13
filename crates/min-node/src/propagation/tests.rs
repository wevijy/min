// SPDX-License-Identifier: Apache-2.0
use super::*;
use min_identity::{Destination, PrivateIdentity};
use min_store::Store;

fn dest_hash(recipient: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&recipient.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
}

#[test]
fn ingest_stores_dedups_and_groups_by_dest() {
    let store = Store::open_in_memory().unwrap();
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let bob_d = dest_hash(&bob);
    let carol_d = dest_hash(&carol);

    let m1 = min_lxmf::build(&alice, bob_d, 1.0, b"to-bob-1");
    let m2 = min_lxmf::build(&alice, bob_d, 2.0, b"to-bob-2");
    let m3 = min_lxmf::build(&alice, carol_d, 3.0, b"to-carol");

    // Distinct received_at_ms → deterministic FIFO (secondary
    // sorting by transient_id would fire only on an equal
    // received_at_ms — hash order, not insertion order.
    assert_eq!(
        ingest_propagation_batch(&store, std::slice::from_ref(&m1), 1000, false),
        1
    );
    assert_eq!(
        ingest_propagation_batch(&store, std::slice::from_ref(&m2), 1001, false),
        1
    );
    assert_eq!(ingest_propagation_batch(&store, &[m3], 1002, false), 1);
    // Repeated ingest — dedup by transient_id, zero new.
    let dup = ingest_propagation_batch(&store, &[m1.clone(), m2.clone()], 2000, false);
    assert_eq!(dup, 0);

    // Grouping by recipient + FIFO by receive time.
    let bob_q = store.propagation_list_for_dest(&bob_d).unwrap();
    assert_eq!(bob_q.len(), 2);
    assert_eq!(bob_q[0].payload, m1); // received_at_ms 1000 < 1001
    assert_eq!(bob_q[1].payload, m2);
    assert!(bob_q[0].stamp_value.is_none()); // SEC-2 accept-all
    assert_eq!(store.propagation_list_for_dest(&carol_d).unwrap().len(), 1);
}

#[test]
fn ingest_skips_unparseable_keeps_valid() {
    let store = Store::open_in_memory().unwrap();
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let good = min_lxmf::build(&alice, dest_hash(&bob), 1.0, b"ok");
    let garbage = vec![0u8; 8]; // shorter than an LXMF header → parse Err

    let n = ingest_propagation_batch(&store, &[garbage, good.clone()], 500, false);
    assert_eq!(n, 1);
    assert_eq!(
        store
            .propagation_list_for_dest(&dest_hash(&bob))
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn enforce_stamps_drops_unstamped_messages() {
    // SEC-2: with enforce_stamps an ordinary LXMF message WITHOUT a valid
    // PoW-stamp is dropped (the last 32B are treated as the stamp,
    // the PoW almost certainly did not match). accept-all (false) — stores.
    let store = Store::open_in_memory().unwrap();
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_d = dest_hash(&bob);
    let unstamped = min_lxmf::build(&alice, bob_d, 1.0, b"no-stamp-here");

    assert_eq!(
        ingest_propagation_batch(&store, std::slice::from_ref(&unstamped), 100, true),
        0,
        "enforce=true must drop a message without a valid stamp"
    );
    assert!(store.propagation_list_for_dest(&bob_d).unwrap().is_empty());

    assert_eq!(
        ingest_propagation_batch(&store, &[unstamped], 101, false),
        1,
        "enforce=false (accept-all) stores as before"
    );
    assert_eq!(store.propagation_list_for_dest(&bob_d).unwrap().len(), 1);
}
