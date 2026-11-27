// SPDX-License-Identifier: Apache-2.0
//! ANNOUNCE-A3b capstone: **two full `node_loop`s pull the PQ bundle over a
//! Link and bind it to the address.**
//!
//! A3a proved the codec with unit tests; here what a unit test cannot check is verified —
//! that the mechanism works over a live node: command →
//! `LinkRequest` → `LinkProof` → a 26 B request in a separate Link context →
//! a 6915 B reply as a Resource (chunks + ARQ) → a check against the address (S8c) →
//! a record in `known_destinations`.
//!
//! **Both nodes stay silent on the air** (`announce.rate_cap_percent = 0`) — this is not
//! a convenience of the test but the world model after the slim-down (A5): PQ keys
//! cannot be learned from the card; the only source is the bundle on request.
//! Without this, Alice would learn Bob's ML-DSA key from Bob's own announce, and the test
//! would prove not the right path.
//!
//! Honest boundary: 'the wire' = a mock-BLE pair (mpsc + fragmentation), the radio — 2
//! physical devices. Crypto, codecs and the whole wiring of the node here are real.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, PublicIdentity};
use min_node::config::Config;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::known_dest::KnownDest;
use min_store::Store;
use min_transport::{mock_ble_pair, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// A node that sends no announce: cap = 0% of the band ⇒ `can_send` is always false.
fn silent_config() -> Config {
    // TASK-626, class "bare address": the bundle is pulled from the owner's address and bound to
    // it.
    let mut c = common::met_by_announce();
    c.announce.rate_cap_percent = 0.0;
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pq_bundle_pull_2node_binds_peer_against_address() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest_hash = bob_lxmf.hash;
    let bob_identity_hash = bob_lxmf.identity_hash;
    let bob_mldsa_pub = bob.mldsa_public_bytes();
    let (_bob_dk, bob_seed_ek) =
        min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
    // Core-only view of Bob: what the slim card gives (X25519‖Ed25519).
    let bob_core = PublicIdentity::from_bytes(&bob.public().to_bytes()).unwrap();
    assert!(!bob_core.is_pq_bound());

    let pair = mock_ble_pair();

    // --- node-B (responding) ---
    let b_db = tmp_db("b");
    let store_b = Store::open(&b_db, None).unwrap();
    let cancel_b = CancellationToken::new();
    let (evb_tx, _evb_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: store_b,
        seconds: 0,
        config: silent_config(),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let transport_b = MultiTransport::new(vec![Iface::Ble(pair.b)]);
    let join_b = tokio::spawn(async move { node_loop(transport_b, ctx_b).await });

    // --- node-A (requesting): knows Bob ONLY core-only ---
    let a_db = tmp_db("a");
    let store_a = Store::open(&a_db, None).unwrap();
    store_a
        .known_dest_upsert(&KnownDest {
            dest_hash: bob_dest_hash,
            identity_pub: bob_core.stored_bytes(),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms(),
            prekey: None,
        })
        .unwrap();
    assert!(
        !store_a
            .known_dest_get(bob_dest_hash)
            .unwrap()
            .unwrap()
            .is_pq_bound(),
        "Alice's starting state: the path is known, no PQ keys"
    );

    let cancel_a = CancellationToken::new();
    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: store_a,
        seconds: 0,
        config: silent_config(),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let transport_a = MultiTransport::new(vec![Iface::Ble(pair.a)]);
    let join_a = tokio::spawn(async move { node_loop(transport_a, ctx_a).await });

    cmd_tx
        .send(NodeCommand::RequestPqBundle {
            dest_hash: bob_dest_hash,
        })
        .await
        .unwrap();

    let bound = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::PqBundleBound { dest_hash }) => break dest_hash,
                Some(NodeEvent::PqBundleFailed { dest_hash, reason }) => {
                    panic!("the pull failed for {}: {reason}", hex::encode(dest_hash))
                }
                Some(_) => continue,
                None => panic!("node-A events closed before PqBundleBound"),
            }
        }
    })
    .await
    .expect("Alice must bind Bob's PQ bundle");
    assert_eq!(bound, bob_dest_hash);

    // S4: the acquaintance is two-step. `PqBundleBound` = part A (the address became
    // verifiable, the session may be raised), while the offline prekey arrives in
    // part B right after — we wait for it, or the check below would race with
    // the background fetch and fail 'sometimes'.
    let prekey_bound = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::PqPrekeyBound { dest_hash }) => break dest_hash,
                Some(NodeEvent::PqBundleFailed { dest_hash, reason }) => {
                    panic!(
                        "the part-B pull failed for {}: {reason}",
                        hex::encode(dest_hash)
                    )
                }
                Some(_) => continue,
                None => panic!("node-A events closed before PqPrekeyBound"),
            }
        }
    })
    .await
    .expect("Alice must bind Bob's offline pre-key (part B)");
    assert_eq!(prekey_bound, bob_dest_hash);

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(10), join_b).await;

    // The result on disk: the peer stopped being core-only, and the keys are EXACTLY Bob's.
    // The event by itself does not prove this: it says 'the check passed', but
    // whether the result survives a restart is a question for the record.
    // PREKEY-ROTATION S2: the key Alice must hold is Bob's CURRENT slot as his
    // node persisted it — not a key derived from his identity seed.
    let bob_spk = min_ratchet::prekey_rotation::OfflinePrekeyStore::from_bytes(
        &Store::open(&b_db, None)
            .unwrap()
            .own_prekeys_load()
            .unwrap()
            .expect("Bob's node persisted its prekey slots"),
    )
    .unwrap()
    .current();
    assert_ne!(
        bob_spk.mlkem_ek, bob_seed_ek,
        "part B no longer carries the seed-derived key"
    );
    let reopened = Store::open(&a_db, None).unwrap();
    let row = reopened.known_dest_get(bob_dest_hash).unwrap().unwrap();
    assert!(row.is_pq_bound(), "Bob's record must become bound");
    assert_eq!(
        row.prekey,
        Some(min_store::known_dest::PeerPrekey {
            x25519_pub: bob_spk.x25519_pub,
            mlkem_ek: bob_spk.mlkem_ek.to_vec(),
            valid_until: bob_spk.valid_until,
        }),
        "Bob's offline pre-key is stored (input for the PQ envelope, P3-C)"
    );
    let stored = PublicIdentity::from_stored_bytes(&row.identity_pub).unwrap();
    assert_eq!(
        stored.mldsa_public(),
        Some(&bob_mldsa_pub),
        "Bob's ML-DSA key is stored"
    );
    // The closing of the address equation: the stored identity is recomputed into exactly the
    // address whose bundle we asked for.
    assert_eq!(stored.hash(), bob_identity_hash);
}
