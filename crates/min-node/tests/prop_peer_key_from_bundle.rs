// SPDX-License-Identifier: Apache-2.0
//! `PROP-PEER-KEY-FROM-BUNDLE` (F7, decision 2026-09-19): a node proves a
//! propagation node's key by pulling part A of its PQ bundle **from its
//! propagation address**, bound against the address named in its config.
//!
//! Two full `node_loop`s over a mock BLE pair. Bob is a propagation node; Alice
//! knows his `lxmf.propagation` address only core-only, the way the core-only
//! PN announce (`ANNOUNCE-A5`) leaves it: until a bundle refutes it, that
//! binding is TOFU. After the pull the record must be PQ-bound, with exactly
//! Bob's ML-DSA key, where a later peer session reads it — and must carry no
//! prekey: a propagation address serves part A only.
//!
//! Both nodes are silent on the air (`announce.rate_cap_percent = 0`), as in
//! `pq_bundle_2node_e2e`: the bundle is the only source of the PQ key.

use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, PublicIdentity};
use min_node::config::Config;
use min_node::propagation::peer::{PeerAdmission, PeerTable};
use min_node::{node_loop, Metrics, NodeCommand, NodeContext, NodeEvent};
use min_store::known_dest::KnownDest;
use min_store::Store;
use min_transport::{mock_ble_pair, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// How long to watch for a part B request after part A was bound. A part B
/// request leaves in the same step that binds part A (`recv_resource`), over
/// a Link that is already up, so on the mock pair it reaches Bob well inside
/// this window.
const NO_PART_B_WINDOW: Duration = Duration::from_secs(3);

fn silent_config() -> Config {
    let mut c = Config::default();
    c.announce.rate_cap_percent = 0.0;
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn part_a_pulled_from_propagation_address_binds_against_it() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let bob_prop = Destination::single_input(&bob.public(), "lxmf", &["propagation"]).unwrap();
    let bob_prop_hash = bob_prop.hash;
    let bob_delivery_hash = bob_lxmf.hash;
    let bob_identity_hash = bob_prop.identity_hash;
    let bob_mldsa_pub = bob.mldsa_public_bytes();
    let bob_core = PublicIdentity::from_bytes(&bob.public().to_bytes()).unwrap();
    assert!(!bob_core.is_pq_bound());
    assert_ne!(
        bob_prop_hash, bob_delivery_hash,
        "scene: the two addresses of one identity differ"
    );

    let pair = mock_ble_pair();

    // --- Bob: a propagation node ---
    let b_db = tmp_db("b");
    let store_b = Store::open(&b_db, None).unwrap();
    let cancel_b = CancellationToken::new();
    let (evb_tx, _evb_rx) = mpsc::channel::<NodeEvent>(256);
    let b_metrics = Arc::new(Metrics::default());
    let mut b_config = silent_config();
    b_config.propagation.enabled = true;
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: Some(bob_prop),
        store: store_b,
        seconds: 0,
        config: b_config,
        events_tx: Some(min_node::EventSink::test(evb_tx).with_metrics(Arc::clone(&b_metrics))),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let transport_b = MultiTransport::new(vec![Iface::Ble(pair.b)]);
    let join_b = tokio::spawn(async move { node_loop(transport_b, ctx_b).await });

    // --- Alice: knows Bob's propagation address core-only ---
    let a_db = tmp_db("a");
    let store_a = Store::open(&a_db, None).unwrap();
    store_a
        .known_dest_upsert(&KnownDest {
            dest_hash: bob_prop_hash,
            identity_pub: bob_core.stored_bytes(),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms(),
            prekey: None,
        })
        .unwrap();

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
            dest_hash: bob_prop_hash,
        })
        .await
        .unwrap();

    let bound = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::PqBundleBound { dest_hash }) => break dest_hash,
                Some(NodeEvent::PqBundleFailed { dest_hash, reason }) => {
                    panic!("pull failed for {}: {reason}", hex::encode(dest_hash))
                }
                Some(_) => continue,
                None => panic!("Alice's events closed before PqBundleBound"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| {
        let snap = b_metrics.snapshot();
        panic!(
            "Bob's propagation address did not answer part A within 30 s: \
             Bob received {} bundle requests and served {}",
            snap.pq_bundle_request_rx, snap.pq_bundle_request_served
        )
    });
    assert_eq!(bound, bob_prop_hash);

    // Part B does not exist for a propagation address: Alice must not ask for
    // it, and Bob must not serve it. Measured on Bob's side, where the request
    // would land; the window is read from Bob's counters, not Alice's silence.
    let at_bind = b_metrics.snapshot();
    let extra = tokio::time::timeout(NO_PART_B_WINDOW, async {
        loop {
            match eva_rx.recv().await {
                Some(e @ NodeEvent::PqPrekeyBound { .. })
                | Some(e @ NodeEvent::PqBundleFailed { .. }) => break e,
                Some(_) => continue,
                None => std::future::pending::<()>().await,
            }
        }
    })
    .await;
    assert!(
        extra.is_err(),
        "after part A of a propagation address nothing else may follow: {extra:?}"
    );
    let after = b_metrics.snapshot();
    assert_eq!(
        at_bind.pq_bundle_request_served, 1,
        "Bob served part A exactly once"
    );
    assert_eq!(
        after.pq_bundle_request_rx, at_bind.pq_bundle_request_rx,
        "Alice asked Bob's propagation address for part B after binding part A"
    );
    assert_eq!(
        after.pq_bundle_request_served, at_bind.pq_bundle_request_served,
        "Bob served part B for his propagation address"
    );

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(10), join_b).await;

    // Where a later peer session reads it: the disk row of the propagation
    // address, through the same accessor the node uses.
    let reopened = Store::open(&a_db, None).unwrap();
    let proved = min_node::pq_bundle_session::bound_identity_on_disk(&bob_prop_hash, &reopened)
        .expect("Bob's propagation address is PQ-bound on Alice's disk");
    assert_eq!(
        proved.mldsa_public(),
        Some(&bob_mldsa_pub),
        "the bound key is Bob's ML-DSA key"
    );
    assert_eq!(proved.hash(), bob_identity_hash);
    let row = reopened.known_dest_get(bob_prop_hash).unwrap().unwrap();
    assert_eq!(row.prekey, None, "a propagation address carries no prekey");
    assert!(
        reopened
            .known_dest_get(bob_delivery_hash)
            .unwrap()
            .is_none(),
        "the pull touched only the address it was for"
    );

    // Closing the loop with the B side: the identity Alice proved is admitted
    // by a peer table that lists Bob's propagation address.
    assert_eq!(
        PeerTable::from_config(&[bob_prop_hash], None).admit(&proved),
        PeerAdmission::Peer(bob_prop_hash)
    );
}
