// SPDX-License-Identifier: Apache-2.0
//! PQ-BODY-1 **P2-A.2**: propagation **delivery** leg switched single-packet →
//! **Link+Resource** with **delete-on-proof**. It proves the full round trip:
//! the propagation node C, holding a stored opaque envelope for an offline recipient B,
//! when B comes online (its Announce), initiates a **direct Link** to B and
//! uploads the envelope via a **Resource**, and deletes the stored record ONLY on
//! the recipient's Resource proof (not optimistically on broadcast).
//!
//! Topology (2 full `node_loop`s over loopback TCP, mirror of
//! `two_node_loopback_persist.rs`):
//!   node-C = TCP-server `node_loop`, `my_propagation_dest = Some(C.prop)`,
//!            `propagation.enabled`, store pre-seeded with the envelope for B.
//!   node-B = TCP-client `node_loop`, `my_lxmf_dest = B.delivery`. Self-
//!            announces (fast config) → C triggers the delivery; answers on
//!            the inbound LR (responder-LP) and accepts the Resource, sends the proof.
//!
//! B cannot open the envelope (opaque `0xC0`; `open_offline_envelope` = P3-D) —
//! but it sends the Resource proof upon assembly, which triggers the delete on C.
//! Assert: after the round trip C's queue for B is empty (delete-on-proof fired).

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::events::LinkRole;
use min_node::{node_loop, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// TASK-626, class "announce" for Bob and "permanent address" for node C:
/// the storage node pushes Bob's mail on Bob's announce, and it is a service
/// that announces and answers on its permanent address. The app's client
/// pulls instead (`propagation_pull_e2e.rs`).
fn fast_announce_config() -> Config {
    let mut c = common::met_by_announce();
    c.announce.self_interval_secs = 1;
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn propagation_delivery_resource_deletes_on_proof() {
    let bob = PrivateIdentity::generate(); // B — the offline recipient (later online)
    let alice = PrivateIdentity::generate(); // A — the original sender (of the envelope)
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest = bob_lxmf.hash;

    // A large (multi-part) opaque envelope A→B — forces the Resource to slice it
    // (models the size of a PQ envelope ver=3; delivery is envelope-agnostic).
    let big = vec![0x5Au8; 3000];
    let lxmf_raw = min_lxmf::build(&alice, bob_dest, 1_700.0, &big);
    let (_dk, ek) = min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
    let envelope = min_ratchet::offline_envelope::seal_offline_envelope(
        &bob_dest,
        &bob.public().encryption_pub_bytes(),
        &ek,
        &lxmf_raw,
    )
    .expect("seal ver=3 envelope");
    let tid = min_lxmf::transient_id(&lxmf_raw);
    assert_eq!(envelope[0], 0xC0, "seal_offline_envelope → 0xC0 prefix");
    assert!(
        envelope.len() > 1500,
        "envelope multi-part: {}",
        envelope.len()
    );

    // --- node-C: propagation node (server), pre-seeded with the envelope for B ---
    let c_db = tmp_db("c");
    {
        let s = Store::open(&c_db, None).unwrap();
        assert!(s
            .propagation_store(&tid, &bob_dest, &envelope, 1000, None)
            .unwrap());
    }
    let node = PrivateIdentity::generate();
    let c_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let c_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"]).unwrap();
    let mut c_config = fast_announce_config();
    c_config.propagation.enabled = true;

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let c_addr = server.local_addr.to_string();
    let cancel_c = CancellationToken::new();
    let (evc_tx, mut evc_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_c = NodeContext {
        clock: Default::default(),
        identity_name: "node-c".to_string(),
        me: node,
        my_lxmf_dest: c_lxmf,
        my_propagation_dest: Some(c_prop),
        store: Store::open(&c_db, None).unwrap(),
        seconds: 0,
        config: c_config,
        events_tx: Some(min_node::EventSink::test(evc_tx)),
        shutdown: Some(cancel_c.clone()),
        commands: None,
    };
    let jc = tokio::spawn(async move { node_loop(server, ctx_c).await });

    // --- node-B: recipient (client), self-announces → C triggers delivery ---
    let b_db = tmp_db("b");
    let cancel_b = CancellationToken::new();
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: Store::open(&b_db, None).unwrap(),
        seconds: 0,
        config: fast_announce_config(),
        events_tx: None,
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let b_client = connect_persistent(&c_addr, None)
        .await
        .expect("bob connect to C");
    let jb = tokio::spawn(async move { node_loop(b_client, ctx_b).await });

    // C initiates a delivery-Link to B on its Announce → LinkEstablished{Initiator}.
    // C is a clean propagation node, its only initiator-Link = delivery.
    let wait_link = async {
        loop {
            match evc_rx.recv().await {
                Some(NodeEvent::LinkEstablished {
                    role: LinkRole::Initiator,
                    ..
                }) => {
                    break;
                }
                Some(_) => continue,
                None => panic!("C events closed before the delivery LinkEstablished"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), wait_link)
        .await
        .expect("C raised a delivery Link to B (LR/LP round-trip)");

    // The Resource ADV→REQ→parts→proof goes right after Link-up (loopback multi-part
    // < 1 s); we give a generous settle margin for proof→delete before removing C.
    // `TEST-SLEEP-W2` (measured 2026-08-10): NOT cargo cult — without it **0 of 3**,
    // that is a deterministic failure. The most expensive sleep of the inventory (3 s)
    // turned out to be also the most needed one.
    tokio::time::sleep(Duration::from_secs(3)).await;

    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;

    // Delete-on-proof: after a confirmed Resource delivery C's queue is empty.
    let store_c = Store::open(&c_db, None).unwrap();
    let q = store_c
        .propagation_list_for_dest(&bob_dest)
        .expect("propagation_list_for_dest");
    assert!(
        q.is_empty(),
        "delete-on-proof: the envelope was deleted after the recipient's Resource proof (left {})",
        q.len()
    );
    // `PROP-SEEN-TABLE`: the live delete-on-proof site records the id as seen,
    // so the same envelope coming back later is a duplicate, not new mail.
    assert!(
        store_c.propagation_seen_contains(&tid).unwrap(),
        "delete-on-proof did not record the delivered id in propagation_seen"
    );

    std::fs::remove_dir_all(c_db.parent().unwrap()).ok();
    std::fs::remove_dir_all(b_db.parent().unwrap()).ok();
}
