// SPDX-License-Identifier: Apache-2.0
//! S6-A4c capstone, flipped by `LINK-PQ-UPGRADE` (§10, Q2): **two full
//! `node_loop`s, and the pre-auth PQ `LinkRequest` goes unanswered.**
//!
//! The wiring is the one the capstone proved: `NodeCommand::InitiatePqLink` →
//! LR fragmentation → transport → `IncomingPacket::PreauthFragment` →
//! PreauthGuard reassembly. The responder side of that handshake is disabled
//! in the node — it did PQ work for any source before authentication (up to 8
//! answers a second, ×2.99 amplification) — and Links get PQ from the in-Link
//! upgrade instead (`LINK-PQ-UPGRADE`).
//!
//! The arm counts that the LR reached the disabled responder
//! (`pq_link_responder_disabled = 1`), so "no LinkEstablished" is read after
//! the path ran, not instead of it. Turning the responder back on turns the
//! counter's wait red.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use std::sync::Arc;

use min_node::{node_loop, Metrics, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{mock_ble_pair, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn preauth_pq_link_request_is_not_answered() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let bob_pub64 = bob.public().to_bytes();
    let bob_mldsa_pub = bob.mldsa_public_bytes();
    let bob_dest_hash = bob_lxmf.hash;

    let pair = mock_ble_pair();

    // --- node-B (responder) ---
    let store_b = Store::open(tmp_db("b"), None).unwrap();
    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let metrics_b = Arc::new(Metrics::default());
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf.clone(),
        my_propagation_dest: None,
        store: store_b,
        seconds: 0,
        config: Config::default(),
        events_tx: Some(min_node::EventSink::test(evb_tx).with_metrics(Arc::clone(&metrics_b))),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let transport_b = MultiTransport::new(vec![Iface::Ble(pair.b)]);
    let join_b = tokio::spawn(async move { node_loop(transport_b, ctx_b).await });

    // --- node-A (initiator) ---
    let store_a = Store::open(tmp_db("a"), None).unwrap();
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
        config: Config::default(),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let transport_a = MultiTransport::new(vec![Iface::Ble(pair.a)]);
    let join_a = tokio::spawn(async move { node_loop(transport_a, ctx_a).await });

    // node-A initiates a PQ-Link to bob (responder_pub64 = bob long-term,
    // responder_mldsa_pub = bob bound ML-DSA; in reality they are resolved from the announce/
    // path table — given here directly). S8c-6: bound ML-DSA pub ⇒ the initiator verifies the
    // ML-DSA signature of the LP against it (the full anti-PQ theatre path via node_loop).
    cmd_tx
        .send(NodeCommand::InitiatePqLink {
            dest_hash: bob_dest_hash,
            responder_pub64: bob_pub64,
            responder_mldsa_pub: Some(Box::new(bob_mldsa_pub)),
        })
        .await
        .unwrap();

    // node-B reassembles the LR and refuses it: the count is the proof the
    // path ran.
    tokio::time::timeout(Duration::from_secs(20), async {
        while metrics_b.snapshot().pq_link_responder_disabled == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the pre-auth LR must reach node-B's disabled responder");
    assert_eq!(metrics_b.snapshot().pq_link_responder_disabled, 1);

    // The refusal and any LinkEstablished would come from the same step, so
    // node-B's lane already holds whatever that step emitted. node-A could
    // only establish on a LinkProof, and none was sent.
    tokio::time::sleep(Duration::from_millis(500)).await;
    for (name, rx) in [("node-B", &mut evb_rx), ("node-A", &mut eva_rx)] {
        while let Ok(ev) = rx.try_recv() {
            assert!(
                !matches!(ev, NodeEvent::LinkEstablished { .. }),
                "{name} established a Link from a pre-auth handshake: {ev:?}"
            );
        }
    }

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
}
