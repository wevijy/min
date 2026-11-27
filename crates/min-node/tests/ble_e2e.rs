// SPDX-License-Identifier: Apache-2.0
//! Step 6 S2 load-bearing gate: **two FULL `node_loop`s exchange
//! real Reticulum traffic over the BLE transport.**
//!
//! A parallel to `attachment_e2e.rs` (TCP), except that the "wire" is a mock BLE
//! (`mock_ble_pair`: fragmentation + reassembly + an identity-keyed
//! peer map over tokio mpsc, imitating the GATT chunk pipe). The emulator
//! has no BLE radio (honest boundary) → the real radio is S6
//! (2 physical devices); here we prove that Reticulum travels through
//! `BleTransportHandle` across the live `select!` of both nodes.
//!
//! Bidirectionality is proven: the two met through cards (TASK-626), so
//! A's path request for the pair's address crosses A→B and B's answer B→A
//! before the LXMF content A→B arrives byte for byte + verified. A small message ⇒ opportunistic direct
//! (without a Resource over a Link) — the focus is "BLE carries packets", not
//! the Resource (that one is proven by `attachment_e2e`, transport-agnostic).

use std::sync::atomic::Ordering;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::ble::central::CentralLinkConfig;
use min_transport::ble::handshake::LabelOrder;
use min_transport::ble::link_policy::ATT_VALUE_OVERHEAD;
use min_transport::ble::mock_gatt::{mock_gatt_pair, MockGattPair};
use min_transport::{mock_ble_pair, BleTransportHandle, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// TASK-626: the two met through cards; the library default is the app's.
fn config() -> Config {
    Config::default()
}

enum BMsg {
    Lxmf { content: Vec<u8>, verified: bool },
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lxmf_over_ble_2node_mock_pair() {
    // Mock-BLE pair: a↔b already "see" each other as connected peers
    // (PeerConnected is emitted by the relay at once); fragmentation is real.
    let pair = mock_ble_pair();
    lxmf_both_ways(pair.a, pair.b).await;
}

/// TASK-459 step 0: the same exchange over two desktop radios joined by a
/// mock GATT link — no injected `PeerConnected`, each side learns the other
/// only through the real handshake, in both RX-label orders. The chunks on
/// the mock air never exceed one ATT value (`ATT_MTU − 3`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lxmf_over_a_mock_gatt_link_in_both_label_orders() {
    const ATT_MTU: u16 = 185;
    let one_value = usize::from(ATT_MTU - ATT_VALUE_OVERHEAD);
    for label_order in [LabelOrder::BeforeChallenge, LabelOrder::AfterProof] {
        let cfg = CentralLinkConfig {
            label_order,
            ..CentralLinkConfig::default()
        };
        let MockGattPair {
            a, b, stats, link, ..
        } = mock_gatt_pair(ATT_MTU, 4096, cfg);
        lxmf_both_ways(a, b).await;
        let max_write = stats.max_write.load(Ordering::Relaxed);
        let max_notify = stats.max_notify.load(Ordering::Relaxed);
        assert!(
            max_write > 0 && max_notify > 0,
            "{label_order:?}: both directions carried chunks (write {max_write}, notify {max_notify})"
        );
        assert!(
            max_write <= one_value && max_notify <= one_value,
            "{label_order:?}: a chunk exceeded one ATT value {one_value}: write {max_write}, notify {max_notify}"
        );
        link.abort();
    }
}

/// Two full `node_loop`s over `a` and `b`, met through cards: LXMF A→B
/// byte for byte and verified.
async fn lxmf_both_ways(a: BleTransportHandle, b: BleTransportHandle) {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest_hash = bob_lxmf.hash;

    let store_a = Store::open(tmp_db("a"), None).unwrap();
    let store_b = Store::open(tmp_db("b"), None).unwrap();
    common::exchange_cards((&store_a, &alice), (&store_b, &bob));

    // --- node-B (responder) over Iface::Ble(b) ---
    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf.clone(),
        my_propagation_dest: None,
        store: store_b,
        seconds: 0,
        config: config(),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let transport_b = MultiTransport::new(vec![Iface::Ble(b)]);
    let join_b = tokio::spawn(async move { node_loop(transport_b, ctx_b).await });

    let (b_tx, mut b_rx) = mpsc::channel::<BMsg>(16);
    let bcoll = tokio::spawn(async move {
        while let Some(ev) = evb_rx.recv().await {
            if let NodeEvent::LxmfReceived {
                content, verified, ..
            } = ev
            {
                let _ = b_tx.send(BMsg::Lxmf { content, verified }).await;
            }
        }
    });

    // --- node-A (initiator) over Iface::Ble(a) ---
    let cancel_a = CancellationToken::new();
    let (eva_tx, _eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: store_a,
        seconds: 0,
        config: config(),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let transport_a = MultiTransport::new(vec![Iface::Ble(a)]);
    let join_a = tokio::spawn(async move { node_loop(transport_a, ctx_a).await });

    // 1. node-A sends a small LXMF (opportunistic direct over BLE).
    let payload = b"hello over bluetooth".to_vec();
    cmd_tx
        .send(NodeCommand::SendLxmf {
            send_id: "ble-1".to_string(),
            recipient_hash: bob_dest_hash,
            title: Vec::new(),
            content: payload.clone(),
            ttl_secs: None,
            reply_to: None,
            reply_quote: None,
            image: None,
            files: Vec::new(),
            channel_id_hex: None,
            rel_from_hex: None,
        })
        .await
        .unwrap();

    // 2. node-B assembled the LXMF byte for byte + verified.
    let (content, verified) = tokio::time::timeout(Duration::from_secs(30), async {
        match b_rx.recv().await {
            Some(BMsg::Lxmf { content, verified }) => (content, verified),
            None => panic!("node-B collector is closed"),
        }
    })
    .await
    .expect("node-B did not deliver LXMF over BLE within 30s");

    assert_eq!(content, payload, "LXMF content byte-for-byte over BLE");
    assert!(
        verified,
        "the sender's signature verified (alice known from her card)"
    );

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
    bcoll.abort();
}
