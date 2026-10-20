// SPDX-License-Identifier: Apache-2.0
//! Step 4.5 Phase 3 Slice 2 + **PQ-BODY-1 P1b fail-closed boundary**.
//!
//! BEFORE P1b: client-side NoPath for 1-1 → propagation fallback (X25519 envelope
//! to the propagation node for store-and-forward). AFTER the default flip a 1-1 body no longer
//! leaves via opportunistic/propagation (X25519 = harvest-now, red-line
//! PQ-BODY-1): 1-1 is routed via secure MLS, and an offline recipient (no path)
//! ⇒ the secure Link does not come up ⇒ **fail-closed** (the message waits in the queue for
//! establishment, and NO propagation envelope is written). Propagation store-and-forward for
//! secure 1-1 = carry (needs a PQ-SINGLE envelope, P3). Here we gate that, even with a
//! CONFIGURED propagation node, the 1-1 body does NOT leak in an X25519 envelope.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::handlers::build_self_announce;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent, SendStatus};
use min_store::Store;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

struct MemTransport {
    rx: mpsc::Receiver<TransportEvent>,
}
impl Transport for MemTransport {
    async fn broadcast(&self, _b: Vec<u8>) -> usize {
        0
    }
    async fn broadcast_except(&self, _e: TransportAddr, _b: Vec<u8>) -> usize {
        0
    }
    async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        self.rx.recv().await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nopath_1to1_fail_closed_no_propagation_leak() {
    let dir = std::env::temp_dir().join(format!(
        "min-prop-client-{}-{}",
        std::process::id(),
        min_store::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("messages.db");

    let client = PrivateIdentity::generate();
    let client_pub = client.public();
    let node = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let client_lxmf = Destination::single_input(&client_pub, "lxmf", &["delivery"]).unwrap();
    let node_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

    let mut config = Config::default();
    config.pathfinder.request_timeout_secs = 1;
    config.pathfinder.retry_grace_secs = 0;
    config.pathfinder.retry_jitter_ms = 0;
    config.pathfinder.retries = 0;
    config.propagation.node_dest_hex = Some(hex::encode(node_prop.hash));

    // C-S2 SEC-3: bob_pub is known to the sender via the persistent `known_dest`
    // (a cached announce from a previous session), BUT without an active path
    // (path_table empty, GC'd after offline). The sender lookup in node.rs tries
    // path_table → misses → falls back to store.known_dest.
    let store = Store::open(&db, None).unwrap();
    // last_seen_ms older than DEFAULT_PATH_TTL (7 days) — warm_up_path_table
    // will NOT load this entry into the active path_table (stale), but the `recipient_pub`-
    // lookup in node.rs reads it directly from the persistent known_dest.
    store
        .known_dest_upsert(&min_store::known_dest::KnownDest {
            dest_hash: bob_lxmf.hash,
            // S8c: known_dest.identity_pub is persisted as hybrid (2016 B);
            // the recipient_pub lookup reads it via from_hybrid_bytes.
            identity_pub: bob.public_hybrid_bytes(),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms() - 8 * 24 * 60 * 60 * 1000,
            prekey: None,
        })
        .unwrap();
    let cancel = CancellationToken::new();
    let (ev_tx, mut ev_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let (tr_tx, tr_rx) = mpsc::channel::<TransportEvent>(16);
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "client".to_string(),
        me: client,
        my_lxmf_dest: client_lxmf,
        my_propagation_dest: None, // the client is NOT a node
        store,
        seconds: 0,
        config,
        events_tx: Some(min_node::EventSink::test(ev_tx)),
        shutdown: Some(cancel.clone()),
        commands: Some(cmd_rx),
    };
    let join = tokio::spawn(async move { node_loop(MemTransport { rx: tr_rx }, ctx).await });

    // The node announces its own lxmf.propagation dest → the client's path_table learns
    // its pubkey (the fallback precondition).
    let node_ann = build_self_announce(&node, b"node", &node_prop, min_node::Clock::real());
    tr_tx
        .send(TransportEvent::Packet {
            from: TransportAddr::Tcp("127.0.0.1:7".parse().unwrap()),
            packet: Box::new(IncomingPacket::Announce(node_ann)),
        })
        .await
        .unwrap();
    // `TEST-SLEEP-W2` (measured 2026-08-10): without it 3 of 3, but the removal
    // counts the assert before the announce is processed — green at machine speed.
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Send to bob — it NEVER announced in this session (only the
    // persistent known_dest holds its pubkey) → pathfinder MISS → exhaust.
    let send_id = "client-1".to_string();
    cmd_tx
        .send(NodeCommand::SendLxmf {
            send_id: send_id.clone(),
            recipient_hash: bob_lxmf.hash,
            title: Vec::new(),
            content: b"offline hi".to_vec(),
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

    // P1b fail-closed: there must be NO propagation Sending. We expect Queued
    // (the message was accepted by secure routing into the establish queue); NOT Sending,
    // NOT Delivered — otherwise the 1-1 body would leak via opportunistic/propagation.
    let mut saw_queued = false;
    for _ in 0..6 {
        let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(1), ev_rx.recv()).await else {
            continue;
        };
        if let NodeEvent::SendReceipt {
            send_id: ref s,
            ref status,
        } = ev
        {
            if s != &send_id {
                continue;
            }
            match status {
                SendStatus::Queued => saw_queued = true,
                SendStatus::Sending | SendStatus::Delivered { .. } => panic!(
                    "P1b fail-closed violated: the 1-1 body left ({status:?}) with an offline recipient \
                     (opportunistic/propagation leak)"
                ),
                _ => {}
            }
        }
    }
    assert!(saw_queued, "secure routing must queue the 1-1 (Queued)");

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), join).await;

    // FAIL-CLOSED GUARANTEE: despite the CONFIGURED propagation node, the
    // outbox row does NOT contain an X25519 propagation envelope — the payload is EMPTY
    // (P1b persist: the secure body is held in memory until establish; nothing
    // went out on the wire). Previously this was DataPacket{dest=node_prop}.
    let s2 = Store::open(&db, None).unwrap();
    let rows = s2.outbox_list(100).unwrap();
    let row = rows
        .iter()
        .find(|r| r.send_id.as_deref() == Some(send_id.as_str()))
        .expect("outbox row for send_id");
    assert!(
        row.payload.is_empty(),
        "P1b fail-closed violated: the outbox holds a propagation/opportunistic payload \
         for the 1-1 body (expected empty — secure is held in memory until establish)"
    );
    assert_eq!(
        row.dest_hash, bob_lxmf.hash,
        "dest_hash = the original recipient"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nopath_1to1_no_node_fail_closed_no_leak() {
    // P1b: no node_dest_hex, no path → the 1-1 body is fail-closed (Queued in the queue for
    // secure establish, NOT propagation, NOT opportunistic). Previously
    // this was Failed{NoPath}; now fail-closed = Queued + empty outbox
    // (regression insurance: the 1-1 body does NOT leak onto the wire without a secure session).
    let dir = std::env::temp_dir().join(format!(
        "min-prop-client-nofb-{}-{}",
        std::process::id(),
        min_store::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("messages.db");

    let client = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let client_lxmf = Destination::single_input(&client.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

    let mut config = Config::default();
    config.pathfinder.request_timeout_secs = 1;
    config.pathfinder.retry_grace_secs = 0;
    config.pathfinder.retry_jitter_ms = 0;
    config.pathfinder.retries = 0;
    // node_dest_hex is NOT set.

    let store = Store::open(&db, None).unwrap();
    let cancel = CancellationToken::new();
    let (ev_tx, mut ev_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let (_tr_tx, tr_rx) = mpsc::channel::<TransportEvent>(16);
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "client".to_string(),
        me: client,
        my_lxmf_dest: client_lxmf,
        my_propagation_dest: None,
        store,
        seconds: 0,
        config,
        events_tx: Some(min_node::EventSink::test(ev_tx)),
        shutdown: Some(cancel.clone()),
        commands: Some(cmd_rx),
    };
    let join = tokio::spawn(async move { node_loop(MemTransport { rx: tr_rx }, ctx).await });

    let send_id = "nofb-1".to_string();
    cmd_tx
        .send(NodeCommand::SendLxmf {
            send_id: send_id.clone(),
            recipient_hash: bob_lxmf.hash,
            title: Vec::new(),
            content: b"x".to_vec(),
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

    // P1b fail-closed: the 1-1 body was accepted into the queue (Queued), did NOT leak to the wire
    // (no Sending/Delivered — there is no secure session, no opportunistic
    // fallback). Eventual Failed (establish timeout) is a separate TTL mechanism.
    let mut saw_queued = false;
    for _ in 0..6 {
        let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(1), ev_rx.recv()).await else {
            continue;
        };
        if let NodeEvent::SendReceipt {
            send_id: ref s,
            ref status,
        } = ev
        {
            if s != &send_id {
                continue;
            }
            match status {
                SendStatus::Queued => saw_queued = true,
                SendStatus::Sending | SendStatus::Delivered { .. } => {
                    panic!("P1b fail-closed violated: the 1-1 body left ({status:?}) without a secure session")
                }
                _ => {}
            }
        }
    }
    assert!(saw_queued, "secure routing must queue the 1-1 (Queued)");

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), join).await;

    // Outbox row is empty (the secure body is held in memory until establish; nothing went
    // onto the wire) — fail-closed for the 1-1 body without a secure session.
    let s2 = Store::open(&db, None).unwrap();
    let row = s2
        .outbox_list(100)
        .unwrap()
        .into_iter()
        .find(|r| r.send_id.as_deref() == Some(send_id.as_str()))
        .expect("outbox row for send_id");
    assert!(
        row.payload.is_empty(),
        "P1b fail-closed violated: the outbox holds a payload for the 1-1 body without a secure session"
    );

    std::fs::remove_dir_all(&dir).ok();
}
