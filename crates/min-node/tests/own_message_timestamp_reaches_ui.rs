// SPDX-License-Identifier: Apache-2.0
//! TASK-419 / TASK-417 AC#3: **the author's UI learns the wire timestamp of its
//! own 1:1 message**, so a peer's reaction finds its target and the message
//! menu offers React and Delete.
//!
//! The UI keys reactions and deletion on `ChatMsg.lxmfTimestampF64`, and for a
//! fresh outgoing message the only carrier of that value is
//! `NodeEvent::OutboxLxmfTimestampSet` (the UI's own clock differs from the
//! node's by milliseconds). The phone round 2026-10-19 showed reactions visible
//! at the reactor and absent at the author: the event was emitted only by the
//! channel-post path, while every 1:1 body goes the secure path.
//!
//! # Scene
//!
//! Two full `node_loop`s over loopback TCP, as in `ratchet_e2e.rs`. Alice sends
//! two plain `SendLxmf` texts to Bob:
//! * `q-1` before any session exists — the **queued** branch: the body waits in
//!   `pending_secure_send` and goes out on the flush after auto-establish;
//! * `q-2` after the session is up — the **immediate** branch.
//!
//! Which branch each send took is proven, not assumed: `q-1` must precede
//! Alice's `SecureSessionEstablished`, `q-2` must follow it.
//!
//! Bob then reacts to `q-1` by the timestamp he received. The assertion is the
//! UI contract: the timestamp Alice's UI was told for `q-1` equals the target
//! of the `ReactionApplied { side: Theirs }` she receives, bit for bit.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::{ReactionSide, Store};
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// Window for each awaited step; the default-flip scene fits in a few seconds.
const STEP: Duration = Duration::from_secs(20);

fn fast_announce_config() -> Config {
    let mut c = common::met_by_announce();
    c.announce.self_interval_secs = 1;
    c
}

/// Waits on `rx` for the first event `pick` maps to `Some`, recording every
/// event name on the way into `seen` (the execution log of the scene).
async fn wait_for<R>(
    rx: &mut mpsc::Receiver<NodeEvent>,
    seen: &mut Vec<String>,
    what: &str,
    mut pick: impl FnMut(&NodeEvent) -> Option<R>,
) -> R {
    let fut = async {
        loop {
            let ev = rx.recv().await.expect("event channel closed");
            seen.push(label(&ev));
            if let Some(r) = pick(&ev) {
                return r;
            }
        }
    };
    match tokio::time::timeout(STEP, fut).await {
        Ok(r) => r,
        Err(_) => panic!("timed out waiting for {what}; seen: {seen:?}"),
    }
}

/// A short name for the execution log; bodies and addresses stay out of it.
fn label(ev: &NodeEvent) -> String {
    match ev {
        NodeEvent::OutboxLxmfTimestampSet { send_id, .. } => format!("TsSet({send_id})"),
        NodeEvent::SendReceipt { send_id, status } => format!("Receipt({send_id},{status:?})"),
        NodeEvent::SecureSessionEstablished { .. } => "SecureEstablished".into(),
        NodeEvent::LxmfReceived { .. } => "LxmfReceived".into(),
        NodeEvent::ReactionApplied { side, count, .. } => format!("Reaction({side:?},{count})"),
        _ => "other".into(),
    }
}

fn send(send_id: &str, to: [u8; min_identity::ADDRESS_LEN], body: &[u8]) -> NodeCommand {
    NodeCommand::SendLxmf {
        send_id: send_id.to_string(),
        recipient_hash: to,
        title: Vec::new(),
        content: body.to_vec(),
        ttl_secs: None,
        reply_to: None,
        reply_quote: None,
        image: None,
        files: Vec::new(),
        channel_id_hex: None,
        rel_from_hex: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn author_ui_gets_the_wire_timestamp_of_a_secure_1to1_text() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest = alice_lxmf.hash;
    let bob_dest = bob_lxmf.hash;

    // --- node-B (responder) ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr.to_string();
    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmdb_tx, cmdb_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("ts-b"), None).unwrap(),
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: Some(cmdb_rx),
    };
    let join_b = tokio::spawn(async move { node_loop(server, ctx_b).await });

    // --- node-A (initiator) ---
    let client = connect_persistent(&addr, None).await.expect("connect");
    let cancel_a = CancellationToken::new();
    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmda_tx, cmda_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("ts-a"), None).unwrap(),
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmda_rx),
    };
    let join_a = tokio::spawn(async move { node_loop(client, ctx_a).await });

    let mut a_seen = Vec::new();
    let mut b_seen = Vec::new();

    // Paths both ways: Alice must reach Bob, and Bob's reaction must reach Alice.
    wait_for(&mut eva_rx, &mut a_seen, "bob's announce at alice", |ev| {
        matches!(ev, NodeEvent::AnnounceReceived { destination_hash, .. }
            if *destination_hash == bob_dest)
        .then_some(())
    })
    .await;
    wait_for(&mut evb_rx, &mut b_seen, "alice's announce at bob", |ev| {
        matches!(ev, NodeEvent::AnnounceReceived { destination_hash, .. }
            if *destination_hash == alice_dest)
        .then_some(())
    })
    .await;

    // --- q-1: no session yet ⇒ the queued branch. ---
    cmda_tx
        .send(send("q-1", bob_dest, b"queued text"))
        .await
        .unwrap();
    let mut ts_q1: Option<f64> = None;
    wait_for(
        &mut eva_rx,
        &mut a_seen,
        "alice's auto-established session",
        |ev| {
            if let NodeEvent::OutboxLxmfTimestampSet { send_id, ts_f64 } = ev {
                if send_id == "q-1" {
                    ts_q1 = Some(*ts_f64);
                }
            }
            matches!(ev, NodeEvent::SecureSessionEstablished { dest_hash, .. }
            if *dest_hash == bob_dest)
            .then_some(())
        },
    )
    .await;
    let wire_q1 = wait_for(&mut evb_rx, &mut b_seen, "q-1 at bob", |ev| match ev {
        NodeEvent::LxmfReceived {
            content, timestamp, ..
        } if content == b"queued text" => Some(*timestamp),
        _ => None,
    })
    .await;
    let ts_q1 = ts_q1.unwrap_or_else(|| {
        panic!("queued branch: alice's UI was never told q-1's timestamp; seen: {a_seen:?}")
    });
    assert_eq!(
        ts_q1.to_bits(),
        wire_q1.to_bits(),
        "queued branch: the UI's timestamp is the one that went on the wire"
    );

    // --- q-2: the session is up ⇒ the immediate branch. ---
    cmda_tx
        .send(send("q-2", bob_dest, b"immediate text"))
        .await
        .unwrap();
    let ts_q2 = wait_for(
        &mut eva_rx,
        &mut a_seen,
        "q-2 timestamp at alice",
        |ev| match ev {
            NodeEvent::OutboxLxmfTimestampSet { send_id, ts_f64 } if send_id == "q-2" => {
                Some(*ts_f64)
            }
            _ => None,
        },
    )
    .await;
    let wire_q2 = wait_for(&mut evb_rx, &mut b_seen, "q-2 at bob", |ev| match ev {
        NodeEvent::LxmfReceived {
            content, timestamp, ..
        } if content == b"immediate text" => Some(*timestamp),
        _ => None,
    })
    .await;
    assert_eq!(
        ts_q2.to_bits(),
        wire_q2.to_bits(),
        "immediate branch: the UI's timestamp is the one that went on the wire"
    );

    // --- Bob reacts to q-1 by the timestamp he received. ---
    cmdb_tx
        .send(NodeCommand::SendReaction {
            peer_hash: alice_dest,
            target_ts_f64: wire_q1,
            emoji: "🔥".to_string(),
        })
        .await
        .unwrap();
    let (target, count) =
        wait_for(
            &mut eva_rx,
            &mut a_seen,
            "bob's reaction at alice",
            |ev| match ev {
                NodeEvent::ReactionApplied {
                    side: ReactionSide::Theirs,
                    target_ts_f64,
                    count,
                    ..
                } => Some((*target_ts_f64, *count)),
                _ => None,
            },
        )
        .await;
    assert_eq!(count, 1, "the reaction landed on alice's outbox row");
    assert_eq!(
        target.to_bits(),
        ts_q1.to_bits(),
        "the reaction's target is exactly the timestamp the author's UI holds for q-1"
    );

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
}
