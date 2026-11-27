// SPDX-License-Identifier: Apache-2.0
//! FT-1 — 2-node loopback integ test for PathRequest-answer + ResolveContact.
//!
//! ## What we check
//!
//! The root cause of FT-1: a contact added via QR carries only
//! dest_hash (without a pub key). The sender cannot resolve the path/identity of the
//! recipient until its announce arrives; the periodic announce tick may
//! drift in time against the first send → the message gets parked in MISS →
//! the recipient receives nothing.
//!
//! The fix (two parts, both here):
//! - **ResolveContact** (Alice): broadcast a PathRequest to Bob on QR-add.
//! - **own-dest PathRequest-answer** (Bob): the node, on receiving a PathRequest for ITS OWN
//!   destination, answers with a self-announce (RNS semantics). Without this answer,
//!   Alice's PathRequest would go without any reaction (before: "relay-only, no
//!   response", node.rs).
//!
//! ## Test isolation
//!
//! The periodic self-announce is muted (`self_interval_secs` is huge), so that the ONLY way
//! for Alice to learn about Bob is that Bob answers the
//! PathRequest. If the tick worked, the test would pass even without the fix (a false green).
//!
//! ## Scenario
//!
//! 1. Bring up node-B (server) + node-A (client) over loopback TCP, WITHOUT
//!    periodic announces.
//! 2. Alice sends `ResolveContact{bob_dest}` → broadcast of a PathRequest.
//! 3. Bob receives the PathRequest for its own dest → answers with a self-announce.
//! 4. Assert: Alice sees `AnnounceReceived{destination_hash == bob_dest}`
//!    (path HIT) within the timeout. Without the fix — a timeout (a PathRequest without
//!    an answer, the tick did not fire).

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// Mute the periodic self-announce: only a PathRequest-answer may
/// deliver Bob's announce to Alice within the test window.
fn no_periodic_announce_config() -> Config {
    // TASK-626, class "bare address": the contact is a bare address, resolved by a path request to
    // it.
    let mut c = common::met_by_announce();
    c.announce.self_interval_secs = 3600;
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn path_request_for_own_dest_triggers_self_announce_reply() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest_hash = bob_lxmf.hash;

    // --- node-B (server) ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let bob_addr = server.local_addr.to_string();
    let store_b = Store::open(tmp_db("b"), None).unwrap();
    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: store_b,
        seconds: 0,
        config: no_periodic_announce_config(),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let join_b = tokio::spawn(async move { node_loop(server, ctx_b).await });
    // Drain Bob's events so that the channel does not fill up.
    let bdrain = tokio::spawn(async move { while evb_rx.recv().await.is_some() {} });

    // Isolation: let Bob pass the immediate announce tick WITHOUT connected
    // peers (0 receivers → skip), so that Alice does NOT hear it. After that the tick does not
    // fire for 3600 s → the only way to teach Bob = the PathRequest-answer.
    // `TEST-SLEEP-W2` (measured 2026-08-10): without it 3 of 3 — but this is **a false
    // green, not a clue**. The margin holds the scene's ISOLATION (see the header: if
    // Alice hears Bob's tick announce, the test would pass even without the fix), and
    // removing it changes the subject of the test, not only its duration.
    tokio::time::sleep(Duration::from_millis(600)).await;

    // --- node-A (client) ---
    let alice_client = connect_persistent(&bob_addr, None)
        .await
        .expect("alice connect");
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
        config: no_periodic_announce_config(),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let join_a = tokio::spawn(async move { node_loop(alice_client, ctx_a).await });

    // Let both nodes come up + establish the TCP session (peer connect).
    // `TEST-SLEEP-W2` (measured 2026-08-10): without it 3 of 3, but removing it
    // sends a PathRequest into a TCP session that is not yet established — the green
    // rests on the speed of the machine, not on an invariant.
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Alice adds Bob 'by QR': ResolveContact → broadcast PathRequest.
    cmd_tx
        .send(NodeCommand::ResolveContact {
            dest_hash: bob_dest_hash,
        })
        .await
        .expect("send ResolveContact");

    // Assert: Alice learns about Bob ONLY via the PathRequest-answer (the tick is muted).
    let saw_bob = async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == bob_dest_hash => break,
                Some(_) => continue,
                None => panic!("node-A events closed before bob announce"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), saw_bob)
        .await
        .expect("Alice must learn Bob via a PathRequest answer");

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = join_a.await;
    let _ = join_b.await;
    bdrain.abort();
}
