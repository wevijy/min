// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F4 load-bearing gate: **group creation + the first Welcome
//! end-to-end through two FULL `node_loop`s over REAL loopback TCP
//! sockets.**
//!
//! Mirror of `attachment_e2e.rs` for F4 wire integration:
//! - Alice (initiator) sends `NodeCommand::CreateGroup{initial_members=[bob]}`
//! - node-A creates the MLS group and emits `GroupCreated{members=[me]}`
//! - node-A wire-shoots `min:kp_req` → Bob
//! - Bob receives `kp_req` and replies with `min:kp_resp` carrying a fresh KeyPackage
//! - Alice receives `kp_resp` → `Session::add_member` → save_cas +
//!   wire-shoots `min:mls_welcome` → Bob
//! - Bob receives `mls_welcome` → `Session::join_from_welcome` → save +
//!   emits `GroupCreated{members=[alice, me]}`
//! - **Assert:** both sides see `GroupCreated` with a **byte-equal
//!   `group_id`** — proof that the group_id survives the Welcome wire
//!   round-trip and both sides read the same MLS group state.
//!
//! The encrypt/decrypt capability is proven in `group::session::tests::
//! full_2node_create_kp_welcome_flow` (direct registry API), not repeated
//! here (capability ≠ wire integrity; these are different test axes).

use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, Metrics, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

fn fast_announce_config() -> Config {
    // TASK-626, class "groups": a group's members still meet by announce until TASK-596 gives them
    // their own addresses.
    let mut c = common::met_by_announce();
    c.announce.self_interval_secs = 1;
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn group_create_kp_welcome_2node_loopback() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest_hash = alice_lxmf.hash;
    let bob_dest_hash = bob_lxmf.hash;

    // --- node-B (Bob): TCP server + node_loop (responder) ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr.to_string();
    let store_b = Store::open(tmp_db("b"), None).unwrap();
    let cancel_b = CancellationToken::new();
    // `FLAKY-KP-WELCOME-2NODE`: the counter of dropped events at Bob. The scene is
    // green in isolation and fails roughly once per full run, and until now the failure
    // carried no discriminator: `emit` **drops** a `GroupCreated` when the band overflows
    // (`Band::Droppable`, `node/event_sink.rs:629`; the drop itself is at
    // `:689`) and prints only a `warn!`, which is not visible under `cargo test`.
    // So the step-4 timeout read as "the kp/welcome chain did not arrive", although
    // the same timeout looks like "it arrived, but the event was discarded".
    //
    // The counter fixes nothing and does not change the scene's behaviour — it makes the NEXT
    // failure diagnosable: a non-zero `dropped` names the cause, a zero one
    // rules it out.
    let b_metrics = Arc::new(Metrics::default());
    let (evb_tx, evb_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx_b, cmd_rx_b) = mpsc::channel::<NodeCommand>(16);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invitation without a pin became a
    // question, and the scene needs someone who answers it.
    let mut evb_rx = common::events_answering_invites(evb_rx, cmd_tx_b.clone());
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf.clone(),
        my_propagation_dest: None,
        store: store_b,
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(evb_tx).with_metrics(Arc::clone(&b_metrics))),
        shutdown: Some(cancel_b.clone()),
        commands: Some(cmd_rx_b),
    };
    let join_b = tokio::spawn(async move { node_loop(server, ctx_b).await });

    // node-B collector: forwards the alice announce + GroupCreated.
    enum BMsg {
        AliceAnnounced,
        BobGroupCreated { group_id: Vec<u8> },
    }
    let (b_tx, mut b_rx) = mpsc::channel::<BMsg>(16);
    let bcoll = tokio::spawn(async move {
        while let Some(ev) = evb_rx.recv().await {
            match ev {
                NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } if destination_hash == alice_dest_hash => {
                    let _ = b_tx.send(BMsg::AliceAnnounced).await;
                }
                NodeEvent::GroupCreated { group_id, .. } => {
                    let _ = b_tx.send(BMsg::BobGroupCreated { group_id }).await;
                }
                _ => {}
            }
        }
    });

    // --- node-A (Alice): TCP client + node_loop (initiator) ---
    let client = connect_persistent(&addr, None).await.expect("connect");
    let store_a = Store::open(tmp_db("a"), None).unwrap();
    let cancel_a = CancellationToken::new();
    let (eva_tx, eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invitation without a pin became a
    // question, and the scene needs someone who answers it.
    let mut eva_rx = common::events_answering_invites(eva_rx, cmd_tx.clone());
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: store_a,
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let join_a = tokio::spawn(async move { node_loop(client, ctx_a).await });

    // 1. Wait for mutual announces (the Alice→Bob HIT precondition for the kp_req send).
    let saw_bob_at_alice = async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == bob_dest_hash => break,
                Some(_) => continue,
                None => panic!("node-A events closed before bob-announce"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(15), saw_bob_at_alice)
        .await
        .expect("node-A must receive the announce from Bob (path HIT)");

    let saw_alice_at_bob = async {
        match b_rx.recv().await {
            Some(BMsg::AliceAnnounced) => {}
            Some(BMsg::BobGroupCreated { .. }) => {
                panic!("Bob's GroupCreated before CreateGroup was sent?!")
            }
            None => panic!("node-B collector closed before alice-announce"),
        }
    };
    tokio::time::timeout(Duration::from_secs(15), saw_alice_at_bob)
        .await
        .expect("node-B must receive the announce from Alice (verify)");

    let _ = alice_dest_hash; // used implicitly via the bob-side announce

    // 2. Alice: NodeCommand::CreateGroup{name, initial_members=[bob]}.
    cmd_tx
        .send(NodeCommand::CreateGroup {
            name: "Alice's test group".to_string(),
            initial_members: vec![bob_dest_hash],
        })
        .await
        .unwrap();

    // 3. Alice must receive GroupCreated{members=[me]} (owner-side
    //    emit before the wire exchange). We store group_id for comparison with Bob.
    let alice_group_id = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::GroupCreated { group_id, .. }) => break group_id,
                Some(_) => continue,
                None => panic!("node-A events closed before GroupCreated"),
            }
        }
    })
    .await
    .expect("node-A did not emit GroupCreated within 10s");
    assert!(!alice_group_id.is_empty(), "non-empty group_id");

    // 4. Bob must, after kp_req↔kp_resp↔welcome, see GroupCreated
    //    with the same group_id. Drain the announces.
    let bob_group_id = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match b_rx.recv().await {
                Some(BMsg::BobGroupCreated { group_id }) => break group_id,
                Some(BMsg::AliceAnnounced) => continue,
                None => panic!("node-B collector closed before GroupCreated"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| {
        let snap = b_metrics.snapshot();
        panic!(
            "node-B did not receive GroupCreated within 30s (kp_req/kp_resp/welcome chain); \
             events dropped at Bob: {} — a non-zero value means the event \
             ARRIVED and was discarded by a full lane, not that the chain failed",
            snap.dropped
        )
    });

    // 5. The main gate: byte-equal group_id.
    assert_eq!(
        alice_group_id, bob_group_id,
        "both nodes must see the same MLS group_id after the wire round-trip"
    );

    // Cleanup.
    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
    let _ = bcoll.await;
}
