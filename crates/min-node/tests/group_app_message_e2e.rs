// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F5 load-bearing gate: **a group application message
//! end-to-end through two FULL `node_loop`s over REAL loopback TCP
//! sockets.**
//!
//! Mirrors `group_first_welcome_e2e.rs`, extending the F4 chain by one more
//! step — Alice sends an application message, Bob decrypts it.
//!
//! Scope cut from 3-node (advisor 2026-05-27): multi-recipient
//! consistency = distribution-layer concern = F6 territory (commit
//! fan-out with sequential add_member's). The 2-node gate proves
//! what F5 claims — encrypt/decrypt in the LXMF send path; F6 then
//! proves N-recipient consistency (`group_add_member_3node_e2e.rs`,
//! `group_5node_capstone.rs`).
//!
//! Chain:
//! - Alice (initiator) sends `CreateGroup{initial_members=[bob]}`
//! - F4-chain kp_req → kp_resp → mls_welcome → join → GroupCreated×2
//! - Alice sends `SendGroupMessage{group_id, plaintext}` → fan-out wire
//!   = ONE LXMF to Bob with `min:mls_app_msg`
//! - Bob decrypts → emits `GroupMessageReceived` with byte-equal
//!   `group_id`, `plaintext`, `sender=alice_identity_hash`.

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

fn fast_announce_config() -> Config {
    // TASK-626, class "groups": a group's members still meet by announce until TASK-596 gives them
    // their own addresses.
    let mut c = common::met_by_announce();
    c.announce.self_interval_secs = 1;
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn group_app_message_2node_loopback() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest_hash = alice_lxmf.hash;
    let bob_dest_hash = bob_lxmf.hash;

    // --- node-B (Bob) ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let addr = server.local_addr.to_string();
    let cancel_b = CancellationToken::new();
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
        store: Store::open(tmp_db("b"), None).unwrap(),
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: Some(cmd_rx_b),
    };
    let join_b = tokio::spawn(async move { node_loop(server, ctx_b).await });

    // --- node-A (Alice) ---
    let client = connect_persistent(&addr, None)
        .await
        .expect("alice connect");
    let cancel_a = CancellationToken::new();
    let (eva_tx, eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invitation without a pin became a
    // question, and the scene needs someone who answers it.
    let mut eva_rx = common::events_answering_invites(eva_rx, cmd_tx.clone());
    let alice_metrics = std::sync::Arc::new(min_node::Metrics::default());
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("a"), None).unwrap(),
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(eva_tx).with_metrics(alice_metrics.clone())),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let join_a = tokio::spawn(async move { node_loop(client, ctx_a).await });

    // 1. Mutual discovery: alice→bob path + bob→alice verify.
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == bob_dest_hash => break,
                Some(_) => continue,
                None => panic!("alice events closed before bob-announce"),
            }
        }
    })
    .await
    .expect("alice → bob path");

    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == alice_dest_hash => break,
                Some(_) => continue,
                None => panic!("bob events closed before alice-announce"),
            }
        }
    })
    .await
    .expect("bob learns alice");

    // 2. Alice: CreateGroup [bob].
    cmd_tx
        .send(NodeCommand::CreateGroup {
            name: "F5 duo".to_string(),
            initial_members: vec![bob_dest_hash],
        })
        .await
        .unwrap();

    // 3. Alice GroupCreated (owner side, before the wire).
    let alice_group_id = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::GroupCreated { group_id, .. }) => break group_id,
                Some(_) => continue,
                None => panic!("alice events closed before GroupCreated"),
            }
        }
    })
    .await
    .expect("alice GroupCreated 10s");

    // 4. Bob GroupCreated (after the kp_req/kp_resp/welcome chain).
    let bob_group_id = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::GroupCreated { group_id, .. }) => break group_id,
                Some(_) => continue,
                None => panic!("bob events closed before GroupCreated"),
            }
        }
    })
    .await
    .expect("bob GroupCreated 30s");
    assert_eq!(alice_group_id, bob_group_id, "byte-equal group_id");

    // 5. Alice: SendGroupMessage.
    let plaintext = b"hello, group from Alice".to_vec();
    cmd_tx
        .send(NodeCommand::SendGroupMessage {
            send_id: "f5-1".to_string(),
            group_id: alice_group_id.clone(),
            plaintext: plaintext.clone(),
        })
        .await
        .unwrap();

    // 6. Bob receives GroupMessageReceived.
    let bob_rx = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::GroupMessageReceived {
                    group_id,
                    sender,
                    plaintext,
                    ..
                }) => break (group_id, sender, plaintext),
                Some(_) => continue,
                None => panic!("bob events closed before GroupMessageReceived"),
            }
        }
    })
    .await
    .expect("bob GroupMessageReceived 15s");
    assert_eq!(bob_rx.0, alice_group_id, "bob: byte-equal group_id");
    // sender = the LXMF delivery-dest of the author (bound to the owner's
    // credential at join), not the identity hash (python-LXMF compat).
    assert_eq!(
        bob_rx.1,
        Some(alice_dest_hash),
        "bob: sender = alice delivery-dest"
    );
    assert_eq!(bob_rx.2, plaintext, "bob: byte-equal plaintext");

    // 7. Alice must receive SendReceipt{Delivered{Packet}} (fan-out
    //    to bob went opportunistically, as direct LXMF Min↔Min). Drain
    //    the remaining events non-blockingly.
    let receipt = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::SendReceipt { send_id, status }) if send_id == "f5-1" => {
                    break status
                }
                Some(_) => continue,
                None => panic!("alice events closed before SendReceipt"),
            }
        }
    })
    .await
    .expect("alice SendReceipt 5s");
    match receipt {
        min_node::SendStatus::Delivered { .. } => {}
        other => panic!("expected Delivered, got {other:?}"),
    }
    // TASK-170 §5: one group send spends one MLS generation.
    assert_eq!(alice_metrics.snapshot().group_mls_encrypted, 1);

    // Cleanup.
    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
}
