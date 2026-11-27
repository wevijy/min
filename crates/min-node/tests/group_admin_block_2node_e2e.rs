// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F10 S3 gate: **admin-block over 2 FULL `node_loop`s over
//! loopback TCP**, an end-to-end proof of the block→reject→unblock→add flow.
//!
//! Scenario:
//! 1. Mutual discovery Alice↔Bob.
//! 2. Alice creates group {} (without initial members).
//! 3. Alice BlockGroupMember{Bob_dest} → GroupMemberBlocked{inserted=true}.
//! 4. Alice AddGroupMember{Bob_dest} → GroupMemberBlockedReject (NOT
//!    GroupMemberAdded; the kp_req fan-out does not happen).
//! 5. Alice UnblockGroupMember{Bob_dest} → GroupMemberUnblocked{removed=true}.
//! 6. Alice AddGroupMember{Bob_dest} → now GroupMemberAdded (kp_req
//!    fan-out → kp_resp → Welcome → Bob GroupCreated).
//!
//! The block is NOT per-node-local: GROUP-ROLES S6c distributes the action, signed
//! as a `min:member_block`, and reconciles the per-target copies with an LWW register. This scene
//! checks the local effect of the block (kp_req / add_member); wire sync is
//! covered by separate tests in `group/session.rs`.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{connect_persistent, serve, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::{tmp_db, E2E_STAGE_TIMEOUT};

fn fast_announce(server: bool) -> Config {
    // TASK-626, class "groups": a group's members still meet by announce until TASK-596 gives them
    // their own addresses.
    let mut c = common::met_by_announce();
    c.announce.self_interval_secs = 1;
    if server {
        c.transport.mode = TransportMode::On;
    }
    c
}

async fn wait_for<F, T>(rx: &mut mpsc::Receiver<NodeEvent>, timeout: Duration, mut pick: F) -> T
where
    F: FnMut(&NodeEvent) -> Option<T>,
{
    tokio::time::timeout(timeout, async {
        loop {
            match rx.recv().await {
                Some(ev) => {
                    if let Some(t) = pick(&ev) {
                        return t;
                    }
                }
                None => panic!("events channel closed"),
            }
        }
    })
    .await
    .expect("event timeout")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admin_block_2node_loopback_reject_then_unblock_then_add() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest = alice_lxmf.hash;
    let bob_dest = bob_lxmf.hash;

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let bob_addr = server.local_addr.to_string();

    let cancel_a = CancellationToken::new();
    let cancel_b = CancellationToken::new();

    // --- Bob (server) ---
    let (evb_tx, evb_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx_b, cmd_rx_b) = mpsc::channel::<NodeCommand>(16);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invitation without a pin became a
    // question, and the scene needs someone who answers it.
    let mut evb_rx = common::events_answering_invites(evb_rx, cmd_tx_b.clone());
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("b"), None).unwrap(),
        seconds: 0,
        config: fast_announce(true),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: Some(cmd_rx_b),
    };
    let tb = MultiTransport::new(vec![Iface::Server(server)]);
    let jb = tokio::spawn(async move { node_loop(tb, ctx_b).await });

    // --- Alice (client → Bob) ---
    let alice_client = connect_persistent(&bob_addr, None)
        .await
        .expect("alice connect");
    let (eva_tx, eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx_a, cmd_rx_a) = mpsc::channel::<NodeCommand>(16);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invitation without a pin became a
    // question, and the scene needs someone who answers it.
    let mut eva_rx = common::events_answering_invites(eva_rx, cmd_tx_a.clone());
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("a"), None).unwrap(),
        seconds: 0,
        config: fast_announce(false),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx_a),
    };
    let ta = MultiTransport::new(vec![Iface::Client(alice_client)]);
    let ja = tokio::spawn(async move { node_loop(ta, ctx_a).await });

    // 1. Mutual discovery.
    wait_for(&mut eva_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::AnnounceReceived {
            destination_hash, ..
        } if *destination_hash == bob_dest => Some(()),
        _ => None,
    })
    .await;
    wait_for(&mut evb_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::AnnounceReceived {
            destination_hash, ..
        } if *destination_hash == alice_dest => Some(()),
        _ => None,
    })
    .await;

    // 2. Alice creates empty group.
    cmd_tx_a
        .send(NodeCommand::CreateGroup {
            name: "F10-S3 block".to_string(),
            initial_members: vec![],
        })
        .await
        .unwrap();
    let alice_gid = wait_for(&mut eva_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupCreated { group_id, .. } => Some(group_id.clone()),
        _ => None,
    })
    .await;

    // 3. Alice blocks Bob.
    cmd_tx_a
        .send(NodeCommand::BlockGroupMember {
            group_id: alice_gid.clone(),
            member_dest_hash: bob_dest,
        })
        .await
        .unwrap();
    let inserted = wait_for(&mut eva_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupMemberBlocked {
            group_id,
            member_dest_hash,
            inserted,
        } if group_id == &alice_gid && *member_dest_hash == bob_dest => Some(*inserted),
        _ => None,
    })
    .await;
    assert!(inserted, "first block => inserted=true");

    // 4. Alice AddGroupMember(Bob) → GroupMemberBlockedReject.
    cmd_tx_a
        .send(NodeCommand::AddGroupMember {
            group_id: alice_gid.clone(),
            member_dest_hash: bob_dest,
        })
        .await
        .unwrap();
    wait_for(&mut eva_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupMemberBlockedReject {
            group_id,
            member_dest_hash,
        } if group_id == &alice_gid && *member_dest_hash == bob_dest => Some(()),
        _ => None,
    })
    .await;

    // 5. Alice unblocks Bob.
    cmd_tx_a
        .send(NodeCommand::UnblockGroupMember {
            group_id: alice_gid.clone(),
            member_dest_hash: bob_dest,
        })
        .await
        .unwrap();
    let removed = wait_for(&mut eva_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupMemberUnblocked {
            group_id,
            member_dest_hash,
            removed,
        } if group_id == &alice_gid && *member_dest_hash == bob_dest => Some(*removed),
        _ => None,
    })
    .await;
    assert!(removed, "first unblock => removed=true");

    // 6. Alice AddGroupMember(Bob) now succeeds — Bob GroupCreated.
    cmd_tx_a
        .send(NodeCommand::AddGroupMember {
            group_id: alice_gid.clone(),
            member_dest_hash: bob_dest,
        })
        .await
        .unwrap();
    wait_for(&mut evb_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupCreated { group_id, .. } if group_id == &alice_gid => Some(()),
        _ => None,
    })
    .await;

    // Cleanup.
    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), ja).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;
}
