// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F9 S2 gate: **rejoin over 2 FULL `node_loop` on top of
//! loopback-TCP**, with end-to-end proof of group_id preservation +
//! sticky `previous_membership=true` after the leave→rejoin cycle.
//!
//! Scenario:
//! 1. Mutual discovery Alice↔Bob.
//! 2. F4: Alice creates {Bob} → epoch=1, both sides are in the group.
//! 3. F8 S2: Bob `LeaveGroup` → Bob tombstone (prev=true), Alice
//!    receives a `GroupMemberLeft` UI hint.
//! 4. F8 S1 (simulation of the UI auto-remove from F9-honest-boundary): Alice
//!    `RemoveGroupMember{bob_dest}` → MLS Commit, frees Bob's leaf slot
//!    (otherwise openmls rejects a duplicate signature key on re-add).
//! 5. F8/F4: Alice `AddGroupMember{bob_dest}` → kp_req/kp_resp/Welcome →
//!    Bob receives GroupCreated again for the same `group_id`.
//! 6. Asserts (after graceful shutdown, reopen Bob's store):
//!    - `row.group_id == original alice_gid` (group_id preserved).
//!    - `row.previous_membership == true` (sticky F9-S1).
//!    - `row.blob.is_empty() == false` (rejoin overwrote the tombstone).
//!
//! Carry `[F9-auto-remove-on-mls-left]`: real production auto-remove
//! by incoming `min:mls_left` is not yet done — this test imitates it
//! with an explicit `NodeCommand::RemoveGroupMember`. When auto-remove appears
//! at the node_loop level, the test will work without the explicit Alice command.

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
async fn rejoin_2node_loopback_group_id_preserved_prev_sticky() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest = alice_lxmf.hash;
    let bob_dest = bob_lxmf.hash;

    let bob_db = tmp_db("b");
    let alice_db = tmp_db("a");

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let bob_addr = server.local_addr.to_string();

    let cancel_a = CancellationToken::new();
    let cancel_b = CancellationToken::new();

    // --- Bob (server) ---
    let (evb_tx, evb_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx_b, cmd_rx_b) = mpsc::channel::<NodeCommand>(16);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invite without a pin became
    // a question, and the scene needs someone to answer it.
    let mut evb_rx = common::events_answering_invites(evb_rx, cmd_tx_b.clone());
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: Store::open(bob_db.clone(), None).unwrap(),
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
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invite without a pin became
    // a question, and the scene needs someone to answer it.
    let mut eva_rx = common::events_answering_invites(eva_rx, cmd_tx_a.clone());
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: Store::open(alice_db.clone(), None).unwrap(),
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

    // 2. F4: Alice creates {Bob} → epoch=1.
    cmd_tx_a
        .send(NodeCommand::CreateGroup {
            name: "F9-S2 rejoin".to_string(),
            initial_members: vec![bob_dest],
        })
        .await
        .unwrap();
    let (alice_gid, alice_first_prev) = wait_for(&mut eva_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupCreated {
            group_id,
            previous_membership,
            ..
        } => Some((group_id.clone(), *previous_membership)),
        _ => None,
    })
    .await;
    assert!(
        !alice_first_prev,
        "F11-S1: owner-path create_group ⇒ previous_membership=false",
    );
    let bob_first_prev = wait_for(&mut evb_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupCreated {
            group_id,
            previous_membership,
            ..
        } if group_id == &alice_gid => Some(*previous_membership),
        _ => None,
    })
    .await;
    assert!(
        !bob_first_prev,
        "F11-S1: Bob fresh-join (first Welcome) => previous_membership=false",
    );

    // 3. F8 S2: Bob LeaveGroup.
    cmd_tx_b
        .send(NodeCommand::LeaveGroup {
            group_id: alice_gid.clone(),
        })
        .await
        .unwrap();
    wait_for(&mut evb_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupLeft { group_id } if group_id == &alice_gid => Some(()),
        _ => None,
    })
    .await;
    wait_for(&mut eva_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupMemberLeft { group_id, .. } if group_id == &alice_gid => Some(()),
        _ => None,
    })
    .await;

    // 4. Simulating the UI auto-remove (F9-honest-boundary): Alice immediately
    //    RemoveGroupMember Bob, to free the leaf slot for re-add.
    cmd_tx_a
        .send(NodeCommand::RemoveGroupMember {
            group_id: alice_gid.clone(),
            member_dest_hash: bob_dest,
        })
        .await
        .unwrap();
    wait_for(&mut eva_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupMemberRemoved { group_id, .. } if group_id == &alice_gid => Some(()),
        _ => None,
    })
    .await;

    // 5. Alice re-invite Bob.
    cmd_tx_a
        .send(NodeCommand::AddGroupMember {
            group_id: alice_gid.clone(),
            member_dest_hash: bob_dest,
        })
        .await
        .unwrap();
    // Bob GroupCreated (rejoin) — a repeated event for the same gid.
    // F11-S1: previous_membership=true (sticky from the F9 tombstone).
    let bob_rejoin_prev = wait_for(&mut evb_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupCreated {
            group_id,
            previous_membership,
            ..
        } if group_id == &alice_gid => Some(*previous_membership),
        _ => None,
    })
    .await;
    assert!(
        bob_rejoin_prev,
        "F11-S1: Bob rejoin Welcome ⇒ previous_membership=true (sticky F9)",
    );

    // Shutdown — release Store connections so reopen runs without contention.
    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), ja).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;

    // 6. F9 invariants: reopen Bob's store and check the sticky flag.
    let bob_store = Store::open(bob_db, None).expect("reopen bob store");
    let bob_row = bob_store
        .mls_group_load(&alice_gid)
        .expect("load")
        .expect("Bob's row remained after rejoin");

    // group_id preservation (trivially by construction — the Welcome with the same
    // gid; but the explicit assert documents the invariant).
    // The comparison via load-key already proves it; we add an explicit length check.
    assert!(
        !bob_row.blob.is_empty(),
        "blob is non-empty — the rejoin overwrote the tombstone"
    );
    assert!(
        bob_row.previous_membership,
        "F9 sticky: previous_membership=true PRESERVED across leave→rejoin"
    );
}
