// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F8 S2 gate: **leave-group over 2 FULL `node_loop`s over
//! loopback TCP**, with a MIN proof of the `min:mls_left` UI hint.
//!
//! Scenario:
//! 1. Mutual discovery Alice↔Bob.
//! 2. F4: Alice creates {Bob} → epoch=1, both sides in the group.
//! 3. F8 S2: Alice `LeaveGroup`:
//!    - Alice: GroupLeft{group_id}. The local entry is dropped.
//!    - Alice → Bob `min:mls_left` LXMF hint opportunistic.
//!    - Bob: NodeEvent::GroupMemberLeft{group_id, member_dest_hash=alice}.
//!      Bob does NOT advance the MLS epoch (native SelfRemove is unavailable —
//!      carry F8-mls-self-remove-propose); UI hint only.
//!
//! Honest boundary: the receiver does NOT remove Alice's leaf automatically.
//! Bob will keep encrypting messages to Alice's leaf (Alice will not
//! receive them — her leave is local). Until the owner-driven Remove (F8 S1) the MLS
//! state of the others is asymmetric. Documented in the LeaveGroup event.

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
async fn leave_group_2node_loopback() {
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

    // 2. F4: Alice creates {Bob} → epoch=1.
    cmd_tx_a
        .send(NodeCommand::CreateGroup {
            name: "F8-S2 pair".to_string(),
            initial_members: vec![bob_dest],
        })
        .await
        .unwrap();
    let alice_gid = wait_for(&mut eva_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupCreated { group_id, .. } => Some(group_id.clone()),
        _ => None,
    })
    .await;
    wait_for(&mut evb_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupCreated { group_id, .. } if group_id == &alice_gid => Some(()),
        _ => None,
    })
    .await;

    // 3. F8 S2: Alice LeaveGroup.
    cmd_tx_a
        .send(NodeCommand::LeaveGroup {
            group_id: alice_gid.clone(),
        })
        .await
        .unwrap();

    // 3a. Alice: GroupLeft (self).
    wait_for(&mut eva_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupLeft { group_id } if group_id == &alice_gid => Some(()),
        _ => None,
    })
    .await;

    // 3b. Bob: GroupMemberLeft (UI hint, sender=alice identity hash).
    // NB: member_identity_hash != LXMF delivery dest_hash; see the event
    // doc-comment.
    let (bob_seen_gid, bob_seen_member) = wait_for(&mut evb_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupMemberLeft {
            group_id,
            member_identity_hash,
        } if group_id == &alice_gid => Some((group_id.clone(), *member_identity_hash)),
        _ => None,
    })
    .await;
    assert_eq!(bob_seen_gid, alice_gid);
    // member = the delivery dest of the one who left (source_hash, python-LXMF compat),
    // not the identity hash.
    assert_eq!(bob_seen_member, alice_dest);

    // Cleanup.
    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), ja).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;
}
