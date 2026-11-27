// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F8 S1 load-bearing gate: **remove-from-existing-group through 3
//! FULL `node_loop`s over loopback TCP**, with MIN evidence of the
//! Commit fan-out (Remove) HIT-only.
//!
//! Topology (mirror of `group_add_member_3node_e2e.rs`):
//!   Bob   = TCP-server, `transport.mode=On` (relay-hub)
//!   Alice = TCP-client → Bob
//!   Carol = TCP-client → Bob
//!
//! Scenario:
//! 1. Mutual discovery Alice↔Bob↔Carol.
//! 2. F4: Alice creates {Bob} → epoch=1.
//! 3. F6 S2: Alice add Carol → epoch=2 (A+B+C).
//! 4. **F8 S1**: Alice removes Bob → epoch=3 (A+C; B is outside the group).
//!    - Alice: `GroupMemberRemoved{member=bob, new_epoch=3}`.
//!    - Carol: `GroupCommitApplied{epoch=3}` (Bob removed from her TreeKEM).
//!    - Bob: receives the Commit for remove-self; either `GroupCommitApplied`,
//!      or an apply error (sed-invariant: its session is not on epoch=3).
//!      This is third-party diagnostics; the gate invariant is below.
//! 5. Carol sends an app-msg on epoch=3:
//!    - Alice decrypts byte-equal (positive). This is the honest gate of Remove.
//!    - Bob does NOT receive it (Carol fans out only over `other_members_
//!      credentials`, in which Bob is no longer present).
//!
//! Forward secrecy + backward are proven in the unit tests `remove_member_*` in
//! `crates/min-node/src/group/session.rs` (at the crypto level via the direct
//! Session API). Here — the wire level: Commit fan-out + epoch advance.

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

fn fast_announce(relay: bool) -> Config {
    // TASK-626, class "groups": a group's members still meet by announce until TASK-596 gives them
    // their own addresses.
    let mut c = common::met_by_announce();
    c.announce.self_interval_secs = 1;
    if relay {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn remove_member_3node_loopback() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let carol_lxmf = Destination::single_input(&carol.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest = alice_lxmf.hash;
    let bob_dest = bob_lxmf.hash;
    let carol_dest = carol_lxmf.hash;

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let bob_addr = server.local_addr.to_string();

    let cancel_a = CancellationToken::new();
    let cancel_b = CancellationToken::new();
    let cancel_c = CancellationToken::new();

    // --- Bob (hub, mode=On) ---
    let (evb_tx, evb_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx_b, cmd_rx_b) = mpsc::channel::<NodeCommand>(16);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invitation without a pin became
    // a question, and the scene needs someone to answer it.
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
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invitation without a pin became
    // a question, and the scene needs someone to answer it.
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

    // --- Carol (client → Bob) ---
    let carol_client = connect_persistent(&bob_addr, None)
        .await
        .expect("carol connect");
    let (evc_tx, evc_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx_c, cmd_rx_c) = mpsc::channel::<NodeCommand>(16);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invitation without a pin became
    // a question, and the scene needs someone to answer it.
    let mut evc_rx = common::events_answering_invites(evc_rx, cmd_tx_c.clone());
    let ctx_c = NodeContext {
        clock: Default::default(),
        identity_name: "carol".to_string(),
        me: carol,
        my_lxmf_dest: carol_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("c"), None).unwrap(),
        seconds: 0,
        config: fast_announce(false),
        events_tx: Some(min_node::EventSink::test(evc_tx)),
        shutdown: Some(cancel_c.clone()),
        commands: Some(cmd_rx_c),
    };
    let tc = MultiTransport::new(vec![Iface::Client(carol_client)]);
    let jc = tokio::spawn(async move { node_loop(tc, ctx_c).await });

    // 1. Mutual discovery.
    wait_for(&mut eva_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::AnnounceReceived {
            destination_hash, ..
        } if *destination_hash == bob_dest => Some(()),
        _ => None,
    })
    .await;
    wait_for(&mut eva_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::AnnounceReceived {
            destination_hash, ..
        } if *destination_hash == carol_dest => Some(()),
        _ => None,
    })
    .await;
    wait_for(&mut evc_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::AnnounceReceived {
            destination_hash, ..
        } if *destination_hash == alice_dest => Some(()),
        _ => None,
    })
    .await;
    wait_for(&mut evb_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::AnnounceReceived {
            destination_hash, ..
        } if *destination_hash == carol_dest => Some(()),
        _ => None,
    })
    .await;

    // 2. F4: Alice creates {Bob}.
    cmd_tx_a
        .send(NodeCommand::CreateGroup {
            name: "F8 trio".to_string(),
            initial_members: vec![bob_dest],
        })
        .await
        .unwrap();
    let alice_gid = wait_for(&mut eva_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupCreated { group_id, .. } => Some(group_id.clone()),
        _ => None,
    })
    .await;
    let _bob_gid = wait_for(&mut evb_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupCreated { group_id, .. } => Some(group_id.clone()),
        _ => None,
    })
    .await;

    // 3. F6 S2: Alice add Carol.
    cmd_tx_a
        .send(NodeCommand::AddGroupMember {
            group_id: alice_gid.clone(),
            member_dest_hash: carol_dest,
        })
        .await
        .unwrap();
    // Alice/Carol/Bob emit add-events; we wait for the key one — Carol GroupCreated.
    let _carol_gid = wait_for(&mut evc_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupCreated { group_id, .. } => Some(group_id.clone()),
        _ => None,
    })
    .await;
    // Bob applied the Commit (epoch 1→2).
    wait_for(&mut evb_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupCommitApplied {
            group_id,
            new_epoch,
        } if group_id == &alice_gid => (*new_epoch == 2).then_some(()),
        _ => None,
    })
    .await;
    // Alice saw GroupMemberAdded{Carol, epoch=2}.
    wait_for(&mut eva_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupMemberAdded {
            group_id,
            member_dest_hash,
            new_epoch,
        } if group_id == &alice_gid && *member_dest_hash == carol_dest && *new_epoch == 2 => {
            Some(())
        }
        _ => None,
    })
    .await;

    // 4. F8 S1: Alice removes Bob.
    cmd_tx_a
        .send(NodeCommand::RemoveGroupMember {
            group_id: alice_gid.clone(),
            member_dest_hash: bob_dest,
        })
        .await
        .unwrap();

    // 4a. Alice: GroupMemberRemoved{bob, epoch=3}.
    let alice_removed = wait_for(&mut eva_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupMemberRemoved {
            group_id,
            member_dest_hash,
            new_epoch,
        } if group_id == &alice_gid => Some((*member_dest_hash, *new_epoch)),
        _ => None,
    })
    .await;
    assert_eq!(alice_removed.0, bob_dest);
    assert_eq!(alice_removed.1, 3, "Alice epoch 2→3 after remove Bob");

    // 4b. Carol applied the Commit (Bob removed from her TreeKEM); epoch=3.
    wait_for(&mut evc_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupCommitApplied {
            group_id,
            new_epoch,
        } if group_id == &alice_gid => (*new_epoch == 3).then_some(()),
        _ => None,
    })
    .await;

    // 5. Carol sends an app-msg on epoch=3 → Alice decrypts byte-equal.
    //    Bob's fan-out will not receive it (Carol's other_members_credentials no longer
    //    contains Bob after apply_commit). The positive end of the
    //    Remove cycle: the remaining members keep talking.
    let plaintext = b"alice & carol on epoch 3 (bob removed)".to_vec();
    cmd_tx_c
        .send(NodeCommand::SendGroupMessage {
            send_id: "f8-s1-1".to_string(),
            group_id: alice_gid.clone(),
            plaintext: plaintext.clone(),
        })
        .await
        .unwrap();

    let alice_rx = wait_for(&mut eva_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupMessageReceived {
            group_id,
            plaintext,
            ..
        } if group_id == &alice_gid => Some(plaintext.clone()),
        _ => None,
    })
    .await;
    assert_eq!(
        alice_rx, plaintext,
        "post-remove byte-equal plaintext Alice ↔ Carol"
    );

    // Cleanup.
    cancel_a.cancel();
    cancel_b.cancel();
    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), ja).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;
}
