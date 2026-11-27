// SPDX-License-Identifier: Apache-2.0
//! GROUP-ROLES S4 gate, re-cut when roles became group state: **send-side `ChangeGroupRole` →
//! role-registry commit fan-out → apply at the member** via 2 FULL
//! `node_loop` over loopback-TCP. End-to-end proof: owner
//! promotes a member, the commit of the new registry arrives, the member applies it via
//! `V`, and the role read by `F` survives a restart.
//!
//! Scenario:
//! 1. Mutual discovery Alice↔Bob.
//! 2. F4: Alice creates {Bob} → epoch=1, both sides in the group; the registry is empty,
//!    Bob's own view: Member.
//! 3. S4: Alice `ChangeGroupRole{gid, bob_dest, Admin}`.
//!    - Alice: GroupRoleChanged (self-view, commit merged locally).
//!    - Alice fans the commit out to Bob.
//!    - Bob applies the commit (`V` skips the owner's record) →
//!      GroupRoleChanged.
//! 4. Asserts (after shutdown, reopen Bob's store + restore registry):
//!    - Bob role_of(gid, bob_dest) == Admin (the role survived wire+persist).

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::{Config, TransportMode};
use min_node::group::session::GroupRegistry;
use min_node::roles::Role;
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
async fn role_change_2node_loopback_bob_promoted_to_admin() {
    let alice = PrivateIdentity::generate();
    // Bob from fixed seeds: the same identity must be re-created for
    // restore_from_store after shutdown (PrivateIdentity is not Clone).
    let bob = PrivateIdentity::from_seeds([0xB0u8; 32], [0xB1u8; 32]);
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
            name: "S4 roles".to_string(),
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

    // 3. S4: Alice ChangeGroupRole{Bob → Admin}.
    cmd_tx_a
        .send(NodeCommand::ChangeGroupRole {
            group_id: alice_gid.clone(),
            target_dest_hash: bob_dest,
            new_role: Role::Admin.to_u8(),
        })
        .await
        .unwrap();

    // 3a. Alice: GroupRoleChanged (self-view).
    wait_for(&mut eva_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupRoleChanged {
            group_id,
            target_dest_hash,
            new_role,
        } if group_id == &alice_gid
            && *target_dest_hash == bob_dest
            && *new_role == Role::Admin.to_u8() =>
        {
            Some(())
        }
        _ => None,
    })
    .await;

    // 3b. Bob: GroupRoleChanged (the registry commit applied).
    wait_for(&mut evb_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupRoleChanged {
            group_id,
            target_dest_hash,
            new_role,
        } if group_id == &alice_gid
            && *target_dest_hash == bob_dest
            && *new_role == Role::Admin.to_u8() =>
        {
            Some(())
        }
        _ => None,
    })
    .await;

    // Shutdown.
    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), ja).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;

    // 4. Persist invariant: Bob's store reopen + restore → role_table[bob]=Admin.
    let bob_store = Store::open(bob_db, None).expect("reopen bob store");
    let bob_restore = PrivateIdentity::from_seeds([0xB0u8; 32], [0xB1u8; 32]);
    let mut bob_reg = GroupRegistry::new();
    bob_reg
        .restore_from_store(&bob_restore, &bob_store)
        .expect("restore");
    assert_eq!(
        bob_reg.role_of(&alice_gid, &bob_dest),
        Some(Role::Admin),
        "S4: the role survived the wire fan-out + S3 apply + persist+restore",
    );
}
