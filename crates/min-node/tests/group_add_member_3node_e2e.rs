// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F6 S2 load-bearing gate: **add-to-existing-group over 3
//! FULL `node_loop`s on loopback TCP**, with a MIN proof
//! commit fan-out HIT-only.
//!
//! Topology (mirror of the `ble_relay_e2e.rs` pattern):
//!   Bob   = TCP-server, `transport.mode=On` (relay-hub)
//!   Alice = TCP-client → Bob
//!   Carol = TCP-client → Bob
//!
//! Alice ↔ Carol communicate VIA the Bob relay (Bob retransmits foreign
//! packets in mode=On). There is no direct Alice↔Carol link — and that is exactly what
//! S2 needs: the Commit fan-out from Alice goes opportunistically; Bob receives its own
//! commit directly (he is Alice's direct peer); Carol receives the welcome
//! via the relay (Bob).
//!
//! Chain:
//! 1. Mutual discovery Alice↔Bob↔Carol via announce.
//! 2. F4: Alice creates{Bob} → kp_req→kp_resp→welcome → Alice+Bob on
//!    epoch=1.
//! 3. F6 S2: Alice `AddGroupMember(group_id, carol_dest)`:
//!    - Alice → Carol kp_req (via the Bob relay)
//!    - Carol → Alice kp_resp (via the Bob relay)
//!    - Alice `handle_kp_response` → add_member (epoch 1→2):
//!      Welcome to Carol (via relay), Commit to Bob (direct peer).
//!    - Carol receives Welcome → GroupCreated on epoch 2.
//!    - Bob receives Commit → apply_commit → GroupCommitApplied on
//!      epoch 2.
//!    - Alice receives GroupMemberAdded{new_epoch=2}.
//! 4. Carol `SendGroupMessage("hi from carol")`:
//!    - per-member fan-out: Carol→Alice (via relay) + Carol→Bob
//!      (via relay; Bob = Carol's direct peer).
//!    - Alice + Bob receive GroupMessageReceived with byte-equal
//!      plaintext.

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

/// Like `wait_for`, but with the stage name in the panic. Without it a timeout in
/// a multi-step test says only "something did not arrive" (mirror
/// `group_5node_scale`).
async fn wait_for_stage<F, T>(
    rx: &mut mpsc::Receiver<NodeEvent>,
    timeout: Duration,
    stage: &str,
    mut pick: F,
) -> T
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
                None => panic!("events channel closed at stage: {stage}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("event timeout at stage: {stage}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn add_member_3node_loopback() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let carol_lxmf = Destination::single_input(&carol.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest = alice_lxmf.hash;
    let bob_dest = bob_lxmf.hash;
    let carol_dest = carol_lxmf.hash;

    // Bob = hub-relay
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let bob_addr = server.local_addr.to_string();

    let cancel_a = CancellationToken::new();
    let cancel_b = CancellationToken::new();
    let cancel_c = CancellationToken::new();

    // --- Bob (hub, mode=On) ---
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

    // --- Carol (client → Bob) ---
    let carol_client = connect_persistent(&bob_addr, None)
        .await
        .expect("carol connect");
    let (evc_tx, evc_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx_c, cmd_rx_c) = mpsc::channel::<NodeCommand>(16);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invitation without a pin became a
    // question, and the scene needs someone who answers it.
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

    // 1. Mutual discovery: drain the announces one by one (each future
    //    holds &mut receiver — 4 cannot be created at once; await
    //    first releases the borrow). Timeouts are generous — the workspace test
    //    run in parallel with other TCP-loopback tests (ble_relay,
    //    attachment, etc.) is heavy for CI.
    wait_for_stage(
        &mut eva_rx,
        E2E_STAGE_TIMEOUT,
        "discovery-a-bob",
        |ev| match ev {
            NodeEvent::AnnounceReceived {
                destination_hash, ..
            } if *destination_hash == bob_dest => Some(()),
            _ => None,
        },
    )
    .await;
    wait_for_stage(
        &mut eva_rx,
        E2E_STAGE_TIMEOUT,
        "discovery-a-carol",
        |ev| match ev {
            NodeEvent::AnnounceReceived {
                destination_hash, ..
            } if *destination_hash == carol_dest => Some(()),
            _ => None,
        },
    )
    .await;
    wait_for_stage(
        &mut evc_rx,
        E2E_STAGE_TIMEOUT,
        "discovery-c-alice",
        |ev| match ev {
            NodeEvent::AnnounceReceived {
                destination_hash, ..
            } if *destination_hash == alice_dest => Some(()),
            _ => None,
        },
    )
    .await;
    wait_for_stage(
        &mut evb_rx,
        E2E_STAGE_TIMEOUT,
        "discovery-b-alice",
        |ev| match ev {
            NodeEvent::AnnounceReceived {
                destination_hash, ..
            } if *destination_hash == carol_dest => Some(()),
            _ => None,
        },
    )
    .await;

    // 2. F4: Alice creates {Bob}.
    cmd_tx_a
        .send(NodeCommand::CreateGroup {
            name: "F6 trio".to_string(),
            initial_members: vec![bob_dest],
        })
        .await
        .unwrap();

    let alice_group_id = wait_for_stage(
        &mut eva_rx,
        E2E_STAGE_TIMEOUT,
        "GroupCreated on alice",
        |ev| match ev {
            NodeEvent::GroupCreated { group_id, .. } => Some(group_id.clone()),
            _ => None,
        },
    )
    .await;
    let bob_group_id = wait_for_stage(
        &mut evb_rx,
        E2E_STAGE_TIMEOUT,
        "GroupCreated on bob",
        |ev| match ev {
            NodeEvent::GroupCreated { group_id, .. } => Some(group_id.clone()),
            _ => None,
        },
    )
    .await;
    assert_eq!(alice_group_id, bob_group_id, "F4 byte-equal group_id");

    // 3. F6 S2: Alice add Carol.
    cmd_tx_a
        .send(NodeCommand::AddGroupMember {
            group_id: alice_group_id.clone(),
            member_dest_hash: carol_dest,
        })
        .await
        .unwrap();

    // Parallel outcomes:
    // (a) Alice: GroupMemberAdded{member=carol, new_epoch=2}
    // (b) Carol: GroupCreated{group_id}
    // (c) Bob: GroupCommitApplied{group_id, new_epoch=2}
    // Filter by member==carol_dest — discards the earlier
    // GroupMemberAdded(bob, epoch=1) from the F4 chain (on Alice's stream it is emitted
    // too; the kp_resp arm is the single point for both adds).
    let alice_added = wait_for_stage(
        &mut eva_rx,
        E2E_STAGE_TIMEOUT,
        "GroupMemberAdded(carol) on alice",
        |ev| match ev {
            NodeEvent::GroupMemberAdded {
                group_id,
                member_dest_hash,
                new_epoch,
            } if *member_dest_hash == carol_dest => {
                Some((group_id.clone(), *member_dest_hash, *new_epoch))
            }
            _ => None,
        },
    )
    .await;
    assert_eq!(alice_added.0, alice_group_id);
    assert_eq!(alice_added.1, carol_dest);
    assert_eq!(alice_added.2, 2, "Alice epoch 1→2 after add Carol");

    let carol_group_id = wait_for_stage(
        &mut evc_rx,
        E2E_STAGE_TIMEOUT,
        "GroupCreated on carol",
        |ev| match ev {
            NodeEvent::GroupCreated { group_id, .. } => Some(group_id.clone()),
            _ => None,
        },
    )
    .await;
    assert_eq!(carol_group_id, alice_group_id, "Carol byte-equal group_id");

    let bob_committed = wait_for_stage(
        &mut evb_rx,
        E2E_STAGE_TIMEOUT,
        "GroupCommitApplied on bob",
        |ev| match ev {
            NodeEvent::GroupCommitApplied {
                group_id,
                new_epoch,
            } => Some((group_id.clone(), *new_epoch)),
            _ => None,
        },
    )
    .await;
    assert_eq!(
        bob_committed.0, alice_group_id,
        "Bob commit applied to same group"
    );
    assert_eq!(
        bob_committed.1, 2,
        "Bob epoch 1→2 after Alice's add of Carol"
    );

    // 4. Carol sends app-msg. Fan-out: Carol→Alice (relay) +
    //    Carol→Bob (direct peer). All on epoch=2 ⇒ both decrypt.
    let plaintext = b"hi from carol on epoch 2".to_vec();
    cmd_tx_c
        .send(NodeCommand::SendGroupMessage {
            send_id: "f6-s2-1".to_string(),
            group_id: alice_group_id.clone(),
            plaintext: plaintext.clone(),
        })
        .await
        .unwrap();

    let alice_rx = wait_for_stage(&mut eva_rx, E2E_STAGE_TIMEOUT, "s9", |ev| match ev {
        NodeEvent::GroupMessageReceived {
            group_id,
            sender,
            plaintext,
            ..
        } => Some((group_id.clone(), *sender, plaintext.clone())),
        _ => None,
    })
    .await;
    assert_eq!(alice_rx.0, alice_group_id);
    assert_eq!(alice_rx.2, plaintext, "Alice byte-equal plaintext");

    let bob_rx = wait_for_stage(&mut evb_rx, E2E_STAGE_TIMEOUT, "s10", |ev| match ev {
        NodeEvent::GroupMessageReceived {
            group_id,
            sender,
            plaintext,
            ..
        } => Some((group_id.clone(), *sender, plaintext.clone())),
        _ => None,
    })
    .await;
    assert_eq!(bob_rx.0, alice_group_id);
    assert_eq!(bob_rx.2, plaintext, "Bob byte-equal plaintext");

    let _ = alice_rx.1;
    let _ = bob_rx.1; // sender field — informational

    // Cleanup.
    cancel_a.cancel();
    cancel_b.cancel();
    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), ja).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;
}
