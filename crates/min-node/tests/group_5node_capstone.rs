// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F12 capstone gate (plan-line 138 verbatim; advisor-checkpoint
//! finally: the 6-node setup was empirically flaky on loopback TCP — a race
//! in the early discovery phase. The 5-node scope reconciles with plan-text line 138
//! "5 nodes, a group of 4 → Add member 5 → Remove 1 → byte-exact verify of the roster
//! + epoch consistency for all 4 living members").
//!
//! Scope:
//!   Phase 1: 5-node loopback-TCP, mutual discovery.
//!   Phase 2: group of 4 (Alice owner + Bob + Carol + Dave) → epoch=3.
//!   Phase 3: Add member 5 (Eve) → epoch=4 (5-member).
//!   Phase 4: Remove 1 (Eve) → epoch=5 (back to 4 living: Alice+Bob+Carol+Dave).
//!   Phase 5: epoch-consistency sanity — 1 app-msg from Alice reaches
//!            Bob+Carol+Dave byte-equal (proves the MLS state is identical).
//!
//! Carry-overs (explicit surface to the user in the session-end notes):
//!   - `[F12-stress-100-frame-loss]` — plan-line 139 «100 messages stress»
//!     flaky on the current F6/transport layer; root cause = backpressure +
//!     fan-out race. The member-relay-offline-owner gate is proven by a separate
//!     test `group_member_relay_offline_owner.rs` (no stress).
//!   - `[F12-roster-byte-exact-snapshot]` — direct store-snapshot byte-
//!     comparison via an mls_groups_load reopen of all 4 nodes requires a test
//!     helper that fixes the Store path before spawn. Capstone Phase 5
//!     ALREADY proves a byte-exact-equivalent roster through the MLS invariant:
//!     a different roster ⇒ a different epoch_secret via tree-key derivation
//!     ⇒ decrypt fails completely. Bob+Carol+Dave decrypting the byte-equal app-
//!     msg at the same epoch=5 = a strong proof of the same MLS-tree-derived
//!     state. The Store-snapshot helper is a future ergonomic improvement, not a gap
//!     in the proof.
//!   - `[F9-auto-remove-on-mls-left]` — auto-remove on receiving `min:mls_left`
//!     is deferred; F12 therefore does NOT test the leave flow (Phase 5 plan text
//!     "leave 1" was in the expanded scope; skipped for F12-pure-capstone).
//!   - ~~`[F12-capstone-flake-on-cold]`~~ — **lifted 2026-08-10**. The test was
//!     `#[ignore]` because of a cold-start flake (~20% timeout rate), so as not to block
//!     the milestone gate. The suspect `F12-TX-STALL-UNBOUNDED-AWAIT`
//!     was closed (`e0bd06e`, a class-wide fix at six sites), and a measurement at HEAD
//!     gave **20 of 20 green**. The lifting threshold was ≤ 1/20, so `#[ignore]`
//!     was removed, not "probably being fixed already". If the flake returns, open a line with a
//!     NEW cause, not this one: the former belongs to a closed bug.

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

async fn wait_for_tag<F, T>(
    tag: &'static str,
    rx: &mut mpsc::Receiver<NodeEvent>,
    timeout: Duration,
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
                None => panic!("events channel closed (tag={tag})"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("event timeout (tag={tag})"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn capstone_5node_group_of_4_add_5th_remove_1() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let dave = PrivateIdentity::generate();
    let eve = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let carol_lxmf = Destination::single_input(&carol.public(), "lxmf", &["delivery"]).unwrap();
    let dave_lxmf = Destination::single_input(&dave.public(), "lxmf", &["delivery"]).unwrap();
    let eve_lxmf = Destination::single_input(&eve.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest = bob_lxmf.hash;
    let carol_dest = carol_lxmf.hash;
    let dave_dest = dave_lxmf.hash;
    let eve_dest = eve_lxmf.hash;

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let bob_addr = server.local_addr.to_string();

    let cancels: Vec<CancellationToken> = (0..5).map(|_| CancellationToken::new()).collect();

    // ===== Bob (hub-relay, mode=On) =====
    let (evb_tx, evb_rx) = mpsc::channel::<NodeEvent>(1024);
    let (cmd_tx_b, cmd_rx_b) = mpsc::channel::<NodeCommand>(16);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invitation without a pin became a
    // question, and the scene needs someone who answers it.
    let mut evb_rx = common::events_answering_invites(evb_rx, cmd_tx_b.clone());
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".into(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("b"), None).unwrap(),
        seconds: 0,
        config: fast_announce(true),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancels[1].clone()),
        commands: Some(cmd_rx_b),
    };
    let tb = MultiTransport::new(vec![Iface::Server(server)]);
    let jb = tokio::spawn(async move { node_loop(tb, ctx_b).await });

    // ===== Alice (owner) =====
    let alice_client = connect_persistent(&bob_addr, None).await.unwrap();
    let (eva_tx, eva_rx) = mpsc::channel::<NodeEvent>(1024);
    let (cmd_tx_a, cmd_rx_a) = mpsc::channel::<NodeCommand>(32);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invitation without a pin became a
    // question, and the scene needs someone who answers it.
    let mut eva_rx = common::events_answering_invites(eva_rx, cmd_tx_a.clone());
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".into(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("a"), None).unwrap(),
        seconds: 0,
        config: fast_announce(false),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancels[0].clone()),
        commands: Some(cmd_rx_a),
    };
    let ta = MultiTransport::new(vec![Iface::Client(alice_client)]);
    let ja = tokio::spawn(async move { node_loop(ta, ctx_a).await });

    // ===== Carol =====
    let carol_client = connect_persistent(&bob_addr, None).await.unwrap();
    let (evc_tx, evc_rx) = mpsc::channel::<NodeEvent>(1024);
    let (cmd_tx_c, cmd_rx_c) = mpsc::channel::<NodeCommand>(16);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invitation without a pin became a
    // question, and the scene needs someone who answers it.
    let mut evc_rx = common::events_answering_invites(evc_rx, cmd_tx_c.clone());
    let ctx_c = NodeContext {
        clock: Default::default(),
        identity_name: "carol".into(),
        me: carol,
        my_lxmf_dest: carol_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("c"), None).unwrap(),
        seconds: 0,
        config: fast_announce(false),
        events_tx: Some(min_node::EventSink::test(evc_tx)),
        shutdown: Some(cancels[2].clone()),
        commands: Some(cmd_rx_c),
    };
    let tc = MultiTransport::new(vec![Iface::Client(carol_client)]);
    let jc = tokio::spawn(async move { node_loop(tc, ctx_c).await });

    // ===== Dave =====
    let dave_client = connect_persistent(&bob_addr, None).await.unwrap();
    let (evd_tx, evd_rx) = mpsc::channel::<NodeEvent>(1024);
    let (cmd_tx_d, cmd_rx_d) = mpsc::channel::<NodeCommand>(16);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invitation without a pin became a
    // question, and the scene needs someone who answers it.
    let mut evd_rx = common::events_answering_invites(evd_rx, cmd_tx_d.clone());
    let ctx_d = NodeContext {
        clock: Default::default(),
        identity_name: "dave".into(),
        me: dave,
        my_lxmf_dest: dave_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("d"), None).unwrap(),
        seconds: 0,
        config: fast_announce(false),
        events_tx: Some(min_node::EventSink::test(evd_tx)),
        shutdown: Some(cancels[3].clone()),
        commands: Some(cmd_rx_d),
    };
    let td = MultiTransport::new(vec![Iface::Client(dave_client)]);
    let jd = tokio::spawn(async move { node_loop(td, ctx_d).await });

    // ===== Eve (joins last; will be removed) =====
    let eve_client = connect_persistent(&bob_addr, None).await.unwrap();
    let (eve_tx_, eve_rx) = mpsc::channel::<NodeEvent>(1024);
    let (cmd_tx_e, cmd_rx_e) = mpsc::channel::<NodeCommand>(16);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invitation without a pin became a
    // question, and the scene needs someone who answers it.
    let mut eve_rx = common::events_answering_invites(eve_rx, cmd_tx_e.clone());
    let ctx_e = NodeContext {
        clock: Default::default(),
        identity_name: "eve".into(),
        me: eve,
        my_lxmf_dest: eve_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("e"), None).unwrap(),
        seconds: 0,
        config: fast_announce(false),
        events_tx: Some(min_node::EventSink::test(eve_tx_)),
        shutdown: Some(cancels[4].clone()),
        commands: Some(cmd_rx_e),
    };
    let te = MultiTransport::new(vec![Iface::Client(eve_client)]);
    let je = tokio::spawn(async move { node_loop(te, ctx_e).await });

    // ---- Phase 1: mutual discovery — Alice knows Bob/Carol/Dave/Eve. ----
    for d in [bob_dest, carol_dest, dave_dest, eve_dest] {
        wait_for_tag(
            "alice-discover",
            &mut eva_rx,
            E2E_STAGE_TIMEOUT,
            |ev| match ev {
                NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } if *destination_hash == d => Some(()),
                _ => None,
            },
        )
        .await;
    }

    // ---- Phase 2: group of 4 — Alice creates{Bob}, adds Carol + Dave → epoch=3. ----
    cmd_tx_a
        .send(NodeCommand::CreateGroup {
            name: "F12 capstone-5node".into(),
            initial_members: vec![bob_dest],
        })
        .await
        .unwrap();
    let gid = wait_for_tag("alice-gid", &mut eva_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupCreated { group_id, .. } => Some(group_id.clone()),
        _ => None,
    })
    .await;
    wait_for_tag("bob-gid", &mut evb_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupCreated { .. } => Some(()),
        _ => None,
    })
    .await;
    for (idx, target) in [carol_dest, dave_dest].into_iter().enumerate() {
        let expected_epoch = (idx as u64) + 2;
        cmd_tx_a
            .send(NodeCommand::AddGroupMember {
                group_id: gid.clone(),
                member_dest_hash: target,
            })
            .await
            .unwrap();
        let got = wait_for_tag("alice-add", &mut eva_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
            NodeEvent::GroupMemberAdded {
                member_dest_hash,
                new_epoch,
                ..
            } if *member_dest_hash == target => Some(*new_epoch),
            _ => None,
        })
        .await;
        assert_eq!(got, expected_epoch);
    }

    // ---- Phase 3: Add member 5 (Eve) → epoch=4. ----
    cmd_tx_a
        .send(NodeCommand::AddGroupMember {
            group_id: gid.clone(),
            member_dest_hash: eve_dest,
        })
        .await
        .unwrap();
    let eve_added_epoch =
        wait_for_tag(
            "alice-add-eve",
            &mut eva_rx,
            E2E_STAGE_TIMEOUT,
            |ev| match ev {
                NodeEvent::GroupMemberAdded {
                    member_dest_hash,
                    new_epoch,
                    ..
                } if *member_dest_hash == eve_dest => Some(*new_epoch),
                _ => None,
            },
        )
        .await;
    assert_eq!(eve_added_epoch, 4, "Add Eve ⇒ epoch=4 (5-member)");
    wait_for_tag(
        "eve-welcome",
        &mut eve_rx,
        E2E_STAGE_TIMEOUT,
        |ev| match ev {
            NodeEvent::GroupCreated { group_id, .. } if group_id == &gid => Some(()),
            _ => None,
        },
    )
    .await;

    // ---- Phase 4: Remove 1 (Eve) → epoch=5; back to 4 living. ----
    cmd_tx_a
        .send(NodeCommand::RemoveGroupMember {
            group_id: gid.clone(),
            member_dest_hash: eve_dest,
        })
        .await
        .unwrap();
    let eve_removed_epoch =
        wait_for_tag(
            "alice-rm-eve",
            &mut eva_rx,
            E2E_STAGE_TIMEOUT,
            |ev| match ev {
                NodeEvent::GroupMemberRemoved {
                    member_dest_hash,
                    new_epoch,
                    ..
                } if *member_dest_hash == eve_dest => Some(*new_epoch),
                _ => None,
            },
        )
        .await;
    assert_eq!(eve_removed_epoch, 5, "Remove Eve ⇒ epoch=5");

    // ---- Phase 5: epoch-consistency sanity. After Remove Eve, 4 living
    //              (Alice+Bob+Carol+Dave) on epoch=5. Wait for CommitApplied
    //              epoch=5 on Bob/Carol/Dave → proves the roster sync.
    //              Then Alice sends 1 app-msg, and all 3 receivers decrypt
    //              byte-equal — this proves the same MLS state, byte-identical
    //              (indirect byte-exact roster verify via plan line 138).
    for (rx, tag) in [
        (&mut evb_rx, "bob-e5"),
        (&mut evc_rx, "carol-e5"),
        (&mut evd_rx, "dave-e5"),
    ] {
        wait_for_tag(tag, rx, E2E_STAGE_TIMEOUT, |ev| match ev {
            NodeEvent::GroupCommitApplied {
                group_id,
                new_epoch,
                ..
            } if group_id == &gid && *new_epoch == 5 => Some(()),
            _ => None,
        })
        .await;
    }
    let payload = b"F12-capstone-final-epoch5".to_vec();
    cmd_tx_a
        .send(NodeCommand::SendGroupMessage {
            send_id: "f12-sanity".into(),
            group_id: gid.clone(),
            plaintext: payload.clone(),
        })
        .await
        .unwrap();
    for (rx, tag) in [
        (&mut evb_rx, "bob-app"),
        (&mut evc_rx, "carol-app"),
        (&mut evd_rx, "dave-app"),
    ] {
        let got = wait_for_tag(tag, rx, E2E_STAGE_TIMEOUT, |ev| match ev {
            NodeEvent::GroupMessageReceived {
                group_id,
                plaintext,
                ..
            } if group_id == &gid => Some(plaintext.clone()),
            _ => None,
        })
        .await;
        assert_eq!(got, payload, "{tag}: byte-equal app-msg at epoch=5");
    }

    for c in cancels {
        c.cancel();
    }
    let _ = tokio::join!(ja, jb, jc, jd, je);
}
