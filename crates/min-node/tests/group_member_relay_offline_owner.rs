// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F12 plan-line 139 gate: "member-relay with an offline owner".
//!
//! Scope: after a full group setup the owner goes offline; a non-owner
//! member sends an application message; the remaining non-owner members
//! receive it. This proves that F5 fan-out does not require owner involvement
//! on the send path (each member encrypts the MLS message and delivers it to each other
//! directly).
//!
//! Topology (mirror of group_5node_scale but without Eve; 4 nodes):
//!   Bob   = TCP server, mode=On (relay hub; stays online as the transport)
//!   Alice = TCP client → Bob (owner; will be taken offline between set-up and send)
//!   Carol = TCP-client → Bob
//!   Dave  = TCP-client → Bob
//!
//! After Alice goes offline (cancelling her node_loop) Bob keeps relaying
//! TCP packets between the others — this is transport-layer relay, NOT the MLS level.
//! The MLS app message from Bob reaches Carol+Dave via the standard F5 per-member
//! fan-out (Bob sends to Carol+Dave directly, without Alice).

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

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn member_send_works_when_owner_offline() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let dave = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let carol_lxmf = Destination::single_input(&carol.public(), "lxmf", &["delivery"]).unwrap();
    let dave_lxmf = Destination::single_input(&dave.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest = bob_lxmf.hash;
    let carol_dest = carol_lxmf.hash;
    let dave_dest = dave_lxmf.hash;

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let bob_addr = server.local_addr.to_string();

    let cancels: Vec<CancellationToken> = (0..4).map(|_| CancellationToken::new()).collect();

    // ===== Bob (hub relay; stays online) =====
    let (evb_tx, evb_rx) = mpsc::channel::<NodeEvent>(512);
    let (cmd_tx_b, cmd_rx_b) = mpsc::channel::<NodeCommand>(16);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invite without a pin became
    // a question, and the scene needs someone to answer it.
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

    // ===== Alice (owner; will be cancelled) =====
    let alice_client = connect_persistent(&bob_addr, None).await.unwrap();
    let (eva_tx, eva_rx) = mpsc::channel::<NodeEvent>(512);
    let (cmd_tx_a, cmd_rx_a) = mpsc::channel::<NodeCommand>(16);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invite without a pin became
    // a question, and the scene needs someone to answer it.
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
    let (evc_tx, evc_rx) = mpsc::channel::<NodeEvent>(512);
    let (cmd_tx_c, cmd_rx_c) = mpsc::channel::<NodeCommand>(16);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invite without a pin became
    // a question, and the scene needs someone to answer it.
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
    let (evd_tx, evd_rx) = mpsc::channel::<NodeEvent>(512);
    let (cmd_tx_d, cmd_rx_d) = mpsc::channel::<NodeCommand>(16);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invite without a pin became
    // a question, and the scene needs someone to answer it.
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

    // 1. Mutual discovery — Alice knows Bob/Carol/Dave.
    for d in [bob_dest, carol_dest, dave_dest] {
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
    // Also Bob knows Carol+Dave (needed for bob.SendGroupMessage fan-out).
    for d in [carol_dest, dave_dest] {
        wait_for_tag(
            "bob-discover",
            &mut evb_rx,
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

    // 2. Alice creates group{Bob}, then sequential Adds of Carol+Dave → epoch=3.
    cmd_tx_a
        .send(NodeCommand::CreateGroup {
            name: "F12 mr offline".into(),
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
        let expected_epoch = (idx as u64) + 2; // 2, 3
        cmd_tx_a
            .send(NodeCommand::AddGroupMember {
                group_id: gid.clone(),
                member_dest_hash: target,
            })
            .await
            .unwrap();
        let got_epoch = wait_for_tag("alice-add", &mut eva_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
            NodeEvent::GroupMemberAdded {
                member_dest_hash,
                new_epoch,
                ..
            } if *member_dest_hash == target => Some(*new_epoch),
            _ => None,
        })
        .await;
        assert_eq!(got_epoch, expected_epoch);
    }

    // 3. Wait for sync on epoch=3.
    //    Bob (existing member): Commit via Carol-Add (epoch=2) + Commit via
    //    Dave-Add (epoch=3) → wait for CommitApplied epoch=3.
    //    Carol (joined at epoch=2): Commit from Dave-Add → CommitApplied epoch=3.
    //    Dave (joined at epoch=3 via Welcome): GroupCreated — there are no subsequent
    //    Commits, so we wait precisely for its Welcome event.
    for (rx, tag) in [(&mut evb_rx, "bob-e3"), (&mut evc_rx, "carol-e3")] {
        wait_for_tag(tag, rx, E2E_STAGE_TIMEOUT, |ev| match ev {
            NodeEvent::GroupCommitApplied {
                group_id,
                new_epoch,
                ..
            } if group_id == &gid && *new_epoch == 3 => Some(()),
            _ => None,
        })
        .await;
    }
    wait_for_tag(
        "dave-welcome",
        &mut evd_rx,
        E2E_STAGE_TIMEOUT,
        |ev| match ev {
            NodeEvent::GroupCreated { group_id, .. } if group_id == &gid => Some(()),
            _ => None,
        },
    )
    .await;

    // 4. ALICE OFFLINE. Kill her node_loop (cancel) and wait for the task to exit.
    cancels[0].cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), ja).await;
    drop(cmd_tx_a);
    // The eva_rx channel closes naturally once node_loop has nothing more
    // to send; what we care about is Bob → Carol+Dave now without Alice.

    // 5. Bob (non-owner member) sends an app message. If member-relay
    //    really works with an offline owner — Carol+Dave will get it decrypted.
    //
    // There was a `sleep(2s)` here with the explanation "stale-socket write blocks,
    // flaky between 0.85s and 60s, carry [F12-stale-socket-cleanup]". Removed:
    // measurement 2026-08-06 (3 arms × 3-5 runs on a clean HEAD) showed that the
    // pause carried nothing — with `sleep` 20.79-20.90 s, without it
    // 20.87-21.55 s, 5/5 green. The explanation in the comment was also
    // wrong: the sender here is Bob, and it is the TCP **server**, whose broadcast
    // was already `try_send` + drop, so the claimed mechanism is not reachable in principle
    // in this scene. `F12-TX-STALL-UNBOUNDED-AWAIT` itself is real,
    // but it is not reproduced here, but in
    // `min-transport/tests/tx_stall_half_open.rs`.
    let payload = b"member-sends-while-owner-offline".to_vec();
    cmd_tx_b
        .send(NodeCommand::SendGroupMessage {
            send_id: "f12-mr-1".into(),
            group_id: gid.clone(),
            plaintext: payload.clone(),
        })
        .await
        .unwrap();
    // SendReceipt: Bob.encrypt OK + fan-out to 3 members (Alice/Carol/Dave) — even
    // if Alice's socket is already dropped, Carol+Dave receive the packet via
    // transport.broadcast. SendStatus::Delivered{Packet} = success signal that
    // at least one path update went through (F5 stride-ack).
    wait_for_tag(
        "bob-receipt",
        &mut evb_rx,
        Duration::from_secs(30),
        |ev| match ev {
            NodeEvent::SendReceipt {
                status: min_node::SendStatus::Delivered { .. },
                ..
            } => Some(()),
            NodeEvent::SendReceipt { status, .. } => panic!("expected Delivered, got {status:?}"),
            _ => None,
        },
    )
    .await;

    // Carol + Dave must decrypt the message.
    for (rx, tag) in [(&mut evc_rx, "carol-recv"), (&mut evd_rx, "dave-recv")] {
        let got = wait_for_tag(tag, rx, E2E_STAGE_TIMEOUT, |ev| match ev {
            NodeEvent::GroupMessageReceived {
                group_id,
                plaintext,
                ..
            } if group_id == &gid => Some(plaintext.clone()),
            _ => None,
        })
        .await;
        assert_eq!(
            got, payload,
            "{tag}: byte-equal plaintext without owner involvement"
        );
    }

    cancels[1].cancel();
    cancels[2].cancel();
    cancels[3].cancel();
    let _ = tokio::join!(jb, jc, jd);
}
