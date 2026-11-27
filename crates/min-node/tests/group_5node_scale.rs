// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F6 S5: 5-node scale-validation gate.
//!
//! **Scope (advisor-sanctioned, narrow):** prove that the F6 fan-out
//! mechanism scales to N=5 — F4 create + F6 sequential Add
//! (Bob→Carol→Dave→Eve) + F5 app-msg fan-out (one sender → 4 readers).
//! **does NOT prove:** mesh routing reliability (uses hub-relay),
//! concurrent-invite reconciliation (out of scope: Add/Remove issue owner
//! and admins without a full merge of concurrent MLS commits).
//!
//! Topology (mirror of F6 S2 3-node, extended by N):
//!   Bob   = TCP-server, `mode=On` (relay-hub)
//!   Alice = TCP-client → Bob
//!   Carol = TCP-client → Bob
//!   Dave  = TCP-client → Bob
//!   Eve   = TCP-client → Bob
//!
//! Final state: 5-member group at epoch=4. Alice sends
//! `SendGroupMessage("hello mesh")`; Bob+Carol+Dave+Eve receive
//! byte-equal plaintext.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{connect_persistent, serve, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

mod common;
use common::{discard_scene_dirs, tmp_db, E2E_SHUTDOWN_WAIT, E2E_STAGE_TIMEOUT};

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

async fn wait_for<F, T>(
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

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn five_node_group_fanout() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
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

    // The paths are kept separately: after a successful run the directories must be removed, and
    // the path cannot be recovered from `Store` again.
    let (db_a, db_b, db_c, db_d, db_e) = (
        tmp_db("a"),
        tmp_db("b"),
        tmp_db("c"),
        tmp_db("d"),
        tmp_db("e"),
    );

    // ===== Bob (hub-relay, mode=On) =====
    let (evb_tx, evb_rx) = mpsc::channel::<NodeEvent>(512);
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
        store: Store::open(&db_b, None).unwrap(),
        seconds: 0,
        config: fast_announce(true),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancels[1].clone()),
        commands: Some(cmd_rx_b),
    };
    let tb = MultiTransport::new(vec![Iface::Server(server)]);
    let jb = tokio::spawn(
        async move { node_loop(tb, ctx_b).await }
            .instrument(tracing::info_span!("node", who = "bob")),
    );

    // ===== Alice (client, commands) =====
    let alice_client = connect_persistent(&bob_addr, None).await.unwrap();
    let (eva_tx, eva_rx) = mpsc::channel::<NodeEvent>(512);
    let (cmd_tx_a, cmd_rx_a) = mpsc::channel::<NodeCommand>(16);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invitation without a pin became a
    // question, and the scene needs someone who answers it.
    let mut eva_rx = common::events_answering_invites(eva_rx, cmd_tx_a.clone());
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".into(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: Store::open(&db_a, None).unwrap(),
        seconds: 0,
        config: fast_announce(false),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancels[0].clone()),
        commands: Some(cmd_rx_a),
    };
    let ta = MultiTransport::new(vec![Iface::Client(alice_client)]);
    let ja = tokio::spawn(
        async move { node_loop(ta, ctx_a).await }
            .instrument(tracing::info_span!("node", who = "alice")),
    );

    // ===== Carol =====
    let carol_client = connect_persistent(&bob_addr, None).await.unwrap();
    let (evc_tx, evc_rx) = mpsc::channel::<NodeEvent>(512);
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
        store: Store::open(&db_c, None).unwrap(),
        seconds: 0,
        config: fast_announce(false),
        events_tx: Some(min_node::EventSink::test(evc_tx)),
        shutdown: Some(cancels[2].clone()),
        commands: Some(cmd_rx_c),
    };
    let tc = MultiTransport::new(vec![Iface::Client(carol_client)]);
    let jc = tokio::spawn(
        async move { node_loop(tc, ctx_c).await }
            .instrument(tracing::info_span!("node", who = "carol")),
    );

    // ===== Dave =====
    let dave_client = connect_persistent(&bob_addr, None).await.unwrap();
    let (evd_tx, evd_rx) = mpsc::channel::<NodeEvent>(512);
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
        store: Store::open(&db_d, None).unwrap(),
        seconds: 0,
        config: fast_announce(false),
        events_tx: Some(min_node::EventSink::test(evd_tx)),
        shutdown: Some(cancels[3].clone()),
        commands: Some(cmd_rx_d),
    };
    let td = MultiTransport::new(vec![Iface::Client(dave_client)]);
    let jd = tokio::spawn(
        async move { node_loop(td, ctx_d).await }
            .instrument(tracing::info_span!("node", who = "dave")),
    );

    // ===== Eve =====
    let eve_client = connect_persistent(&bob_addr, None).await.unwrap();
    let (eve_tx_, eve_rx) = mpsc::channel::<NodeEvent>(512);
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
        store: Store::open(&db_e, None).unwrap(),
        seconds: 0,
        config: fast_announce(false),
        events_tx: Some(min_node::EventSink::test(eve_tx_)),
        shutdown: Some(cancels[4].clone()),
        commands: Some(cmd_rx_e),
    };
    let te = MultiTransport::new(vec![Iface::Client(eve_client)]);
    let je = tokio::spawn(
        async move { node_loop(te, ctx_e).await }
            .instrument(tracing::info_span!("node", who = "eve")),
    );

    // 1. Mutual discovery — Alice knows {Bob, Carol, Dave, Eve}.
    //    Bob relays the announces of all clients → everyone knows everyone. Mode=On
    //    on Bob is critical; otherwise the path tables will not fill.
    let want_destinations = [bob_dest, carol_dest, dave_dest, eve_dest];
    for d in want_destinations {
        wait_for(
            &mut eva_rx,
            E2E_STAGE_TIMEOUT,
            &format!("discovery of {}", hex::encode(d)),
            |ev| match ev {
                NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } if *destination_hash == d => Some(()),
                _ => None,
            },
        )
        .await;
    }

    // 2. F4: Alice creates{Bob}.
    cmd_tx_a
        .send(NodeCommand::CreateGroup {
            name: "F6 S5 quintet".into(),
            initial_members: vec![bob_dest],
        })
        .await
        .unwrap();
    let gid = wait_for(
        &mut eva_rx,
        E2E_STAGE_TIMEOUT,
        "GroupCreated on alice",
        |ev| match ev {
            NodeEvent::GroupCreated { group_id, .. } => Some(group_id.clone()),
            _ => None,
        },
    )
    .await;
    wait_for(
        &mut evb_rx,
        E2E_STAGE_TIMEOUT,
        "GroupCreated on bob",
        |ev| match ev {
            NodeEvent::GroupCreated { .. } => Some(()),
            _ => None,
        },
    )
    .await;

    // 3. F6 S2/S4: add Carol → Dave → Eve. After each, wait for
    //    GroupMemberAdded on Alice's side (a deterministic sync
    //    point — otherwise the next Add could go out on the old epoch).
    for (idx, (target, _name)) in [
        (carol_dest, "carol"),
        (dave_dest, "dave"),
        (eve_dest, "eve"),
    ]
    .into_iter()
    .enumerate()
    {
        let expected_epoch = (idx as u64) + 2; // 1→2→3→4
        cmd_tx_a
            .send(NodeCommand::AddGroupMember {
                group_id: gid.clone(),
                member_dest_hash: target,
            })
            .await
            .unwrap();
        let got_epoch = wait_for(
            &mut eva_rx,
            E2E_STAGE_TIMEOUT,
            &format!("GroupMemberAdded({_name}) on alice"),
            |ev| match ev {
                NodeEvent::GroupMemberAdded {
                    member_dest_hash,
                    new_epoch,
                    ..
                } if *member_dest_hash == target => Some(*new_epoch),
                _ => None,
            },
        )
        .await;
        assert_eq!(
            got_epoch, expected_epoch,
            "Add #{idx}: epoch monotonic 1→2→3→4",
        );
    }

    // 4. F5: Alice sends an app-msg; all the others (Bob+Carol+Dave+Eve)
    //    must decrypt on the final epoch=4. Using
    //    SendGroupMessage with real per-member fan-out (as in the F5 e2e).
    let payload = b"hello mesh n=5".to_vec();
    cmd_tx_a
        .send(NodeCommand::SendGroupMessage {
            send_id: "f6-s5-test".into(),
            group_id: gid.clone(),
            plaintext: payload.clone(),
        })
        .await
        .unwrap();

    // Each of the 4 receivers gets GroupMessageReceived.
    for (who, rx) in [
        ("bob", &mut evb_rx),
        ("carol", &mut evc_rx),
        ("dave", &mut evd_rx),
        ("eve", &mut eve_rx),
    ] {
        let got = wait_for(
            rx,
            E2E_STAGE_TIMEOUT,
            &format!("GroupMessageReceived on {who}"),
            |ev| match ev {
                NodeEvent::GroupMessageReceived { plaintext, .. } => Some(plaintext.clone()),
                _ => None,
            },
        )
        .await;
        assert_eq!(got, payload, "byte-equal plaintext in the N=5 fan-out");
    }

    for c in cancels {
        c.cancel();
    }
    // `E2E-5NODE-UNBOUNDED-JOIN`: we wait for the loops to exit UNDER A CEILING. Without it
    // a loop that stopped listening to `cancel()` would hang the test instead of
    // failing it — and "CI hung" contains no diagnosis.
    let joined = tokio::time::timeout(E2E_SHUTDOWN_WAIT, async {
        let _ = tokio::join!(ja, jb, jc, jd, je);
    })
    .await;
    assert!(
        joined.is_ok(),
        "node loops did not exit within {E2E_SHUTDOWN_WAIT:?} after cancel()"
    );
    discard_scene_dirs(&[db_a, db_b, db_c, db_d, db_e]);
}
