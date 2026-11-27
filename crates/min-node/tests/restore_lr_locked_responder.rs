// SPDX-License-Identifier: Apache-2.0
//! TASK-469 AC#3: a responder whose store is locked cannot resume a session,
//! and must not cost the initiator the whole restore wait for it.
//!
//! Field round 2026-10-26: the phone's store was locked (APPLOCK), the PC's
//! restore-LR got no answer, and the PC waited the full `lp_wait` (10 s)
//! before its vanilla fallback. The responder's lookup fails with
//! `Store::Locked`, which `resolve_restore_marker` folds into `NoMatch`.
//!
//! ## Scenario
//! 1. A ↔ B establish a session (vanilla BUNDLE); both persist it.
//! 2. A restarts on the same store, so its next establish is a restore-LR.
//! 3. B's store is locked (`NodeCommand::DekLock`, the APPLOCK path).
//! 4. A establishes again: the restore cannot match at B.
//!
//! The instrument is the time from `EstablishSecureSession` to A's
//! `SecureSessionEstablished`, and A's `link_proof_timeout` counter. Before
//! the fix both read the fallback: the counter is 1 and the time exceeds the
//! 10 s restore wait. After it, B refuses the resume in its proof, A runs the
//! BUNDLE on the same Link, and no wait window expires.

// The measurement line is the test's output; the library-only print rule
// does not apply here.
#![allow(clippy::print_stdout)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::Config;
use min_node::events::LinkRole;
use min_node::{node_loop, EventSink, Metrics, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

fn fast_announce_config() -> Config {
    let mut c = common::met_by_announce();
    c.announce.self_interval_secs = 1;
    c
}

async fn wait_announce(rx: &mut mpsc::Receiver<NodeEvent>, from: [u8; ADDRESS_LEN]) {
    loop {
        match rx.recv().await {
            Some(NodeEvent::AnnounceReceived {
                destination_hash, ..
            }) if destination_hash == from => break,
            Some(_) => continue,
            None => panic!("events closed before the announce"),
        }
    }
}

async fn wait_established(
    rx: &mut mpsc::Receiver<NodeEvent>,
    peer: [u8; ADDRESS_LEN],
    role: LinkRole,
) {
    loop {
        match rx.recv().await {
            Some(NodeEvent::SecureSessionEstablished { dest_hash, role: r })
                if dest_hash == peer =>
            {
                assert_eq!(r, role);
                break;
            }
            Some(NodeEvent::SecureSessionFailed { reason, .. }) => {
                panic!("SecureSessionFailed: {reason}")
            }
            Some(_) => continue,
            None => panic!("events closed before Established"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn locked_responder_refuses_restore_without_the_restore_wait() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_priv: [u8; 64] = *alice.private_bytes();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest = alice_lxmf.hash;
    let bob_dest = bob_lxmf.hash;
    let alice_db = tmp_db("a-locked");

    // --- node-B: a DEK-sealed store, so that a lock makes its reads fail ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let bob_addr = server.local_addr.to_string();
    let store_b = Store::open(tmp_db("b-locked"), Some([0x5Au8; 32])).unwrap();
    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmdb_tx, cmdb_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: store_b,
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: Some(cmdb_rx),
    };
    let join_b = tokio::spawn(async move { node_loop(server, ctx_b).await });

    // ===== Phase 1: the first session, vanilla =====
    let client = connect_persistent(&bob_addr, None)
        .await
        .expect("connect #1");
    let cancel_a = CancellationToken::new();
    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmda_tx, cmda_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf.clone(),
        my_propagation_dest: None,
        store: Store::open(&alice_db, None).unwrap(),
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmda_rx),
    };
    let join_a = tokio::spawn(async move { node_loop(client, ctx_a).await });
    tokio::time::timeout(
        Duration::from_secs(15),
        wait_announce(&mut eva_rx, bob_dest),
    )
    .await
    .expect("A saw B's announce");
    tokio::time::timeout(
        Duration::from_secs(15),
        wait_announce(&mut evb_rx, alice_dest),
    )
    .await
    .expect("B saw A's announce");
    cmda_tx
        .send(NodeCommand::EstablishSecureSession {
            dest_hash: bob_dest,
        })
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(15),
        wait_established(&mut eva_rx, bob_dest, LinkRole::Initiator),
    )
    .await
    .expect("A Established #1");
    tokio::time::timeout(
        Duration::from_secs(15),
        wait_established(&mut evb_rx, alice_dest, LinkRole::Responder),
    )
    .await
    .expect("B Established #1");

    // ===== Phase 2: A restarts on the same store =====
    cancel_a.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), join_a)
        .await
        .expect("A joined");
    assert!(
        Store::open(&alice_db, None)
            .unwrap()
            .mls_state_load(&bob_dest)
            .unwrap()
            .is_some(),
        "precondition: A holds a persisted session, so its next establish is a restore-LR"
    );

    // ===== Phase 3: B locks its store =====
    cmdb_tx.send(NodeCommand::DekLock).await.unwrap();

    let client2 = connect_persistent(&bob_addr, None)
        .await
        .expect("connect #2");
    let cancel_a2 = CancellationToken::new();
    let (eva_tx2, mut eva_rx2) = mpsc::channel::<NodeEvent>(256);
    let (cmda_tx2, cmda_rx2) = mpsc::channel::<NodeCommand>(16);
    let metrics_a2 = Arc::new(Metrics::default());
    let ctx_a2 = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: PrivateIdentity::from_private_bytes(&alice_priv),
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: Store::open(&alice_db, None).unwrap(),
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(EventSink::test(eva_tx2).with_metrics(Arc::clone(&metrics_a2))),
        shutdown: Some(cancel_a2.clone()),
        commands: Some(cmda_rx2),
    };
    let join_a2 = tokio::spawn(async move { node_loop(client2, ctx_a2).await });
    tokio::time::timeout(
        Duration::from_secs(15),
        wait_announce(&mut eva_rx2, bob_dest),
    )
    .await
    .expect("A saw B's announce after the restart");

    // ===== Phase 4: the restore cannot match at B =====
    let started = Instant::now();
    cmda_tx2
        .send(NodeCommand::EstablishSecureSession {
            dest_hash: bob_dest,
        })
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(30),
        wait_established(&mut eva_rx2, bob_dest, LinkRole::Initiator),
    )
    .await
    .expect("A Established #2");
    let took = started.elapsed();
    let lp_timeouts = metrics_a2.snapshot().link_proof_timeout;
    println!(
        "RESTORE_LOCKED_ESTABLISH_MS={} LINK_PROOF_TIMEOUTS={lp_timeouts}",
        took.as_millis()
    );

    assert_eq!(
        lp_timeouts, 0,
        "A waited out a restore-LR window: a locked responder cost it the restore wait"
    );
    assert!(
        took < Duration::from_secs(9),
        "A took {took:?} to establish — the 10 s restore wait was paid"
    );

    cancel_a2.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a2).await;
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;
}
