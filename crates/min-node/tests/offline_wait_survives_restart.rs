// SPDX-License-Identifier: Apache-2.0
//! `OFFLINE-WAIT-NOT-DURABLE`: **"the letter waits for the recipient" survives a restart.**
//!
//! The neighbouring scene `offline_wait_user_surface` proved that the state reaches
//! the outside at all. It also shows where it lives: in the EVENT
//! `SendReceipt { WaitingForPeer }`, which the node emits on every refusal of the
//! offline arm. There is no such row in the database — it is honestly `in_flight`, just as
//! a sending one is. The UI rebuilds the chat history from the database, so after a restart
//! the bubble shows "sending".
//!
//! # What is measured here, and why it is a MEASUREMENT, not a quote
//!
//! The "lie window" quantity in the backlog is recorded as "30 s … up to an hour", and both numbers
//! are taken from the code, not measured. In fact it is not a constant, but the **remainder
//! of the backoff at the moment of start**: the next attempt is gated by
//! `next_attempt_at_ms`, and until then there is no one to re-emit the event.
//!
//! The scene sets `next_attempt_at_ms` by hand with the node shut down and measures TWO
//! paths in one run:
//!
//! | path | what fixes the bubble | window |
//! |---|---|---|
//! | event (as it was) | re-emit on the next attempt | ≈ backoff remainder |
//! | database (this fix) | the mark on the row, readable at once | 0 |
//!
//! There are two points for T (3 s and 8 s), not one, precisely so as to tell apart "window
//! equals the remainder" from "window is a constant of about three seconds". We do not run an hour:
//! the 3600 s value comes from `retry::next_backoff`, which has its own units, and
//! mixing "window equals the remainder" with "the remainder can be an hour" in one arm
//! would mean running the hour for it.
//!
//! # Honest-boundary
//!
//! The wire is loopback-TCP; the crypto and the node wiring are real. The bubble as
//! such is not drawn here: the pair "status + mark" → `MsgStatus`
//! is checked by the `min-ffi` unit tests, the rendering by the Kotlin unit
//! `StatusMappingTest`. Here it is proven that the pair has what to assemble from
//! after a restart.

// Printing to stdout is the purpose of the file: the window numbers must be seen, not
// inferred from a green run.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, PublicIdentity};
use min_node::config::{Config, UploadAuth};
use min_node::{node_loop, EventSink, Metrics, NodeCommand, NodeContext, NodeEvent, SendStatus};
use min_store::known_dest::KnownDest;
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// How long we wait for the first mark to appear. The offline arm's refusal happens on
/// the very first queue tick (`offline_handoff_after_attempts = 0`), so
/// this is a margin, not a computed time.
const WAIT_MARK: Duration = Duration::from_secs(20);

/// The role's identity, recoverable as many times as needed: a restart must
/// bring the node up WITH THE SAME key, and `PrivateIdentity` is not `Clone`.
fn ident(tag: &str, role: u8) -> PrivateIdentity {
    let mut seed = [0u8; 32];
    let b = tag.as_bytes();
    seed[..b.len().min(31)].copy_from_slice(&b[..b.len().min(31)]);
    seed[31] = role;
    PrivateIdentity::from_seeds(seed, seed)
}

/// Alice's config. `node_dest_hex` is the only lever: `None` = the default of a fresh
/// install, under which there is no one to hand the letter to.
fn alice_config(node_dest_hex: Option<String>) -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
    c.propagation.node_dest_hex = node_dest_hex;
    c.propagation.upload_auth = UploadAuth::Identify;
    c.outbox.tick_interval_secs = 1;
    c.outbox.unacked_deadline_secs = 1;
    c.outbox.offline_handoff_after_attempts = 0;
    c
}

struct Alice {
    join: tokio::task::JoinHandle<Result<(), std::convert::Infallible>>,
    cancel: CancellationToken,
    commands: mpsc::Sender<NodeCommand>,
    events: mpsc::Receiver<NodeEvent>,
    /// The event receiver must stay alive even when the arm does not read it.
    #[allow(dead_code)]
    metrics: Arc<Metrics>,
}

/// Bring Alice up on an ALREADY EXISTING database path: the whole scene rests on
/// the fact that before and after the restart it is one Store.
async fn boot_alice(
    db: &std::path::Path,
    me: PrivateIdentity,
    my_dest: Destination,
    transport: min_transport::MultiTransport,
    config: Config,
) -> Alice {
    let cancel = CancellationToken::new();
    let (ev_tx, ev_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(8);
    let metrics = Arc::new(Metrics::default());
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me,
        my_lxmf_dest: my_dest,
        my_propagation_dest: None,
        store: Store::open(db, None).unwrap(),
        seconds: 0,
        config,
        events_tx: Some(EventSink::test(ev_tx).with_metrics(metrics.clone())),
        shutdown: Some(cancel.clone()),
        commands: Some(cmd_rx),
    };
    let join = tokio::spawn(async move { node_loop(transport, ctx).await });
    Alice {
        join,
        cancel,
        commands: cmd_tx,
        events: ev_rx,
        metrics,
    }
}

/// The wait mark of the `send_id` row, if there is one.
fn mark_of(db: &std::path::Path, send_id: &str) -> Option<i64> {
    Store::open(db, None)
        .unwrap()
        .outbox_get_by_send_id(send_id)
        .expect("outbox_get_by_send_id")
        .and_then(|e| e.waiting_peer_since_ms)
}

/// Wait until the mark appears. Returns its value.
async fn await_mark(db: &std::path::Path, send_id: &str) -> i64 {
    let deadline = tokio::time::Instant::now() + WAIT_MARK;
    loop {
        if let Some(m) = mark_of(db, send_id) {
            return m;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the wait mark never appeared within {WAIT_MARK:?} — the scene did \
             not reach the offline-shoulder refusal, so there is nothing to measure"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// How long from the node's start to the first `WaitingForPeer` for our
/// `send_id`. `None` = nothing arrived within `limit`.
async fn window_until_event(
    ev: &mut mpsc::Receiver<NodeEvent>,
    send_id: &str,
    limit: Duration,
) -> Option<Duration> {
    let started = tokio::time::Instant::now();
    let deadline = started + limit;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return None;
        }
        match tokio::time::timeout(left, ev.recv()).await {
            Ok(Some(NodeEvent::SendReceipt {
                send_id: got,
                status: SendStatus::WaitingForPeer,
            })) if got == send_id => return Some(started.elapsed()),
            Ok(Some(_)) => continue,
            Ok(None) => return None,
            Err(_) => return None,
        }
    }
}

/// One run for a given backoff remainder `t`.
///
/// Returns `(event window, mark right after start, mark before
/// the restart)`.
async fn run(tag: &str, t: Duration) -> (Option<Duration>, Option<i64>, i64) {
    let alice = ident(tag, 1);
    let bob = ident(tag, 2);
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let db = tmp_db(&format!("alice-{tag}"));
    let send_id = format!("offline-wait-{tag}");

    // Bob is known from his announce (address and keys are present), but he is not online, and
    // no propagation node is configured — the default of a fresh install. There is no one
    // to hand the letter to, and the arm honestly refuses on the first tick.
    {
        let s = Store::open(&db, None).unwrap();
        let (_dk, ek) =
            min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
        s.known_dest_upsert(&KnownDest {
            dest_hash: bob_dest,
            identity_pub: bob.public().hybrid_bytes().expect("hybrid pub"),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms(),
            prekey: Some(min_store::known_dest::PeerPrekey {
                x25519_pub: bob.public().encryption_pub_bytes(),
                mlkem_ek: ek.to_vec(),
                valid_until: u64::MAX,
            }),
        })
        .unwrap();
        // TASK-617: mail goes onto a storage node only under the pair's
        // mailbox, so A and B share a meeting secret, as after a card.
        s.rendezvous_set(
            &bob_dest,
            &[0x5E; min_crypto::rendezvous::RENDEZVOUS_SECRET_LEN],
            min_store::now_ms(),
        )
        .unwrap();
    }

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let a = boot_alice(
        &db,
        ident(tag, 1),
        alice_lxmf.clone(),
        min_transport::MultiTransport::new(vec![min_transport::Iface::Server(server)]),
        alice_config(None),
    )
    .await;

    assert_eq!(
        mark_of(&db, &send_id),
        None,
        "the mark must not exist before the letter is even sent"
    );

    a.commands
        .send(NodeCommand::SendLxmf {
            send_id: send_id.clone(),
            recipient_hash: bob_dest,
            title: Vec::new(),
            content: b"to an absent recipient".to_vec(),
            ttl_secs: None,
            reply_to: None,
            reply_quote: None,
            image: None,
            files: Vec::new(),
            channel_id_hex: None,
            rel_from_hex: None,
        })
        .await
        .expect("the send command went to node_loop");

    let before_restart = await_mark(&db, &send_id).await;
    a.cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), a.join).await;

    // We set the backoff remainder by hand: waiting a real 30 s for a number
    // that is already a parameter is a cost for nothing.
    {
        let s = Store::open(&db, None).unwrap();
        let id = s
            .outbox_get_by_send_id(&send_id)
            .unwrap()
            .expect("row in place")
            .id;
        // After the offline arm's refusal the row sits `in_flight` — exactly what
        // `outbox_reschedule_unacked` requires. The side effect `attempts += 1` here
        // is harmless: it affects the NEXT backoff, while we measure the window up to
        // the nearest event.
        assert!(
            s.outbox_reschedule_unacked(id, min_store::now_ms() + t.as_millis() as i64)
                .expect("the remaining backoff is set"),
            "the row is not in_flight — the scene is not the one described"
        );
    }

    let server2 = serve("127.0.0.1:0", None).await.expect("re-bind");
    let mut a2 = boot_alice(
        &db,
        ident(tag, 1),
        alice_lxmf,
        min_transport::MultiTransport::new(vec![min_transport::Iface::Server(server2)]),
        alice_config(None),
    )
    .await;
    // Read the DATABASE first thing: this is "what the bubble shows at the moment
    // the chat opens", not "what it shows a second later".
    let at_boot = mark_of(&db, &send_id);
    let window = window_until_event(&mut a2.events, &send_id, t + Duration::from_secs(12)).await;

    a2.cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), a2.join).await;
    (window, at_boot, before_restart)
}

/// The main arm: **the database is right at once, the event only from the next attempt.**
///
/// Both points for T in one test are deliberate: they must be compared with each other,
/// not with a number in the head. A single point would not tell apart "window equals the remainder
/// of the backoff" from "window is a constant".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_database_is_right_at_boot_while_the_event_waits_out_the_backoff() {
    let (w3, boot3, before3) = run("t3", Duration::from_secs(3)).await;
    let (w8, boot8, before8) = run("t8", Duration::from_secs(8)).await;
    println!("T = 3 s: event window {w3:?}, mark at start {boot3:?}");
    println!("T = 8 s: event window {w8:?}, mark at start {boot8:?}");

    // --- The fix itself: the database is right at the ZERO moment -----------------
    assert_eq!(
        boot3,
        Some(before3),
        "the mark did not survive the restart (or was refreshed) — the bubble lies \
         exactly as before the fix"
    );
    assert_eq!(boot8, Some(before8), "the same at T = 8 s");

    // --- Measurement of the window of the old path ----------------------------------------
    // It also explains why the fix is needed: the event does not lie, it simply
    // arrives late, and "late" is a quantity, not an epithet.
    let w3 = w3.expect("the re-emit must arrive at least with the next attempt");
    let w8 = w8.expect("the same at T = 8 s");
    assert!(
        w3 >= Duration::from_secs(2),
        "the window at T = 3 s collapsed to {w3:?} — so the attempt fired not \
         by backoff, and the arm measures the wrong thing"
    );
    assert!(
        w8 > w3,
        "the window does not grow with the remaining backoff ({w8:?} vs {w3:?}) — \
         so this is a constant, and the 'one hour' from the backlog is unconfirmed"
    );
    assert!(
        w8 >= Duration::from_secs(6),
        "the window at T = 8 s is only {w8:?}"
    );
}

/// The second arm: **the mark is cleared when the hand-off finally assembles.**
///
/// The most needed of the four, and the only one that catches the naive implementation
/// "set and forget". Such an implementation passes the main arm entirely and then lies:
/// a delivered letter will again claim to be waiting after the next restart.
///
/// The discriminator is READING THE COLUMN, not the status. By this moment the row is
/// `stored_on_node`, so by status the wait would not have shown anyway;
/// a status check would be green with the mark not cleared.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_mark_is_cleared_once_the_hand_off_finally_works() {
    let tag = "clear";
    let alice = ident(tag, 1);
    let bob = ident(tag, 2);
    let nodec = ident(tag, 3);
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let c_lxmf = Destination::single_input(&nodec.public(), "lxmf", &["delivery"]).unwrap();
    let c_prop = Destination::single_input(&nodec.public(), "lxmf", &["propagation"]).unwrap();
    let alice_core = PublicIdentity::from_bytes(&alice.public_bytes())
        .unwrap()
        .hash();
    let db = tmp_db(&format!("alice-{tag}"));
    let c_db = tmp_db(&format!("c-{tag}"));
    let send_id = format!("offline-wait-{tag}");

    {
        let s = Store::open(&db, None).unwrap();
        let (_dk, ek) =
            min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
        s.known_dest_upsert(&KnownDest {
            dest_hash: bob_dest,
            identity_pub: bob.public().hybrid_bytes().expect("hybrid pub"),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms(),
            prekey: Some(min_store::known_dest::PeerPrekey {
                x25519_pub: bob.public().encryption_pub_bytes(),
                mlkem_ek: ek.to_vec(),
                valid_until: u64::MAX,
            }),
        })
        .unwrap();
        // TASK-617: mail goes onto a storage node only under the pair's
        // mailbox, so A and B share a meeting secret, as after a card.
        s.rendezvous_set(
            &bob_dest,
            &[0x5E; min_crypto::rendezvous::RENDEZVOUS_SECRET_LEN],
            min_store::now_ms(),
        )
        .unwrap();
    }

    // --- Phase 1: no node, the arm refuses, the mark is set --------------
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let a = boot_alice(
        &db,
        ident(tag, 1),
        alice_lxmf.clone(),
        min_transport::MultiTransport::new(vec![min_transport::Iface::Server(server)]),
        alice_config(None),
    )
    .await;
    a.commands
        .send(NodeCommand::SendLxmf {
            send_id: send_id.clone(),
            recipient_hash: bob_dest,
            title: Vec::new(),
            content: b"waiting, then handed off".to_vec(),
            ttl_secs: None,
            reply_to: None,
            reply_quote: None,
            image: None,
            files: Vec::new(),
            channel_id_hex: None,
            rel_from_hex: None,
        })
        .await
        .expect("the send command");
    let marked = await_mark(&db, &send_id).await;
    a.cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), a.join).await;
    println!("phase 1: mark in place, since = {marked}");

    // --- Phase 2: the node appears, the hand-off assembles ---------------------
    let mut c_config = Config::default();
    c_config.announce.self_interval_secs = 1;
    c_config.propagation.enabled = true;
    c_config.propagation.enforce_stamps = true;
    c_config.propagation.stamp_cost = 4;
    c_config.propagation.allow_unstamped_from = vec![hex::encode(alice_core)];
    let c_server = serve("127.0.0.1:0", None).await.expect("serve bind C");
    let c_addr = c_server.local_addr.to_string();
    let cancel_c = CancellationToken::new();
    let ctx_c = NodeContext {
        clock: Default::default(),
        identity_name: "node-c".to_string(),
        me: nodec,
        my_lxmf_dest: c_lxmf,
        my_propagation_dest: Some(c_prop.clone()),
        store: Store::open(&c_db, None).unwrap(),
        seconds: 0,
        config: c_config,
        events_tx: None,
        shutdown: Some(cancel_c.clone()),
        commands: None,
    };
    let jc = tokio::spawn(async move { node_loop(c_server, ctx_c).await });

    let a_client = connect_persistent(&c_addr, None).await.expect("A → C");
    let mut a2 = boot_alice(
        &db,
        ident(tag, 1),
        alice_lxmf,
        min_transport::MultiTransport::new(vec![min_transport::Iface::Client(a_client)]),
        alice_config(Some(hex::encode(c_prop.hash))),
    )
    .await;

    // The mark must be in place while the arm has not assembled: otherwise the arm
    // "cleared it" would be green only because there was nothing to clear.
    assert_eq!(
        mark_of(&db, &send_id),
        Some(marked),
        "the mark disappeared before the hand-off — the arm measures not the removal"
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
    let mut stored = false;
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(1), a2.events.recv()).await {
            Ok(Some(NodeEvent::SendReceipt {
                send_id: got,
                status: SendStatus::StoredOnNode,
            })) if got == send_id => {
                stored = true;
                break;
            }
            Ok(Some(_)) | Err(_) => continue,
            Ok(None) => break,
        }
    }

    a2.cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), a2.join).await;
    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;

    assert!(
        stored,
        "the hand-off never happened — the scene did not reach the transition \
         it was written for"
    );
    assert_eq!(
        mark_of(&db, &send_id),
        None,
        "the hand-off happened but the mark remained: the next restart would show \
         'waiting for the recipient' on a letter that is already on the node"
    );
}
