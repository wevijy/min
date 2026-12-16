// SPDX-License-Identifier: Apache-2.0
//! `PREKEY-NO-USER-SURFACE` + `SIM-OFFLINE-DECLINE-ONLY-COUNTS-PREKEY`:
//! **What is visible OUTSIDE while the message waits for the recipient, and WHY it waits.**
//!
//! The backlog entry says: 'no prekey, the message waits for the recipient to come back'
//! is visible only in the log and in the `offline_seal_no_prekey` counter, and outwardly it
//! is a plain `Queued`. The instrument checks exactly this claim and, at the same time, the cost
//! of the wording in which it is stated.
//!
//! # Scene
//!
//! Takes the ready-made two-node scene `propagation_upload_reject_e2e`: A is the
//! client, C is the propagation node (it admits A via `allow_unstamped_from`, so that
//! PoW does not take part in the measurement), B is the recipient, who is NEVER on the network.
//! The only message path is the offline arm, and it either assembles or
//! honestly declines.
//!
//! # One axis for six positions
//!
//! The base arm [`Arm::Ready`] is the arm that assembles. Each of the other five
//! removes EXACTLY ONE prerequisite from it, and together they list all five
//! decline reasons (`OfflineDecline`):
//!
//! * [`Arm::NoNode`] — there is no propagation node in the config. This is the **default of a fresh
//!   phone**: `node_dest_hex` defaults to `None`
//!   (`config.rs`), and Android writes it to `config.toml` only when
//!   the user manually pasted the node address (`NodeConfig.toml`).
//! * [`Arm::NodeUnreachable`] — the node is named by an address that nobody announces.
//! * [`Arm::NodeDeclines`] — the node is audible and said in its card 'I do not store mail'.
//! * [`Arm::RecipientUnknown`] — no keys are known for the recipient.
//! * [`Arm::NoPrekey`] — the node exists, but the recipient has no offline prekey. This is
//!   the case the backlog entry names.
//!
//! Everything else is the same across the six arms, including the TCP connection A→C and the wait
//! for C's propagation card: one lever is removed, not the scene.
//!
//! The arm order is the check order in `offline_target`, and it matters. The reasons
//! are checked in a chain, and an early one masks the later ones: for the `NoPrekey` arm
//! to measure the prekey, all earlier prerequisites must be in place.
//!
//! # What exactly is measured
//!
//! Not 'whether it arrived', but **what the observer learned during the window**
//! [`OBSERVE`]: the full
//! list of `SendStatus` values that reached the UI channel for our `send_id`; the status
//! of the row in the DB; **all five** decline-reason counters. Five, not one: a zero in
//! another cell answers the question 'which reason' exactly as much as
//! a non-zero number in its own, and the acceptance 'exactly one non-zero' cannot be
//! stated without the other four. The base arm in the set is mandatory: it
//! shows that the channel is capable of carrying different outcomes at all.

// Printing to stdout/stderr here is the PURPOSE of the file (binary/example/test), not a
// debug trace. The rule 'only tracing in libraries' (workspace lint
// print_stdout) does not apply to it, so it is lifted locally, not globally.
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

/// The observation window after the send command. The base arm fits in ~4 s
/// (measured on the neighbouring scene `propagation_upload_reject_e2e`), so 12 s is ×3
/// the margin for it and at the same time more than ten queue ticks for the decline arms:
/// 'no events happened' is checkable only by time.
const OBSERVE: Duration = Duration::from_secs(12);

/// Test PoW cost. No arm pays it (`upload_auth = identify`),
/// but the node must still be configured sensibly.
const UPLOAD_STAMP_COST: u32 = 4;

/// Position of the scene's single lever.
///
/// `SIM-OFFLINE-DECLINE-ONLY-COUNTS-PREKEY`: there are now six arms, one for each
/// decline reason plus the base. The variant order is the check order in
/// `offline_target`, and it matters: an early reason masks the later ones, so
/// 'remove exactly one prerequisite' for a late arm means keeping all the early ones
/// in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arm {
    /// Base: the node is configured, audible and accepts mail; the recipient is known, and
    /// it has an offline prekey.
    Ready,
    /// The node is removed from the base — the default of a fresh install.
    NoNode,
    /// The node is named by an address that nobody on the network announces.
    NodeUnreachable,
    /// The node is audible and declared in its card that it does not store mail.
    NodeDeclines,
    /// Not even keys are known for the recipient — there is no entry in the address book.
    RecipientUnknown,
    /// The prekey is removed from the base — the case the backlog entry names.
    NoPrekey,
}

impl Arm {
    /// Name of the counter the arm must raise. `None` for the base: it
    /// assembles, and nothing should be raised.
    fn expected(self) -> Option<&'static str> {
        match self {
            Arm::Ready => None,
            Arm::NoNode => Some("no_node"),
            Arm::NodeUnreachable => Some("node_unreachable"),
            Arm::NodeDeclines => Some("node_declines"),
            Arm::RecipientUnknown => Some("recipient_unknown"),
            Arm::NoPrekey => Some("no_prekey"),
        }
    }
    /// The node address in A's config: the real C, not announced by anyone, or none.
    fn node_dest_hex(self, real: &str, unheard: &str) -> Option<String> {
        match self {
            Arm::NoNode => None,
            Arm::NodeUnreachable => Some(unheard.to_string()),
            _ => Some(real.to_string()),
        }
    }
    /// Whether C stores others' mail. The flag travels in its PN card, so A learns
    /// of the refusal over the air, not from its own config.
    fn node_stores_mail(self) -> bool {
        self != Arm::NodeDeclines
    }
    fn recipient_known(self) -> bool {
        self != Arm::RecipientUnknown
    }
    fn prekey_known(self) -> bool {
        self != Arm::NoPrekey
    }
}

/// The five reason counters at the end of the window — in the check order of `offline_target`.
type Declines = [(&'static str, u64); 5];

fn declines_of(s: &min_node::MetricsSnapshot) -> Declines {
    [
        ("no_node", s.offline_seal_no_node),
        ("node_unreachable", s.offline_seal_node_unreachable),
        ("node_declines", s.offline_seal_node_declines),
        ("recipient_unknown", s.offline_seal_recipient_unknown),
        ("no_prekey", s.offline_seal_no_prekey),
    ]
}

/// What the observer learned during the window.
#[derive(Debug)]
struct Seen {
    /// All `SendStatus` values for our `send_id`, in arrival order.
    statuses: Vec<&'static str>,
    /// The queue row status at A after the window — what survives a restart.
    outbox_status: Option<min_store::outbox::Status>,
    /// All five reason counters at the end of the window. Five, not one, because
    /// the arm's question is 'which reason', and a zero in another cell answers
    /// it exactly as much as a non-zero number in its own.
    declines: Declines,
    /// How many envelopes for B landed in node C's queue.
    stored_for_bob: usize,
}

/// The variant name: compare observations, rather than parse the payload.
fn name(s: &SendStatus) -> &'static str {
    match s {
        SendStatus::Queued => "Queued",
        SendStatus::Resolving => "Resolving",
        SendStatus::Sending => "Sending",
        SendStatus::StoredOnNode => "StoredOnNode",
        SendStatus::WaitingForPeer => "WaitingForPeer",
        SendStatus::Delivered { .. } => "Delivered",
        SendStatus::Failed { .. } => "Failed",
    }
}

async fn observe(arm: Arm) -> Seen {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let node = PrivateIdentity::generate();

    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest = bob_lxmf.hash;
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let c_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let c_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"]).unwrap();

    let alice_core_hash = PublicIdentity::from_bytes(&alice.public_bytes())
        .unwrap()
        .hash();

    // An address that nobody on the network announces: the lever of the `NodeUnreachable` arm.
    // The identity is real, its node is just not up — so no path to it
    // appears from anyone, including relays.
    let unheard = Destination::single_input(
        &PrivateIdentity::generate().public(),
        "lxmf",
        &["propagation"],
    )
    .unwrap()
    .hash;

    // --- C: the propagation node. It has one lever — whether it stores mail ---
    let c_db = tmp_db("c");
    let mut c_config = Config::default();
    c_config.announce.self_interval_secs = 1;
    c_config.propagation.enabled = arm.node_stores_mail();
    c_config.propagation.enforce_stamps = true;
    c_config.propagation.stamp_cost = UPLOAD_STAMP_COST;
    c_config.propagation.allow_unstamped_from = vec![hex::encode(alice_core_hash)];

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let c_addr = server.local_addr.to_string();
    let cancel_c = CancellationToken::new();
    let ctx_c = NodeContext {
        clock: Default::default(),
        identity_name: "node-c".to_string(),
        me: node,
        my_lxmf_dest: c_lxmf,
        my_propagation_dest: Some(c_prop.clone()),
        store: Store::open(&c_db, None).unwrap(),
        seconds: 0,
        config: c_config,
        events_tx: None,
        shutdown: Some(cancel_c.clone()),
        commands: None,
    };
    let jc = tokio::spawn(async move { node_loop(server, ctx_c).await });

    // --- A: the client. Knows B by card; the prekey is the lever. ---
    let a_db = tmp_db("a");
    if arm.recipient_known() {
        let s = Store::open(&a_db, None).unwrap();
        let (_bob_dk, bob_ek) =
            min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
        s.known_dest_upsert(&KnownDest {
            dest_hash: bob_dest,
            identity_pub: bob.public().hybrid_bytes().expect("hybrid pub"),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms(),
            prekey: arm
                .prekey_known()
                .then(|| min_store::known_dest::PeerPrekey {
                    x25519_pub: bob.public().encryption_pub_bytes(),
                    mlkem_ek: bob_ek.to_vec(),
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
    let mut a_config = Config::default();
    a_config.announce.self_interval_secs = 1;
    a_config.propagation.node_dest_hex =
        arm.node_dest_hex(&hex::encode(c_prop.hash), &hex::encode(unheard));
    a_config.propagation.upload_auth = UploadAuth::Identify;
    a_config.outbox.tick_interval_secs = 1;
    a_config.outbox.unacked_deadline_secs = 1;
    a_config.outbox.offline_handoff_after_attempts = 0;

    let cancel_a = CancellationToken::new();
    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(8);
    let metrics = Arc::new(Metrics::default());
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: Store::open(&a_db, None).unwrap(),
        seconds: 0,
        config: a_config,
        events_tx: Some(EventSink::test(eva_tx).with_metrics(metrics.clone())),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let a_client = connect_persistent(&c_addr, None)
        .await
        .expect("A connect to C");
    let ja = tokio::spawn(async move { node_loop(a_client, ctx_a).await });

    // Wait for C's card in ALL arms, including those where A does not look at it:
    // the arm's lever is removed, not the scene's readiness. C sends its card via
    // `my_propagation_dest`, and it puts the 'store mail' flag into its content, so
    // the `NodeDeclines` arm waits for it exactly as the base does.
    let wait_prop_announce = async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == c_prop.hash => break,
                Some(_) => continue,
                None => panic!("A events closed before C's card"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), wait_prop_announce)
        .await
        .expect("A heard C's propagation card");

    let send_id = "offline-surface-1".to_string();
    cmd_tx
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

    // The window is run to completion in ALL arms: 'nothing more arrived' is
    // a claim about time, and it must not be cut short at the first status.
    let mut statuses: Vec<&'static str> = Vec::new();
    let deadline = tokio::time::Instant::now() + OBSERVE;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, eva_rx.recv()).await {
            Ok(Some(NodeEvent::SendReceipt {
                send_id: got,
                status,
            })) if got == send_id => {
                statuses.push(name(&status));
            }
            Ok(Some(_)) => continue,
            Ok(None) => break,
            Err(_) => break,
        }
    }

    let declines = declines_of(&metrics.snapshot());

    cancel_a.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), ja).await;
    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;

    let outbox_status = Store::open(&a_db, None)
        .unwrap()
        .outbox_get_by_send_id(&send_id)
        .expect("outbox_get_by_send_id")
        .map(|e| e.status);

    // B's mail lies under the pair's mailbox, the only mail on C.
    let stored_for_bob = Store::open(&c_db, None)
        .unwrap()
        .propagation_stats()
        .expect("propagation_stats")
        .rows as usize;

    Seen {
        statuses,
        outbox_status,
        declines,
        stored_for_bob,
    }
}

/// Exactly one reason counter is non-zero, and it is the one the arm named.
///
/// Mandatory acceptance of the decomposition: a remainder would mean that the refusal went past
/// the decomposition or landed in two cells at once. Checked on EVERY arm,
/// including the base, where there must be no non-zero counters at all.
fn only_reason(arm: Arm, seen: &Seen) {
    let hot: Vec<&str> = seen
        .declines
        .iter()
        .filter(|(_, n)| *n > 0)
        .map(|(k, _)| *k)
        .collect();
    match arm.expected() {
        None => assert!(
            hot.is_empty(),
            "{arm:?}: the shoulder was assembled, but the refusal reasons were counted: {:?}",
            seen.declines
        ),
        Some(want) => assert_eq!(
            hot,
            vec![want],
            "{arm:?}: exactly one reason `{want}` was expected, counters {:?}",
            seen.declines
        ),
    }
}

/// Six arms in one block: they must be compared with each other, not with a number
/// in one's head, so the observations are printed in full.
///
/// Arms share nothing — each has its own C listener on port 0, its own
/// stores and identities — so they burn their [`OBSERVE`] windows side by
/// side: the scene costs one window, not six.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_letter_is_told_apart_from_one_being_sent() {
    let (ready, no_node, unreachable, declines, unknown, no_prekey) = tokio::join!(
        observe(Arm::Ready),
        observe(Arm::NoNode),
        observe(Arm::NodeUnreachable),
        observe(Arm::NodeDeclines),
        observe(Arm::RecipientUnknown),
        observe(Arm::NoPrekey),
    );

    println!("arm Ready             : {ready:?}");
    println!("arm NoNode            : {no_node:?}");
    println!("arm NodeUnreachable   : {unreachable:?}");
    println!("arm NodeDeclines      : {declines:?}");
    println!("arm RecipientUnknown  : {unknown:?}");
    println!("arm NoPrekey          : {no_prekey:?}");

    // --- Control: the channel carries DIFFERENT outcomes ---------------------
    // Without this arm, a match among the refusals would read as 'the instrument is not looking',
    // not as 'the states are the same'.
    assert!(
        ready.statuses.contains(&"StoredOnNode"),
        "the base arm must deliver the outcome of the assembled shoulder: {ready:?}"
    );
    assert!(
        ready.stored_for_bob >= 1,
        "and the envelope must really land on the node, otherwise the base arm is a prop: {ready:?}"
    );
    assert!(
        !ready.statuses.contains(&"WaitingForPeer"),
        "the shoulder is assembled — nothing to wait for; otherwise the status would be shown to everyone: {ready:?}"
    );

    // --- `PREKEY-NO-USER-SURFACE`: the state surfaces outward ---------------
    // The arm the backlog entry names.
    assert!(
        no_prekey.statuses.contains(&"WaitingForPeer"),
        "'no pre-key' must surface to the user, not only to the log and a counter: {no_prekey:?}"
    );
    // The arm the entry does NOT name — and it is also the default on a
    // fresh phone (`node_dest_hex = None`). Before the fix, both gave exactly
    // `["Queued"]`, so the cure tied to the prekey would not reach this arm
    // at all.
    assert!(
        no_node.statuses.contains(&"WaitingForPeer"),
        "'no node' is the install default and waits for a letter in exactly the same way: {no_node:?}"
    );

    // --- `SIM-OFFLINE-DECLINE-ONLY-COUNTS-PREKEY`: the reason is named ---------
    // Before the decomposition, a zero in the single counter read as 'the arm did not
    // refuse', although it can refuse in five ways. Now each
    // arm has its own cell, and the others must stay silent: a zero in the `no_prekey` cell
    // on the `NoNode` arm means 'never reached the prekey', and it must not be confused with
    // 'the prekey order is fine'; this is possible only if all five are counted.
    only_reason(Arm::Ready, &ready);
    only_reason(Arm::NoNode, &no_node);
    only_reason(Arm::NodeUnreachable, &unreachable);
    only_reason(Arm::NodeDeclines, &declines);
    only_reason(Arm::RecipientUnknown, &unknown);
    only_reason(Arm::NoPrekey, &no_prekey);

    // No decline arm may deliver the envelope to the node — otherwise the lever
    // removed something other than what is named, and the counter would count the refusal
    // of an arm that never assembled.
    for (arm, seen) in [
        ("NoNode", &no_node),
        ("NodeUnreachable", &unreachable),
        ("NodeDeclines", &declines),
        ("RecipientUnknown", &unknown),
        ("NoPrekey", &no_prekey),
    ] {
        assert_eq!(
            seen.stored_for_bob, 0,
            "{arm}: the shoulder refused, yet the envelope still landed on the node: {seen:?}"
        );
    }

    // --- The long-term half ----------------------------------------
    // The row stays `in_flight` — a 'waiting for recipient' status in `outbox.status`
    // does not exist and cannot. It is told apart by the marker `waiting_peer_since_ms`,
    // set up by `OFFLINE-WAIT-NOT-DURABLE`; here the status itself is pinned,
    // because the arm measures the outward surface, and the pair 'status + marker'
    // is parsed by the `min-ffi` unit tests.
    assert_eq!(
        no_node.outbox_status,
        Some(min_store::outbox::Status::InFlight),
        "the row status is not the one the pair-read relies on"
    );
    assert_eq!(
        no_prekey.outbox_status,
        Some(min_store::outbox::Status::InFlight),
        "the row status is not the one the pair-read relies on"
    );
}
