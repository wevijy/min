// SPDX-License-Identifier: Apache-2.0
//! `PROP-OFFER-WIRE`: two propagation nodes, peers of each other, and the
//! question the offer phase exists to ask — "do you already have this?"
//!
//! The two arms differ in **one** fact of the scene, and nothing else: whether
//! the envelope A is about to offer is already in B's queue.
//!
//! - it is not → the mask comes back with the bit set, the body travels, and
//!   the round looks exactly as it did before the phase existed;
//! - it is → the mask comes back empty, and **no body leaves A at all**.
//!
//! The second arm is the whole claim of the task in one number. Before the
//! phase, A pushed the body regardless and B answered `Duplicate`: the
//! measurement of `docs/measure_prop_peer_push_cost_2026-09-21.txt` priced
//! that at `(k-1)(k-2)` wasted bodies per envelope on a mesh of `k` nodes.
//! Here that waste is `prop_peer_bodies_sent == 0`, and what replaced it is
//! `prop_peer_offers_sent == 1`.
//!
//! Every zero below is carried together with the counter that proves the path
//! ran: `offers_sent` and `offers_served` are non-zero in the same snapshot,
//! so "no body was sent" is a body that was not needed and not a round that
//! never happened.

use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::Config;
use min_node::{node_loop, EventSink, Metrics, MetricsSnapshot, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// Ceiling on one arm. The peer tick fires on its own schedule
/// (`PEER_SYNC_TICK_BASE_MS` with its shift) and both cards have to arrive
/// first, so this is a ceiling and not a schedule.
const ARM_DEADLINE: Duration = Duration::from_secs(120);

fn node_config(peer_hex: String) -> Config {
    let mut c = Config::default();
    // Cards every second: decision F1(b) gives a peer no other way to be
    // found, so without them the arm would measure nothing.
    c.announce.self_interval_secs = 1;
    c.propagation.enabled = true;
    c.propagation.peers = vec![peer_hex];
    // Unstamped mail is taken: this arm is about the offer, and a refusal at
    // the stamp would end the round before the mask mattered.
    c.propagation.enforce_stamps = false;
    c
}

/// An unstamped `ver=3` envelope for a recipient neither node knows, so
/// nothing delivers it onwards and the arm reads the peer hop alone.
fn envelope(tag: &str) -> Vec<u8> {
    let recipient = PrivateIdentity::generate();
    let author = PrivateIdentity::generate();
    let recipient_dest = Destination::single_input(&recipient.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let lxmf = min_lxmf::build(&author, recipient_dest, 1_700.0, tag.as_bytes());
    let (_dk, ek) =
        min_ratchet::pqxdh::derive_static_mlkem_from_seed(&recipient.mlkem_derivation_seed());
    let x25519 = recipient.public().encryption_pub_bytes();
    min_ratchet::offline_envelope::seal_offline_envelope(&recipient_dest, &x25519, &ek, &lxmf)
        .expect("seal ver=3")
}

#[derive(Debug)]
struct Arm {
    a: MetricsSnapshot,
    b: MetricsSnapshot,
    /// A's cursor for B once the round is over.
    cursor: i64,
    /// The `ingest_seq` of the only row in A's queue.
    row_seq: i64,
}

/// `already_on_b` is the one fact the two arms differ in.
async fn run_arm(tag: &str, already_on_b: bool) -> Arm {
    let a_id = PrivateIdentity::generate();
    let b_id = PrivateIdentity::generate();
    let a_lxmf = Destination::single_input(&a_id.public(), "lxmf", &["delivery"]).unwrap();
    let a_prop = Destination::single_input(&a_id.public(), "lxmf", &["propagation"]).unwrap();
    let b_lxmf = Destination::single_input(&b_id.public(), "lxmf", &["delivery"]).unwrap();
    let b_prop = Destination::single_input(&b_id.public(), "lxmf", &["propagation"]).unwrap();
    let a_prop_hash: [u8; ADDRESS_LEN] = a_prop.hash;
    let b_prop_hash: [u8; ADDRESS_LEN] = b_prop.hash;

    let env = envelope(tag);
    let tid = min_node::propagation::transient_id_of(&env);
    let recipient = min_crypto::propagation::parse_envelope_outer(&env)
        .expect("envelope parses")
        .dest_hash;

    // --- B: the server and the answering peer ---
    let b_db = tmp_db(&format!("{tag}-b"));
    {
        let store_b = Store::open(&b_db, None).unwrap();
        if already_on_b {
            assert!(
                store_b
                    .propagation_store(&tid, &recipient, &env, min_store::now_ms(), None)
                    .expect("queue the envelope on B"),
                "scene: B starts already holding the envelope A will offer"
            );
        }
        assert_eq!(
            store_b.propagation_contains(&tid).expect("B queue"),
            already_on_b,
            "scene precondition: B's queue is as this arm says it is"
        );
    }
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let b_addr = server.local_addr.to_string();
    let b_metrics = Arc::new(Metrics::default());
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    tokio::spawn(async move { while evb_rx.recv().await.is_some() {} });
    let cancel_b = CancellationToken::new();
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "offer-b".to_string(),
        me: b_id,
        my_lxmf_dest: b_lxmf,
        my_propagation_dest: Some(b_prop),
        store: Store::open(&b_db, None).unwrap(),
        seconds: 0,
        config: node_config(hex::encode(a_prop_hash)),
        events_tx: Some(EventSink::test(evb_tx).with_metrics(Arc::clone(&b_metrics))),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let join_b = tokio::spawn(async move { node_loop(server, ctx_b).await });

    // --- A: the offering peer, with the envelope in its queue ---
    let a_db = tmp_db(&format!("{tag}-a"));
    let store_a = Store::open(&a_db, None).unwrap();
    assert!(
        store_a
            .propagation_store(&tid, &recipient, &env, min_store::now_ms(), None)
            .expect("queue the envelope on A"),
        "scene: A starts with exactly one envelope in its queue"
    );
    let row_seq = store_a
        .propagation_page_after(0, 0)
        .expect("page")
        .first()
        .expect("one row")
        .0;
    drop(store_a);

    let a_client = connect_persistent(&b_addr, None).await.expect("a connects");
    let a_metrics = Arc::new(Metrics::default());
    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(256);
    tokio::spawn(async move { while eva_rx.recv().await.is_some() {} });
    let cancel_a = CancellationToken::new();
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "offer-a".to_string(),
        me: a_id,
        my_lxmf_dest: a_lxmf,
        my_propagation_dest: Some(a_prop),
        store: Store::open(&a_db, None).unwrap(),
        seconds: 0,
        config: node_config(hex::encode(b_prop_hash)),
        events_tx: Some(EventSink::test(eva_tx).with_metrics(Arc::clone(&a_metrics))),
        shutdown: Some(cancel_a.clone()),
        commands: None,
    };
    let join_a = tokio::spawn(async move { node_loop(a_client, ctx_a).await });

    // Wait until the mask has been applied one way or the other: either a
    // body was answered, or the round was told there was nothing to send.
    let deadline = tokio::time::Instant::now() + ARM_DEADLINE;
    loop {
        let a = a_metrics.snapshot();
        if a.prop_peer_bodies_accepted + a.prop_peer_bodies_refused + a.prop_peer_offer_empty > 0 {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // The cursor moves in the same step that reads the answer; give that step
    // a moment to finish before the stores are read off the disk.
    tokio::time::sleep(Duration::from_millis(500)).await;

    let a = a_metrics.snapshot();
    let b = b_metrics.snapshot();
    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), join_b).await;

    let store_a = Store::open(&a_db, None).expect("reopen A");
    let cursor = store_a
        .propagation_peer_cursor(&b_prop_hash)
        .expect("cursor");

    Arm {
        a,
        b,
        cursor,
        row_seq,
    }
}

/// The peer does not have it: the bit comes back set and the body travels.
///
/// This is the control arm. Without it the arm below would pass on a build
/// whose offer phase refuses everything and sends nothing ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_that_lacks_the_envelope_asks_for_it() {
    let arm = run_arm("offer-wanted", false).await;

    assert_eq!(
        (arm.a.prop_peer_offers_sent, arm.b.prop_peer_offers_served),
        (1, 1),
        "execution proof: one offer left A and B answered exactly one: {arm:?}"
    );
    assert_eq!(
        (arm.a.prop_peer_offer_ids, arm.a.prop_peer_offer_wanted),
        (1, 1),
        "one id offered, and the peer wanted it: {arm:?}"
    );
    assert_eq!(
        arm.a.prop_peer_offer_empty, 0,
        "the mask was not empty, so no round was paid for nothing: {arm:?}"
    );
    assert_eq!(
        (arm.a.prop_peer_bodies_sent, arm.a.prop_peer_bodies_accepted),
        (1, 1),
        "the body followed the mask and the peer took it: {arm:?}"
    );
    assert_eq!(
        arm.b.prop_ingest_stored, 1,
        "B stored it, and over the peer session: {arm:?}"
    );
    assert_eq!(
        (arm.a.prop_peer_offer_refused, arm.a.prop_peer_offer_timeout),
        (0, 0),
        "neither refused nor unanswered — the two zeros stand beside the \
         non-zero counters above, so they mean 'did not happen': {arm:?}"
    );
    assert_eq!(
        arm.cursor, arm.row_seq,
        "A's cursor moved through the row it dealt with: {arm:?}"
    );
}

/// **The claim of the task.** The peer already holds the envelope, the mask
/// comes back empty, and no body is sent at all.
///
/// Before `PROP-OFFER-WIRE` this same scene sent the body and had it answered
/// `Duplicate` — one envelope of pure waste. `prop_peer_bodies_sent == 0` is
/// that waste removed, and `prop_ingest_duplicate == 0` on B is the same
/// statement read from the other end of the wire.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_that_already_has_the_envelope_is_sent_nothing() {
    let arm = run_arm("offer-empty", true).await;

    assert_eq!(
        (arm.a.prop_peer_offers_sent, arm.b.prop_peer_offers_served),
        (1, 1),
        "execution proof: the round ran and B answered it — without this the \
         zeros below would only mean 'nothing happened': {arm:?}"
    );
    assert_eq!(
        (arm.a.prop_peer_offer_ids, arm.a.prop_peer_offer_wanted),
        (1, 0),
        "one id offered, and the peer wanted none of it: {arm:?}"
    );
    assert_eq!(
        arm.a.prop_peer_offer_empty, 1,
        "the empty mask is counted: this is the round the phase pays for and \
         gets nothing back from: {arm:?}"
    );
    assert_eq!(
        arm.a.prop_peer_bodies_sent, 0,
        "THE CLAIM: not a single body left A for an envelope its peer \
         already held: {arm:?}"
    );
    assert_eq!(
        arm.b.prop_ingest_duplicate, 0,
        "and B took no duplicate — the same statement from B's end: {arm:?}"
    );
    assert_eq!(
        (arm.a.prop_peer_offer_refused, arm.a.prop_peer_offer_timeout),
        (0, 0),
        "the empty mask is an answer, not a refusal and not a silence: {arm:?}"
    );
    assert_eq!(
        arm.cursor, arm.row_seq,
        "the row is cleared for this peer although nothing was sent, or the \
         cursor would offer it again for ever: {arm:?}"
    );
    assert_eq!(
        arm.a.prop_peer_offers_denied + arm.b.prop_peer_offers_denied,
        0,
        "the gate refused nobody here: both nodes list each other: {arm:?}"
    );
}
