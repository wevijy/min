// SPDX-License-Identifier: Apache-2.0
//! `PROP-PEER-SYNC-DRIVER` (`plans/prop-peer-sync.md` steps 7–10): two
//! propagation nodes, peers of each other, over loopback TCP.
//!
//! What the sim scenes cannot say, and this arm can: what is left **in the
//! stores** after a round. The sim reads counters; here the queue of B, the
//! cursor of A and the prekey marks of A are read off the disk after the nodes
//! are stopped.
//!
//! Two arms, and they differ in one line of B's config:
//!
//! - B takes unstamped mail → the body is accepted and the cursor moves;
//! - B demands a stamp (decision **F2(a)**: a peer's body is checked at the
//!   receiver's own price, like any client's) → the body is refused **and the
//!   cursor moves anyway**, because a row the peer will never take must not
//!   stop the queue to it (`LXMPeer.py:370-373`, risk R9).
//!
//! The tail of `PROP-PEER-KEY-FROM-BUNDLE` is read here too: after a whole
//! round, A must hold **no** `prekey_wanted` mark for its peer. The driver
//! never pulls a bundle — the upgrade carries the peer's part A in M2 — and
//! going through `NodeCommand::RequestPqBundle` instead would leave that mark
//! behind (`note_prekey_intent`, `PullIntent::ToSend`).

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
/// (`PEER_SYNC_TICK_BASE_MS` with its shift) and the cards have to arrive
/// first, so the window is a ceiling and not a schedule.
const ARM_DEADLINE: Duration = Duration::from_secs(120);

/// The stamp B demands in the refusing arm. Small enough that generating one
/// would be instant — the point is that the envelope carries none at all.
const STAMP_COST: u32 = 4;

/// TTL used when reading `prekey_wanted` back: the mark's own, as the node
/// would read it.
const PREKEY_WANTED_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1_000;

fn node_config(peer_hex: String, enforce_stamps: bool) -> Config {
    let mut c = Config::default();
    // Cards every second: decision F1(б) gives a peer no other way to be
    // found, so the arm would measure nothing without them.
    c.announce.self_interval_secs = 1;
    c.propagation.enabled = true;
    c.propagation.peers = vec![peer_hex];
    c.propagation.enforce_stamps = enforce_stamps;
    c.propagation.stamp_cost = STAMP_COST;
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

/// What one arm read.
#[derive(Debug)]
struct Arm {
    a: MetricsSnapshot,
    b: MetricsSnapshot,
    /// A's cursor for B after the round.
    cursor: i64,
    /// The `ingest_seq` of the only row in A's queue.
    row_seq: i64,
    /// Did A mark its peer as "I want its part B"?
    prekey_wanted: bool,
    /// Is the envelope in B's queue?
    on_b: bool,
}

async fn run_arm(tag: &str, enforce_stamps_on_b: bool) -> Arm {
    let a_id = PrivateIdentity::generate();
    let b_id = PrivateIdentity::generate();
    let a_lxmf = Destination::single_input(&a_id.public(), "lxmf", &["delivery"]).unwrap();
    let a_prop = Destination::single_input(&a_id.public(), "lxmf", &["propagation"]).unwrap();
    let b_lxmf = Destination::single_input(&b_id.public(), "lxmf", &["delivery"]).unwrap();
    let b_prop = Destination::single_input(&b_id.public(), "lxmf", &["propagation"]).unwrap();
    let a_prop_hash: [u8; ADDRESS_LEN] = a_prop.hash;
    let b_prop_hash: [u8; ADDRESS_LEN] = b_prop.hash;

    // --- B: the server and the receiving peer ---
    let b_db = tmp_db(&format!("{tag}-b"));
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let b_addr = server.local_addr.to_string();
    let b_metrics = Arc::new(Metrics::default());
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    tokio::spawn(async move { while evb_rx.recv().await.is_some() {} });
    let cancel_b = CancellationToken::new();
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "peer-b".to_string(),
        me: b_id,
        my_lxmf_dest: b_lxmf,
        my_propagation_dest: Some(b_prop),
        store: Store::open(&b_db, None).unwrap(),
        seconds: 0,
        config: node_config(hex::encode(a_prop_hash), enforce_stamps_on_b),
        events_tx: Some(EventSink::test(evb_tx).with_metrics(Arc::clone(&b_metrics))),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let join_b = tokio::spawn(async move { node_loop(server, ctx_b).await });

    // --- A: the pushing peer, with one envelope already queued ---
    let a_db = tmp_db(&format!("{tag}-a"));
    let store_a = Store::open(&a_db, None).unwrap();
    let env = envelope(tag);
    let tid = min_node::propagation::transient_id_of(&env);
    let recipient = min_crypto::propagation::parse_envelope_outer(&env)
        .expect("envelope parses")
        .dest_hash;
    assert!(
        store_a
            .propagation_store(&tid, &recipient, &env, min_store::now_ms(), None)
            .expect("queue the envelope"),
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
        identity_name: "peer-a".to_string(),
        me: a_id,
        my_lxmf_dest: a_lxmf,
        my_propagation_dest: Some(a_prop),
        store: Store::open(&a_db, None).unwrap(),
        seconds: 0,
        config: node_config(hex::encode(b_prop_hash), true),
        events_tx: Some(EventSink::test(eva_tx).with_metrics(Arc::clone(&a_metrics))),
        shutdown: Some(cancel_a.clone()),
        commands: None,
    };
    let join_a = tokio::spawn(async move { node_loop(a_client, ctx_a).await });

    // Wait for the round to end one way or the other.
    let deadline = tokio::time::Instant::now() + ARM_DEADLINE;
    loop {
        let a = a_metrics.snapshot();
        if a.prop_peer_bodies_accepted + a.prop_peer_bodies_refused > 0 {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // The cursor moves in the same step that reads the verdict; give that step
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
    let prekey_wanted = store_a
        .prekey_wanted_is_set(b_prop_hash, min_store::now_ms(), PREKEY_WANTED_TTL_MS)
        .expect("prekey mark");
    let store_b = Store::open(&b_db, None).expect("reopen B");
    let on_b = store_b.propagation_contains(&tid).expect("B queue");

    Arm {
        a,
        b,
        cursor,
        row_seq,
        prekey_wanted,
        on_b,
    }
}

/// The whole chain, with B taking the body: one round, one body, the peer's
/// queue holds it and A's cursor has moved past the row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pushes_one_body_to_its_peer_and_moves_the_cursor() {
    let arm = run_arm("peersync-accept", false).await;

    assert_eq!(
        (arm.a.prop_peer_sync_started, arm.a.prop_peer_bodies_sent),
        (1, 1),
        "execution proof: exactly one round ran and exactly one body left A: {arm:?}"
    );
    assert_eq!(
        (
            arm.a.prop_peer_bodies_accepted,
            arm.a.prop_peer_bodies_refused,
            arm.a.prop_peer_throttled
        ),
        (1, 0, 0),
        "the peer accepted the body: {arm:?}"
    );
    assert_eq!(
        arm.a.prop_peer_no_path, 0,
        "the peer's card arrived, so no round was written off for want of one: {arm:?}"
    );
    assert!(arm.on_b, "the envelope is in the peer's queue: {arm:?}");
    assert_eq!(
        arm.b.prop_ingest_stored, 1,
        "B stored exactly one envelope, and it came over the peer session: {arm:?}"
    );
    assert_eq!(
        arm.cursor, arm.row_seq,
        "A's cursor for B moved through the row it dealt with: {arm:?}"
    );
    assert!(
        !arm.prekey_wanted,
        "`PROP-PEER-KEY-FROM-BUNDLE` tail: the driver left a `prekey_wanted` \
         mark for its peer — it went through `RequestPqBundle` instead of \
         letting the upgrade carry part A: {arm:?}"
    );
}

/// Decision F2(a): the peer checks the body at **its own** price, so mail that
/// carries no stamp is refused — and the row is cleared for that peer anyway.
/// Without the second half the cursor would stand on this envelope for ever
/// and no later mail would ever reach B (risk R9).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_body_is_counted_and_its_row_still_cleared() {
    let arm = run_arm("peersync-refuse", true).await;

    assert_eq!(
        (arm.a.prop_peer_sync_started, arm.a.prop_peer_bodies_sent),
        (1, 1),
        "execution proof: the body was sent, so the refusal below is B's \
         answer and not a body that never went: {arm:?}"
    );
    assert_eq!(
        (
            arm.a.prop_peer_bodies_refused,
            arm.a.prop_peer_bodies_accepted
        ),
        (1, 0),
        "B refused the unstamped body at its own price: {arm:?}"
    );
    assert_eq!(
        arm.b.prop_ingest_refused_stamp, 1,
        "and it refused it for the named reason, not some other: {arm:?}"
    );
    assert!(!arm.on_b, "a refused envelope is not in B's queue: {arm:?}");
    assert_eq!(
        arm.cursor, arm.row_seq,
        "the row is cleared for this peer although it was refused, or the \
         cursor would never move past it again: {arm:?}"
    );
}
