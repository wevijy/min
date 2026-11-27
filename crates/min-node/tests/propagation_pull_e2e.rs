// SPDX-License-Identifier: Apache-2.0
//! `PKT-F10d` **G1**: the client collects its own mail from the propagation node itself.
//!
//! Before this fix, stored mail left **only by push**: the node waited for the announce
//! of the recipient and initiated a Link to it itself. So delivery required that
//! the node could reach the recipient **in the reverse direction** — exactly the
//! coincidence that the node exists to remove. The recipient, meanwhile, had
//! no way to retry or to ask 'is there anything for me'.
//!
//! # Counterfactual built into the scene, not attached to it
//!
//! B **is never announced**: `announce.rate_cap_percent = 0` — the ceiling on
//! bandwidth for announces is zero, `AnnounceRateLimiter::can_send`
//! rejects every one, and the neighbour cards (TASK-395), which keep a budget
//! of their own, ask `AnnounceRateLimiter::is_silent` first. Before TASK-413
//! they did not: B answered C's start hello whenever it handled it after its
//! own start check, and C pushed. Consequences:
//! - C never hears B's card ⇒ the push branch (`deliver_propagation_queue`
//!   on B's announce, and the backlog tick that only an announce or a failed
//!   push fills) **cannot run**. C's `path_table` does hold B — the warm-up
//!   seeds it from the pre-seeded `known_dest` — so what keeps the push off is
//!   the missing card, not a missing path;
//! - so everything that reaches B arrived via the client's sync, and by nothing else.
//!
//! This is checked not only indirectly: the test asserts that C **never** raised a Link
//! as Initiator (the only initiator-Link of a clean node is the push), and that B saw
//! the sync phases (`Offered{available:2, wanted:2}`).
//!
//! The address-to-keys binding for authorization is taken by C from the pre-seeded
//! `known_dest` (a card heard some time earlier). This is the honest price of the
//! mechanism: a client whose card the node never heard gets `NotFound`
//! and must announce itself first.
//!
//! The topology mirrors `pq_offline_delivery_open_e2e.rs`:
//!   node-C = propagation node (TCP server), store pre-seeded with TWO ver=3
//!            envelopes for B and B's card; it announces as usual (fast
//!            interval);
//!   node-B = recipient (TCP client), announces disabled, `node_dest_hex` =
//!            propagation address of C; on the `SyncPropagation` command it raises a Link
//!            to C, identifies itself, and asks for the list and the bodies.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::events::{LinkRole, PropagationSyncStatus};
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::known_dest::KnownDest;
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::{tmp_db, E2E_STAGE_TIMEOUT};

/// `transient_id` of the live ingest: the first 16 bytes of `SHA-256(envelope)`
/// (`propagation::ingest_propagation_envelope`). The sync addresses exactly this
/// width, so the pre-seed must repeat it, rather than call
/// `min_lxmf::transient_id` (32 bytes, a dead batch path).
fn envelope_tid(envelope: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(envelope)[..16].to_vec()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_pulls_its_mail_from_the_node_without_ever_announcing() {
    let bob = PrivateIdentity::generate(); // B — the recipient, silent on the air
    let alice = PrivateIdentity::generate(); // A — the original sender
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest = bob_lxmf.hash;
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();

    // TWO envelopes, not one — and this is not 'for completeness'. The sync hands out
    // everything requested over ONE Link, and the push's `delete-on-proof` tore down the whole
    // Resource context of the Link on the first proof. With a single envelope the scene
    // does not show this: there is nothing to tear down after a single transfer.
    let (_bob_dk, bob_mlkem_ek) =
        min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
    let seal = |body: &[u8]| {
        min_ratchet::offline_envelope::seal_offline_envelope(
            &bob_dest,
            &bob.public().encryption_pub_bytes(),
            &bob_mlkem_ek,
            body,
        )
        .expect("seal ver=3 envelope")
    };
    let contents: Vec<Vec<u8>> = vec![
        b"pulled-from-the-node-first".to_vec(),
        b"pulled-from-the-node-second".to_vec(),
    ];
    let envelopes: Vec<Vec<u8>> = contents
        .iter()
        .enumerate()
        .map(|(i, c)| seal(&min_lxmf::build(&alice, bob_dest, 1_700.0 + i as f64, c)))
        .collect();

    // --- node-C: propagation node. Store: envelope for B + card of B. ---
    let node = PrivateIdentity::generate();
    let c_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let c_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"]).unwrap();
    let c_db = tmp_db("c");
    {
        let s = Store::open(&c_db, None).unwrap();
        for (i, envelope) in envelopes.iter().enumerate() {
            assert!(s
                .propagation_store(
                    &envelope_tid(envelope),
                    &bob_dest,
                    envelope,
                    1000 + i as i64,
                    None
                )
                .unwrap());
        }
        // The binding 'address B ↔ its keys': without it the node cannot verify
        // that the owner came for the mail, and will honestly answer NotFound.
        s.known_dest_upsert(&KnownDest {
            dest_hash: bob_dest,
            identity_pub: bob.public().hybrid_bytes().expect("hybrid pub"),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms(),
            prekey: None,
        })
        .unwrap();
    }
    // TASK-626, class "permanent address": a storage node is a service; it announces and answers on
    // its permanent address, as `--listen` does.
    let mut c_config = common::met_by_announce();
    c_config.announce.self_interval_secs = 1;
    c_config.propagation.enabled = true;

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let c_addr = server.local_addr.to_string();
    let cancel_c = CancellationToken::new();
    let (evc_tx, mut evc_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_c = NodeContext {
        clock: Default::default(),
        identity_name: "node-c".to_string(),
        me: node,
        my_lxmf_dest: c_lxmf,
        my_propagation_dest: Some(c_prop.clone()),
        store: Store::open(&c_db, None).unwrap(),
        seconds: 0,
        config: c_config,
        events_tx: Some(min_node::EventSink::test(evc_tx)),
        shutdown: Some(cancel_c.clone()),
        commands: None,
    };
    let jc = tokio::spawn(async move { node_loop(server, ctx_c).await });

    // --- node-B: recipient. Announces disabled (counterfactual), node configured. ---
    let b_db = tmp_db("b");
    {
        let s = Store::open(&b_db, None).unwrap();
        // A's identity — otherwise `min_lxmf::verify` would fail and SEC-5 would cut the body.
        s.known_dest_upsert(&KnownDest {
            dest_hash: alice_lxmf.hash,
            identity_pub: alice.public().hybrid_bytes().expect("hybrid pub"),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms(),
            prekey: None,
        })
        .unwrap();
    }
    // TASK-626, class "permanent address": the mail lies on the node under the
    // client's permanent address, and the client names itself to fetch or
    // upload it. The app's client answers on no permanent address and asks
    // its mailboxes unnamed (`collects_unnamed`, TASK-594).
    let mut b_config = common::met_by_announce();
    // Counterfactual: zero bytes of announce budget ⇒ B is silent on the air, C does
    // not learn its path, and the push cannot run.
    b_config.announce.rate_cap_percent = 0.0;
    b_config.propagation.node_dest_hex = Some(hex::encode(c_prop.hash));

    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(8);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: Store::open(&b_db, None).unwrap(),
        seconds: 0,
        config: b_config,
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: Some(cmd_rx),
    };
    let b_client = connect_persistent(&c_addr, None)
        .await
        .expect("bob connect to C");
    let jb = tokio::spawn(async move { node_loop(b_client, ctx_b).await });

    // B must first hear the propagation address card of C — otherwise it has
    // nowhere to send a LinkRequest (and the sync would honestly answer NoNode).
    let wait_c_prop_announce = async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == c_prop.hash => break,
                Some(_) => continue,
                None => panic!("B events closed before C's card"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), wait_c_prop_announce)
        .await
        .expect("B heard C's propagation card");

    cmd_tx
        .send(NodeCommand::SyncPropagation)
        .await
        .expect("the sync command went to node_loop");

    // Wait for the bodies. Along the way we collect the sync phases — they show that
    // exactly the offer/want exchange ran, and not something else.
    let mut offered: Option<(u32, u32)> = None;
    let mut received: Vec<Vec<u8>> = Vec::new();
    let wait_recv = async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::Offered { available, wanted },
                }) => offered = Some((available, wanted)),
                Some(NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::Failed { reason },
                }) => panic!("the sync failed: {reason}"),
                Some(NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::NoNode { reason },
                }) => panic!("the sync has nowhere to go: {reason}"),
                Some(NodeEvent::LxmfReceived {
                    content: got,
                    verified,
                    ..
                }) => {
                    assert!(verified, "A's signature verified");
                    received.push(got);
                    if received.len() == contents.len() {
                        break;
                    }
                }
                Some(_) => continue,
                None => panic!("B events closed before LxmfReceived"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(30), wait_recv)
        .await
        .expect("B collected BOTH envelopes by a sync (G1)");

    received.sort();
    let mut expected = contents.clone();
    expected.sort();
    assert_eq!(received, expected, "both A→B bodies arrived byte-for-byte");
    assert_eq!(
        offered,
        Some((2, 2)),
        "the node offered both envelopes and handed both over — the offer/want phases ran"
    );

    // Settle margin for proof→delete on C before the pickup.
    // `TEST-SLEEP-W2` (measured 2026-08-10): NOT cargo cult. Without this margin the
    // test is green 2 times out of 3 — it guards the race proof→delete against the assert
    // 'the queue of C is empty' below. Left as is; the proper replacement is polling
    // the condition itself, not a margin, but that is a separate change.
    // Settle margin for proof→delete on C before the pickup.
    tokio::time::sleep(Duration::from_secs(2)).await;
    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;

    // Counterfactual, checked by C's events: the only initiator-Link of a clean
    // propagation node is the push. There was none.
    let mut c_initiator_links = 0usize;
    while let Ok(ev) = evc_rx.try_recv() {
        if let NodeEvent::LinkEstablished {
            role: LinkRole::Initiator,
            ..
        } = ev
        {
            c_initiator_links += 1;
        }
    }
    assert_eq!(
        c_initiator_links, 0,
        "the node did not initiate a single Link — so the client collected the mail, not a push"
    );

    // Delete-on-proof also works on the client leg: the envelope was handed over via
    // a Resource, the proof was received, the record deleted.
    let store_c = Store::open(&c_db, None).unwrap();
    let q = store_c
        .propagation_list_for_dest(&bob_dest)
        .expect("propagation_list_for_dest");
    assert!(
        q.is_empty(),
        "delete-on-proof on the pull arm: {} records left",
        q.len()
    );

    std::fs::remove_dir_all(c_db.parent().unwrap()).ok();
    std::fs::remove_dir_all(b_db.parent().unwrap()).ok();
}

/// `PKT-F10d-G1-SYNC-CAP`: a queue DEEPER than one response is collected entirely in
/// one sync call.
///
/// # What was measured
///
/// The scene is the same as above, but the queue holds 18 envelopes with a response cap
/// `MAX_SYNC_IDS = 16`. Before the fix the client got exactly one `Offered{16,16}`,
/// took 16 bodies and closed the sync: the remainder stayed on the node until the **next**
/// `sync_propagation` call, and there was no way to learn of it — `available` was computed
/// from the already truncated list, so '16 of 18' and '16 of 16' looked
/// the same. Now there are two pages, and both are exact numbers: `(16,16)` and `(2,2)`.
///
/// # Counterfactual
///
/// It is in the numbers themselves: the scene differs from the control (the test above,
/// a queue of 2
/// envelopes — one incomplete page, no continuation) exactly by the queue depth.
/// If the continuation does not work, the second `Offered` does not come at all and the test
/// hangs on 16 bodies out of 18; if the node does not shift the page (does not exclude
/// what is in flight on the Link), the second `Offered` arrives as `{16,0}`: the same 16 ids, and
/// the client honestly completes the sync without requesting anything new. Both failures are
/// distinguishable by values, not by the fact of failing.
///
/// The push still cannot run (B is not announced, `rate_cap_percent=0`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queue_deeper_than_one_response_is_drained_by_a_single_sync() {
    /// Queue depth: a full page `MAX_SYNC_IDS` + the remainder. The remainder
    /// is deliberately small — it checks the BOUNDARY of the page, not the throughput
    /// of the Resource leg (that is measured by `resource_e2e`).
    const QUEUE_DEPTH: usize = 18;
    /// The ceiling of one response. Duplicating
    /// `min_node::propagation::sync::MAX_SYNC_IDS` as a number is not allowed — the test must
    /// fail if the ceiling changes, rather than silently checking 'some two
    /// pages'.
    const PAGE: u32 = min_node::propagation::sync::MAX_SYNC_IDS as u32;

    let drained = drain_seeded_queue(QUEUE_DEPTH, "deep").await;
    let offered = drained.offered;
    assert_eq!(
        offered,
        vec![
            (PAGE, PAGE),
            (QUEUE_DEPTH as u32 - PAGE, QUEUE_DEPTH as u32 - PAGE)
        ],
        "two pages: a full one (the response ceiling) and the remainder — and not a single extra round"
    );
}

/// `PROP-SYNC-PASS-CAP`: a queue deeper than one sync's round cap is drained
/// by the same single command — the cut sync continues on its own.
///
/// One sync takes at most `(1 + MAX_SYNC_ROUNDS) × MAX_SYNC_IDS` = 144
/// envelopes. The queue here is that plus 20.
///
/// Pre-registered outcomes:
/// - before the fix: 144 bodies, then nothing — the remainder waited for "the
///   next call" of `sync_propagation`, which no event makes (timeout here);
/// - after: all 164, the last one no sooner than
///   `SYNC_CONTINUE_AFTER_CAP` after the command, and the pages after the cap
///   ask for exactly the 20 left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queue_past_the_round_cap_is_drained_without_another_command() {
    use min_node::propagation::sync::{MAX_SYNC_IDS, MAX_SYNC_ROUNDS};
    use min_node::sync_debt::SYNC_CONTINUE_AFTER_CAP;

    const REMAINDER: usize = 20;
    let one_sync = MAX_SYNC_IDS * (1 + MAX_SYNC_ROUNDS as usize);
    let drained = drain_seeded_queue(one_sync + REMAINDER, "past-cap").await;

    let first_sync: Vec<(u32, u32)> = drained.offered[..1 + MAX_SYNC_ROUNDS as usize].to_vec();
    assert!(
        first_sync
            .iter()
            .all(|&page| page == (MAX_SYNC_IDS as u32, MAX_SYNC_IDS as u32)),
        "the first sync is the cap's worth of full pages: {:?}",
        drained.offered
    );
    let after_cap: u32 = drained.offered[1 + MAX_SYNC_ROUNDS as usize..]
        .iter()
        .map(|&(_, wanted)| wanted)
        .sum();
    assert_eq!(
        after_cap, REMAINDER as u32,
        "the continuation asks for exactly what was left: {:?}",
        drained.offered
    );
    assert!(
        drained.elapsed >= SYNC_CONTINUE_AFTER_CAP,
        "the continuation waits its pause: {:?}",
        drained.elapsed
    );
}

/// What a client got from one `SyncPropagation` against a seeded queue.
struct Drained {
    /// `Offered { available, wanted }` pages, in arrival order.
    offered: Vec<(u32, u32)>,
    /// From the sync command to the last body.
    elapsed: Duration,
}

/// The scene of the deep-queue tests: node C holds `queue_depth` ver=3
/// envelopes for B, B never announces (so nothing is pushed), and B is given
/// ONE `SyncPropagation`. Waits for every body and asserts they arrived
/// byte-exact, that C raised no Link of its own (the pull, not a push,
/// carried the mail).
async fn drain_seeded_queue(queue_depth: usize, tag: &str) -> Drained {
    let bob = PrivateIdentity::generate();
    let alice = PrivateIdentity::generate();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest = bob_lxmf.hash;
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();

    let (_bob_dk, bob_mlkem_ek) =
        min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
    let seal = |body: &[u8]| {
        min_ratchet::offline_envelope::seal_offline_envelope(
            &bob_dest,
            &bob.public().encryption_pub_bytes(),
            &bob_mlkem_ek,
            body,
        )
        .expect("seal ver=3 envelope")
    };
    let contents: Vec<Vec<u8>> = (0..queue_depth)
        .map(|i| format!("deep-queue-{i:03}").into_bytes())
        .collect();
    let envelopes: Vec<Vec<u8>> = contents
        .iter()
        .enumerate()
        .map(|(i, c)| seal(&min_lxmf::build(&alice, bob_dest, 1_700.0 + i as f64, c)))
        .collect();

    let node = PrivateIdentity::generate();
    let c_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let c_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"]).unwrap();
    let c_db = tmp_db(&format!("{tag}-c"));
    {
        let s = Store::open(&c_db, None).unwrap();
        for (i, envelope) in envelopes.iter().enumerate() {
            assert!(s
                .propagation_store(
                    &envelope_tid(envelope),
                    &bob_dest,
                    envelope,
                    1000 + i as i64,
                    None
                )
                .unwrap());
        }
        s.known_dest_upsert(&KnownDest {
            dest_hash: bob_dest,
            identity_pub: bob.public().hybrid_bytes().expect("hybrid pub"),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms(),
            prekey: None,
        })
        .unwrap();
    }
    // TASK-626, class "permanent address": a storage node is a service; it announces and answers on
    // its permanent address, as `--listen` does.
    let mut c_config = common::met_by_announce();
    c_config.announce.self_interval_secs = 1;
    c_config.propagation.enabled = true;

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let c_addr = server.local_addr.to_string();
    let cancel_c = CancellationToken::new();
    let (evc_tx, mut evc_rx) = mpsc::channel::<NodeEvent>(1024);
    let ctx_c = NodeContext {
        clock: Default::default(),
        identity_name: "node-c".to_string(),
        me: node,
        my_lxmf_dest: c_lxmf,
        my_propagation_dest: Some(c_prop.clone()),
        store: Store::open(&c_db, None).unwrap(),
        seconds: 0,
        config: c_config,
        events_tx: Some(min_node::EventSink::test(evc_tx)),
        shutdown: Some(cancel_c.clone()),
        commands: None,
    };
    let jc = tokio::spawn(async move { node_loop(server, ctx_c).await });

    let b_db = tmp_db(&format!("{tag}-b"));
    {
        let s = Store::open(&b_db, None).unwrap();
        s.known_dest_upsert(&KnownDest {
            dest_hash: alice_lxmf.hash,
            identity_pub: alice.public().hybrid_bytes().expect("hybrid pub"),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms(),
            prekey: None,
        })
        .unwrap();
    }
    // TASK-626, class "permanent address": the mail lies on the node under the
    // client's permanent address, and the client names itself to fetch or
    // upload it. The app's client answers on no permanent address and asks
    // its mailboxes unnamed (`collects_unnamed`, TASK-594).
    let mut b_config = common::met_by_announce();
    b_config.announce.rate_cap_percent = 0.0;
    b_config.propagation.node_dest_hex = Some(hex::encode(c_prop.hash));

    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(1024);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(8);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: Store::open(&b_db, None).unwrap(),
        seconds: 0,
        config: b_config,
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: Some(cmd_rx),
    };
    let b_client = connect_persistent(&c_addr, None)
        .await
        .expect("bob connect to C");
    let jb = tokio::spawn(async move { node_loop(b_client, ctx_b).await });

    let wait_c_prop_announce = async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == c_prop.hash => break,
                Some(_) => continue,
                None => panic!("B events closed before C's card"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), wait_c_prop_announce)
        .await
        .expect("B heard C's propagation card");

    // EXACTLY ONE sync command for the whole queue — that is the whole fix.
    let started = tokio::time::Instant::now();
    cmd_tx
        .send(NodeCommand::SyncPropagation)
        .await
        .expect("the sync command went to node_loop");

    let mut offered: Vec<(u32, u32)> = Vec::new();
    let mut received: Vec<Vec<u8>> = Vec::new();
    let wait_recv = async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::Offered { available, wanted },
                }) => offered.push((available, wanted)),
                Some(NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::Failed { reason },
                }) => panic!("the sync failed: {reason}"),
                Some(NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::NoNode { reason },
                }) => panic!("the sync has nowhere to go: {reason}"),
                Some(NodeEvent::LxmfReceived {
                    content: got,
                    verified,
                    ..
                }) => {
                    assert!(verified, "A's signature verified");
                    received.push(got);
                    if received.len() == queue_depth {
                        break;
                    }
                }
                Some(_) => continue,
                None => panic!("B events closed before the last LxmfReceived"),
            }
        }
    };
    tokio::time::timeout(E2E_STAGE_TIMEOUT, wait_recv)
        .await
        .unwrap_or_else(|_| {
            panic!(
                "one sync command delivered {} of {queue_depth} (pages: {offered:?})",
                received.len()
            )
        });

    let elapsed = started.elapsed();
    received.sort();
    let mut expected = contents.clone();
    expected.sort();
    assert_eq!(received, expected, "all bodies arrived byte-for-byte");

    tokio::time::sleep(Duration::from_secs(2)).await;
    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;

    let mut c_initiator_links = 0usize;
    while let Ok(ev) = evc_rx.try_recv() {
        if let NodeEvent::LinkEstablished {
            role: LinkRole::Initiator,
            ..
        } = ev
        {
            c_initiator_links += 1;
        }
    }
    assert_eq!(
        c_initiator_links, 0,
        "the node did not initiate a single Link — the client collected the mail, not a push"
    );

    std::fs::remove_dir_all(c_db.parent().unwrap()).ok();
    std::fs::remove_dir_all(b_db.parent().unwrap()).ok();
    Drained { offered, elapsed }
}
