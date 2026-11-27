// SPDX-License-Identifier: Apache-2.0
//! `PROP-NODE-KEY-TOFU` (`LINK-PQ-ALL-LEGS`): **the client does not fetch mail from a
//! node whose address is not derivable from its ML-DSA key** — and says so
//! aloud, instead of hanging.
//!
//! # What the scene does and why exactly this way
//!
//! In the negative arm client B is configured with the **delivery** address of node C, not
//! with its propagation address. This is not an invention for the test but an ordinary
//! configuration mistake (`propagation.node_dest_hex` is typed in by hand as hex) — and at
//! the same time the form in which a substituted storage address looks to the
//! client: the address exists, keys exist behind it, but **deriving
//! `lxmf.propagation` of this node from its proven ML-DSA key and getting the
//! configured address is impossible**.
//!
//! Before `LINK-PQ-ALL-LEGS`, the client raised a classic Link here, identified itself via
//! `LINKIDENTIFY`, sent `/get` — and got silence: the node's triple gate did not
//! pass on `is_prop_link`, and the REQUEST was silently dropped
//! (`PKT-F10d-G1-SYNC-NO-TIMEOUT`). There was an outcome, but it came through the reply
//! wait window, having already spent the air and named our address to the node.
//!
//! Now the `/get` leg is fail-closed and post-quantum, and the address check against the key
//! happens **before** the first packet: the client already has the node's bound identity,
//! its address does not match the configured one, and the sync ends with a named
//! reason, having sent nothing.
//!
//! The control arm — the same scene with the correct address: the sync must reach
//! `Requested`, i.e. `/get` goes out over the upgraded Link. Without it
//! 'never sync' would pass the negative arm, and the leg would silently
//! close entirely.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::events::PropagationSyncStatus;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// How the sync ended: `reason = None` means that its first state was
/// `Requested`, i.e. `/get` went out.
struct Outcome {
    requested: bool,
    reason: Option<String>,
    /// Execution evidence: whether the key switch (`LinkPqUpgraded`) fired
    /// before the outcome. Without it, '`/get` went out' would be an assertion
    /// about a route that nobody observed.
    upgraded: bool,
}

/// Bring up a pair 'client B — storage node C' and ask for the mail.
///
/// `point_at_delivery` chooses which address of C is written to the client in
/// `propagation.node_dest_hex`: its delivery address (not derivable from ML-DSA as
/// the storage address) or its real propagation address.
async fn ask_for_mail(point_at_delivery: bool) -> Outcome {
    // node-C: the real storage node. Specifically the real one: without
    // `my_propagation_dest` its responding half of the upgrade is absent, and the refusal would
    // come through an unconfirmed announcement (measurement 2026-09-21:
    // `AnnounceUnacked`) — i.e. through the node being silent, not through
    // the address not matching the key.
    let node = PrivateIdentity::generate();
    let node_pub = node.public();
    let c_lxmf = Destination::single_input(&node_pub, "lxmf", &["delivery"]).unwrap();
    let c_prop = Destination::single_input(&node_pub, "lxmf", &["propagation"]).unwrap();
    let c_db = tmp_db("c");
    // TASK-626, class "permanent address": a storage node is a service; it announces and answers on
    // its permanent address, as `--listen` does.
    let mut c_config = common::met_by_announce();
    c_config.announce.self_interval_secs = 1;
    c_config.propagation.enabled = true;

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let c_addr = server.local_addr.to_string();
    let cancel_c = CancellationToken::new();
    let (evc_tx, _evc_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_c = NodeContext {
        clock: Default::default(),
        identity_name: "node-c".to_string(),
        me: node,
        my_lxmf_dest: c_lxmf.clone(),
        my_propagation_dest: Some(c_prop.clone()),
        store: Store::open(&c_db, None).unwrap(),
        seconds: 0,
        config: c_config,
        events_tx: Some(min_node::EventSink::test(evc_tx)),
        shutdown: Some(cancel_c.clone()),
        commands: None,
    };
    let jc = tokio::spawn(async move { node_loop(server, ctx_c).await });

    let asked_for = if point_at_delivery {
        c_lxmf.hash
    } else {
        c_prop.hash
    };

    let bob = PrivateIdentity::generate();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let b_db = tmp_db("b");
    // TASK-626, class "permanent address": the mail lies on the node under the
    // client's permanent address, and the client names itself to fetch or
    // upload it. The app's client answers on no permanent address and asks
    // its mailboxes unnamed (`collects_unnamed`, TASK-594).
    let mut b_config = common::met_by_announce();
    b_config.propagation.node_dest_hex = Some(hex::encode(asked_for));

    // B has a BOUND ML-DSA identity of C — the one from which the storage address is derived.
    // It IS the instrument: with it the question 'is this the address of this key' is
    // settled before the LR, and the negative arm spends zero packets.
    {
        let b_store = Store::open(&b_db, None).unwrap();
        b_store
            .known_dest_upsert(&min_store::known_dest::KnownDest {
                dest_hash: asked_for,
                identity_pub: node_pub.hybrid_bytes().expect("hybrid pub"),
                next_hop: None,
                hops: 1,
                last_seen_ms: min_store::now_ms(),
                prekey: None,
            })
            .unwrap();
    }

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

    // Without a card the sync would answer 'path unknown' — that is another outcome, and it
    // falls outside the class being checked.
    let wait_announce = async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == asked_for => break,
                Some(_) => continue,
                None => panic!("B events closed before C's card"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), wait_announce)
        .await
        .expect("B heard the card of the wanted address C");

    cmd_tx
        .send(NodeCommand::SyncPropagation)
        .await
        .expect("the sync command went to node_loop");

    let mut upgraded = false;
    let wait_outcome = async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::LinkPqUpgraded { .. }) => {
                    upgraded = true;
                    continue;
                }
                Some(NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::Requested,
                }) => break None,
                Some(NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::Failed { reason },
                })
                | Some(NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::NoNode { reason },
                }) => break Some(reason),
                Some(_) => continue,
                None => panic!("B events closed before the sync outcome"),
            }
        }
    };
    let reason = tokio::time::timeout(Duration::from_secs(90), wait_outcome)
        .await
        .expect("the sync outcome is named, not an endless wait");

    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;

    std::fs::remove_dir_all(c_db.parent().unwrap()).ok();
    std::fs::remove_dir_all(b_db.parent().unwrap()).ok();

    Outcome {
        requested: reason.is_none(),
        reason,
        upgraded,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_whose_address_is_not_its_mldsa_key_gets_no_request() {
    let outcome = ask_for_mail(true).await;
    assert!(
        !outcome.requested,
        "`/get` must not be sent to a node whose address is not derived from its ML-DSA key"
    );
    assert!(
        !outcome.upgraded,
        "the refusal must happen BEFORE the upgrade, not after it"
    );
    let reason = outcome
        .reason
        .expect("the negative arm must name the cause");
    assert!(
        reason.contains("ResponderAddrMismatch"),
        "the cause must name the mismatching address of the responder, got: {reason}"
    );
}

/// The control: the same node, the same bound identity, exactly one lever removed —
/// the address is configured correctly. `/get` must go out, and it can go out
/// only over the upgraded Link: the classic leg of the sync no longer exists.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_node_at_its_own_address_gets_the_request() {
    let outcome = ask_for_mail(false).await;
    assert!(
        outcome.requested,
        "the correct address => `/get` went out; got {:?}",
        outcome.reason
    );
    assert!(
        outcome.upgraded,
        "proof of execution: `/get` must go out AFTER the key change, otherwise the arm is green because the path was not executed"
    );
}
