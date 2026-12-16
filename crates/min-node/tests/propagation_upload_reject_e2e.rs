// SPDX-License-Identifier: Apache-2.0
//! `PKT-F10b-UPLOAD-REJECT-SILENT`: **the upload rejection reaches the client.**
//!
//! Fail codes on `/get` appeared earlier (`PKT-F10d` G1, `SyncStatus`), but the
//! upload did not even have a channel: `ingest_propagation_envelope` returned a `bool`,
//! which died in `tracing`. The client saw exactly what it sees on a dropped link, and
//! 'the node does not take it for free' was indistinguishable from 'it did not arrive'.
//!
//! # Scene
//!
//! Two full `node_loop`s, both ends real:
//!   node-C is the propagation node (TCP server), `enforce_stamps = true`,
//!            `allow_unstamped_from` = the scene's lever;
//!   node-A is the client (TCP client), `upload_auth = "identify"` ⇒ uploads
//!            an unpaid `ver=3` and identifies itself via `LINKIDENTIFY`. Recipient B never exists
//!            on the network, so the only message path is the offline arm:
//!            delivery tick → `try_pq_offline_propagation` →
//!            Link+Resource to C.
//!
//! # The counterfactual is built into the scene, not attached to it
//!
//! Between the two arms exactly ONE lever changes — whether A's key is in the node's
//! `allow_unstamped_from`. Everything else (the same client, the same envelope
//! `ver=3`, the same transport, the same `enforce_stamps = true`) matches byte
//! for byte. So the refusal in the first arm is due to non-payment, not the upload path:
//! in the second arm the same path ends with the envelope stored.
//!
//! # BOTH ends are checked
//!
//! 'Refusal sent' would pass even if 'refusal heard' were broken, so the claim of the first
//! arm is not about the packet on the wire, but about `SendStatus::Failed`
//! with the EXACT reason, delivered to the client's UI channel; the node's storage
//! is empty meanwhile. The second arm holds the opposite: the reason is not emitted,
//! the envelope sits there.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, PublicIdentity};
use min_node::config::{Config, UploadAuth};
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent, SendStatus};
use min_store::known_dest::KnownDest;
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// Test PoW cost. No arm pays it (`upload_auth = identify`), but
/// the node must be configured sensibly: the production 13 bits in e2e is a tax.
const UPLOAD_STAMP_COST: u32 = 4;

/// How long we wait for the upload outcome. It sums up C's card (1 s), the ACK deadline
/// of the row (1 s) and the queue tick (1 s), with a margin for the loopback handshake.
///
/// **The number was chosen by measurement, not by eye** (3 runs in a row, all green):
/// the rejecting arm delivers its verdict in ~4 s, so the window holds a ×6 margin.
/// The control arm burns it in full — 'no refusal happened' is checkable only by
/// time, and that is why the file takes ~30 s.
const VERDICT_WAIT: Duration = Duration::from_secs(25);

/// How long we observe the scene AFTER the terminal status. 6 queue ticks
/// (`tick_interval_secs = 1`) — that many chances are given to a repeated upload
/// to show up. See `Verdict::statuses`.
const SETTLE_WAIT: Duration = Duration::from_secs(6);

/// The first TERMINAL status that the client learned about its upload.
/// `Delivered` here is not success, but exactly the lie for which
/// `PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF` exists: the node's own transport proof,
/// passed off as delivery to the recipient.
#[derive(Debug, PartialEq, Eq)]
enum Terminal {
    Failed(min_node::SendFailReason),
    StoredOnNode,
    Delivered,
}

/// What the client learned about its upload, what remained on the node, and what is recorded
/// in its own queue.
struct Verdict {
    /// The first terminal `SendReceipt` about OUR send_id.
    terminal: Option<Terminal>,
    /// How many envelopes landed in the node's queue for B.
    stored_for_bob: usize,
    /// The queue row status at A after everything has settled. Read from the
    /// DB, not from the event: `PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF` held the
    /// row `delivered_lxmf` FOREVER (the correction lived only in the transient
    /// UI event, because `outbox_mark_dead_unless_queued` takes only
    /// `msg_hash IS NULL`, while the secure queue sets it).
    outbox_status: Option<min_store::outbox::Status>,
    /// All statuses of OUR upload in order of appearance, including non-terminal ones.
    ///
    /// `PROP-UPLOAD-REPEATS-STORED-ENVELOPE` is distinguished ONLY by
    /// the sequence: a repeated upload of an already accepted envelope is
    /// a second `Sending` AFTER `StoredOnNode`. By a single terminal status
    /// (what both arms caught so far) it is indistinguishable from the norm.
    statuses: Vec<String>,
}

/// A stable name for the status in the sequence. The `Failed` reason is not
/// expanded: what matters here is the kind of event, not its text.
fn status_name(status: &SendStatus) -> String {
    match status {
        SendStatus::Queued => "Queued",
        SendStatus::Sending => "Sending",
        SendStatus::StoredOnNode => "StoredOnNode",
        SendStatus::Delivered { .. } => "Delivered",
        SendStatus::Failed { .. } => "Failed",
        other => {
            return format!("{other:?}");
        }
    }
    .to_string()
}

/// Both arms as a whole: the single parameter is whether A's key was admitted
/// by the node operator.
async fn upload_scene(uploader_is_allow_listed: bool) -> Verdict {
    let alice = PrivateIdentity::generate(); // A — the sending client
    let bob = PrivateIdentity::generate(); // B — the recipient, never appears on the network
    let node = PrivateIdentity::generate(); // C — the propagation node

    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest = bob_lxmf.hash;
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let c_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let c_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"]).unwrap();

    // The hash of A's KEY CORE — exactly what `LINKIDENTIFY` proves and what the node
    // looks up in `allow_unstamped_from` (not the address: it is computed with the ML-DSA key).
    let alice_core_hash = PublicIdentity::from_bytes(&alice.public_bytes())
        .unwrap()
        .hash();

    // --- node-C: propagation node, anti-spam enabled ---
    let c_db = tmp_db("c");
    let mut c_config = Config::default();
    c_config.announce.self_interval_secs = 1;
    c_config.propagation.enabled = true;
    c_config.propagation.enforce_stamps = true;
    c_config.propagation.stamp_cost = UPLOAD_STAMP_COST;
    c_config.propagation.allow_unstamped_from = if uploader_is_allow_listed {
        vec![hex::encode(alice_core_hash)]
    } else {
        Vec::new()
    };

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

    // --- node-A: client. Knows B by card (with an offline prekey), but on the network
    //     B is absent ⇒ the direct path never forms even once. ---
    let a_db = tmp_db("a");
    {
        let s = Store::open(&a_db, None).unwrap();
        let (_bob_dk, bob_ek) =
            min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
        s.known_dest_upsert(&KnownDest {
            dest_hash: bob_dest,
            identity_pub: bob.public().hybrid_bytes().expect("hybrid pub"),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms(),
            // Without a prekey the offline arm honestly declines to assemble
            // (`OfflineDecline::NoPrekey`) and there would be no scene.
            prekey: Some(min_store::known_dest::PeerPrekey {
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
    a_config.propagation.node_dest_hex = Some(hex::encode(c_prop.hash));
    // Pay BY NAME, not by work: the envelope goes out as `ver=3`, and the right to it
    // is granted (or not) by the operator's list — that very lever of the scene.
    a_config.propagation.upload_auth = UploadAuth::Identify;
    // The offline arm must fire on the very first tick: the scene is about the node's refusal,
    // not about the ladder of retries.
    a_config.outbox.tick_interval_secs = 1;
    a_config.outbox.unacked_deadline_secs = 1;
    a_config.outbox.offline_handoff_after_attempts = 0;

    let cancel_a = CancellationToken::new();
    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(8);
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: Store::open(&a_db, None).unwrap(),
        seconds: 0,
        config: a_config,
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let a_client = connect_persistent(&c_addr, None)
        .await
        .expect("A connect to C");
    let ja = tokio::spawn(async move { node_loop(a_client, ctx_a).await });

    // A must first hear C's propagation card: without it
    // `offline_target` honestly declines (`NodeUnreachable`) and there will be
    // no upload at all.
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

    let send_id = "upload-reject-1".to_string();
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

    // Wait for the FIRST terminal status, whatever it is. Catching only
    // `Failed` would miss the main defect: the successful arm returned
    // `Delivered`, and a test that does not look for it reads the lie as silence.
    let mut statuses: Vec<String> = Vec::new();
    let terminal = {
        let seen = &mut statuses;
        let wait_terminal = async {
            loop {
                match eva_rx.recv().await {
                    Some(NodeEvent::SendReceipt {
                        send_id: got,
                        status,
                    }) if got == send_id => {
                        seen.push(status_name(&status));
                        match status {
                            SendStatus::Failed { reason } => break Terminal::Failed(reason),
                            SendStatus::StoredOnNode => break Terminal::StoredOnNode,
                            SendStatus::Delivered { .. } => break Terminal::Delivered,
                            _ => continue,
                        }
                    }
                    Some(_) => continue,
                    None => panic!("A events closed before the verdict"),
                }
            }
        };
        tokio::time::timeout(VERDICT_WAIT, wait_terminal).await.ok()
    };

    // Let the queue's book settle — and see what happens AFTER the
    // terminal status: the repeated upload starts exactly there, and the previous
    // `sleep` merely waited through it, recording nothing.
    //
    // The window is chosen by the mechanism's frequency, not by eye: the queue tick
    // in the scene is 1 s (`tick_interval_secs = 1`), so `SETTLE_WAIT` gives a repeat six
    // tries. A window under one try has no right to exist: then 'no repeat happened'
    // would mean 'there was no time to look'.
    if terminal.is_some() {
        let seen = &mut statuses;
        let settle = async {
            loop {
                match eva_rx.recv().await {
                    Some(NodeEvent::SendReceipt {
                        send_id: got,
                        status,
                    }) if got == send_id => seen.push(status_name(&status)),
                    Some(_) => continue,
                    None => break,
                }
            }
        };
        let _ = tokio::time::timeout(SETTLE_WAIT, settle).await;
    }

    cancel_a.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), ja).await;
    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;

    // B's mail lies under the pair's mailbox, the only mail on C.
    let stored_for_bob = Store::open(&c_db, None)
        .unwrap()
        .propagation_stats()
        .expect("propagation_stats")
        .rows as usize;

    let outbox_status = Store::open(&a_db, None)
        .unwrap()
        .outbox_get_by_send_id(&send_id)
        .expect("outbox_get_by_send_id")
        .map(|e| e.status);

    Verdict {
        terminal,
        stored_for_bob,
        outbox_status,
        statuses,
    }
}

/// Main arm: A is not admitted by the operator and did not pay with work ⇒ the node
/// must NAME the reason, not stay silent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unpaid_upload_is_refused_with_a_named_reason_the_uploader_receives() {
    let verdict = upload_scene(false).await;

    assert_eq!(
        verdict.terminal,
        Some(Terminal::Failed(
            min_node::propagation::UploadReject::InvalidStamp.failure()
        )),
        "the client must HEAR the refusal and name its cause, not wait silently"
    );
    assert_eq!(
        verdict.stored_for_bob, 0,
        "the rejected envelope did not land in the node's queue"
    );
    assert_ne!(
        verdict.outbox_status,
        Some(min_store::outbox::Status::DeliveredLxmf),
        "a rejected upload must not remain `delivered_lxmf` in the DB: \
         this very record survived the transient fix in the UI"
    );
}

/// Counterfactual: the same client, the same unpaid `ver=3`, the same upload path —
/// ONE lever changed, the operator's list. There must be no refusal, the envelope must
/// land. Without this arm, a patch 'always send a refusal' would pass the previous test.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_unpaid_upload_is_accepted_when_the_operator_let_the_uploader_in() {
    let verdict = upload_scene(true).await;

    assert_eq!(
        verdict.stored_for_bob, 1,
        "the envelope of the admitted uploader landed in the node's queue"
    );
    // The unit's main claim: recipient B in this scene does NOT EXIST on the network
    // not once, so there was no delivery in any sense. `Delivered` here is
    // a lie by construction of the scene, not a debatable interpretation.
    assert_eq!(
        verdict.terminal,
        Some(Terminal::StoredOnNode),
        "an upload accepted by the node must read as 'lying on the node', not as \
         a delivery: the recipient never appeared in this scene at all"
    );
    assert_eq!(
        verdict.outbox_status,
        Some(min_store::outbox::Status::StoredOnNode),
        "and the DB holds the same truth, otherwise a retry would follow a false trail"
    );

    // `PROP-UPLOAD-REPEATS-STORED-ENVELOPE`: an envelope the node has already accepted
    // for storage has no right to leave a second time. The claim is about the
    // SEQUENCE, not the counter: `stored_for_bob == 1` above does not
    // distinguish a repeat if the node deduplicates it on its side, while traffic
    // and the sender's work have been spent meanwhile.
    let sendings = verdict
        .statuses
        .iter()
        .filter(|s| s.as_str() == "Sending")
        .count();
    assert_eq!(
        sendings, 1,
        "the envelope leaves EXACTLY once; the whole sequence: {:?}",
        verdict.statuses
    );
}
