// SPDX-License-Identifier: Apache-2.0
//! `PROP-NODE-KEY-TOFU`, the upload half: **the client does not upload an
//! envelope to a storage node whose address does not derive from its ML-DSA
//! key** — and names the reason instead of trying.
//!
//! The sync half is `propagation_sync_timeout.rs`; this file is its mirror
//! for the other client leg. Both legs go through `client_channel::open` →
//! `open_pq_link(PqLeg::Client)`, but a shared code path is a reading, not an
//! instrument: without an arm of its own the upload leg could lose the check
//! (say, by reading the facts from the empty store the delivery tick leaves
//! behind) and nothing would turn red.
//!
//! # The scene
//!
//! Two full `node_loop`s: node-C, a real storage node, and client A. The
//! recipient B never exists on the network, so the only way out for the
//! message is the offline leg: delivery tick → `try_pq_offline_propagation`
//! → PQ Link to the configured node. A holds C's ML-DSA-bound identity under
//! the configured address — that is what lets the address be checked against
//! the key before a single packet.
//!
//! The one lever: which address of C A is configured with. The refusal arm
//! points at C's `lxmf.delivery` (a real address with real keys behind it,
//! but `lxmf.propagation` of that key is not it); the control arm points at
//! C's own `lxmf.propagation`. Everything else is byte for byte the same.
//!
//! # Keeping the legs apart
//!
//! A configured node triggers A's sync leg on its first announce
//! (`PROPAGATION-SYNC-UNREACHABLE-FROM-APP`), and that leg refuses or
//! upgrades too. So the scene lets the sync leg finish first, and only then
//! sends the message; every event after that belongs to the upload leg, and
//! the scene checks that no second sync outcome slipped in.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, PublicIdentity};
use min_node::config::UploadAuth;
use min_node::events::PropagationSyncStatus;
use min_node::link::pq::LinkPqFailure;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent, SendStatus};
use min_store::known_dest::KnownDest;
use min_store::outbox::{PayloadKind, Status};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// Test PoW price. Neither arm pays it (`upload_auth = identify`, A is on the
/// node's allow-list), but the node has to be configured sensibly.
const UPLOAD_STAMP_COST: u32 = 4;

/// How long the sync leg may take to settle before the upload starts: a PQ
/// upgrade on loopback plus C's first announce.
const SYNC_SETTLE_WAIT: Duration = Duration::from_secs(30);

/// How long the upload may take to reach a verdict. Same window as
/// `propagation_upload_reject_e2e.rs`, whose control arm is this one's scene.
const VERDICT_WAIT: Duration = Duration::from_secs(25);

/// How long the refusal arm keeps watching after its first refusal: three
/// queue ticks (`tick_interval_secs = 1`), so a `Sending` or an upgrade that
/// followed the refusal would have had the chance to show.
const AFTER_REFUSAL_WAIT: Duration = Duration::from_secs(3);

/// What A saw about its upload, in order, after the sync leg had settled.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Seen {
    /// `SendReceipt::Sending` for our send_id: `client_channel::open` returned
    /// `Ok`, i.e. the upload leg's `LinkRequest` went out or (TASK-349) the
    /// leg took an upgraded Link already up to the node.
    Sending,
    /// `LinkPqUpgraded` to the configured node address: a key switch.
    Upgraded,
    /// `LinkPqUpgradeFailed` to the configured node address. `link_id = None`
    /// means the attempt ended before a Link, i.e. nothing was sent.
    Refused {
        link_id: Option<[u8; 16]>,
        reason: LinkPqFailure,
    },
    /// Any terminal sync outcome. After the settle phase there must be none:
    /// it would mean a refusal above could be the sync leg's, not the
    /// upload's.
    SyncOutcome,
    StoredOnNode,
    Failed(min_node::SendFailReason),
    Delivered,
}

struct Verdict {
    /// Everything relevant A saw after the sync leg had settled, in order.
    seen: Vec<Seen>,
    /// The sync leg's Link to the node was upgraded while it settled.
    sync_upgraded: bool,
    /// Envelopes for B in C's store.
    stored_for_bob: usize,
    /// A's queue row for the message after the scene: status and payload
    /// kind. `PayloadKind::PropagationEnvelope` has exactly one writer in
    /// `crates/min-node/src` — `try_pq_offline_propagation`, right before it
    /// reads the node's key — so it proves the upload leg was reached.
    outbox: Option<(Status, PayloadKind)>,
}

/// Both arms. `point_at_delivery` picks which address of C is written into
/// A's `propagation.node_dest_hex`.
async fn upload_scene(point_at_delivery: bool) -> Verdict {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let node = PrivateIdentity::generate();
    let node_pub = node.public();

    let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let c_lxmf = Destination::single_input(&node_pub, "lxmf", &["delivery"]).unwrap();
    let c_prop = Destination::single_input(&node_pub, "lxmf", &["propagation"]).unwrap();
    let alice_core_hash = PublicIdentity::from_bytes(&alice.public_bytes())
        .unwrap()
        .hash();

    // --- node-C: a real storage node (with `my_propagation_dest`, so the
    //     responder half of the upgrade exists). ---
    let c_db = tmp_db("c");
    // TASK-626, class "permanent address": a storage node is a service; it announces and answers on
    // its permanent address, as `--listen` does.
    let mut c_config = common::met_by_announce();
    c_config.announce.self_interval_secs = 1;
    c_config.propagation.enabled = true;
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
        my_lxmf_dest: c_lxmf.clone(),
        my_propagation_dest: Some(c_prop.clone()),
        store: Store::open(&c_db, None).unwrap(),
        seconds: 0,
        config: c_config,
        events_tx: None,
        shutdown: Some(cancel_c.clone()),
        commands: None,
    };
    let jc = tokio::spawn(async move { node_loop(server, ctx_c).await });

    let node_addr = if point_at_delivery {
        c_lxmf.hash
    } else {
        c_prop.hash
    };

    // --- client A: knows B with an offline prekey (B never shows up), and
    //     holds C's ML-DSA-bound identity under the configured address. ---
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
        s.known_dest_upsert(&KnownDest {
            dest_hash: node_addr,
            identity_pub: node_pub.hybrid_bytes().expect("hybrid pub"),
            next_hop: None,
            hops: 1,
            last_seen_ms: min_store::now_ms(),
            prekey: None,
        })
        .unwrap();
    }
    // TASK-626, class "permanent address": the mail lies on the node under the
    // client's permanent address, and the client names itself to fetch or
    // upload it. The app's client answers on no permanent address and asks
    // its mailboxes unnamed (`collects_unnamed`, TASK-594).
    let mut a_config = common::met_by_announce();
    a_config.announce.self_interval_secs = 1;
    a_config.propagation.node_dest_hex = Some(hex::encode(node_addr));
    a_config.propagation.upload_auth = UploadAuth::Identify;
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

    // Phase 1: C's announce at the configured address (without it the
    // offline leg declines with `NodeUnreachable`) and the sync leg's
    // outcome. The auto-sync may name its outcome before the announce event
    // arrives, so both are awaited in one loop.
    let mut sync_upgraded = false;
    // TASK-817: a sync that ends unfinished (`Failed`, or `NoNode` with the
    // node's path known, as the refused upgrade here) is retried at once
    // (`SYNC_RETRIES_AT_ONCE`), so it settles the leg only once those
    // retries have ended too; the next one waits `SYNC_RETRY_BASE`.
    let settle = async {
        let (mut announced, mut synced, mut failed) = (false, false, 0u32);
        while !(announced && synced) {
            match eva_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == node_addr => announced = true,
                Some(NodeEvent::LinkPqUpgraded { peer, .. }) if peer == node_addr => {
                    sync_upgraded = true
                }
                Some(NodeEvent::PropagationSyncState {
                    status:
                        PropagationSyncStatus::Failed { .. } | PropagationSyncStatus::NoNode { .. },
                }) => {
                    failed += 1;
                    synced = failed > min_node::sync_debt::SYNC_RETRIES_AT_ONCE;
                }
                Some(NodeEvent::PropagationSyncState { status }) if is_terminal(&status) => {
                    synced = true
                }
                Some(_) => continue,
                None => panic!("A events closed before the sync leg settled"),
            }
        }
    };
    tokio::time::timeout(SYNC_SETTLE_WAIT, settle)
        .await
        .expect("A heard C at the configured address and its sync leg settled");

    // Phase 2: the upload.
    let send_id = "upload-tofu-1".to_string();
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
        .expect("send command reached node_loop");

    let mut seen = Vec::new();
    let mut deadline = Instant::now() + VERDICT_WAIT;
    while let Ok(event) = tokio::time::timeout_at(deadline, eva_rx.recv()).await {
        let entry = match event.expect("A events closed before the upload verdict") {
            NodeEvent::SendReceipt {
                send_id: got,
                status,
            } if got == send_id => match status {
                SendStatus::Sending => Seen::Sending,
                SendStatus::StoredOnNode => Seen::StoredOnNode,
                SendStatus::Failed { reason } => Seen::Failed(reason),
                SendStatus::Delivered { .. } => Seen::Delivered,
                _ => continue,
            },
            NodeEvent::LinkPqUpgraded { peer, .. } if peer == node_addr => Seen::Upgraded,
            NodeEvent::LinkPqUpgradeFailed {
                dest_hash,
                link_id,
                reason,
            } if dest_hash == node_addr => Seen::Refused { link_id, reason },
            NodeEvent::PropagationSyncState { status } if is_terminal(&status) => Seen::SyncOutcome,
            _ => continue,
        };
        let terminal = matches!(
            entry,
            Seen::StoredOnNode | Seen::Failed(_) | Seen::Delivered
        );
        if matches!(entry, Seen::Refused { .. }) {
            deadline = deadline.min(Instant::now() + AFTER_REFUSAL_WAIT);
        }
        seen.push(entry);
        if terminal {
            break;
        }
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
    let outbox = Store::open(&a_db, None)
        .unwrap()
        .outbox_get_by_send_id(&send_id)
        .expect("outbox_get_by_send_id")
        .map(|e| (e.status, e.payload_kind));

    std::fs::remove_dir_all(c_db.parent().unwrap()).ok();
    std::fs::remove_dir_all(a_db.parent().unwrap()).ok();

    Verdict {
        seen,
        sync_upgraded,
        stored_for_bob,
        outbox,
    }
}

fn is_terminal(status: &PropagationSyncStatus) -> bool {
    matches!(
        status,
        PropagationSyncStatus::Requested
            | PropagationSyncStatus::Failed { .. }
            | PropagationSyncStatus::NoNode { .. }
    )
}

/// Refusal: A is pointed at C's delivery address, which does not derive from
/// C's ML-DSA key as a storage address. The envelope must not reach C, the
/// refusal must name `ResponderAddrMismatch` and come before any Link, and
/// the message must stay queued rather than die.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_whose_address_is_not_its_mldsa_key_gets_no_upload() {
    let v = upload_scene(true).await;

    assert_eq!(v.stored_for_bob, 0, "the envelope must not reach the node");
    // Proof of execution: without it "nothing stored" could mean the upload
    // leg never ran at all.
    assert_eq!(
        v.outbox.map(|(_, kind)| kind),
        Some(PayloadKind::PropagationEnvelope),
        "the upload leg was reached: the envelope was sealed and queued for the node"
    );
    assert!(
        !v.seen.contains(&Seen::SyncOutcome),
        "no sync outcome after the settle phase, so every refusal below is the upload's: {:?}",
        v.seen
    );
    let refusals: Vec<_> = v
        .seen
        .iter()
        .filter(|s| matches!(s, Seen::Refused { .. }))
        .collect();
    assert!(
        !refusals.is_empty(),
        "the upload leg must name its refusal: {:?}",
        v.seen
    );
    assert!(
        refusals.iter().all(|s| **s
            == Seen::Refused {
                link_id: None,
                reason: LinkPqFailure::ResponderAddrMismatch,
            }),
        "every refusal names `ResponderAddrMismatch` and comes before a Link \
         (`link_id = None`: not even a `LinkRequest` went out): {:?}",
        v.seen
    );
    assert!(
        !v.seen.contains(&Seen::Sending) && !v.seen.contains(&Seen::Upgraded),
        "no upload Link was requested and no key switch happened: {:?}",
        v.seen
    );
    // `PKT-F9`: the refusal ends the attempt, not the message. The row stays
    // in the queue for the next tick.
    assert_eq!(
        v.outbox.map(|(status, _)| status),
        Some(Status::InFlight),
        "the queue row is kept for retry, not marked dead"
    );
}

/// Control: the same node, the same bound identity, exactly one lever changed
/// — A is pointed at C's own storage address. The envelope must arrive, and
/// it must go after the key switch. TASK-349: the upload rides the Link the
/// sync leg raised and upgraded while it settled, so the switch is that one:
/// `Upgraded` during the settle, then `Sending`, then `StoredOnNode`, and no
/// second switch. Without the upgrade seen a green arm could mean the path
/// never ran.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_node_at_its_own_address_gets_the_upload() {
    let v = upload_scene(false).await;

    assert_eq!(v.stored_for_bob, 1, "the envelope reached the node");
    assert!(
        !v.seen.contains(&Seen::SyncOutcome),
        "no sync outcome after the settle phase, so the upgrade below is the upload's: {:?}",
        v.seen
    );
    assert!(
        !v.seen.iter().any(|s| matches!(s, Seen::Refused { .. })),
        "the right address is not refused: {:?}",
        v.seen
    );
    assert!(
        v.sync_upgraded,
        "proof of execution: the sync leg's Link to the node was upgraded"
    );
    let at = |wanted: &Seen| v.seen.iter().position(|s| s == wanted);
    let sending = at(&Seen::Sending).expect("the upload leg took its Link");
    let stored = at(&Seen::StoredOnNode).expect("the node's verdict reached A");
    assert!(
        sending < stored && !v.seen.contains(&Seen::Upgraded),
        "the envelope rode the sync's upgraded Link, with no switch of its own: {:?}",
        v.seen
    );
    assert_eq!(
        v.outbox,
        Some((Status::StoredOnNode, PayloadKind::PropagationEnvelope)),
        "and the queue row says so"
    );
}
