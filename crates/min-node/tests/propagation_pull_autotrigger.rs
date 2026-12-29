// SPDX-License-Identifier: Apache-2.0
//! `PROPAGATION-SYNC-UNREACHABLE-FROM-APP`: the client pulls its own mail from the
//! propagation node ITSELF, without a single explicit `SyncPropagation` command.
//!
//! Before this fix `sync_propagation`/`NodeCommand::SyncPropagation` was a live but
//! SILENT mechanism: neither Kotlin (0 hits) nor a timer called it — mail
//! sitting on the node was unreachable until the user pressed a button that
//! did not even exist in the UI. The decision was to make the trigger event-driven —
//! `NodeEvent::AnnounceReceived` from ITS OWN configured propagation node
//! (`config.propagation.node_dest()`), not `LinkEstablished`: the latter can
//! only do what would itself start the sync (`begin_propagation_sync` initiates
//! the Link itself, gated on `path_table`, which is filled precisely by the
//! Announce) — waiting for `LinkEstablished` to call a function that itself raises it
//! would be circular. The analysis of the circularity and the decision — 2026-09-08.
//!
//! The scene and harness mirror `propagation_pull_e2e.rs` (the same device
//! 'the counterfactual is built into the scene'): B **is never announced**
//! (`announce.rate_cap_percent = 0`), so the push (`deliver_propagation_queue`
//! on the recipient's `AnnounceReceived` on C's side) is structurally impossible — what
//! arrived was delivered by the client's sync and by nothing else. The only difference from
//! that file: there the sync is raised by an explicit `cmd_tx.send(NodeCommand::SyncPropagation)`,
//! here there is no such command at all — B does not even create a command channel
//! (`commands: None`), and the sync must come up by itself on the very first `AnnounceReceived`
//! of C's card.
//!
//! The second test — the counterfactual directly on the mechanism fixed here:
//! the same scene, but `propagation.node_dest_hex` is not set on B. B hears C's card
//! in exactly the same way (the card does not depend on the recipient's config), but the match
//! `config.propagation.node_dest() == Some(destination_hash)` fails ⇒ the sync must NEVER
//! come up, although the triggering event did happen. The discriminator is not 'B did not see
//! C's card' (that would be another, uninteresting finding),
//! but 'saw it and did not react'.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::events::{LinkRole, NodeCommand, PropagationSyncStatus};
use min_node::{node_loop, NodeContext, NodeEvent};
use min_store::known_dest::KnownDest;
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// `transient_id` of the live ingest — see `propagation_pull_e2e.rs::envelope_tid`.
fn envelope_tid(envelope: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(envelope)[..16].to_vec()
}

/// Shared scene: node-C (propagation node, store pre-seeded with TWO envelopes
/// for B + B's card), node-B (recipient, announces disabled). Returns
/// both event receivers and the task join handles — the assembly/disassembly is identical for both
/// arms; only `node_dest_hex` on B and the presence of an explicit command differ.
struct Scene {
    evc_rx: mpsc::Receiver<NodeEvent>,
    evb_rx: mpsc::Receiver<NodeEvent>,
    b_commands: mpsc::Sender<NodeCommand>,
    cancel_c: CancellationToken,
    cancel_b: CancellationToken,
    jc: tokio::task::JoinHandle<Result<(), std::convert::Infallible>>,
    jb: tokio::task::JoinHandle<Result<(), std::convert::Infallible>>,
    c_db: std::path::PathBuf,
    b_db: std::path::PathBuf,
    bob_dest: [u8; min_identity::ADDRESS_LEN],
    node_dest: [u8; min_identity::ADDRESS_LEN],
    contents: Vec<Vec<u8>>,
}

/// `c_announce_interval_secs` is the node's announce period; `b_start_delay`
/// is how long the client waits after spawning the node before it connects.
async fn spawn_scene(
    tag: &str,
    b_configures_node_dest: bool,
    b_remembers_node: bool,
    c_announce_interval_secs: u64,
    b_start_delay: Duration,
) -> Scene {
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
    let contents: Vec<Vec<u8>> = vec![
        b"autotrigger-first".to_vec(),
        b"autotrigger-second".to_vec(),
    ];
    let envelopes: Vec<Vec<u8>> = contents
        .iter()
        .enumerate()
        .map(|(i, c)| seal(&min_lxmf::build(&alice, bob_dest, 1_700.0 + i as f64, c)))
        .collect();

    let node = PrivateIdentity::generate();
    let c_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let c_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"]).unwrap();
    let c_identity_pub = node.public().hybrid_bytes().expect("hybrid pub");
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
    c_config.announce.self_interval_secs = c_announce_interval_secs;
    c_config.propagation.enabled = true;

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let c_addr = server.local_addr.to_string();
    let cancel_c = CancellationToken::new();
    let (evc_tx, evc_rx) = mpsc::channel::<NodeEvent>(256);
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
        // `PROP-AUTOSYNC-FIRES-ON-EVERY-ANNOUNCE`: a restarted client already
        // knows the node from disk, so `warm_up_path_table` seeds the path
        // before the node's first announce of this session arrives.
        if b_remembers_node {
            s.known_dest_upsert(&KnownDest {
                dest_hash: c_prop.hash,
                identity_pub: c_identity_pub,
                next_hop: None,
                hops: 0,
                last_seen_ms: min_store::now_ms(),
                prekey: None,
            })
            .unwrap();
        }
    }
    // TASK-626, class "permanent address": the mail lies on the node under the
    // client's permanent address, and the client names itself to fetch or
    // upload it. The app's client answers on no permanent address and asks
    // its mailboxes unnamed (`collects_unnamed`, TASK-594).
    let mut b_config = common::met_by_announce();
    // The counterfactual is built into the scene (as in propagation_pull_e2e.rs): B stays silent on
    // the air ⇒ the push (deliver_propagation_queue on the recipient's announce) on
    // C's side is structurally impossible. What arrived, arrived via the sync.
    b_config.announce.rate_cap_percent = 0.0;
    if b_configures_node_dest {
        b_config.propagation.node_dest_hex = Some(hex::encode(c_prop.hash));
    }
    // b_configures_node_dest = false: node_dest_hex stays None
    // (common::met_by_announce()) — this is the counterfactual of this file.

    let cancel_b = CancellationToken::new();
    let (evb_tx, evb_rx) = mpsc::channel::<NodeEvent>(256);
    let (b_commands, b_commands_rx) = mpsc::channel::<NodeCommand>(4);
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
        // The key difference from propagation_pull_e2e.rs: no arm here asks for a
        // sync. If one happens, it came up by itself; the TASK-929 arms send only
        // the choice of the node.
        commands: Some(b_commands_rx),
    };
    tokio::time::sleep(b_start_delay).await;
    let b_client = connect_persistent(&c_addr, None)
        .await
        .expect("bob connect to C");
    let jb = tokio::spawn(async move { node_loop(b_client, ctx_b).await });

    Scene {
        evc_rx,
        evb_rx,
        b_commands,
        cancel_c,
        cancel_b,
        jc,
        jb,
        c_db,
        b_db,
        bob_dest,
        node_dest: c_prop.hash,
        contents,
    }
}

/// Main arm: B never calls `SyncPropagation` — the sync must
/// come up by itself, immediately after B first hears C's card.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_pulls_its_mail_automatically_on_hearing_the_nodes_announce() {
    let mut scene = spawn_scene("auto", true, false, 1, Duration::ZERO).await;

    let wait_announce = async {
        loop {
            match scene.evb_rx.recv().await {
                Some(NodeEvent::AnnounceReceived { .. }) => break,
                Some(_) => continue,
                None => panic!("B events closed before C's card"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), wait_announce)
        .await
        .expect("B heard C's card");

    // No NodeCommand is sent. We wait for the body — along the way we collect the phases
    // of the sync, as in propagation_pull_e2e.rs.
    let mut offered: Option<(u32, u32)> = None;
    let mut received: Vec<Vec<u8>> = Vec::new();
    let wait_recv = async {
        loop {
            match scene.evb_rx.recv().await {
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
                    if received.len() == scene.contents.len() {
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
        .expect("B collected BOTH envelopes via the autotrigger, with no explicit command");

    received.sort();
    let mut expected = scene.contents.clone();
    expected.sort();
    assert_eq!(received, expected, "both A→B bodies arrived byte-for-byte");
    assert_eq!(
        offered,
        Some((2, 2)),
        "the node offered both envelopes and handed both over — the offer/want phases ran"
    );

    tokio::time::sleep(Duration::from_secs(2)).await;
    scene.cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), scene.jc).await;
    scene.cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), scene.jb).await;

    // Counterfactual by C's events (as in propagation_pull_e2e.rs): the only
    // initiator-Link of a clean propagation node is the push. B was never
    // announced ⇒ the push is structurally impossible, and here this is checked
    // directly, not only inferred from the scene. Everything that arrived arrived via the
    // client's sync (my new auto-trigger), and by nothing else.
    let mut c_initiator_links = 0usize;
    while let Ok(ev) = scene.evc_rx.try_recv() {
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
        "the node must not have raised a Link as Initiator — delivery was not a push"
    );

    let store_c = Store::open(&scene.c_db, None).unwrap();
    let q = store_c
        .propagation_list_for_dest(&scene.bob_dest)
        .expect("propagation_list_for_dest");
    assert!(
        q.is_empty(),
        "delete-on-proof on the autotrigger arm: {} records left",
        q.len()
    );

    std::fs::remove_dir_all(scene.c_db.parent().unwrap()).ok();
    std::fs::remove_dir_all(scene.b_db.parent().unwrap()).ok();
}

/// Counterfactual by mechanism: the same scene, but B has not set
/// `propagation.node_dest_hex`. B hears THE SAME card of C (checked explicitly —
/// otherwise the counterfactual would be about unreachability, not an unchecked config),
/// but the match fails in the new code ⇒ the sync must never come up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_without_matching_node_dest_never_auto_pulls() {
    let mut scene = spawn_scene("neg", false, false, 1, Duration::ZERO).await;

    // We confirm that B REALLY hears C's card — otherwise 'did not
    // fire' proves nothing (it could have failed to fire for another reason).
    let heard_announce = async {
        loop {
            match scene.evb_rx.recv().await {
                Some(NodeEvent::AnnounceReceived { .. }) => break,
                Some(_) => continue,
                None => panic!("B events closed before C's card"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), heard_announce)
        .await
        .expect("B heard C's card — the control is not about unreachability");

    // Settle window: a real signal of 'the sync will never start' does not
    // exist (a negative fact), so we watch several
    // announce intervals of C (self_interval_secs=1) and make sure that among the
    // events of B there is no PropagationSyncState (of any variant), nor
    // LxmfReceived.
    let observe = async {
        loop {
            match scene.evb_rx.recv().await {
                Some(NodeEvent::PropagationSyncState { status }) => {
                    panic!("the autotrigger fired WITHOUT a configured node_dest_hex: {status:?}");
                }
                Some(NodeEvent::LxmfReceived { .. }) => {
                    panic!("mail was delivered without a configured node_dest_hex — a push must not have been able to");
                }
                Some(_) => continue,
                None => break,
            }
        }
    };
    // The timeout here is the expected outcome (there is no event to wait for), not a
    // tool failure: 6 seconds = 6 announce ticks of C, enough for a
    // wrong match to fire at least once, if it existed.
    let _ = tokio::time::timeout(Duration::from_secs(6), observe).await;

    scene.cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), scene.jc).await;
    scene.cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), scene.jb).await;

    // C must not have initiated anything either (nothing to push — B is silent, and
    // there was no one to collect). Keeps evc_rx used by the same check
    // as in the main arm.
    let mut c_initiator_links = 0usize;
    while let Ok(ev) = scene.evc_rx.try_recv() {
        if let NodeEvent::LinkEstablished {
            role: LinkRole::Initiator,
            ..
        } = ev
        {
            c_initiator_links += 1;
        }
    }
    assert_eq!(c_initiator_links, 0, "the node never raised a Link");

    // Structural check of the same fact: C's queue is NOT touched.
    let store_c = Store::open(&scene.c_db, None).unwrap();
    let q = store_c
        .propagation_list_for_dest(&scene.bob_dest)
        .expect("propagation_list_for_dest");
    assert_eq!(
        q.len(),
        2,
        "without node_dest_hex the mail must stay untouched on the node, but {} was taken",
        2 - q.len()
    );

    std::fs::remove_dir_all(scene.c_db.parent().unwrap()).ok();
    std::fs::remove_dir_all(scene.b_db.parent().unwrap()).ok();
}

/// `PROP-AUTOSYNC-FIRES-ON-EVERY-ANNOUNCE`: "sync at start" survives the fix.
///
/// After a restart the path to the node comes from disk (`warm_up_path_table`),
/// so it is already in the table when the node's first announce of the session
/// arrives. A trigger that only asked "was there no entry before this announce"
/// would never fire here — the client would stop pulling its mail after its
/// first restart. The path counts as appearing when it is first heard live, not
/// when it is loaded from disk. The start-of-session path request
/// (`PKT-F10d-G1-AUTOSYNC`) does not change that: it only makes the node's
/// announce come sooner, and that announce is still what starts the sync.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_that_remembers_the_node_from_disk_still_pulls_on_its_first_announce() {
    let mut scene = spawn_scene("warm", true, true, 1, Duration::ZERO).await;

    let mut announces_before_sync = 0usize;
    let mut offered: Option<(u32, u32)> = None;
    let mut received = 0usize;
    let wait_recv = async {
        loop {
            match scene.evb_rx.recv().await {
                Some(NodeEvent::AnnounceReceived { .. }) if offered.is_none() => {
                    announces_before_sync += 1
                }
                Some(NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::Offered { available, wanted },
                }) => offered = Some((available, wanted)),
                Some(NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::Failed { reason },
                }) => panic!("the sync failed: {reason}"),
                Some(NodeEvent::LxmfReceived { .. }) => {
                    received += 1;
                    if received == scene.contents.len() {
                        break;
                    }
                }
                Some(_) => continue,
                None => panic!("B events closed before LxmfReceived"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), wait_recv)
        .await
        .expect("B with a warm path to C must still pull its mail on C's announce");

    assert!(
        announces_before_sync > 0,
        "the sync must be triggered by a live announce, not by something else"
    );
    assert_eq!(
        offered,
        Some((2, 2)),
        "the node offered and sent both envelopes"
    );

    scene.cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), scene.jc).await;
    scene.cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), scene.jb).await;
    std::fs::remove_dir_all(scene.c_db.parent().unwrap()).ok();
    std::fs::remove_dir_all(scene.b_db.parent().unwrap()).ok();
}

/// `PKT-F10d-G1-AUTOSYNC`: a node announce period that never fits in a test
/// window — the node is up, but silent.
const SILENT_NODE_INTERVAL_SECS: u64 = 3600;

/// The node's first announce goes out as its loop starts. The client connects
/// this much later, so that announce reaches nobody.
const AFTER_THE_NODES_FIRST_ANNOUNCE: Duration = Duration::from_secs(3);

/// How long a start sync may take. Before the start trigger none came within
/// 30 s (probe, see the tests below).
const START_SYNC_DEADLINE: Duration = Duration::from_secs(10);

/// What the client did in one observation window.
#[derive(Debug, Default)]
struct ClientSyncs {
    /// Sync Links started (`PropagationSyncStatus::Linking`).
    linking: usize,
    offered: Option<(u32, u32)>,
    received: usize,
    /// Announces of the node's propagation destination the client accepted.
    node_announces: usize,
}

/// Watch B's events for `window`, or until `stop_after_bodies` bodies arrived.
async fn watch_client_syncs(
    scene: &mut Scene,
    window: Duration,
    stop_after_bodies: Option<usize>,
) -> ClientSyncs {
    let mut seen = ClientSyncs::default();
    let node_dest = scene.node_dest;
    let watch = async {
        loop {
            match scene.evb_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == node_dest => seen.node_announces += 1,
                Some(NodeEvent::PropagationSyncState { status }) => match status {
                    PropagationSyncStatus::Linking => seen.linking += 1,
                    PropagationSyncStatus::Offered { available, wanted } => {
                        seen.offered = Some((available, wanted))
                    }
                    PropagationSyncStatus::Failed { reason } => panic!("sync failed: {reason}"),
                    PropagationSyncStatus::NoNode { reason } => {
                        panic!("sync found no node: {reason}")
                    }
                    PropagationSyncStatus::Requested => {}
                },
                Some(NodeEvent::LxmfReceived { .. }) => {
                    seen.received += 1;
                    if stop_after_bodies == Some(seen.received) {
                        break;
                    }
                }
                Some(_) => continue,
                None => panic!("B events closed"),
            }
        }
    };
    let _ = tokio::time::timeout(window, watch).await;
    seen
}

async fn teardown(scene: Scene) {
    scene.cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), scene.jc).await;
    scene.cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), scene.jb).await;
    std::fs::remove_dir_all(scene.c_db.parent().unwrap()).ok();
    std::fs::remove_dir_all(scene.b_db.parent().unwrap()).ok();
}

/// `PKT-F10d-G1-AUTOSYNC`, start leg: the client restarts knowing the node from
/// disk, and the node is up but does not announce while we watch.
///
/// Before the start trigger nothing synced here. Probe on `b5fb87fd`
/// (2026-09-14), 30 s window: 3 of 3 runs with the path seeded on disk and 3 of
/// 3 after a real restart ended with no sync event and the mail still on the
/// node, while a manual sync at 30 s pulled both envelopes. The client waited
/// for the node's next periodic announce, 240 s by default.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restarted_client_pulls_its_mail_at_start_while_the_node_is_silent() {
    let mut scene = spawn_scene(
        "start-disk",
        true,
        true,
        SILENT_NODE_INTERVAL_SECS,
        AFTER_THE_NODES_FIRST_ANNOUNCE,
    )
    .await;
    let bodies = scene.contents.len();
    let seen = watch_client_syncs(&mut scene, START_SYNC_DEADLINE, Some(bodies)).await;
    assert_eq!(
        (seen.linking, seen.offered, seen.received),
        (1, Some((2, 2)), 2),
        "one sync at start must pull both envelopes: {seen:?}"
    );
    teardown(scene).await;
}

/// `PKT-F10d-G1-AUTOSYNC`, start leg without a remembered path: the client has
/// the node configured but has never heard it, and the node does not announce
/// while we watch. Before the start trigger: 3 of 3 probe runs with no sync in
/// 30 s, and a manual sync then answered `NoNode`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_without_a_path_to_the_node_finds_it_and_pulls_at_start() {
    let mut scene = spawn_scene(
        "start-nopath",
        true,
        false,
        SILENT_NODE_INTERVAL_SECS,
        AFTER_THE_NODES_FIRST_ANNOUNCE,
    )
    .await;
    let bodies = scene.contents.len();
    let seen = watch_client_syncs(&mut scene, START_SYNC_DEADLINE, Some(bodies)).await;
    assert_eq!(
        (seen.linking, seen.offered, seen.received),
        (1, Some((2, 2)), 2),
        "one sync at start must pull both envelopes: {seen:?}"
    );
    teardown(scene).await;
}

/// `PKT-F10d-G1-AUTOSYNC`: the start sync and the node's next announces are one
/// event, not several. The client restarts with the path on disk while the
/// node announces every `NODE_INTERVAL_SECS`; it must hear several of those
/// announces and still sync exactly once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn start_sync_is_not_repeated_by_the_nodes_next_announces() {
    const NODE_INTERVAL_SECS: u64 = 4;
    const WINDOW: Duration = Duration::from_secs(12);
    let mut scene = spawn_scene(
        "start-once",
        true,
        true,
        NODE_INTERVAL_SECS,
        AFTER_THE_NODES_FIRST_ANNOUNCE,
    )
    .await;
    let seen = watch_client_syncs(&mut scene, WINDOW, None).await;
    assert!(
        seen.node_announces >= 3,
        "the client must keep hearing the node for the count to mean anything: {seen:?}"
    );
    assert_eq!(
        (seen.linking, seen.offered, seen.received),
        (1, Some((2, 2)), 2),
        "exactly one sync for one start: {seen:?}"
    );
    teardown(scene).await;
}

/// TASK-929: the storage node is chosen while the client runs, and the client
/// has never heard that node. The choice alone finds it and collects the mail;
/// before, it was read only at start, and the switch in the app did nothing
/// until the process was restarted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_chosen_on_the_run_is_found_and_asked_for_the_mail() {
    let mut scene = spawn_scene(
        "live-nopath",
        false,
        false,
        SILENT_NODE_INTERVAL_SECS,
        AFTER_THE_NODES_FIRST_ANNOUNCE,
    )
    .await;
    let bodies = scene.contents.len();
    let before = watch_client_syncs(&mut scene, Duration::from_secs(2), None).await;
    assert_eq!(before.linking, 0, "no node is chosen yet: {before:?}");
    choose(&scene, Some(scene.node_dest)).await;
    let seen = watch_client_syncs(&mut scene, START_SYNC_DEADLINE, Some(bodies)).await;
    assert_eq!(
        (seen.linking, seen.offered, seen.received),
        (1, Some((2, 2)), 2),
        "one sync after the choice must pull both envelopes: {seen:?}"
    );
    teardown(scene).await;
}

/// TASK-929: the same, with the node already heard, as when the app adds a
/// node and turns "keep my mail here" on later. Its next announce is a refresh
/// and starts nothing. Turned off again, the client has no node to ask.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_heard_before_the_choice_is_asked_and_then_let_go() {
    let mut scene = spawn_scene("live-heard", false, false, 1, Duration::ZERO).await;
    let bodies = scene.contents.len();
    let before = watch_client_syncs(&mut scene, Duration::from_secs(3), None).await;
    assert!(before.node_announces > 0, "the node is heard: {before:?}");
    assert_eq!(before.linking, 0, "no node is chosen yet: {before:?}");
    choose(&scene, Some(scene.node_dest)).await;
    let seen = watch_client_syncs(&mut scene, START_SYNC_DEADLINE, Some(bodies)).await;
    assert_eq!(
        (seen.linking, seen.offered, seen.received),
        (1, Some((2, 2)), 2),
        "one sync after the choice must pull both envelopes: {seen:?}"
    );

    choose(&scene, None).await;
    scene
        .b_commands
        .send(NodeCommand::SyncPropagation)
        .await
        .expect("the client runs");
    let let_go = async {
        loop {
            match scene.evb_rx.recv().await {
                Some(NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::NoNode { .. },
                }) => break,
                Some(_) => continue,
                None => panic!("B events closed"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), let_go)
        .await
        .expect("a sync asked for after the switch is off finds no node");
    teardown(scene).await;
}

async fn choose(scene: &Scene, node: Option<[u8; min_identity::ADDRESS_LEN]>) {
    scene
        .b_commands
        .send(NodeCommand::SetPropagationNode { node })
        .await
        .expect("the client runs");
}
