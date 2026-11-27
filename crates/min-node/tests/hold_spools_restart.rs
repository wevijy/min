// SPDX-License-Identifier: Apache-2.0
//! `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: **held items survive a node restart,**
//! **both queues.**
//!
//! The node has two queues, and both lived only in RAM. There are two scenes too, each with
//! its own control arm:
//!
//! | scene | what is held | instrument |
//! |---|---|---|
//! | `*_outgoing` | `blocked_sends` — outgoing to an unbound peer | `opportunistic_released` |
//! | `*_inbound` | `HeldInbound` — inbound from an unknown sender | body delivery, `verified` |
//!
//! The instruments differ on purpose: outgoing release had no counter at all
//! (this same fix added it), while for inbound the observable outcome is the delivery itself,
//! and replacing it with a counter would measure something other than the promise
//! made to the user.
//!
//! The `blocked_sends` queue: sends to a peer we cannot yet encrypt for:
//! after the slim card we hold its core keys but not the PQ bundle, and
//! `min_crypto::pair_envelope::seal` salts HKDF with the recipient's real hash, so
//! what is sent now he physically cannot open. The queue is drained on
//! `PqBundleBound`.
//!
//! Before this scene the queue lived ONLY in RAM (`node.rs`, the loop's locals), and
//! the restart had no discriminator at all: it passes through none of the four
//! `opportunistic_dropped_*` counters, so it silently takes the queue away.
//! The user has already been shown `Queued`: no copy has left, but none is lost.
//! (that is the promise the status makes).
//!
//! There is one scene and two arms, and they differ ONLY in whether Bob's node
//! restarts between holding and binding:
//!
//! | arm | Bob restarts | what it proves |
//! |---|---|---|
//! | `survives_restart` | YES | durability itself |
//! | `no_restart` | NO | **control**: the scene can release the queue at all |
//!
//! The control arm is mandatory: without it, zero in the first arm would read the same as
//! both 'the restart lost the queue' and 'Alice never pulled the bundle, so nothing
//! could be released'.
//!
//! The acceptance check is the `opportunistic_released` counter, not 'the runs agreed'.
//! This same fix added it, because release had no instrument while loss had four
//! (the `opportunistic_dropped_*` counters).
//!
//! Honest boundary: the wire is loopback TCP; radio and BLE are two physical
//! devices. Crypto, bundle pulling and all node wiring are real.

use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::held_inbound::MAX_HELD_PER_SENDER;
use min_node::{
    node_loop, EventSink, Metrics, NodeCommand, NodeContext, NodeEvent, MAX_BLOCKED_SENDS_PER_PEER,
};
use min_store::Store;
use min_transport::{connect_persistent, serve, Iface, MultiTransport, Transport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// An identity for a role, recoverable as many times as needed.
///
/// `PrivateIdentity` is deliberately not `Clone` because it is a secret key. A restart
/// must, by the scene's meaning, bring the node back WITH THE SAME key, otherwise it is
/// not a restart but a different person. Seeds are derived from the scene tag, so two arms
/// in one process do not end up as the same Bob.
fn ident(tag: &str, role: u8) -> PrivateIdentity {
    let mut sign = [0u8; 32];
    let mut enc = [0u8; 32];
    sign[0] = role;
    enc[0] = role.wrapping_add(0x80);
    for (i, b) in tag.bytes().enumerate().take(31) {
        sign[i + 1] = b;
        enc[i + 1] = b ^ 0x5a;
    }
    PrivateIdentity::from_seeds(sign, enc)
}

/// We announce the card often: the scene measures not the announce period but whether
/// a release happens after the bundle becomes available.
fn fast_announce() -> Config {
    // TASK-626, class "announce": the held items are released by the bundle the peer's announce
    // brings.
    let mut c = common::met_by_announce();
    c.announce.self_interval_secs = 1;
    c
}

/// How long we wait for release after Alice's node is already on the air.
///
/// Inside the window: the card, the `drive_blocked_sends` tick, Link, the bundle request and
/// a ~7 KB Resource over loopback. The control arm goes through the same chain and
/// finishes in time, so a timeout in the other arm is an observation, not impatience.
const RELEASE_WINDOW: Duration = Duration::from_secs(45);

/// How long Bob gets to hold `kp_req`.
///
/// Holding happens synchronously inside handling `CreateGroup`; the window is only needed for
/// delivering the command to the loop.
const HOLD_WINDOW: Duration = Duration::from_secs(5);

struct Bob {
    join: tokio::task::JoinHandle<Result<(), std::convert::Infallible>>,
    cancel: CancellationToken,
    commands: mpsc::Sender<NodeCommand>,
    metrics: Arc<Metrics>,
    /// The receiver must stay alive even when the scene does not read it: `EventSink` sends
    /// to it with `try_send`, and a closed channel would turn the run into a flood of warnings.
    /// The inbound scene reads it — there delivery is the instrument.
    events: mpsc::Receiver<NodeEvent>,
}

/// Bring up Bob's node on an ALREADY EXISTING database path.
///
/// The path is passed in, not created inside: the whole scene relies on the fact that before
/// and after the restart it is the same Store.
async fn spawn_bob(
    server: min_transport::ServerHandle,
    db: std::path::PathBuf,
    me: PrivateIdentity,
    my_dest: Destination,
) -> Bob {
    spawn_bob_on(server, Store::open(db, None).unwrap(), me, my_dest).await
}

/// TASK-542: the DEK of Bob's store in the locked scenes.
const DEK: [u8; 32] = [0x42; 32];

/// TASK-542: Bob's store under [`DEK`], locked before the node gets it: an
/// app the system started in the background, with no DEK in memory.
fn locked_store(db: std::path::PathBuf) -> Store {
    let mut store = Store::open(db, Some(DEK)).unwrap();
    store.lock();
    store
}

/// [`spawn_bob`] on a store already opened, so a scene can hand it a
/// locked one.
async fn spawn_bob_on(
    server: min_transport::ServerHandle,
    store: Store,
    me: PrivateIdentity,
    my_dest: Destination,
) -> Bob {
    let cancel = CancellationToken::new();
    let (ev_tx, ev_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    // Fresh metrics on EVERY start: the counter must answer 'what happened
    // AFTER the restart', not sum both lives of the node.
    let metrics = Arc::new(Metrics::default());
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me,
        my_lxmf_dest: my_dest,
        my_propagation_dest: None,
        store,
        seconds: 0,
        config: fast_announce(),
        events_tx: Some(EventSink::test(ev_tx).with_metrics(metrics.clone())),
        shutdown: Some(cancel.clone()),
        commands: Some(cmd_rx),
    };
    let tb = MultiTransport::new(vec![Iface::Server(server)]);
    let join = tokio::spawn(async move { node_loop(tb, ctx).await });
    Bob {
        join,
        cancel,
        commands: cmd_tx,
        metrics,
        events: ev_rx,
    }
}

/// Alice's node: a client to Bob. It receives no commands of its own; its job is only
/// to show the card and hand over the bundle on request.
async fn spawn_alice(
    bob_addr: &str,
    db: std::path::PathBuf,
    me: PrivateIdentity,
    my_dest: Destination,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<Result<(), std::convert::Infallible>> {
    let client = connect_persistent(bob_addr, None)
        .await
        .expect("alice connect");
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me,
        my_lxmf_dest: my_dest,
        my_propagation_dest: None,
        store: Store::open(db, None).unwrap(),
        seconds: 0,
        config: fast_announce(),
        events_tx: None,
        shutdown: Some(cancel),
        commands: None,
    };
    let ta = MultiTransport::new(vec![Iface::Client(client)]);
    tokio::spawn(async move { node_loop(ta, ctx).await })
}

/// TASK-542: when Bob's store is locked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BobLock {
    /// No DEK at all, as before.
    Never,
    /// Locked in both of his lives: the send is held under the lock.
    Always,
    /// Unlocked while the send is held, locked by `DekLock` right after,
    /// and locked in his second life.
    AfterHold,
}

/// `restart = true` — Bob restarts between holding and Alice's arrival.
///
/// Returns the `opportunistic_released` of the Bob node that SURVIVED to
/// binding: in the restart arm this is the second start.
async fn run_scene(tag: &str, restart: bool, lock: BobLock) -> u64 {
    let alice_lxmf =
        Destination::single_input(&ident(tag, 1).public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf =
        Destination::single_input(&ident(tag, 2).public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest = alice_lxmf.hash;

    let bob_db = tmp_db(&format!("bob-{tag}"));
    let alice_db = tmp_db(&format!("alice-{tag}"));

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    // The address varies: after the restart Bob listens on a DIFFERENT port. This is intended —
    // the listening socket of the old process is not freed synchronously with cancelling
    // the token, and re-binding the same port would fail with `AddrInUse`. The port is
    // irrelevant to the scene: it is about whether the restart kept the queue in Store, and
    // Alice, in real life, finds the node again.
    let mut bob_addr = server.local_addr.to_string();
    let first_store = match lock {
        BobLock::Never => Store::open(&bob_db, None).unwrap(),
        BobLock::Always => locked_store(bob_db.clone()),
        BobLock::AfterHold => Store::open(&bob_db, Some(DEK)).unwrap(),
    };
    let mut bob_node = spawn_bob_on(server, first_store, ident(tag, 2), bob_lxmf.clone()).await;

    // --- Alice shows up and leaves ---
    //
    // This gives Bob a path to her and her core keys, but NOT the bundle: the slim
    // card does not carry it (`ANNOUNCE-A5`), and there is nobody to fetch it from now —
    // Alice's node is already shut down. This is the normal 'peer known, nothing to encrypt
    // with' state.
    let cancel_a1 = CancellationToken::new();
    let ja1 = spawn_alice(
        &bob_addr,
        alice_db.clone(),
        ident(tag, 1),
        alice_lxmf.clone(),
        cancel_a1.clone(),
    )
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    cancel_a1.cancel();
    let _ = ja1.await;

    // --- Bob creates a group and invites Alice ---
    //
    // `CreateGroup` sends `kp_req` opportunistically to each initial member.
    // Alice is not `is_pq_bound()`, so the send is held.
    bob_node
        .commands
        .send(NodeCommand::CreateGroup {
            name: "restart-survivors".to_string(),
            initial_members: vec![alice_dest],
        })
        .await
        .expect("CreateGroup delivered");
    tokio::time::sleep(HOLD_WINDOW).await;
    if lock == BobLock::AfterHold {
        bob_node
            .commands
            .send(NodeCommand::DekLock)
            .await
            .expect("DekLock delivered");
        tokio::time::sleep(HOLD_WINDOW).await;
    }

    // --- Restart arm: kill Bob and bring him up on the SAME Store ---
    if restart {
        bob_node.cancel.cancel();
        let _ = bob_node.join.await;
        // The port is released together with the old server; the new one listens on the same
        // address, otherwise Alice's client would never connect a second time.
        let server2 = serve("127.0.0.1:0", None).await.expect("re-bind bob");
        bob_addr = server2.local_addr.to_string();
        let second_store = match lock {
            BobLock::Never => Store::open(&bob_db, None).unwrap(),
            BobLock::Always | BobLock::AfterHold => locked_store(bob_db.clone()),
        };
        bob_node = spawn_bob_on(server2, second_store, ident(tag, 2), bob_lxmf.clone()).await;
    }

    // --- Alice returns: now the bundle is available to ask someone ---
    let cancel_a2 = CancellationToken::new();
    let ja2 = spawn_alice(
        &bob_addr,
        alice_db,
        ident(tag, 1),
        alice_lxmf,
        cancel_a2.clone(),
    )
    .await;

    // Wait for release, but not longer than the window: zero here is an observation.
    let deadline = tokio::time::Instant::now() + RELEASE_WINDOW;
    let mut released = 0u64;
    while tokio::time::Instant::now() < deadline {
        released = bob_node.metrics.snapshot().opportunistic_released;
        if released > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    cancel_a2.cancel();
    bob_node.cancel.cancel();
    let _ = ja2.await;
    let _ = bob_node.join.await;
    released
}

/// Control: without a restart the queue is released. Without this arm, zero in the main
/// arm cannot be told apart from 'the scene does not work'.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn released_without_restart_outgoing() {
    let released = run_scene("no-restart", false, BobLock::Never).await;
    assert!(
        released > 0,
        "control arm: the held item must be released after binding, \
         got opportunistic_released = {released}"
    );
}

/// Main arm: the same scene, but Bob's node is restarted
/// between holding and binding.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn survives_restart_outgoing() {
    let released = run_scene("restart", true, BobLock::Never).await;
    assert!(
        released > 0,
        "the held send did not survive a node restart: \
         opportunistic_released = {released} on the restarted Bob"
    );
}

/// TASK-542, control: Bob's store is locked, he does not restart, and the
/// held send leaves once Alice is bound. Without this arm a zero in the
/// next one would also read as "a locked node cannot bind at all".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_send_is_released_under_lock() {
    let released = run_scene("locked-no-restart", false, BobLock::Always).await;
    assert!(
        released > 0,
        "control arm: the held send must leave a locked node after binding, \
         got opportunistic_released = {released}"
    );
}

/// TASK-542 (class A5-HOLD): a send held while the store is locked has no
/// DEK to seal its mirror with, and it used to live in memory only, so a
/// restart under the lock before the peer was bound lost it. The mirror
/// row is sealed to the node's own identity instead, and the restarted,
/// still locked node releases it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_send_survives_a_restart_under_lock() {
    let released = run_scene("locked-restart", true, BobLock::Always).await;
    assert!(
        released > 0,
        "the send held under the lock did not survive a restart under the lock: \
         opportunistic_released = {released} on the restarted Bob"
    );
}

/// TASK-542, the same class from the other side: the send is held while the
/// store is unlocked, its mirror row is under the DEK, and the lock comes
/// before the restart. A locked store opens no DEK row, so the lock reseals
/// the mirror to the identity, and the restarted, locked node releases it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_send_held_before_the_lock_survives_a_restart_under_lock() {
    let released = run_scene("lock-after-hold-restart", true, BobLock::AfterHold).await;
    assert!(
        released > 0,
        "the send held before the lock did not survive a restart under the lock: \
         opportunistic_released = {released} on the restarted Bob"
    );
}

/// Outcome of the inbound scene. Verification is separate from delivery: SEC-5 strips
/// the body from an unverified sender, and 'delivered' without `verified` would mean
/// an empty bubble rather than a letter decoded after binding.
#[derive(Debug)]
struct Inbound {
    delivered: Option<Vec<u8>>,
    verified: bool,
}

/// The letter comes from someone Bob knows NOTHING about, so it is held
/// (`A5-UNKNOWN-SOURCE-DROPS-GROUP-MSG`). `restart = true` — between holding and
/// the sender's appearance Bob's node is restarted.
///
/// The test itself puts the letter on the air, as a third TCP client: the order
/// 'letter before card' is set this way, not requested from the scheduler — Alice's node
/// does not exist yet at this moment.
async fn run_inbound_scene(tag: &str, restart: bool) -> Inbound {
    let alice = ident(tag, 1);
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf =
        Destination::single_input(&ident(tag, 2).public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest = alice_lxmf.hash;
    let bob_dest = bob_lxmf.hash;

    let body = b"held before the restart".to_vec();
    let raw = min_lxmf::build_with_fields(&alice, bob_dest, 1_700_000_000.0, &body, None, None);
    // TASK-170 §8: a single packet opens only under a pair. Bob holds one
    // from Alice in his sidecar, as after her transfer; her card is what he
    // lacks, and that is the question of this scene.
    let letter =
        common::seal_under_scene_pair(&ident(tag, 2).public(), &alice_dest, &raw).to_bytes();

    let bob_db = tmp_db(&format!("bob-in-{tag}"));
    let alice_db = tmp_db(&format!("alice-in-{tag}"));
    Store::open(bob_db.clone(), None)
        .unwrap()
        .pair_secrets_save(&common::scene_inbound_pairs(&ident(tag, 2), &[alice_dest]).to_bytes())
        .expect("bob's pair sidecar");

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let mut bob_addr = server.local_addr.to_string();
    let mut bob_node = spawn_bob(server, bob_db.clone(), ident(tag, 2), bob_lxmf.clone()).await;

    // --- letter from a stranger ---
    let injector = connect_persistent(&bob_addr, None)
        .await
        .expect("injector connect");
    let injector = MultiTransport::new(vec![Iface::Client(injector)]);
    tokio::time::sleep(Duration::from_secs(1)).await;
    injector.broadcast(letter).await;
    // The pause is enough for the receive path to hold the letter and write it to the mirror.
    // Only after that — the restart.
    tokio::time::sleep(HOLD_WINDOW).await;

    if restart {
        bob_node.cancel.cancel();
        let _ = bob_node.join.await;
        let server2 = serve("127.0.0.1:0", None).await.expect("re-bind bob");
        bob_addr = server2.local_addr.to_string();
        bob_node = spawn_bob(server2, bob_db.clone(), ident(tag, 2), bob_lxmf.clone()).await;
    }

    // --- the sender appears: now there is something to verify him with ---
    let cancel_a = CancellationToken::new();
    let ja = spawn_alice(
        &bob_addr,
        alice_db,
        ident(tag, 1),
        alice_lxmf,
        cancel_a.clone(),
    )
    .await;

    let got = tokio::time::timeout(RELEASE_WINDOW, async {
        loop {
            match bob_node.events.recv().await {
                Some(NodeEvent::LxmfReceived {
                    source_hash,
                    content,
                    verified,
                    ..
                }) if source_hash == alice_dest => break (content, verified),
                Some(_) => continue,
                None => panic!("Bob's events closed before delivery"),
            }
        }
    })
    .await;

    cancel_a.cancel();
    bob_node.cancel.cancel();
    let _ = ja.await;
    let _ = bob_node.join.await;

    match got {
        Ok((content, verified)) => Inbound {
            delivered: Some(content),
            verified,
        },
        Err(_) => Inbound {
            delivered: None,
            verified: false,
        },
    }
}

/// Control for the inbound scene: without a restart the held item is decoded as soon as the
/// sender's card arrives. Without this arm, silence in the main arm would read as
/// 'the restart lost the letter' and as 'the held-item engine does not work at all'.
/// (same silence, two readings).
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn delivered_without_restart_inbound() {
    let out = run_inbound_scene("no-restart", false).await;
    assert_eq!(
        out.delivered.as_deref(),
        Some(&b"held before the restart"[..]),
        "control failed: the scene does not deliver the held item even without a restart"
    );
    assert!(out.verified);
}

/// Main arm: the same letter, but Bob's node is restarted between holding and the sender's
/// card arriving.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn survives_restart_inbound() {
    let out = run_inbound_scene("restart", true).await;
    assert_eq!(
        out.delivered.as_deref(),
        Some(&b"held before the restart"[..]),
        "the held inbound did not survive a node restart: after startup nobody decoded it, \
         although the sender's card arrived"
    );
    assert!(
        out.verified,
        "the body arrived unverified — this is an empty bubble after SEC-5, \
         not a letter decoded after binding"
    );
}

/// Third arm of the outgoing queue: **the mirror, when it does not fit under the ceiling, is
/// trimmed rather than wiped whole.**
///
/// The ceiling branch on start-up is the only thing the slice added that none of the four
/// arms above sees: all of them feed less than the ceiling. Its outcome is non-trivial.
/// The naive 'does not fit, so drop the peer's queue' erases even what DID fit into RAM:
/// it is not written back to the mirror, and durability is lost exactly for the queues
/// the mirror exists for. The naive 'drop and re-append the survivors' breaks differently:
/// `blocked_send_push` stamps `now_ms`, which hands the trimmed queue a full new expiry
/// window again.
/// Hence the marks are checked as well.
///
/// So both properties are checked at once: how many rows are left, and with what
/// mark. A row count without marks could not tell trimming from overwriting.
///
/// The overfull spool is put in by hand while the node is down: a scene that accumulated
/// nine held sends the regular way would cost nine unanswered bundle pulls and measure
/// something else entirely.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_trims_the_mirror_to_the_cap_and_keeps_the_marks() {
    let tag = "trim";
    let alice_lxmf =
        Destination::single_input(&ident(tag, 1).public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf =
        Destination::single_input(&ident(tag, 2).public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest = alice_lxmf.hash;
    let bob_db = tmp_db(&format!("bob-{tag}"));
    let alice_db = tmp_db(&format!("alice-{tag}"));

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let bob_addr = server.local_addr.to_string();
    let bob_node = spawn_bob(server, bob_db.clone(), ident(tag, 2), bob_lxmf.clone()).await;

    // Alice shows up and leaves: Bob has her address and core keys, but not
    // the bundle. This matters for the check itself, not just for holding — at
    // start-up the engine will see `NeedsBundle` and KEEP the queue. Were Alice
    // a stranger, he would drop her as `Unknown` before the scene could look at
    // the mirror, and the arm would measure cleanup rather than trimming.
    let cancel_a = CancellationToken::new();
    let ja = spawn_alice(
        &bob_addr,
        alice_db,
        ident(tag, 1),
        alice_lxmf,
        cancel_a.clone(),
    )
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    cancel_a.cancel();
    let _ = ja.await;

    bob_node.cancel.cancel();
    let _ = bob_node.join.await;

    // Overfull spool, marks deliberately old and DIFFERENT: identical ones would not
    // distinguish 'kept the first' from 'kept some'.
    const EXTRA: usize = 5;
    let overfull = MAX_BLOCKED_SENDS_PER_PEER + EXTRA;
    // Marks come from REAL wall-clock time, one minute ago. Taken from the epoch, they
    // give an age of half a century: start-up honestly carries it over, `BLOCKED_SEND_TTL`
    // fires on the first tick, and the arm measures expiry instead of trimming.
    // Verified by a run — that is what happened.
    let base_ms = min_store::now_ms() - 60_000;
    {
        let s = Store::open(bob_db.clone(), None).unwrap();
        s.blocked_send_clear_peer(&alice_dest).unwrap();
        for i in 0..overfull {
            s.blocked_send_push(&alice_dest, &[i as u8; 16], base_ms + i as i64)
                .unwrap();
        }
        assert_eq!(s.blocked_send_count().unwrap(), overfull as u64);
    }

    let server2 = serve("127.0.0.1:0", None).await.expect("re-bind bob");
    let bob2 = spawn_bob(server2, bob_db.clone(), ident(tag, 2), bob_lxmf).await;
    // Start-up is synchronous inside `node_loop`; the window is only needed for the loop
    // to reach it.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let snap = bob2.metrics.snapshot();
    let refused = snap.opportunistic_restore_refused;
    assert_eq!(
        snap.opportunistic_dropped_expired, 0,
        "the queue expired at startup — so the marks in the spool are not fresh, and \
         the arm measures the freshness check, not the truncation"
    );
    bob2.cancel.cancel();
    let _ = bob2.join.await;

    assert_eq!(
        refused, EXTRA as u64,
        "the ceiling at startup must name the refusal as a NUMBER: without the counter this \
         branch is invisible to every run"
    );

    let s = Store::open(bob_db, None).unwrap();
    let left = s.blocked_send_load_all().unwrap();
    let mine: Vec<_> = left.into_iter().filter(|q| q.peer == alice_dest).collect();
    assert_eq!(
        mine.len(),
        1,
        "the peer's queue vanished from the mirror entirely — the truncation degenerated into a wipe"
    );
    assert_eq!(
        mine[0].wires.len(),
        MAX_BLOCKED_SENDS_PER_PEER,
        "fewer rows remained in the mirror than the ceiling let into RAM"
    );
    assert_eq!(
        mine[0].wires[0],
        vec![0u8; 16],
        "the START of the queue must survive: a prefix went into RAM"
    );
    assert_eq!(
        mine[0].since_ms, base_ms,
        "the mark is fresh — so the survivors were rewritten, and the truncated \
         queue received a full freshness window from scratch"
    );
}

/// Sixth arm, a twin of the fifth on the INBOUND queue: **the inbound mirror, when it does
/// not fit under the ceiling, is trimmed rather than wiped whole.**
///
/// It exists because the twin turned out to be insufficient, and that is the main thing
/// to know about it. The planted SOURCE defect — `trim_sender` → `clear_sender`, that is
/// exactly 'wipe everything instead of trimming' — turned NONE of the 23 runs red:
/// not the five arms of this file, not the eleven `held_inbound` unit tests, nor the seven
/// `hold_spool` unit tests.
/// The same plant on the outbound side turns the fifth arm red.
///
/// The cause of the gap is not rarity of the branch but the shape of coverage. On the inbound
/// queue both halves are guarded SEPARATELY: `held_inbound` unit tests guard the RAM half
/// (`restore` returns a prefix), `hold_spool` unit tests guard the SQL half (`trim_sender`
/// keeps the first N). The seam where one calls the other (`node.rs`, the `got < want` branch
/// of inbound start-up) was guarded by nobody; two halves read separately look like
/// a covered whole.
///
/// Its symptom, mechanically visible: `held_inbound_restore_refused` is defined, wired
/// into the snapshot — and named by no `assert`. A counter that nobody reads is not an
/// instrument.
///
/// The sender here is synthetic and deliberately UNKNOWN, unlike Alice in the fifth arm.
/// That is intended: for the inbound queue 'nothing known about the peer'
/// (`PqReadiness::Unknown`) is a RESTING state: the engine pulls no bundle and leaves
/// the queue alone. A known sender would at once move it into processing, and the arm would
/// measure release instead of trimming.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inbound_restore_trims_the_mirror_to_the_cap_and_keeps_the_marks() {
    let tag = "trim-in";
    let bob_lxmf =
        Destination::single_input(&ident(tag, 2).public(), "lxmf", &["delivery"]).unwrap();
    let stranger = Destination::single_input(&ident(tag, 1).public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let bob_db = tmp_db(&format!("bob-{tag}"));

    // The overfull spool is put in with the node down — as in the fifth arm, and for the same
    // reason: a scene accumulating thirteen held items the regular way would need thirteen
    // unprocessed letters from a stranger, and would measure intake ceilings, not start-up ones.
    //
    // Marks are old but from REAL wall-clock time and DIFFERENT: from the epoch they give
    // an age of half a century, `HELD_INBOUND_TTL` fires on the first tick, and the arm
    // measures expiry; identical marks would not tell 'the first survived' from
    // 'some survived'.
    const EXTRA: usize = 5;
    let overfull = MAX_HELD_PER_SENDER + EXTRA;
    let base_ms = min_store::now_ms() - 60_000;
    {
        let s = Store::open(bob_db.clone(), None).unwrap();
        for i in 0..overfull {
            s.held_inbound_push(&stranger, &[i as u8; 16], base_ms + i as i64)
                .unwrap();
        }
        assert_eq!(s.held_inbound_count().unwrap(), overfull as u64);
    }

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let bob = spawn_bob(server, bob_db.clone(), ident(tag, 2), bob_lxmf).await;
    // Start-up is synchronous inside `node_loop`; the window is only needed so the loop
    // can reach it.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let snap = bob.metrics.snapshot();
    let refused = snap.held_inbound_restore_refused;
    assert_eq!(
        snap.held_inbound_expired, 0,
        "the queue expired at startup — so the marks in the spool are not fresh, and \
         the arm measures the freshness check, not the truncation"
    );
    bob.cancel.cancel();
    let _ = bob.join.await;

    assert_eq!(
        refused, EXTRA as u64,
        "the inbound ceiling at startup must name the refusal as a NUMBER: without the counter \
         this branch is invisible to every run"
    );

    let s = Store::open(bob_db, None).unwrap();
    let left = s.held_inbound_load_all().unwrap();
    let mine: Vec<_> = left.into_iter().filter(|q| q.peer == stranger).collect();
    assert_eq!(
        mine.len(),
        1,
        "the sender's queue vanished from the mirror entirely — the truncation degenerated \
         into a wipe"
    );
    assert_eq!(
        mine[0].wires.len(),
        MAX_HELD_PER_SENDER,
        "fewer rows remained in the mirror than the ceiling let into RAM"
    );
    assert_eq!(
        mine[0].wires[0],
        vec![0u8; 16],
        "the START of the queue must survive: `restore` stops at the first \
         entry that does not fit, precisely so that the remainder is a prefix"
    );
    assert_eq!(
        mine[0].since_ms, base_ms,
        "the mark is fresh — so the survivors were rewritten, and the truncated \
         queue received a full freshness window from scratch"
    );
}
