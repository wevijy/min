// SPDX-License-Identifier: Apache-2.0
//! TASK-651: a Link through a TCP hub survives a client's reconnect.
//!
//! An inbound TCP address on the hub is a fresh ephemeral port per
//! connection, single-use like a BLE label, but the node forgets what it
//! keeps under an address only for BLE (`node.rs`, `PeerDisconnected`).
//! The suspicion (by reading): after A reconnects, the hub's transit for
//! the A↔C Link still points at A's dead port, and C's frames to A fall
//! there silently.
//!
//! Topology (3 full `node_loop`s, real TCP):
//!   B = MultiTransport[Iface::Server]   hub, transport.mode = On
//!   A = MultiTransport[Iface::Client]   reaches B through a proxy the test
//!                                       can cut, so A comes back on a new port
//!   C = MultiTransport[Iface::Client]   reaches B directly
//!
//! Arms, registered before the run: A writes C (A initiates the Link), the
//! proxy is cut and A reconnects, then C writes A. Red: A gets nothing
//! within [`HEAL_BOUND`] (TASK-712: a message that comes by the outbox
//! retry instead of the replaced Link is late, not healed). Green: it
//! arrives within the bound; the time is printed.

#![allow(clippy::print_stdout)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::{Config, TransportMode, DEFAULT_OUTBOX_UNACKED_DEADLINE_SECS};
use min_node::{node_loop, Metrics, NodeCommand, NodeContext, NodeEvent, SendStatus};
use min_store::Store;
use min_transport::{connect_persistent, connect_supervised, serve, Iface, MultiTransport};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinHandle};
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// How long the first message may take to set the Link up.
const SETUP_WINDOW: Duration = Duration::from_secs(30);
/// How long the scene waits for the message after the reconnect: past the
/// outbox retry (~40 s), so a late message prints its time.
const HEAL_WINDOW: Duration = Duration::from_secs(60);
/// TASK-712: the most a message after the reconnect may take. One that
/// reaches A by C's outbox retry instead of the replaced Link cannot come
/// before C's unacked deadline (30 s; measured 37.2-38.7 s with the tick),
/// so a third of it is red for that fall-back; it leaves nearly seven
/// times the slowest restore measured under load (1.45 s after A's return).
const HEAL_BOUND: Duration = Duration::from_secs(DEFAULT_OUTBOX_UNACKED_DEADLINE_SECS / 3);
/// How long A is given to come back.
const RECONNECT_WINDOW: Duration = Duration::from_secs(60);
/// A pause after A is back, before C writes.
const SETTLE: Duration = Duration::from_secs(1);
/// TASK-681: a pause before the cut long enough for C's ACK of A's first
/// message (`ACK_BATCH_WINDOW`, 100 ms) to reach A.
const ACK_LANDS: Duration = Duration::from_millis(500);
/// TASK-712: how long A's copies are still counted after C's row is
/// confirmed, so a late copy is not missed.
const LATE_COPY_GRACE: Duration = Duration::from_secs(2);

/// A TCP proxy to `upstream`; [`Proxy::cut`] drops every live connection,
/// and the next one the client makes reaches the hub from a new port.
struct Proxy {
    addr: String,
    live: Arc<Mutex<Vec<AbortHandle>>>,
    accepted: Arc<Mutex<usize>>,
}

impl Proxy {
    async fn start(upstream: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy bind");
        let addr = listener.local_addr().expect("proxy addr").to_string();
        let live: Arc<Mutex<Vec<AbortHandle>>> = Arc::default();
        let accepted: Arc<Mutex<usize>> = Arc::default();
        let (task_live, task_accepted) = (live.clone(), accepted.clone());
        tokio::spawn(async move {
            while let Ok((mut down, _)) = listener.accept().await {
                let Ok(mut up) = TcpStream::connect(&upstream).await else {
                    continue;
                };
                *task_accepted.lock().unwrap() += 1;
                let pipe = tokio::spawn(async move {
                    let _ = tokio::io::copy_bidirectional(&mut down, &mut up).await;
                });
                task_live.lock().unwrap().push(pipe.abort_handle());
            }
        });
        Self {
            addr,
            live,
            accepted,
        }
    }

    fn cut(&self) {
        for pipe in self.live.lock().unwrap().drain(..) {
            pipe.abort();
        }
    }

    fn accepted(&self) -> usize {
        *self.accepted.lock().unwrap()
    }
}

fn context(
    name: &str,
    me: PrivateIdentity,
    store: Store,
    relay: bool,
    events: mpsc::Sender<NodeEvent>,
    commands: Option<mpsc::Receiver<NodeCommand>>,
    cancel: &CancellationToken,
) -> NodeContext {
    let lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let mut config = Config::default();
    if relay {
        config.transport.mode = TransportMode::On;
    }
    NodeContext {
        clock: Default::default(),
        identity_name: name.to_string(),
        me,
        my_lxmf_dest: lxmf,
        my_propagation_dest: None,
        store,
        seconds: 0,
        config,
        events_tx: Some(min_node::EventSink::test(events)),
        shutdown: Some(cancel.clone()),
        commands,
    }
}

fn send(id: &str, to: [u8; ADDRESS_LEN], body: &[u8]) -> NodeCommand {
    NodeCommand::SendLxmf {
        send_id: id.to_string(),
        recipient_hash: to,
        title: Vec::new(),
        content: body.to_vec(),
        ttl_secs: None,
        reply_to: None,
        reply_quote: None,
        image: None,
        files: Vec::new(),
        channel_id_hex: None,
        rel_from_hex: None,
    }
}

/// How long until `events` yields a message, `None` past `window`.
async fn received_within(
    events: &mut mpsc::Receiver<NodeEvent>,
    window: Duration,
) -> Option<Duration> {
    let start = Instant::now();
    tokio::time::timeout(window, async {
        loop {
            match events.recv().await {
                Some(NodeEvent::LxmfReceived { .. }) => return Some(start.elapsed()),
                Some(_) => continue,
                None => return None,
            }
        }
    })
    .await
    .ok()
    .flatten()
}

/// TASK-651 AC#1. The cut follows C's receipt at once, inside C's
/// `ACK_BATCH_WINDOW` (100 ms, `node/delivery.rs`), so C's ACK of A's first
/// message is lost with A's connection. Before TASK-709 that lost ACK was
/// what healed the scene (TASK-707 log): A, still waiting for it, sent fast
/// keepalives that the hub dropped (they came from A's new port), so A's
/// Link went STALE at ~20 s and A raised a restore-Link at the outbox tick
/// after its 30 s unacked deadline (~40 s). Since TASK-709 A raises the
/// restore-Link as its connection comes back, as in
/// [`a_client_reconnect_after_the_ack_keeps_the_hub_transit`].
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_client_reconnect_keeps_the_hub_transit() {
    let took = scene(Duration::ZERO, SETTLE).await;
    assert!(
        took.is_some_and(|t| t < HEAL_BOUND),
        "C's message after A's reconnect took {took:?}, bound {HEAL_BOUND:?}"
    );
}

/// TASK-681: the same scene, but C's ACK reaches A before the cut, as it
/// does when the test task wakes late. A owes nothing, keeps its Link on
/// the slow keepalive, and C's message and its outbox retry die at the
/// hub's dead transit (`Data link-path send failed`). TASK-709: A's
/// connection coming back makes A replace each secure session's Link that
/// ran through it (`ratchet_link::relink_returned_sessions`).
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_client_reconnect_after_the_ack_keeps_the_hub_transit() {
    let took = scene(ACK_LANDS, SETTLE).await;
    assert!(
        took.is_some_and(|t| t < HEAL_BOUND),
        "C's message after A's reconnect took {took:?}, bound {HEAL_BOUND:?}"
    );
}

/// TASK-712: C writes as soon as A is back, before A's restore-Link can be
/// up (measured: C's send 0.88 s ahead of C's resume). The frame goes on the
/// Link A is replacing and dies at the hub's dead transit (`Data link-path
/// send failed`); before TASK-712 its row then waited for C's unacked
/// deadline and the outbox tick (38.7 s, 4 runs of 4). Under load the
/// scene with [`SETTLE`] falls into the same window (TASK-712: 5 runs of 8
/// in a round, C's resume 1.04-1.24 s after A's return).
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_message_in_the_relink_window_does_not_wait_for_the_outbox() {
    let took = scene(ACK_LANDS, Duration::ZERO).await;
    assert!(
        took.is_some_and(|t| t < HEAL_BOUND),
        "C's message in the relink window took {took:?}, bound {HEAL_BOUND:?}"
    );
}

/// TASK-712: C's message reached A, but A's ACK of it went down with A's
/// connection (the cut falls inside A's `ACK_BATCH_WINDOW`, 100 ms). When A
/// is back, C's resume on A's restore-Link resends the unacked row at once
/// (`redrive_sent_on_replaced_link`), so A gets a second copy: the cost
/// PKT-F19 rejected a wider redrive for. A drops it by `msg_hash`
/// (`Store::inbox_insert_full`) and acknowledges it again; it is shown and
/// stored once, and every frame C sent past the first is a copy A dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_message_the_peer_holds_is_shown_once_after_the_relink() {
    let mut s = Scene::start().await;
    s.a_writes_first().await;
    tokio::time::sleep(ACK_LANDS).await;

    tracing::info!("TASK-712: C writes; A's ACK of it goes down with the cut");
    s.cmd_c
        .send(send("held", s.a_dest, b"got it?"))
        .await
        .unwrap();
    let got = received_within(&mut s.eva, SETUP_WINDOW).await;
    assert!(
        got.is_some(),
        "scene: C's message must reach A before the cut"
    );
    s.cut_and_await_reconnect().await;

    let (shown, confirmed) = copies_until_confirmed(&mut s, "held").await;
    let duplicates = s
        .metrics_a
        .lxmf_duplicate_received
        .load(std::sync::atomic::Ordering::Relaxed);
    let (db_a, db_c) = (s.db_a.clone(), s.db_c.clone());
    s.stop().await;

    let stored = Store::open(&db_a, None)
        .unwrap()
        .inbox_list(64)
        .unwrap()
        .into_iter()
        .filter(|row| row.content == b"got it?")
        .count();
    let attempts = Store::open(&db_c, None)
        .unwrap()
        .outbox_list(64)
        .unwrap()
        .into_iter()
        .find(|row| row.send_id.as_deref() == Some("held"))
        .map(|row| row.attempts);
    println!(
        "TASK-712: C's row confirmed after {confirmed:?}; A showed {} more, stored {stored}, \
         dropped {duplicates} copies; C's attempts {attempts:?}",
        shown
    );
    assert!(confirmed.is_some(), "C's row was never confirmed");
    assert_eq!(shown, 0, "A showed C's message again after the reconnect");
    assert_eq!(stored, 1, "A stored C's message {stored} times");
    assert_eq!(
        attempts.map(u64::from),
        Some(1 + duplicates),
        "each frame C sent past the first must be a copy A dropped"
    );
}

/// TASK-712: the initiator's side of the same window. A writes while its
/// connection is down: the frame goes on the Link it is about to replace,
/// and nothing reaches C. When A is back and its restore-Link is up, the
/// message must reach C within [`HEAL_BOUND`], not at A's unacked deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_message_written_while_cut_reaches_the_peer_after_the_reconnect() {
    let mut s = Scene::start().await;
    s.a_writes_first().await;
    tokio::time::sleep(ACK_LANDS).await;

    s.proxy.cut();
    tracing::info!("TASK-712: A writes while cut");
    let sent_at = Instant::now();
    s.cmd_a
        .send(send("while-cut", s.c_dest, b"back soon"))
        .await
        .unwrap();
    s.await_reconnect().await;
    let took = received_within(&mut s.evc, HEAL_WINDOW)
        .await
        .map(|_| sent_at.elapsed());
    println!("TASK-712: A's message written while cut took {took:?}");
    s.stop().await;
    assert!(
        took.is_some_and(|t| t < HEAL_BOUND),
        "A's message written while cut took {took:?}, bound {HEAL_BOUND:?}"
    );
}

/// Runs the scene, cutting A's connection `cut_after` past C's receipt of
/// A's first message and letting C write `settle` after A is back; how long
/// C's message after A's reconnect took.
async fn scene(cut_after: Duration, settle: Duration) -> Option<Duration> {
    let mut s = Scene::start().await;
    s.a_writes_first().await;
    tokio::time::sleep(cut_after).await;
    s.cut_and_await_reconnect().await;
    // Let the hub see A's new connection settle.
    tokio::time::sleep(settle).await;

    // TASK-712: the scene log orders C's send against the restore steps.
    tracing::info!("TASK-712: C sends after A's reconnect");
    s.cmd_c
        .send(send("after", s.a_dest, b"still there?"))
        .await
        .unwrap();
    let took = received_within(&mut s.eva, HEAL_WINDOW).await;
    println!("TASK-651: C's message after A's reconnect took {took:?}");
    s.stop().await;
    took
}

/// TASK-712: how many more messages A shows until C hears A's ACK of
/// `send_id` (at most [`HEAL_WINDOW`], then [`LATE_COPY_GRACE`] more), and
/// how long the ACK took.
async fn copies_until_confirmed(s: &mut Scene, send_id: &str) -> (usize, Option<Duration>) {
    let start = Instant::now();
    let mut shown = 0;
    let mut confirmed = None;
    loop {
        let until = match confirmed {
            Some(at) => start + at + LATE_COPY_GRACE,
            None => start + HEAL_WINDOW,
        };
        let left = until.saturating_duration_since(Instant::now());
        tokio::select! {
            ev = s.eva.recv() => match ev {
                Some(NodeEvent::LxmfReceived { .. }) => shown += 1,
                Some(_) => {}
                None => break,
            },
            ev = s.evc.recv() => match ev {
                Some(NodeEvent::SendReceipt {
                    send_id: id,
                    status: SendStatus::Delivered { .. },
                }) if id == send_id && confirmed.is_none() => {
                    confirmed = Some(start.elapsed());
                }
                Some(_) => {}
                None => break,
            },
            _ = tokio::time::sleep(left) => break,
        }
    }
    (shown, confirmed)
}

/// The three nodes, the proxy between A and the hub, and what a scene
/// drives and reads.
struct Scene {
    proxy: Proxy,
    a_dest: [u8; ADDRESS_LEN],
    c_dest: [u8; ADDRESS_LEN],
    cmd_a: mpsc::Sender<NodeCommand>,
    cmd_c: mpsc::Sender<NodeCommand>,
    eva: mpsc::Receiver<NodeEvent>,
    evc: mpsc::Receiver<NodeEvent>,
    metrics_a: Arc<Metrics>,
    db_a: PathBuf,
    db_c: PathBuf,
    cancel: CancellationToken,
    nodes: Vec<JoinHandle<()>>,
}

impl Scene {
    async fn start() -> Self {
        // Opt-in scene log (TASK-707): `RUST_LOG=min_node=debug` names each step.
        if std::env::var_os("RUST_LOG").is_some() {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
                .with_test_writer()
                .with_ansi(false)
                .try_init();
        }
        let a_id = PrivateIdentity::generate();
        let b_id = PrivateIdentity::generate();
        let c_id = PrivateIdentity::generate();
        let a_dest = common::lxmf_delivery(&a_id.public());
        let c_dest = common::lxmf_delivery(&c_id.public());

        let server = serve("127.0.0.1:0", None).await.expect("serve bind");
        let hub_addr = server.local_addr.to_string();
        let proxy = Proxy::start(hub_addr.clone()).await;

        let (db_a, db_c) = (tmp_db("hub-a"), tmp_db("hub-c"));
        let store_a = Store::open(&db_a, None).unwrap();
        let store_c = Store::open(&db_c, None).unwrap();
        common::exchange_cards((&store_a, &a_id), (&store_c, &c_id));
        let cancel = CancellationToken::new();
        let mut nodes = Vec::new();

        let (evb_tx, _evb_rx) = mpsc::channel::<NodeEvent>(256);
        let store_b = Store::open(tmp_db("hub-b"), None).unwrap();
        let ctx_b = context("hub", b_id, store_b, true, evb_tx, None, &cancel);
        let tb = MultiTransport::new(vec![Iface::Server(server)]);
        nodes.push(tokio::spawn(async move {
            let _ = node_loop(tb, ctx_b).await;
        }));

        let client_c = connect_persistent(&hub_addr, None)
            .await
            .expect("C connect");
        let (evc_tx, evc) = mpsc::channel::<NodeEvent>(256);
        let (cmd_c, cmd_c_rx) = mpsc::channel::<NodeCommand>(16);
        let ctx_c = context("c", c_id, store_c, false, evc_tx, Some(cmd_c_rx), &cancel);
        let tc = MultiTransport::new(vec![Iface::Client(client_c)]);
        nodes.push(tokio::spawn(async move {
            let _ = node_loop(tc, ctx_c).await;
        }));

        // The app's TCP peer: it reconnects (`min-ffi` `tcp_peer.rs`).
        let client_a = connect_supervised(&proxy.addr, None)
            .await
            .expect("A connect");
        let (eva_tx, eva) = mpsc::channel::<NodeEvent>(256);
        let (cmd_a, cmd_a_rx) = mpsc::channel::<NodeCommand>(16);
        let metrics_a: Arc<Metrics> = Arc::default();
        let mut ctx_a = context("a", a_id, store_a, false, eva_tx, Some(cmd_a_rx), &cancel);
        // TASK-712: A's copies of a message it already holds are counted.
        ctx_a.events_tx = ctx_a
            .events_tx
            .map(|sink| sink.with_metrics(metrics_a.clone()));
        let ta = MultiTransport::new(vec![Iface::Client(client_a)]);
        nodes.push(tokio::spawn(async move {
            let _ = node_loop(ta, ctx_a).await;
        }));

        Self {
            proxy,
            a_dest,
            c_dest,
            cmd_a,
            cmd_c,
            eva,
            evc,
            metrics_a,
            db_a,
            db_c,
            cancel,
            nodes,
        }
    }

    /// A writes first: A initiates the Link through the hub.
    async fn a_writes_first(&mut self) {
        self.cmd_a
            .send(send("first", self.c_dest, b"hello"))
            .await
            .unwrap();
        let setup = received_within(&mut self.evc, SETUP_WINDOW).await;
        println!("TASK-651: A's first message to C took {setup:?}");
        assert!(setup.is_some(), "scene: the first message must reach C");
    }

    /// A's connection drops; A comes back on a new port at the hub.
    async fn cut_and_await_reconnect(&self) {
        self.proxy.cut();
        self.await_reconnect().await;
    }

    async fn await_reconnect(&self) {
        let cut_at = Instant::now();
        while self.proxy.accepted() < 2 && cut_at.elapsed() < RECONNECT_WINDOW {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        println!(
            "TASK-651: A reconnected after {:?} ({} connections)",
            cut_at.elapsed(),
            self.proxy.accepted()
        );
        assert_eq!(
            self.proxy.accepted(),
            2,
            "scene: A must have reconnected once"
        );
    }

    async fn stop(self) {
        self.cancel.cancel();
        for node in self.nodes {
            let _ = tokio::time::timeout(Duration::from_secs(5), node).await;
        }
    }
}
