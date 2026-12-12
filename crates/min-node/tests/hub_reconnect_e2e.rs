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

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::{Config, TransportMode, DEFAULT_OUTBOX_UNACKED_DEADLINE_SECS};
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{connect_persistent, connect_supervised, serve, Iface, MultiTransport};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;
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
/// so a third of it is red for that fall-back; it leaves eight times the
/// slowest restore measured under load (C resumed 1.24 s after A's return).
const HEAL_BOUND: Duration = Duration::from_secs(DEFAULT_OUTBOX_UNACKED_DEADLINE_SECS / 3);
/// How long A is given to come back.
const RECONNECT_WINDOW: Duration = Duration::from_secs(60);
/// A pause after A is back, before C writes.
const SETTLE: Duration = Duration::from_secs(1);
/// TASK-681: a pause before the cut long enough for C's ACK of A's first
/// message (`ACK_BATCH_WINDOW`, 100 ms) to reach A.
const ACK_LANDS: Duration = Duration::from_millis(500);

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

/// Runs the scene, cutting A's connection `cut_after` past C's receipt of
/// A's first message and letting C write `settle` after A is back; how long
/// C's message after A's reconnect took.
async fn scene(cut_after: Duration, settle: Duration) -> Option<Duration> {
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

    let store_a = Store::open(tmp_db("hub-a"), None).unwrap();
    let store_c = Store::open(tmp_db("hub-c"), None).unwrap();
    common::exchange_cards((&store_a, &a_id), (&store_c, &c_id));
    let cancel = CancellationToken::new();

    let (evb_tx, _evb_rx) = mpsc::channel::<NodeEvent>(256);
    let store_b = Store::open(tmp_db("hub-b"), None).unwrap();
    let ctx_b = context("hub", b_id, store_b, true, evb_tx, None, &cancel);
    let tb = MultiTransport::new(vec![Iface::Server(server)]);
    let jb = tokio::spawn(async move { node_loop(tb, ctx_b).await });

    let client_c = connect_persistent(&hub_addr, None)
        .await
        .expect("C connect");
    let (evc_tx, mut evc_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_c_tx, cmd_c_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx_c = context("c", c_id, store_c, false, evc_tx, Some(cmd_c_rx), &cancel);
    let tc = MultiTransport::new(vec![Iface::Client(client_c)]);
    let jc = tokio::spawn(async move { node_loop(tc, ctx_c).await });

    // The app's TCP peer: it reconnects (`min-ffi` `tcp_peer.rs`).
    let client_a = connect_supervised(&proxy.addr, None)
        .await
        .expect("A connect");
    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_a_tx, cmd_a_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx_a = context("a", a_id, store_a, false, eva_tx, Some(cmd_a_rx), &cancel);
    let ta = MultiTransport::new(vec![Iface::Client(client_a)]);
    let ja = tokio::spawn(async move { node_loop(ta, ctx_a).await });

    // A writes first: A initiates the Link through the hub.
    cmd_a_tx
        .send(send("first", c_dest, b"hello"))
        .await
        .unwrap();
    let setup = received_within(&mut evc_rx, SETUP_WINDOW).await;
    println!("TASK-651: A's first message to C took {setup:?}");
    assert!(setup.is_some(), "scene: the first message must reach C");

    tokio::time::sleep(cut_after).await;
    // A's connection drops; A comes back on a new port at the hub.
    proxy.cut();
    let cut_at = Instant::now();
    while proxy.accepted() < 2 && cut_at.elapsed() < RECONNECT_WINDOW {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    println!(
        "TASK-651: A reconnected after {:?} ({} connections)",
        cut_at.elapsed(),
        proxy.accepted()
    );
    assert_eq!(proxy.accepted(), 2, "scene: A must have reconnected once");
    // Let the hub see A's new connection settle.
    tokio::time::sleep(settle).await;

    // TASK-712: the scene log orders C's send against the restore steps.
    tracing::info!("TASK-712: C sends after A's reconnect");
    cmd_c_tx
        .send(send("after", a_dest, b"still there?"))
        .await
        .unwrap();
    let took = received_within(&mut eva_rx, HEAL_WINDOW).await;
    println!("TASK-651: C's message after A's reconnect took {took:?}");

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), ja).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;
    took
}
