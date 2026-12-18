// SPDX-License-Identifier: Apache-2.0
//! DEBT-4 — concurrency stress harness for `node_loop`.
//!
//! Precondition before Step 4.5 Phase 2 (extending the loop with
//! `NodeCommand::Propagation*`): establish that `node_loop` neither hangs nor
//! panics under adversarial timings of stop relative to in-flight work
//! (architect risk-5: stop/recv_event/send-in-grace races).
//!
//! Approach (Explore-verified): deterministic adversarial scenarios, NOT full
//! proptest — the entropy of the mock transport is low, and randomising the payload adds
//! noise without signal. `MemoryTransport` + `spawn_node()` are reusable; Phase 2 will
//! add propagation-command-during-resolve cases to this harness.

use min_identity::ADDRESS_LEN;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// In-memory mock `Transport`. `recv()` PARKS on the channel (it does not return
/// `None` on emptiness — otherwise `node_loop` would exit at once via `recv None →
/// return`). `None` arrives only when the test drops the paired sender (an explicit
/// "close"). Send operations are no-ops with a counter (for future asserts).
struct MemoryTransport {
    rx: mpsc::Receiver<TransportEvent>,
    broadcasts: Arc<AtomicUsize>,
    /// Calls to `recv()`, counted at the call rather than at the first poll.
    /// `node_loop` builds its `transport.recv()` branch once per `select!`
    /// entry and calls `recv()` nowhere else, so this is its iteration count.
    recv_calls: Arc<AtomicUsize>,
    /// TASK-766: packet events still to flood. While above zero, `recv()`
    /// is ready at once with one, so the transport arm is ready on every turn
    /// of the loop until the flood runs dry.
    flood_left: Arc<AtomicUsize>,
}

/// The address of the flood's events.
const FLOOD_ADDR: TransportAddr = TransportAddr::Tcp(std::net::SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
    4242,
));

impl Transport for MemoryTransport {
    async fn broadcast(&self, _bytes: Vec<u8>) -> usize {
        self.broadcasts.fetch_add(1, Ordering::Relaxed);
        0
    }
    async fn broadcast_except(&self, _except: TransportAddr, _bytes: Vec<u8>) -> usize {
        0
    }
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> io::Result<()> {
        Ok(())
    }
    fn recv(&mut self) -> impl std::future::Future<Output = Option<TransportEvent>> {
        self.recv_calls.fetch_add(1, Ordering::Relaxed);
        let flooded = self
            .flood_left
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .is_ok();
        async move {
            if flooded {
                // TASK-819: spend the task's budget as a tokio channel does.
                // Every real transport hands its events out of an `mpsc`, so
                // a flood makes the loop yield every so many packets. A
                // flood that never yields holds a worker for its whole run:
                // when that worker held the timer driver, the test's own
                // `sleep` did not fire until the flood ran dry, and the test
                // acted on a loop with nothing left (7 of 1000 runs under a
                // 2:1 CPU load, none of 2000 with the budget spent).
                tokio::task::coop::consume_budget().await;
                return Some(TransportEvent::PeerDisconnected(FLOOD_ADDR));
            }
            self.rx.recv().await
        }
    }
}

/// Handles of a running `node_loop` for adversarial driving.
struct Harness {
    cancel: CancellationToken,
    commands_tx: mpsc::Sender<NodeCommand>,
    #[allow(dead_code)]
    events_rx: mpsc::Receiver<NodeEvent>,
    join: JoinHandle<Result<(), std::convert::Infallible>>,
    /// `node_loop` iteration count, see [`MemoryTransport::recv_calls`].
    recv_calls: Arc<AtomicUsize>,
    /// See [`MemoryTransport::flood_left`].
    flood_left: Arc<AtomicUsize>,
    /// Keep the paired transport sender alive → `recv()` parks, and the loop
    /// ends ONLY by `cancel` (not because the transport was closed).
    _transport_tx: mpsc::Sender<TransportEvent>,
}

/// Start `node_loop` on an in-memory store + a generated identity + a fast
/// pathfinder config (exhaustion ≈1 s). No real IO or sockets whatsoever.
///
/// `seconds` is `NodeContext::seconds`: `0` means no deadline arm, so the
/// loop ends only on `cancel`.
fn spawn_node(seconds: u64) -> Harness {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let store = Store::open_in_memory().expect("in-memory store");

    let mut config = Config::default();
    config.pathfinder.request_timeout_secs = 1;
    config.pathfinder.retry_grace_secs = 0;
    config.pathfinder.retry_jitter_ms = 0;
    config.pathfinder.retries = 0;
    config.outbox.tick_interval_secs = 1;

    let cancel = CancellationToken::new();
    let (events_tx, events_rx) = mpsc::channel::<NodeEvent>(256);
    let (commands_tx, commands_rx) = mpsc::channel::<NodeCommand>(64);
    let (transport_tx, transport_rx) = mpsc::channel::<TransportEvent>(64);

    let recv_calls = Arc::new(AtomicUsize::new(0));
    let flood_left = Arc::new(AtomicUsize::new(0));
    let transport = MemoryTransport {
        rx: transport_rx,
        broadcasts: Arc::new(AtomicUsize::new(0)),
        recv_calls: recv_calls.clone(),
        flood_left: flood_left.clone(),
    };

    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "stress".to_string(),
        me,
        my_lxmf_dest,
        my_propagation_dest: None,
        store,
        seconds,
        config,
        events_tx: Some(min_node::EventSink::test(events_tx)),
        shutdown: Some(cancel.clone()),
        commands: Some(commands_rx),
    };

    let join = tokio::spawn(async move { node_loop(transport, ctx).await });

    Harness {
        cancel,
        commands_tx,
        events_rx,
        join,
        recv_calls,
        flood_left,
        _transport_tx: transport_tx,
    }
}

fn send_lxmf_cmd(tag: u8) -> NodeCommand {
    NodeCommand::SendLxmf {
        send_id: format!("stress-{tag}"),
        recipient_hash: [tag; ADDRESS_LEN], // a dest nobody has announced → pathfinder MISS
        title: Vec::new(),
        content: format!("stress msg {tag}").into_bytes(),
        ttl_secs: None,
        reply_to: None,
        reply_quote: None,
        image: None,
        files: Vec::new(),
        channel_id_hex: None,
        rel_from_hex: None,
    }
}

/// The loop must end by `cancel` within the timeout, without a panic.
async fn assert_clean_shutdown(join: JoinHandle<Result<(), std::convert::Infallible>>) {
    let outcome = tokio::time::timeout(Duration::from_secs(3), join).await;
    match outcome {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(e))) => panic!("node_loop returned Err: {e:?}"),
        Ok(Err(join_err)) => panic!("node_loop panicked/aborted: {join_err:?}"),
        Err(_) => panic!("node_loop hung — cancel did not end the loop within 3s"),
    }
}

/// Stop IN THE MIDDLE of an active path resolution (pending_path in AwaitingResponse/Grace).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_mid_path_resolution_terminates_cleanly() {
    let h = spawn_node(0);
    h.commands_tx.send(send_lxmf_cmd(1)).await.unwrap();
    // Let the pathfinder enter resolution (PR sent, awaiting the Announce).
    // `TEST-SLEEP-W2` (measured 2026-08-10): without it 3 of 3 — a false green.
    // The test is called `stop_mid_path_resolution`; removing it cancels the node BEFORE
    // entry into resolution, so it checks something else now.
    tokio::time::sleep(Duration::from_millis(150)).await;
    h.cancel.cancel();
    assert_clean_shutdown(h.join).await;
}

/// Race: the command and the shutdown arrive practically at the same time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_then_immediate_stop_terminates_cleanly() {
    let h = spawn_node(0);
    h.commands_tx.send(send_lxmf_cmd(2)).await.unwrap();
    h.cancel.cancel(); // no delay — race command vs shutdown
    assert_clean_shutdown(h.join).await;
}

/// Several concurrent sends to ONE unknown dest (multi-waiter
/// PendingResolve, Phase 3d) + stop in the middle. At the node_loop level: no panic,
/// clean termination (the FFI-level NoPath outcome is covered by ffi_lifecycle Phase 3d).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_sends_same_dest_then_stop_no_panic() {
    let h = spawn_node(0);
    for _ in 0..5 {
        h.commands_tx.send(send_lxmf_cmd(7)).await.unwrap();
    }
    // `TEST-SLEEP-W2` (measured 2026-08-10): without it 3 of 3 — the same class
    // as above: removing it cancels the node before the five commands arrive.
    tokio::time::sleep(Duration::from_millis(100)).await;
    h.cancel.cancel();
    assert_clean_shutdown(h.join).await;
}

/// `NODE-LOOP-CMD-CHANNEL-CLOSED-SPINS`: every command sender is dropped while
/// the loop runs and nothing cancels it. A closed `mpsc::Receiver` answers
/// `recv()` with `None` at once, so an arm that keeps polling it re-enters
/// `select!` without waiting for anything. The arm must stand down instead,
/// and the loop must keep serving its other arms: here the deadline arm, which
/// has to end the loop no earlier than its window.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::print_stderr)] // the iteration count is the reading, printed on green too
async fn closed_command_channel_does_not_spin_the_loop() {
    const WINDOW_SECS: u64 = 1;
    // An idle loop over a 1 s window wakes for its timers only: tens of
    // iterations. A loop spinning on the closed channel makes tens of
    // thousands and more.
    const MAX_ITERATIONS: usize = 1_000;

    let spawned_at = std::time::Instant::now();
    let h = spawn_node(WINDOW_SECS);
    tokio::time::timeout(Duration::from_secs(5), async {
        while h.recv_calls.load(Ordering::Relaxed) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("node_loop never entered select! within 5s");

    drop(h.commands_tx);
    let calls_at_drop = h.recv_calls.load(Ordering::Relaxed);

    let outcome = tokio::time::timeout(Duration::from_secs(WINDOW_SECS + 4), h.join).await;
    let elapsed = spawned_at.elapsed();
    let iterations = h.recv_calls.load(Ordering::Relaxed) - calls_at_drop;
    eprintln!("closed command channel: {iterations} loop iterations, loop ended after {elapsed:?}");

    match outcome {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(e))) => panic!("node_loop returned Err: {e:?}"),
        Ok(Err(join_err)) => panic!("node_loop panicked or was aborted: {join_err:?}"),
        Err(_) => panic!("node_loop did not reach its {WINDOW_SECS}s deadline arm within 5s"),
    }
    assert!(
        elapsed >= Duration::from_secs(WINDOW_SECS),
        "node_loop ended after {elapsed:?}, before its {WINDOW_SECS}s deadline: \
         it exited instead of serving the deadline arm"
    );
    assert!(
        iterations <= MAX_ITERATIONS,
        "node_loop made {iterations} iterations in its {WINDOW_SECS}s window with every \
         command sender dropped (limit {MAX_ITERATIONS}): the command arm spins on the \
         closed channel"
    );
}

/// TASK-766: packet events in a flood. Far more than the loop serves
/// between the test's act and its effect, so the act lands while the flood
/// still runs; a loop that held the act off until the flood ran dry is told
/// by an empty flood at the effect.
const FLOOD_TURNS: usize = 50_000;

/// Turns of the loop under the flood before the test acts, so the act lands
/// on a loop that is busy with it.
const FLOOD_SERVED_ITERATIONS: usize = 1_000;

/// Start the flood and wait until the loop has served
/// [`FLOOD_SERVED_ITERATIONS`] of it.
async fn start_flood(h: &Harness) {
    h.flood_left.store(FLOOD_TURNS, Ordering::Relaxed);
    tokio::time::timeout(Duration::from_secs(5), async {
        while FLOOD_TURNS - h.flood_left.load(Ordering::Relaxed) < FLOOD_SERVED_ITERATIONS {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the loop never served the flood within 5s");
}

/// TASK-766: the loop polls its arms in a fixed order (`biased`), not a
/// random one, so a stop must not wait for a flood of packets to end: the
/// stop's arm is polled before the transport's. With the stop polled after
/// the transport, the loop ends only once the flood runs dry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flood_of_packets_does_not_hold_off_the_stop() {
    let h = spawn_node(0);
    start_flood(&h).await;
    h.cancel.cancel();
    assert_clean_shutdown(h.join).await;
    let left = h.flood_left.load(Ordering::Relaxed);
    assert!(
        left > 0,
        "the loop ended only after all {FLOOD_TURNS} packets: the stop waited for the flood"
    );
}

/// TASK-766: as [`a_flood_of_packets_does_not_hold_off_the_stop`] for a
/// command: the user's command is polled before the transport, so a flood
/// from the network does not hold it off. With the transport polled first,
/// the command is read only once the flood runs dry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flood_of_packets_does_not_hold_off_a_command() {
    let mut h = spawn_node(0);
    start_flood(&h).await;
    h.commands_tx.send(send_lxmf_cmd(9)).await.unwrap();
    let answered = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(ev) = h.events_rx.recv().await {
            if matches!(&ev, NodeEvent::SendReceipt { send_id, .. } if send_id == "stress-9") {
                return true;
            }
        }
        false
    })
    .await;
    let left = h.flood_left.load(Ordering::Relaxed);
    assert!(
        matches!(answered, Ok(true)),
        "no receipt for the command: {answered:?}"
    );
    assert!(
        left > 0,
        "the command was answered only after all {FLOOD_TURNS} packets: it waited for the flood"
    );
    h.cancel.cancel();
    assert_clean_shutdown(h.join).await;
}
