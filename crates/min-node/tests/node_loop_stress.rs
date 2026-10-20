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
}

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
        self.rx.recv()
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
    let transport = MemoryTransport {
        rx: transport_rx,
        broadcasts: Arc::new(AtomicUsize::new(0)),
        recv_calls: recv_calls.clone(),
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
