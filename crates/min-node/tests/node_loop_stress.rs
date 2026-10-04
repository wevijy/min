// SPDX-License-Identifier: Apache-2.0
//! DEBT-4 — concurrency stress harness для `node_loop`.
//!
//! Precondition перед Шагом 4.5 Phase 2 (расширение loop'а
//! `NodeCommand::Propagation*`): зафиксировать, что `node_loop` не виснет и не
//! паникует при adversarial-таймингах stop'а относительно in-flight работы
//! (architect risk-5: stop/recv_event/send-in-grace гонки).
//!
//! Подход (Explore-выверен): детерминированные adversarial-сценарии, НЕ full
//! proptest — энтропия мок-транспорта низкая, рандомизация payload'а добавляет
//! шум без сигнала. `MemoryTransport` + `spawn_node()` переиспользуемы; Phase 2
//! добавит сюда propagation-command-during-resolve кейсы тем же harness'ом.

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

/// In-memory мок `Transport`. `recv()` ПАРКУЕТСЯ на канале (не возвращает
/// `None` на пустоте — иначе `node_loop` сразу вышел бы по `recv None →
/// return`). `None` приходит только когда тест дропнет парный sender (явный
/// "close"). Send-операции — no-op со счётчиком (для будущих ассертов).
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

/// Хэндлы запущенного `node_loop` для adversarial-драйва.
struct Harness {
    cancel: CancellationToken,
    commands_tx: mpsc::Sender<NodeCommand>,
    #[allow(dead_code)]
    events_rx: mpsc::Receiver<NodeEvent>,
    join: JoinHandle<Result<(), std::convert::Infallible>>,
    /// `node_loop` iteration count, see [`MemoryTransport::recv_calls`].
    recv_calls: Arc<AtomicUsize>,
    /// Держим парный transport-sender живым → `recv()` паркуется, loop
    /// завершается ТОЛЬКО по `cancel` (а не из-за закрытого транспорта).
    _transport_tx: mpsc::Sender<TransportEvent>,
}

/// Поднять `node_loop` на in-memory store + сгенерированной identity + быстрым
/// pathfinder-конфигом (exhaustion ≈1s). Никакого реального IO/сокетов.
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
        recipient_hash: [tag; ADDRESS_LEN], // никем не анонсированный dest → pathfinder MISS
        title: Vec::new(),
        content: format!("stress msg {tag}").into_bytes(),
        ttl_secs: None,
        reply_quote: None,
        image: None,
        files: Vec::new(),
        channel_id_hex: None,
        rel_from_hex: None,
    }
}

/// Loop должен завершиться по `cancel` в пределах таймаута без паники.
async fn assert_clean_shutdown(join: JoinHandle<Result<(), std::convert::Infallible>>) {
    let outcome = tokio::time::timeout(Duration::from_secs(3), join).await;
    match outcome {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(e))) => panic!("node_loop вернул Err: {e:?}"),
        Ok(Err(join_err)) => panic!("node_loop паника/abort: {join_err:?}"),
        Err(_) => panic!("node_loop завис — cancel не завершил loop за 3s"),
    }
}

/// Stop ПОСРЕДИ активной path-резолюции (pending_path в AwaitingResponse/Grace).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_mid_path_resolution_terminates_cleanly() {
    let h = spawn_node(0);
    h.commands_tx.send(send_lxmf_cmd(1)).await.unwrap();
    // Дать pathfinder'у войти в резолюцию (PR отправлен, ждём Announce).
    // `TEST-SLEEP-W2` (замер 2026-08-10): без него 3 из 3 — ложная зелень.
    // Тест называется `stop_mid_path_resolution`; снятие отменяет узел ДО
    // входа в резолюцию, то есть проверяет уже не то.
    tokio::time::sleep(Duration::from_millis(150)).await;
    h.cancel.cancel();
    assert_clean_shutdown(h.join).await;
}

/// Гонка: команда и shutdown приходят практически одновременно.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_then_immediate_stop_terminates_cleanly() {
    let h = spawn_node(0);
    h.commands_tx.send(send_lxmf_cmd(2)).await.unwrap();
    h.cancel.cancel(); // без задержки — race команда vs shutdown
    assert_clean_shutdown(h.join).await;
}

/// Несколько конкурентных send'ов на ОДИН неизвестный dest (multi-waiter
/// PendingResolve, Phase 3d) + stop посреди. На уровне node_loop: без паники,
/// чистое завершение (FFI-уровень NoPath-исхода покрыт ffi_lifecycle Phase 3d).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_sends_same_dest_then_stop_no_panic() {
    let h = spawn_node(0);
    for _ in 0..5 {
        h.commands_tx.send(send_lxmf_cmd(7)).await.unwrap();
    }
    // `TEST-SLEEP-W2` (замер 2026-08-10): без него 3 из 3 — тот же класс,
    // что выше: снятие отменяет узел до того, как пять команд доедут.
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
