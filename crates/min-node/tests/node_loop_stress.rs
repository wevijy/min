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
    async fn recv(&mut self) -> Option<TransportEvent> {
        self.rx.recv().await
    }
}

/// Хэндлы запущенного `node_loop` для adversarial-драйва.
struct Harness {
    cancel: CancellationToken,
    commands_tx: mpsc::Sender<NodeCommand>,
    #[allow(dead_code)]
    events_rx: mpsc::Receiver<NodeEvent>,
    join: JoinHandle<anyhow::Result<()>>,
    /// Держим парный transport-sender живым → `recv()` паркуется, loop
    /// завершается ТОЛЬКО по `cancel` (а не из-за закрытого транспорта).
    _transport_tx: mpsc::Sender<TransportEvent>,
}

/// Поднять `node_loop` на in-memory store + сгенерированной identity + быстрым
/// pathfinder-конфигом (exhaustion ≈1s). Никакого реального IO/сокетов.
fn spawn_node() -> Harness {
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

    let transport = MemoryTransport {
        rx: transport_rx,
        broadcasts: Arc::new(AtomicUsize::new(0)),
    };

    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "stress".to_string(),
        me,
        my_lxmf_dest,
        my_propagation_dest: None,
        store,
        seconds: 0, // infinite — завершение только по cancel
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
async fn assert_clean_shutdown(join: JoinHandle<anyhow::Result<()>>) {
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
    let h = spawn_node();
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
    let h = spawn_node();
    h.commands_tx.send(send_lxmf_cmd(2)).await.unwrap();
    h.cancel.cancel(); // без задержки — race команда vs shutdown
    assert_clean_shutdown(h.join).await;
}

/// Несколько конкурентных send'ов на ОДИН неизвестный dest (multi-waiter
/// PendingResolve, Phase 3d) + stop посреди. На уровне node_loop: без паники,
/// чистое завершение (FFI-уровень NoPath-исхода покрыт ffi_lifecycle Phase 3d).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_sends_same_dest_then_stop_no_panic() {
    let h = spawn_node();
    for _ in 0..5 {
        h.commands_tx.send(send_lxmf_cmd(7)).await.unwrap();
    }
    // `TEST-SLEEP-W2` (замер 2026-08-10): без него 3 из 3 — тот же класс,
    // что выше: снятие отменяет узел до того, как пять команд доедут.
    tokio::time::sleep(Duration::from_millis(100)).await;
    h.cancel.cancel();
    assert_clean_shutdown(h.join).await;
}
