//! `PATH-REQUEST-REPLY-EATS-ANNOUNCE-BUDGET` — приёмка ведра ответов на
//! `PathRequest`.
//!
//! ## Что было
//!
//! Каждый `PathRequest`, назвавший наш delivery-адрес, порождал **свежесобранную
//! и свежеподписанную** визитку и `transport.broadcast`. Per-source лимитера у
//! `PathRequest` нет по построению (`SEC-10`), дедуп по `relay.tag_cache`
//! отвергнут намеренно, а `tag` — 16 случайных байт, поэтому повторить запрос
//! ничего не стоит. Единственным гейтом был **общий** `announce_limiter`, из
//! окна которого пьёт и тик собственной визитки: наведённые ответы выжигали
//! окно, и узел молча переставал объявлять себя.
//!
//! ## Различитель
//!
//! Один рычаг — сколько `PathRequest`'ов пришло; всё остальное у двух рук
//! совпадает. Считаем `broadcast`-вызовы у мок-транспорта, потому что ответ
//! уходит именно им, и вычитаем контрольную руку (у неё в эфир идут только
//! собственные визитки). Дельта = число ответов, и её потолок — ведро.
//!
//! Потолок вбит **литералом 10**, а не через `PER_ORIGINATOR_ANNOUNCE_CAPACITY`:
//! привязка по имени ехала бы за значением константы и от смены капа не
//! покраснела бы (`feedback_guardrail_watches_wrong_pair`).
//!
//! **Ноль ответов приёмкой не считается.** Зелень при дельте 0 означала бы, что
//! рука не дошла до арма вовсе, поэтому нижняя граница стоит в `assert`, а не в
//! комментарии.

#![allow(clippy::print_stdout)]

use std::io;
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, EventSink, Metrics, NodeContext, NodeEvent};
use min_packet::PathRequest;
use min_store::Store;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Сколько запросов кидает атакующая рука. Заведомо больше ведра и заведомо
/// больше, чем влезает в объявленную ниже полосу.
const FLOOD: usize = 120;

/// Потолок ответов за окно — литерал-трипвайр (см. докблок модуля).
const ANSWER_CAP: usize = 10;

/// Полоса узкая настолько, что в 2% от неё влезает пара десятков визиток:
/// без ведра ответы выжигают окно и собственная визитка перестаёт уходить.
/// 26 000 бит/с × 2% × 60 с / 8 ≈ 3 900 байт.
const NARROW_BAND_BPS: u64 = 26_000;

// ------------------------------------------------------------ мок-транспорт

struct CountingTransport {
    rx: mpsc::Receiver<TransportEvent>,
    broadcasts: Arc<AtomicUsize>,
}

impl Transport for CountingTransport {
    async fn broadcast(&self, _bytes: Vec<u8>) -> usize {
        self.broadcasts.fetch_add(1, Ordering::Relaxed);
        1
    }
    async fn broadcast_except(&self, _except: TransportAddr, _bytes: Vec<u8>) -> usize {
        1
    }
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        self.rx.recv().await
    }
}

// -------------------------------------------------------------------- сцена

struct Arm {
    /// Сколько раз узел позвал `broadcast`.
    broadcasts: usize,
    /// Сколько собственных визиток срезал общий bandwidth-кап.
    announce_tx_capped: u64,
}

/// Прогнать узел, скормив ему `requests` штук `PathRequest` на СВОЙ
/// delivery-адрес, и вернуть оба счётчика.
async fn arm(requests: usize) -> Arm {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let target_hash = my_lxmf_dest.hash;
    let store = Store::open_in_memory().expect("in-memory store");

    let mut config = Config::default();
    // Тик визитки — раз в секунду: без него «узел перестал объявлять себя»
    // нечем наблюдать, кап собственных визиток просто не за что цеплять.
    config.announce.self_interval_secs = 1;
    config.announce.capacity_bps = NARROW_BAND_BPS;

    let metrics = Arc::new(Metrics::default());
    let cancel = CancellationToken::new();
    let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(4096);
    let (transport_tx, transport_rx) = mpsc::channel::<TransportEvent>(16);
    let broadcasts = Arc::new(AtomicUsize::new(0));

    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "path-answer-budget".to_string(),
        me,
        my_lxmf_dest,
        my_propagation_dest: None,
        store,
        seconds: 0,
        config,
        events_tx: Some(EventSink::test(events_tx).with_metrics(Arc::clone(&metrics))),
        shutdown: Some(cancel.clone()),
        commands: None,
    };

    let join = tokio::spawn({
        let broadcasts = Arc::clone(&broadcasts);
        async move {
            node_loop(
                CountingTransport {
                    rx: transport_rx,
                    broadcasts,
                },
                ctx,
            )
            .await
        }
    });

    let from = TransportAddr::Udp {
        addr: "fe80::1".parse::<Ipv6Addr>().unwrap(),
        scope_id: 1,
    };

    for n in 0..requests {
        // `tag` у каждого запроса СВОЙ: он случайный по спецификации, поэтому
        // никакой дедуп по нему не помогает и рука это воспроизводит.
        let mut tag = [0u8; min_packet::path::TAG_LEN];
        tag[..8].copy_from_slice(&(n as u64).to_be_bytes());
        transport_tx
            .send(TransportEvent::Packet {
                from,
                packet: Box::new(IncomingPacket::PathRequest(PathRequest::new(
                    target_hash,
                    tag,
                ))),
            })
            .await
            .expect("node_loop жив");
    }

    // Маркер-барьер: `node_loop` разбирает события строго по одному, поэтому
    // приход `PeerConnected` означает, что все запросы дообработаны. Без
    // барьера счётчики читать нельзя — ноль был бы «не успели посмотреть».
    transport_tx
        .send(TransportEvent::PeerConnected(from))
        .await
        .expect("node_loop жив");
    let barrier = tokio::time::timeout(Duration::from_secs(120), async {
        while let Some(ev) = events_rx.recv().await {
            if matches!(ev, NodeEvent::PeerConnected { .. }) {
                return true;
            }
        }
        false
    })
    .await;
    assert!(
        matches!(barrier, Ok(true)),
        "маркер-барьер не дошёл ({barrier:?}): узел НЕ дообработал {requests} запросов"
    );

    // Дать тику визитки отработать несколько раз ПОСЛЕ флуда: предмет строки —
    // именно то, что после наведённых ответов узел перестаёт объявлять себя.
    tokio::time::sleep(Duration::from_millis(2_500)).await;

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), join).await;

    Arm {
        broadcasts: broadcasts.load(Ordering::Relaxed),
        announce_tx_capped: metrics.snapshot().announce_tx_capped,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_of_path_requests_neither_answers_unboundedly_nor_starves_our_own_announce() {
    let quiet = arm(0).await;
    let flooded = arm(FLOOD).await;

    let answers = flooded.broadcasts.saturating_sub(quiet.broadcasts);
    println!(
        "broadcasts: quiet={} flooded={} → answers={answers}; \
         announce_tx_capped: quiet={} flooded={}",
        quiet.broadcasts, flooded.broadcasts, quiet.announce_tx_capped, flooded.announce_tx_capped
    );

    assert!(
        answers >= 1,
        "ни одного ответа — рука не дошла до арма PathRequest, читать её ноль нельзя"
    );
    assert!(
        answers <= ANSWER_CAP,
        "{FLOOD} запросов купили {answers} визиток: ведро ответов не сработало"
    );
    assert_eq!(
        quiet.announce_tx_capped, 0,
        "контрольная рука обязана уложиться в полосу — иначе сцена меряет не флуд, \
         а слишком узкий канал"
    );
    assert_eq!(
        flooded.announce_tx_capped, 0,
        "наведённые ответы выжгли окно общего лимитера, и узел перестал объявлять себя"
    );
}
