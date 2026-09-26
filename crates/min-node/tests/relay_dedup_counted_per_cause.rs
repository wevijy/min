// SPDX-License-Identifier: Apache-2.0
//! `RELAY-DEDUP-LOG-CONFLATES-TWO-CAUSES` — приёмка разведения причин.
//!
//! Ветка «не ретранслируем» на пути релея отвечала сразу на два вопроса:
//! кадр — **повтор в окне дедупа** или у кадра **не посчитался хеш**. У Data
//! это делалось через `fresh = false`, у визитки — буквально возвратом
//! `AnnounceRelay::Duplicate` в обоих случаях. Слитое значение не отвечает ни
//! на «сколько петель гасим», ни на «сколько кадров битые» (довод `PKT-F20`).
//!
//! **Причин оказалось не две, а одна с половиной.** Корпус
//! (`relay_dedup_causes_are_separable.rs`) показал: на боевом пути
//! `compute_packet_hash` не возвращает `None` ни разу — порог длины внутри неё
//! ниже обязательного AEAD-хвоста. Поэтому:
//!
//! * у **повтора** заводится счётчик, и его двигают руки ниже;
//! * у **непосчитанного хеша** счётчика НЕТ намеренно: счётчик, который никогда
//!   не сдвинется, неотличим от отсутствующего. Ветка разведена структурно
//!   (`AnnounceRelay::Unhashable`, `let ... else` у Data) и заперта стражем с
//!   литеральным трипвайром в соседнем файле.
//!
//! Типов у повтора четыре, а не шесть: у `Proof` и `LinkProof` дедупа нет —
//! они идут unicast'ом по обратному пути.
//!
//! **Зелёная рука, не исполнившая переход, приёмкой не считается**: каждая рука
//! утверждает, что её счётчик сдвинулся ровно на единицу И что три соседних не
//! сдвинулись. Отрицательных контроля два — пустой вход и **одиночная копия**:
//! второй важнее, он отличает «считаем повтор» от «считаем пакет».

#![allow(clippy::print_stdout)]

use std::io;
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, EventSink, Metrics, MetricsSnapshot, NodeContext, NodeEvent};
use min_packet::link::{signalling_bytes, MODE_AES256_CBC, RNS_MTU};
use min_packet::{AnnouncePacket, DataPacket, LinkRequest, PathRequest};
use min_store::Store;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Четыре счётчика повтора в порядке объявления.
type Dups = [u64; 4];

const NAMES: [&str; 4] = ["announce", "data", "path_request", "link_request"];

fn dups_of(s: &MetricsSnapshot) -> Dups {
    [
        s.relay_duplicate_announce,
        s.relay_duplicate_data,
        s.relay_duplicate_path_request,
        s.relay_duplicate_link_request,
    ]
}

fn only(idx: usize) -> Dups {
    let mut d = [0u64; 4];
    d[idx] = 1;
    d
}

fn show(d: &Dups) -> String {
    NAMES
        .iter()
        .zip(d.iter())
        .map(|(n, v)| format!("{n}={v}"))
        .collect::<Vec<_>>()
        .join(" ")
}

// ------------------------------------------------------- перехват строк лога

/// Маркер целевой строки. Писатель складывает ТОЛЬКО её: `node_loop` на
/// `trace` многословен, а искать нужно одно событие.
const DUP_LINE: &str = "повтор в окне дедупа";

/// Писатель-накопитель: `tracing` зовёт его на каждое событие, мы оставляем
/// строки с маркером. Общий на весь бинарь — подписчик ставится один раз.
#[derive(Clone, Default)]
struct DupLines(Arc<Mutex<Vec<String>>>);

impl io::Write for DupLines {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let line = String::from_utf8_lossy(buf).to_string();
        if line.contains(DUP_LINE) {
            self.0.lock().unwrap().push(line);
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for DupLines {
    type Writer = Self;
    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

static CAPTURE: OnceLock<DupLines> = OnceLock::new();

/// Поставить подписчика один раз на бинарь и вернуть накопитель.
fn capture() -> DupLines {
    CAPTURE
        .get_or_init(|| {
            let sink = DupLines::default();
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .with_writer(sink.clone())
                .finish();
            let _ = tracing::subscriber::set_global_default(subscriber);
            sink
        })
        .clone()
}

// ------------------------------------------------------------ мок-транспорт

#[derive(Default, Debug)]
struct Calls {
    broadcast: AtomicUsize,
    broadcast_except: AtomicUsize,
    send_to: AtomicUsize,
}

struct CountingTransport {
    rx: mpsc::Receiver<TransportEvent>,
    calls: Arc<Calls>,
}

impl Transport for CountingTransport {
    async fn broadcast(&self, _bytes: Vec<u8>) -> usize {
        self.calls.broadcast.fetch_add(1, Ordering::Relaxed);
        1
    }
    async fn broadcast_except(&self, _except: TransportAddr, _bytes: Vec<u8>) -> usize {
        self.calls.broadcast_except.fetch_add(1, Ordering::Relaxed);
        1
    }
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> io::Result<()> {
        self.calls.send_to.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        self.rx.recv().await
    }
}

// -------------------------------------------------------------------- сцена

/// Прогнать `packets` через настоящий `node_loop` и вернуть дельту четырёх
/// счётчиков.
///
/// **Падает**, если маркер-барьер не дошёл: `node_loop` разбирает события
/// строго по одному, поэтому приход `PeerConnected` после последнего пакета
/// означает, что все пакеты дообработаны. Без барьера нули читать нельзя.
async fn dedup_delta(packets: Vec<IncomingPacket>) -> Dups {
    let _ = capture();
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let store = Store::open_in_memory().expect("in-memory store");

    let mut config = Config::default();
    config.transport.mode = TransportMode::On;
    config.announce.self_interval_secs = 3600;

    let metrics = Arc::new(Metrics::default());
    let before = dups_of(&metrics.snapshot());

    let cancel = CancellationToken::new();
    let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(1024);
    let (transport_tx, transport_rx) = mpsc::channel::<TransportEvent>(16);
    let calls = Arc::new(Calls::default());

    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "dedup-causes".to_string(),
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

    let join = tokio::spawn(async move {
        node_loop(
            CountingTransport {
                rx: transport_rx,
                calls,
            },
            ctx,
        )
        .await
    });

    let from = TransportAddr::Udp {
        addr: "fe80::2".parse::<Ipv6Addr>().unwrap(),
        scope_id: 1,
    };

    let fed = packets.len();
    for packet in packets {
        transport_tx
            .send(TransportEvent::Packet {
                from,
                packet: Box::new(packet),
            })
            .await
            .expect("node_loop жив");
    }
    transport_tx
        .send(TransportEvent::PeerConnected(from))
        .await
        .expect("node_loop жив");

    let barrier = tokio::time::timeout(Duration::from_secs(60), async {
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
        "маркер-барьер не дошёл ({barrier:?}): узел НЕ дообработал {fed} пакетов"
    );

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join).await;

    let after = dups_of(&metrics.snapshot());
    let mut delta = [0u64; 4];
    for i in 0..4 {
        delta[i] = after[i] - before[i];
    }
    delta
}

async fn assert_only_dup(idx: usize, packets: Vec<IncomingPacket>) {
    let d = dedup_delta(packets).await;
    println!("{:>13}: {}", NAMES[idx], show(&d));
    assert_eq!(
        d,
        only(idx),
        "счётчик повтора `{}` обязан сдвинуться ровно на 1, соседи — на 0; получено {}",
        NAMES[idx],
        show(&d)
    );
}

// ------------------------------------------------------------- строители

/// Копия кадра — это ТОТ ЖЕ кадр, пришедший второй раз. Ключ дедупа
/// relay-инвариантен, поэтому копия по петле неотличима от буквального
/// повтора байтов, и сцена честная.
fn announce_of(id: &PrivateIdentity, dest: &Destination) -> AnnouncePacket {
    let mut a = AnnouncePacket::build(id, dest, [3u8; 10], b"dedup-causes");
    a.hops = 1;
    a
}

fn data_of(dest_hash: [u8; min_identity::ADDRESS_LEN]) -> DataPacket {
    let mut d = DataPacket::new(dest_hash, vec![0x5A; 160], 0);
    d.hops = 1;
    d
}

fn path_request_of() -> PathRequest {
    PathRequest {
        target_hash: [0x51; min_identity::ADDRESS_LEN],
        tag: [0x52; 16],
        transport_id: None,
        hops: 1,
    }
}

fn link_request_of(dest_hash: [u8; min_identity::ADDRESS_LEN]) -> LinkRequest {
    LinkRequest {
        destination_hash: dest_hash,
        hops: 1,
        initiator_x25519_pub: [0x11; 32],
        initiator_ed25519_pub: [0x22; 32],
        signalling: Some(signalling_bytes(RNS_MTU, MODE_AES256_CBC)),
        restore_marker: None,
        initiator_mlkem_ek: None,
    }
}

// --------------------------------------------------------------------- руки

/// Отрицательный контроль 1: без входа не движется ни один из четырёх.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_fed_moves_no_dedup_counter() {
    let d = dedup_delta(Vec::new()).await;
    println!("   nothing_fed: {}", show(&d));
    assert_eq!(d, [0; 4], "узел без входа сдвинул счётчик — считает фон");
}

/// Отрицательный контроль 2, главный: по ОДНОЙ копии каждого типа. Все четыре
/// проходят релей насквозь, повтора нет ни у кого — счётчики обязаны стоять.
/// Без этой руки зелёные руки ниже одинаково зеленели бы, если бы счётчик
/// считал «пакет прошёл через ветку», а не «пакет был повтором».
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_copy_moves_no_dedup_counter() {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    let stranger = PrivateIdentity::generate();
    let s_dest = Destination::single_input(&stranger.public(), "lxmf", &["delivery"]).unwrap();

    let d = dedup_delta(vec![
        IncomingPacket::Announce(announce_of(&id, &dest)),
        IncomingPacket::Data(data_of(s_dest.hash)),
        IncomingPacket::PathRequest(path_request_of()),
        IncomingPacket::LinkRequest(link_request_of(s_dest.hash)),
    ])
    .await;
    println!("   single_copy: {}", show(&d));
    assert_eq!(
        d, [0; 4],
        "одиночная копия сдвинула счётчик повтора — считается не то событие"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn announce_duplicate_is_counted() {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    let a = announce_of(&id, &dest);
    assert_only_dup(
        0,
        vec![
            IncomingPacket::Announce(a.clone()),
            IncomingPacket::Announce(a),
        ],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_duplicate_is_counted() {
    let stranger = PrivateIdentity::generate();
    let dest = Destination::single_input(&stranger.public(), "lxmf", &["delivery"]).unwrap();
    let d = data_of(dest.hash);
    assert_only_dup(
        1,
        vec![IncomingPacket::Data(d.clone()), IncomingPacket::Data(d)],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn path_request_duplicate_is_counted() {
    let pr = path_request_of();
    assert_only_dup(
        2,
        vec![
            IncomingPacket::PathRequest(pr.clone()),
            IncomingPacket::PathRequest(pr),
        ],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn link_request_duplicate_is_counted() {
    let stranger = PrivateIdentity::generate();
    let dest = Destination::single_input(&stranger.public(), "lxmf", &["delivery"]).unwrap();
    let lr = link_request_of(dest.hash);
    assert_only_dup(
        3,
        vec![
            IncomingPacket::LinkRequest(lr.clone()),
            IncomingPacket::LinkRequest(lr),
        ],
    )
    .await;
}

/// Полезная нагрузка `trace!` у `PathRequest` — та самая, что была до
/// унификации: `target` и `tag`. Из погашенного кадра эти байты больше
/// ниоткуда не достать, а повторы `PathRequest` — сценарий шторма, где
/// «один адрес много раз» и «много адресов» суть разные диагнозы.
///
/// Сцена намеренно ДВОЙНАЯ — повтор `PathRequest` и повтор `Data` в одном
/// прогоне: без второго типа в перехвате не с чем было бы сравнивать, и рука
/// зеленела бы одинаково от «поля вернулись куда надо» и от «поля лепятся
/// всем подряд».
///
/// Рука утверждает, что **прошла переход**: дельта счётчиков названа, строки
/// в перехвате есть, и обе проверки читаются только вместе.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn path_request_duplicate_trace_carries_target_and_tag() {
    let sink = capture();
    // Ключ СВОЙ, а не общий `path_request_of()`: перехват один на бинарь, и
    // соседняя рука с тем же tag'ом дала бы вторую строку с теми же hex'ами
    // (замерено: 2 совпадения вместо 1). Уникальный ключ делает счёт строк
    // независимым от того, что творится в соседних тестах.
    let pr = PathRequest {
        target_hash: [0x71; min_identity::ADDRESS_LEN],
        tag: [0x72; 16],
        transport_id: None,
        hops: 1,
    };
    let target_hex = hex::encode(pr.target_hash);
    let tag_hex = hex::encode(pr.tag);
    let stranger = PrivateIdentity::generate();
    let dest = Destination::single_input(&stranger.public(), "lxmf", &["delivery"]).unwrap();
    let dat = data_of(dest.hash);

    let d = dedup_delta(vec![
        IncomingPacket::PathRequest(pr.clone()),
        IncomingPacket::PathRequest(pr),
        IncomingPacket::Data(dat.clone()),
        IncomingPacket::Data(dat),
    ])
    .await;
    assert_eq!(
        d,
        [0, 1, 1, 0],
        "рука не дошла до обеих веток повтора: {}",
        show(&d)
    );

    let lines = sink.0.lock().unwrap().clone();
    let with_key: Vec<&String> = lines
        .iter()
        .filter(|l| l.contains(&target_hex) && l.contains(&tag_hex))
        .collect();
    let without_key: Vec<&String> = lines.iter().filter(|l| !l.contains("target=")).collect();
    let stray: Vec<&String> = lines
        .iter()
        .filter(|l| l.contains("target=") && !l.contains("path_request"))
        .collect();
    println!(
        "перехвачено {} строк: с ключом {}, без ключа {}, чужих с ключом {}",
        lines.len(),
        with_key.len(),
        without_key.len(),
        stray.len()
    );

    assert_eq!(
        with_key.len(),
        1,
        "ровно одна строка обязана нести target и tag; получено {} из {}",
        with_key.len(),
        lines.len()
    );
    assert!(
        with_key[0].contains("path_request"),
        "поля повисли не на том типе: {}",
        with_key[0]
    );
    assert!(
        !without_key.is_empty(),
        "в перехвате нет ни одной строки БЕЗ ключа — сравнивать не с чем, различитель пуст"
    );
    assert!(
        stray.is_empty(),
        "ключ приехал типу, у которого его нет: {stray:?}"
    );
}
