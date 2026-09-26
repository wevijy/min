// SPDX-License-Identifier: Apache-2.0
//! `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED` — приёмка наблюдаемости четырёх
//! молчавших гейтов.
//!
//! Четыре гейта гасили чужой кадр без счётчика, два из них — без единой
//! строки лога, поэтому «кадр погас на гейте X» было неотличимо от «кадра не
//! было». Здесь у каждого гейта своя рука, и каждая рука УТВЕРЖДАЕТ, что
//! прошла свой гейт: счётчик до/после, дельта названа числом. Зелень без
//! движения счётчика приёмкой не считается — ровно поэтому все ассерты
//! стоят на дельтах, а не на «не упало».
//!
//! Гейты и вход, которым до них дотягиваются:
//!
//! | гейт | вход |
//! |---|---|
//! | `handlers.rs` адресный | `Data` к ЧУЖОМУ destination'у |
//! | `handlers.rs` нет live link | `Data` к неизвестному `link_id` |
//! | `pq_link.rs` guard отверг | тот же pre-Link фрагмент дважды (dedup) |
//! | `relay.rs` `hops >= MAX_HOPS` | `Data` с исчерпанным счётчиком хопов |
//!
//! **Отрицательный контроль — рука `nothing_fed`:** узел поднимается и
//! глушится, не получив ни одного пакета. Все четыре счётчика обязаны
//! остаться нулями. Без неё ненулевая дельта в остальных руках могла бы
//! означать фоновый шум узла, а не пройденный гейт.
//!
//! **Хопы вбиты литералом (`128`), а не через `relay::MAX_HOPS`** — намеренно.
//! Привязка по имени константы следовала бы за её значением и от смены порога
//! не покраснела бы; литерал — трипвайр: поднимут `MAX_HOPS`, и рука
//! перестанет доставать до гейта, что и видно по нулевой дельте.

// Стенд печатает снятые числа: они и есть содержание приёмки, читать их
// глазами надо в логе. Библиотечный запрет на печать сюда не относится.
#![allow(clippy::print_stdout)]

use std::io;
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, EventSink, Metrics, MetricsSnapshot, NodeContext, NodeEvent};
use min_packet::DataPacket;
use min_store::Store;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Все четыре счётчика одним кортежем — чтобы каждая рука печатала не только
/// свой гейт, но и остальные три: так видно, что вход дотянулся именно туда,
/// куда рука утверждает.
#[derive(Debug, PartialEq, Eq)]
struct Gates {
    not_our_dest: u64,
    no_live_link: u64,
    preauth_guard: u64,
    relay_hop_limit: u64,
}

impl Gates {
    fn of(s: &MetricsSnapshot) -> Self {
        Self {
            not_our_dest: s.data_dropped_not_our_dest,
            no_live_link: s.link_data_dropped_no_session,
            preauth_guard: s.preauth_fragment_dropped_guard,
            relay_hop_limit: s.relay_hop_limit_data,
        }
    }

    fn delta(after: &Self, before: &Self) -> Self {
        Self {
            not_our_dest: after.not_our_dest - before.not_our_dest,
            no_live_link: after.no_live_link - before.no_live_link,
            preauth_guard: after.preauth_guard - before.preauth_guard,
            relay_hop_limit: after.relay_hop_limit - before.relay_hop_limit,
        }
    }

    const fn zero() -> Self {
        Self {
            not_our_dest: 0,
            no_live_link: 0,
            preauth_guard: 0,
            relay_hop_limit: 0,
        }
    }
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

// ------------------------------------------------------------------- сцена

/// Прогнать `packets` через настоящий `node_loop` и вернуть дельту счётчиков.
///
/// **Падает**, если маркер-барьер не дошёл: `node_loop` разбирает события
/// строго по одному, поэтому приход `PeerConnected` после последнего пакета
/// означает, что все пакеты дообработаны. Без барьера ноль в дельте означал
/// бы «прибор не исполнился», и читать его было бы нельзя.
async fn gate_delta(mode: TransportMode, packets: Vec<IncomingPacket>) -> Gates {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let store = Store::open_in_memory().expect("in-memory store");

    let mut config = Config::default();
    config.transport.mode = mode;
    // Собственная визитка не должна тикать в окне прогона: она ничего из
    // наших счётчиков не двигает, но занимает очередь узла.
    config.announce.self_interval_secs = 3600;

    let metrics = Arc::new(Metrics::default());
    let before = Gates::of(&metrics.snapshot());

    let cancel = CancellationToken::new();
    let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(1024);
    let (transport_tx, transport_rx) = mpsc::channel::<TransportEvent>(16);
    let calls = Arc::new(Calls::default());

    let transport = CountingTransport {
        rx: transport_rx,
        calls: Arc::clone(&calls),
    };

    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "silent-drops".to_string(),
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

    let join = tokio::spawn(async move { node_loop(transport, ctx).await });

    let from = TransportAddr::Udp {
        addr: "fe80::1".parse::<Ipv6Addr>().unwrap(),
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
        "маркер-барьер не дошёл ({barrier:?}): узел НЕ дообработал {fed} пакетов, \
         и дельту счётчиков читать нельзя"
    );

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join).await;

    Gates::delta(&Gates::of(&metrics.snapshot()), &before)
}

/// Data к чужому destination'у: адресный гейт приёмника.
fn data_to_stranger(hops: u8) -> IncomingPacket {
    let stranger = PrivateIdentity::generate();
    let dest = Destination::single_input(&stranger.public(), "lxmf", &["delivery"]).unwrap();
    let mut pkt = DataPacket::new(dest.hash, vec![0x5A; 160], 0);
    pkt.hops = hops;
    IncomingPacket::Data(pkt)
}

/// Data к `link_id`, которого у нас нет. `context = 0` намеренно: ни ratchet-,
/// ни resource-контекст, иначе пакет ушёл бы другой веткой диспетчера и до
/// гейта «нет live link» не добрался бы.
fn data_to_unknown_link() -> IncomingPacket {
    IncomingPacket::Data(DataPacket::new_for_link([0x7C; 16], vec![0x5A; 160], 0))
}

/// Один самодостаточный pre-Link фрагмент: `[hs_id:16][seq:2 BE][total:2 BE]`
/// + payload. Байты — целочисленными литералами, не строкой.
///
/// `total = 1` ⇒ первый приём собирается целиком и кладёт `hs_id` в
/// dedup-окно guard'а; payload заведомо не LR и не LP, поэтому дальше
/// handshake не едет. **Второй такой же фрагмент guard отвергает** —
/// это и есть вход в гейт.
fn preauth_fragment() -> IncomingPacket {
    let mut frag = Vec::with_capacity(52);
    frag.extend_from_slice(&[0xA7; 16]);
    frag.extend_from_slice(&[0x00, 0x00]);
    frag.extend_from_slice(&[0x00, 0x01]);
    frag.extend_from_slice(&[0x5A; 32]);
    IncomingPacket::PreauthFragment(frag)
}

// -------------------------------------------------------------------- руки

/// Отрицательный контроль: узел ничего не получил ⇒ все счётчики нули.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_fed_moves_no_gate() {
    let d = gate_delta(TransportMode::Off, Vec::new()).await;
    println!("nothing_fed: {d:?}");
    assert_eq!(
        d,
        Gates::zero(),
        "узел без единого пакета сдвинул счётчик — значит он считает фон, а не гейт"
    );
}

/// Гейт `handlers.rs`: пакет адресован не нашему destination'у.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn address_gate_is_counted() {
    let d = gate_delta(TransportMode::Off, vec![data_to_stranger(0)]).await;
    println!("address_gate: {d:?}");
    assert_eq!(d.not_our_dest, 1, "адресный гейт не сдвинул свой счётчик");
    assert_eq!(
        (d.no_live_link, d.preauth_guard, d.relay_hop_limit),
        (0, 0, 0),
        "вход дотянулся не только до своего гейта — атрибуция дельты неверна"
    );
}

/// Гейт `handlers.rs`: Link-data без живой сессии.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_live_link_gate_is_counted() {
    let d = gate_delta(TransportMode::Off, vec![data_to_unknown_link()]).await;
    println!("no_live_link_gate: {d:?}");
    assert_eq!(d.no_live_link, 1, "гейт «нет live link» не сдвинул счётчик");
    assert_eq!(
        (d.not_our_dest, d.preauth_guard, d.relay_hop_limit),
        (0, 0, 0),
        "вход дотянулся не только до своего гейта — атрибуция дельты неверна"
    );
}

/// Гейт `pq_link.rs`: DoS-guard отверг фрагмент.
///
/// Два одинаковых фрагмента, а не пять разных: cap на источник — число, и
/// рука, построенная на нём, следовала бы за значением константы. Dedup от
/// чисел не зависит вовсе.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preauth_guard_rejection_is_counted() {
    let d = gate_delta(
        TransportMode::Off,
        vec![preauth_fragment(), preauth_fragment()],
    )
    .await;
    println!("preauth_guard: {d:?}");
    assert_eq!(
        d.preauth_guard, 1,
        "первый фрагмент обязан пройти, второй — быть отвергнутым dedup'ом; \
         счётчик не сдвинулся"
    );
    assert_eq!(
        (d.not_our_dest, d.no_live_link, d.relay_hop_limit),
        (0, 0, 0),
        "вход дотянулся не только до своего гейта — атрибуция дельты неверна"
    );
}

/// Гейт `relay.rs`: `hops >= MAX_HOPS`, релей не состоялся.
///
/// Тот же пакет проходит и адресный гейт приёмника — он и вправду не нам, —
/// поэтому дельта названа парой, а не одним числом: счёт сходится без
/// остатка. Рука требует `transport.mode = On`: при `Off` релей не зовётся
/// вовсе, и это соседний контроль ниже.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_hop_limit_is_counted() {
    let d = gate_delta(TransportMode::On, vec![data_to_stranger(128)]).await;
    println!("relay_hop_limit (mode=On): {d:?}");
    assert_eq!(d.relay_hop_limit, 1, "hop-гейт релея не сдвинул счётчик");
    assert_eq!(
        d.not_our_dest, 1,
        "тот же пакет обязан погаснуть и на адресном гейте — счёт без остатка"
    );
    assert_eq!((d.no_live_link, d.preauth_guard), (0, 0));

    // Контрфакт: тот же пакет при выключенном релее. Гейт релея не
    // исполняется вовсе, адресный — исполняется по-прежнему. Он и различает
    // «счётчик считает hop-гейт» от «счётчик считает всякий Data-пакет».
    let off = gate_delta(TransportMode::Off, vec![data_to_stranger(128)]).await;
    println!("relay_hop_limit (mode=Off, контрфакт): {off:?}");
    assert_eq!(
        (off.relay_hop_limit, off.not_our_dest),
        (0, 1),
        "при выключенном релее hop-гейт не исполняется, адресный исполняется"
    );
}
