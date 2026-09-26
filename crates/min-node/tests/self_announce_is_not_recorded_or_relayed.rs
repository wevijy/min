// SPDX-License-Identifier: Apache-2.0
//! `SELF-ANNOUNCE-RECORDED-AND-RELAYED` — приёмка: визитка о СВОЁМ адресе не
//! попадает ни в таблицу путей, ни в эфир.
//!
//! ## Что было
//!
//! Гейта «адрес не наш» не было ни на одном из двух потребителей: визитка о
//! нашем собственном delivery-адресе писалась в свою же таблицу (запись
//! `handle_incoming_announce`) и ретранслировалась (`relay_packet`). У RNS на
//! это два независимых гейта — `Transport.py:1695-1700` (релей) и `:1736-1738`
//! (запись). Цена: занятый слот таблицы, строка на диске с ЧУЖИМ `next_hop`
//! (путь «к себе через соседа») и лишний эфир.
//!
//! ## Различитель
//!
//! Два числа на руку, оба снимаются приборами разной природы:
//!
//! - `AnnounceReceived` с этим адресом в полосе событий — след **записи**
//!   (событие эмитится только после `handle_incoming_announce`);
//! - кадр в эфире, разбирающийся как `AnnouncePacket` с этим адресом, — след
//!   **ретрансляции**.
//!
//! Одна и та же сцена гоняется дважды, рычаг один — ЧЕЙ адрес в визитке.
//! Контрольная рука (визитка незнакомца) обязана дать 1 и 1: без неё оба нуля
//! у своей визитки читались бы как «сцена не исполнилась».

#![allow(clippy::print_stdout)]

use std::io;
use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, EventSink, NodeContext, NodeEvent};
use min_packet::AnnouncePacket;
use min_store::Store;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

struct RecordingTransport {
    rx: mpsc::Receiver<TransportEvent>,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Transport for RecordingTransport {
    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        self.sent.lock().expect("mutex").push(bytes);
        1
    }
    async fn broadcast_except(&self, _except: TransportAddr, bytes: Vec<u8>) -> usize {
        self.sent.lock().expect("mutex").push(bytes);
        1
    }
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        self.rx.recv().await
    }
}

/// Подписанная визитка, пришедшая к нам с одного хопа (`hops = 1`) — то есть
/// не наша собственная эмиссия, а копия, вернувшаяся через соседа.
fn card(owner: &PrivateIdentity, dest: &Destination) -> AnnouncePacket {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("часы")
        .as_secs();
    let mut random_hash = [0u8; 10];
    random_hash[0] = 0x11;
    random_hash[5..10].copy_from_slice(&secs.to_be_bytes()[3..8]);
    let mut c = AnnouncePacket::build(owner, dest, random_hash, b"");
    c.hops = 1;
    c
}

/// Чья визитка прилетает узлу.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Whose {
    Ours,
    AStranger,
}

struct Arm {
    /// Записей в таблицу путей по этому адресу (по событиям узла).
    recorded: usize,
    /// Кадров с этим адресом, ушедших в эфир.
    relayed: usize,
}

async fn arm(whose: Whose) -> Arm {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let stranger = PrivateIdentity::generate();
    let stranger_dest =
        Destination::single_input(&stranger.public(), "lxmf", &["delivery"]).unwrap();

    // Визитку строим ДО передачи `me` в контекст — идентичность туда уезжает
    // по значению.
    let (incoming, watched): (AnnouncePacket, [u8; ADDRESS_LEN]) = match whose {
        Whose::Ours => (card(&me, &my_lxmf_dest), my_lxmf_dest.hash),
        Whose::AStranger => (card(&stranger, &stranger_dest), stranger_dest.hash),
    };

    let mut config = Config::default();
    // Собственная периодическая визитка молчит: она несёт тот же адрес, что
    // и рука `Ours`, и смешалась бы со счётчиком эфира.
    config.announce.self_interval_secs = 3600;
    // Дефолт — `Off`, и при нём `relay_packet` не зовётся вовсе: обе руки
    // дали бы ноль ретрансляций по одной причине, а предмет строки —
    // ретрансляция. Включаем явно.
    config.transport.mode = TransportMode::On;

    let cancel = CancellationToken::new();
    let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(4096);
    let (transport_tx, transport_rx) = mpsc::channel::<TransportEvent>(16);
    let sent = Arc::new(Mutex::new(Vec::new()));

    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "self-announce".to_string(),
        me,
        my_lxmf_dest,
        my_propagation_dest: None,
        store: Store::open_in_memory().expect("in-memory store"),
        seconds: 0,
        config,
        events_tx: Some(EventSink::test(events_tx)),
        shutdown: Some(cancel.clone()),
        commands: None,
    };

    let join = tokio::spawn({
        let sent = Arc::clone(&sent);
        async move {
            node_loop(
                RecordingTransport {
                    rx: transport_rx,
                    sent,
                },
                ctx,
            )
            .await
        }
    });

    let neighbour = TransportAddr::Udp {
        addr: "fe80::2".parse::<Ipv6Addr>().unwrap(),
        scope_id: 1,
    };
    transport_tx
        .send(TransportEvent::Packet {
            from: neighbour,
            packet: Box::new(IncomingPacket::Announce(incoming)),
        })
        .await
        .expect("node_loop жив");

    // Маркер-барьер: события разбираются по одному, поэтому `PeerConnected`
    // означает, что визитка уже дообработана. Без него оба нуля читались бы
    // как «не успели посмотреть».
    transport_tx
        .send(TransportEvent::PeerConnected(neighbour))
        .await
        .expect("node_loop жив");

    let mut recorded = 0usize;
    let hit = tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(ev) = events_rx.recv().await {
            match ev {
                NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } if destination_hash == watched => recorded += 1,
                NodeEvent::PeerConnected { .. } => return true,
                _ => {}
            }
        }
        false
    })
    .await;
    assert!(matches!(hit, Ok(true)), "маркер-барьер не дошёл: {hit:?}");

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), join).await;

    let frames = sent.lock().expect("mutex").clone();
    // `transport_id.is_some()` отделяет РЕТРАНСЛЯЦИЮ от собственной эмиссии:
    // `prepare_relayed_announce` проставляет туда наш transport-id, а своя
    // визитка уходит HEADER_1 без него. Без этого различителя стартовая
    // визитка узла считалась бы ретрансляцией в руке `Ours` — так и вышло на
    // первом заходе (relayed=1 при выключенном релее вовсе).
    let relayed = frames
        .iter()
        .filter(|b| {
            AnnouncePacket::from_bytes(b)
                .map(|a| a.destination_hash == watched && a.transport_id.is_some())
                .unwrap_or(false)
        })
        .count();
    Arm { recorded, relayed }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_card_about_our_own_address_is_neither_recorded_nor_relayed() {
    let stranger = arm(Whose::AStranger).await;
    let ours = arm(Whose::Ours).await;
    println!(
        "recorded: stranger={} ours={}; relayed: stranger={} ours={}",
        stranger.recorded, ours.recorded, stranger.relayed, ours.relayed
    );

    assert_eq!(
        stranger.recorded, 1,
        "контрольная рука не записала чужую визитку — сцена не исполняет арм \
         announce, нули соседней руки читать нельзя"
    );
    assert_eq!(
        stranger.relayed, 1,
        "контрольная рука не ретранслировала чужую визитку — гейт релея \
         срабатывает по другой причине, и рука мерит не тот предмет"
    );
    assert_eq!(
        ours.recorded, 0,
        "визитка о своём адресе занята слот таблицы"
    );
    assert_eq!(
        ours.relayed, 0,
        "визитка о своём адресе ушла в эфир повторно"
    );
}
