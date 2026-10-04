// SPDX-License-Identifier: Apache-2.0
//! `RELAY-HOP-GATES-OBSERVED-THREE-WAYS` — приёмка единственности способа.
//!
//! Гейт `hops >= MAX_HOPS` стоит в `relay.rs` шесть раз
//! (`:505/604/618/721/783/918`), по одному на релеируемый тип, и наблюдался
//! тремя разными способами: вариантом enum'а с `trace!` (announce,
//! link_request, link_proof), счётчиком (data) и **ничем** (path_request,
//! proof). Одно решение, принятое шесть раз по-разному.
//!
//! **Различитель приёмки — «все шесть одинаковы», а не «стало лучше».**
//! Поэтому каждая рука проверяет ДВЕ вещи: свой счётчик сдвинулся ровно на
//! единицу И остальные пять не сдвинулись. Второе не украшение: без него
//! рука, случайно задевшая соседний тип, зеленела бы одинаково с точной.
//!
//! **Зелёная рука, не исполнившая переход, приёмкой не считается.** Дельта 0
//! при зелёном тесте читается как «рука не дошла до гейта», а не как «гейт не
//! сработал», — поэтому нули стоят в `assert`, а не в комментарии.
//!
//! Потолок вбит **литералом `128`**, а не через `relay::MAX_HOPS`: привязка по
//! имени ехала бы за значением константы и от смены порога не покраснела бы.
//! Литерал — трипвайр: поднимут потолок, руки перестанут доставать до гейтов,
//! и все шесть дельт станут нулями.
//!
//! Две руки требуют постановки сцены, и это свойство боевого кода, а не теста:
//! у `LinkProof` hop-гейт стоит ЧЕТВЁРТЫМ (обратный путь → ключ отвечающего →
//! подпись → хопы), у `Proof` нужна запись обратного пути. Обе сцены ставятся
//! настоящими пакетами через тот же `node_loop`.

#![allow(clippy::print_stdout)]

use std::io;
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, EventSink, Metrics, MetricsSnapshot, NodeContext, NodeEvent};
use min_packet::link::{signalling_bytes, RNS_MTU, SIGNALLING_MODE};
use min_packet::{
    AnnouncePacket, DataPacket, LinkProof, LinkRequest, PathRequest, ProofKind, ProofPacket,
};
use min_store::Store;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Потолок хопов литералом — см. докблок модуля (трипвайр, не константа).
const OVER_HOP_LIMIT: u8 = 128;

/// Шесть счётчиков одного гейта в порядке объявления.
type Gates = [u64; 6];

const NAMES: [&str; 6] = [
    "announce",
    "data",
    "path_request",
    "link_request",
    "link_proof",
    "proof",
];

fn gates_of(s: &MetricsSnapshot) -> Gates {
    [
        s.relay_hop_limit_announce,
        s.relay_hop_limit_data,
        s.relay_hop_limit_path_request,
        s.relay_hop_limit_link_request,
        s.relay_hop_limit_link_proof,
        s.relay_hop_limit_proof,
    ]
}

/// Ожидание: у гейта `idx` дельта 1, у остальных 0.
fn only(idx: usize) -> Gates {
    let mut g = [0u64; 6];
    g[idx] = 1;
    g
}

fn show(g: &Gates) -> String {
    NAMES
        .iter()
        .zip(g.iter())
        .map(|(n, v)| format!("{n}={v}"))
        .collect::<Vec<_>>()
        .join(" ")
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

/// Прогнать `packets` через настоящий `node_loop` с включённым релеем и
/// вернуть дельту шести счётчиков.
///
/// **Падает**, если маркер-барьер не дошёл: `node_loop` разбирает события
/// строго по одному, поэтому приход `PeerConnected` после последнего пакета
/// означает, что все пакеты дообработаны. Без барьера нули читать нельзя.
async fn hop_gate_delta(mode: TransportMode, packets: Vec<IncomingPacket>) -> Gates {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let store = Store::open_in_memory().expect("in-memory store");

    let mut config = Config::default();
    config.transport.mode = mode;
    config.announce.self_interval_secs = 3600;

    let metrics = Arc::new(Metrics::default());
    let before = gates_of(&metrics.snapshot());

    let cancel = CancellationToken::new();
    let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(1024);
    let (transport_tx, transport_rx) = mpsc::channel::<TransportEvent>(16);
    let calls = Arc::new(Calls::default());

    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "hop-gates".to_string(),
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
        "маркер-барьер не дошёл ({barrier:?}): узел НЕ дообработал {fed} пакетов"
    );

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), join).await;

    let after = gates_of(&metrics.snapshot());
    let mut delta = [0u64; 6];
    for i in 0..6 {
        delta[i] = after[i] - before[i];
    }
    delta
}

/// Общая проверка: назван гейт, названа дельта, названы соседи.
async fn assert_only_gate(idx: usize, packets: Vec<IncomingPacket>) {
    let d = hop_gate_delta(TransportMode::On, packets).await;
    println!("{:>13}: {}", NAMES[idx], show(&d));
    assert_eq!(
        d,
        only(idx),
        "гейт `{}` обязан сдвинуться ровно на 1, соседи — на 0; получено {}",
        NAMES[idx],
        show(&d)
    );
}

// ------------------------------------------------------------- строители

fn announce_of(id: &PrivateIdentity, dest: &Destination, hops: u8) -> AnnouncePacket {
    // Zero high stamp byte: an emission stamp in the past (TASK-205).
    let mut a = AnnouncePacket::build(id, dest, [3, 3, 3, 3, 3, 0, 3, 3, 3, 3], b"hop-gates");
    a.hops = hops;
    a
}

fn link_request_to(dest_hash: [u8; min_identity::ADDRESS_LEN], hops: u8) -> LinkRequest {
    LinkRequest {
        destination_hash: dest_hash,
        hops,
        initiator_x25519_pub: [0x11; 32],
        initiator_ed25519_pub: [0x22; 32],
        signalling: Some(signalling_bytes(RNS_MTU, SIGNALLING_MODE)),
        restore_marker: None,
        initiator_mlkem_ek: None,
    }
}

/// Настоящий LP: подпись собирается тем же транскриптом, что и у боевого
/// отвечающего (`handlers.rs`), иначе `relay_link_proof` отвергнет его на
/// ТРЕТЬЕЙ проверке и до hop-гейта рука не дойдёт.
fn signed_link_proof(responder: &PrivateIdentity, link_id: [u8; 16], hops: u8) -> LinkProof {
    let responder_x25519_pub = [0x66u8; 32];
    let signalling = signalling_bytes(RNS_MTU, SIGNALLING_MODE);
    let long_term = responder.public().to_bytes();
    let mut responder_ed25519 = [0u8; 32];
    responder_ed25519.copy_from_slice(&long_term[32..]);
    let signed = min_packet::signed_data_for_proof(
        &link_id,
        &responder_x25519_pub,
        &responder_ed25519,
        Some(&signalling),
    );
    LinkProof {
        link_id,
        hops,
        signature: responder.sign(&signed),
        responder_x25519_pub,
        signalling: Some(signalling),
        responder_mlkem_ct: None,
        responder_mldsa_sig: None,
    }
}

// --------------------------------------------------------------------- руки

/// Отрицательный контроль: без входа не движется ни один из шести.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_fed_moves_no_hop_gate() {
    let d = hop_gate_delta(TransportMode::On, Vec::new()).await;
    println!("   nothing_fed: {}", show(&d));
    assert_eq!(d, [0; 6], "узел без входа сдвинул счётчик — считает фон");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn announce_hop_gate_is_counted() {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    assert_only_gate(
        0,
        vec![IncomingPacket::Announce(announce_of(
            &id,
            &dest,
            OVER_HOP_LIMIT,
        ))],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_hop_gate_is_counted() {
    let stranger = PrivateIdentity::generate();
    let dest = Destination::single_input(&stranger.public(), "lxmf", &["delivery"]).unwrap();
    let mut d = DataPacket::new(dest.hash, vec![0x5A; 160], 0);
    d.hops = OVER_HOP_LIMIT;
    assert_only_gate(1, vec![IncomingPacket::Data(d)]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn path_request_hop_gate_is_counted() {
    // Гейт стоит ВТОРЫМ: сначала tag-cache, поэтому tag обязан быть свежим.
    let pr = PathRequest {
        target_hash: [0x31; min_identity::ADDRESS_LEN],
        tag: [0x32; 16],
        transport_id: None,
        hops: OVER_HOP_LIMIT,
    };
    assert_only_gate(2, vec![IncomingPacket::PathRequest(pr)]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn link_request_hop_gate_is_counted() {
    let lr = link_request_to([0x41; min_identity::ADDRESS_LEN], OVER_HOP_LIMIT);
    assert_only_gate(3, vec![IncomingPacket::LinkRequest(lr)]).await;
}

/// Сцена из трёх пакетов, и все три обязательны: без визитки нет ключа
/// отвечающего, без проходки LR нет обратного пути. Оба предшественника
/// идут с МАЛЫМ числом хопов — иначе они упрутся в собственные гейты и
/// сдвинут соседние счётчики, что рука и поймает.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn link_proof_hop_gate_is_counted() {
    let responder = PrivateIdentity::generate();
    let dest = Destination::single_input(&responder.public(), "lxmf", &["delivery"]).unwrap();
    let lr = link_request_to(dest.hash, 1);
    let link_id = min_packet::compute_link_id(&lr);
    let lp = signed_link_proof(&responder, link_id, OVER_HOP_LIMIT);

    assert_only_gate(
        4,
        vec![
            IncomingPacket::Announce(announce_of(&responder, &dest, 1)),
            IncomingPacket::LinkRequest(lr),
            IncomingPacket::LinkProof(lp),
        ],
    )
    .await;
}

/// Сцена из двух пакетов: PROOF адресован `packet_hash`'ем, и без записи
/// обратного пути он гаснет РАНЬШЕ hop-гейта («Proof без обратного пути»).
/// Запись кладёт проходка Data.
///
/// `packet_hash` считается по ИСХОДНЫМ байтам, а не по релеенной копии, и это
/// не догадка: `compute_packet_hash` хеширует хвост от адресного поля, пропуская
/// байт `hops` и `transport_id`. Если бы инвариант не держался, рука не дошла
/// бы до гейта и дельта была бы нулём.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proof_hop_gate_is_counted() {
    let stranger = PrivateIdentity::generate();
    let dest = Destination::single_input(&stranger.public(), "lxmf", &["delivery"]).unwrap();
    let data = DataPacket::new(dest.hash, vec![0x5A; 160], 0);
    let packet_hash =
        min_packet::compute_packet_hash(&data.to_bytes()).expect("data-пакет длиннее заголовка");

    let mut proof = ProofPacket::build(packet_hash, ProofKind::Packet, &stranger);
    proof.hops = OVER_HOP_LIMIT;

    assert_only_gate(
        5,
        vec![IncomingPacket::Data(data), IncomingPacket::Proof(proof)],
    )
    .await;
}
