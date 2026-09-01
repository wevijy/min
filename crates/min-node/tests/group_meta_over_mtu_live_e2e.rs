//! `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` — красная рука на **живой сцене**:
//! групповая мета уходит одним кадром за MTU, и это снято числом, а не выведено
//! из отсутствия проверки в коде.
//!
//! ## Почему нужна ещё одна рука сверх синтетической
//!
//! `group_meta_burst_over_mtu` меряет сборщик: подставляет длины MLS-артефактов
//! и считает длину пакета. Здесь артефакты настоящие — их производит живой
//! `openmls` на живом узле, — и число выходит ВДВОЕ больше синтетического
//! (4016 Б против 2031), потому что реальные credential'ы несут PQ-материал.
//!
//! ## Различитель
//!
//! Не «дошло / не дошло»: наши транспорты несут кадр любой длины (TCP — HDLC,
//! BLE — своя фрагментация), поэтому группа складывается и сегодня. Считаются
//! **кадры, разбирающиеся как `Data` к SINGLE-адресату и превысившие**
//! [`mtu::ORIGINATOR_WIRE_MAX`] — ровно тот класс, который не проедет по плечу
//! с честным MTU 500. Кадры к `link_id` (части Resource'а, LP) в счёт не входят
//! по построению: их режет сам Resource.
//!
//! Контроль, без которого число читать нельзя: **Боб обязан оказаться в группе
//! с тем же `group_id`**. Иначе «кадр за бюджетом» мог бы быть чем угодно, а
//! ноль — означать «до отправки меты сцена не дошла».
//!
//! ⚠️ **Рука краснеет, когда строку вылечат** — и это её работа: сегодня она
//! пинит дефект (ровно один негабаритный кадр), а лечение (мета уезжает
//! Resource'ом поверх Link'а) обязано увести это число в ноль. Тот же приём,
//! что у `wire_group_meta_budget::welcome_and_commit_never_fit_one_packet`.
//! Правя её под лечение, поменяйте и ожидание, и заголовок.
//!
//! ## Что показал замер сверх самого размера
//!
//! Счётчики той же руки: `pq_bundle_pull_started=1`, `pull_bound=2`,
//! `opportunistic_released=1` — то есть мета придерживается до привязки пира и
//! выпускается **тиком** `drive_blocked_sends`, а не на арме собранного
//! бандла. Значит «отдать мету Resource'ом по ещё живому Link'у подтяжки» —
//! окно гонки, а не путь: в этой сцене оно не сработало ни разу.

#![allow(clippy::print_stdout)]

use std::io;
use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_packet::mtu;
use min_store::Store;
use min_transport::{try_parse_packet, IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// Провод между двумя узлами с отводом: кадр уходит соседу и одновременно
/// ложится в `sent`. Длину не режет — ровно как TCP/BLE сегодня, поэтому
/// негабарит доезжает, и рука меряет РАЗМЕР, а не потерю.
struct TapTransport {
    inbox: mpsc::Receiver<Vec<u8>>,
    outbox: mpsc::Sender<Vec<u8>>,
    peer: TransportAddr,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
    announced_peer: bool,
}

impl TapTransport {
    async fn emit(&self, bytes: Vec<u8>) -> usize {
        self.sent.lock().expect("mutex").push(bytes.clone());
        match self.outbox.send(bytes).await {
            Ok(()) => 1,
            Err(_) => 0,
        }
    }
}

impl Transport for TapTransport {
    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        self.emit(bytes).await
    }
    async fn broadcast_except(&self, _except: TransportAddr, bytes: Vec<u8>) -> usize {
        self.emit(bytes).await
    }
    async fn send_to(&self, _addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        self.emit(bytes).await;
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        if !self.announced_peer {
            self.announced_peer = true;
            return Some(TransportEvent::PeerConnected(self.peer));
        }
        loop {
            let raw = self.inbox.recv().await?;
            if let Some(packet) = try_parse_packet(&raw) {
                return Some(TransportEvent::Packet {
                    from: self.peer,
                    packet: Box::new(packet),
                });
            }
        }
    }
}

fn addr(last: u8) -> TransportAddr {
    TransportAddr::Udp {
        addr: format!("fe80::{last}").parse::<Ipv6Addr>().unwrap(),
        scope_id: 1,
    }
}

fn fast_announce_config() -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
    c
}

/// Негабаритные кадры к SINGLE-адресату — ровно тот класс, который на плече с
/// MTU 500 не проедет. Кадры к `link_id` (Resource-части, LP) сюда не входят
/// по построению: их режет сам Resource.
fn oversize_single_frames(frames: &[Vec<u8>]) -> Vec<usize> {
    frames
        .iter()
        .filter(|f| f.len() > mtu::ORIGINATOR_WIRE_MAX)
        .filter(|f| match try_parse_packet(f) {
            Some(IncomingPacket::Data(d)) => d.target.as_link().is_none(),
            _ => false,
        })
        .map(|f| f.len())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn group_meta_leaves_one_oversize_single_packet() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest_hash = alice_lxmf.hash;
    let bob_dest_hash = bob_lxmf.hash;

    let (a_to_b_tx, a_to_b_rx) = mpsc::channel::<Vec<u8>>(4096);
    let (b_to_a_tx, b_to_a_rx) = mpsc::channel::<Vec<u8>>(4096);
    let alice_sent = Arc::new(Mutex::new(Vec::new()));
    let bob_sent = Arc::new(Mutex::new(Vec::new()));

    let a_metrics = Arc::new(min_node::Metrics::default());
    let b_metrics = Arc::new(min_node::Metrics::default());

    // --- node-B (Bob) ---
    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(1024);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("meta-res-b"), None).unwrap(),
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(evb_tx).with_metrics(Arc::clone(&b_metrics))),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let transport_b = TapTransport {
        inbox: a_to_b_rx,
        outbox: b_to_a_tx,
        peer: addr(1),
        sent: Arc::clone(&bob_sent),
        announced_peer: false,
    };
    let join_b = tokio::spawn(async move { node_loop(transport_b, ctx_b).await });

    // --- node-A (Alice) ---
    let cancel_a = CancellationToken::new();
    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(1024);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("meta-res-a"), None).unwrap(),
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(eva_tx).with_metrics(Arc::clone(&a_metrics))),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let transport_a = TapTransport {
        inbox: b_to_a_rx,
        outbox: a_to_b_tx,
        peer: addr(2),
        sent: Arc::clone(&alice_sent),
        announced_peer: false,
    };
    let join_a = tokio::spawn(async move { node_loop(transport_a, ctx_a).await });

    // 1. Взаимное обнаружение — предусловие отправки меты.
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == bob_dest_hash => break,
                Some(_) => continue,
                None => panic!("события Алисы закрылись до визитки Боба"),
            }
        }
    })
    .await
    .expect("Алиса обязана узнать путь к Бобу");

    // 2. Alice заводит группу с Бобом — здесь и рождается негабаритный залп.
    cmd_tx
        .send(NodeCommand::CreateGroup {
            name: "meta over resource".to_string(),
            initial_members: vec![bob_dest_hash],
        })
        .await
        .unwrap();
    let alice_group_id = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::GroupCreated { group_id, .. }) => break group_id,
                Some(_) => continue,
                None => panic!("события Алисы закрылись до GroupCreated"),
            }
        }
    })
    .await
    .expect("Алиса не эмитила GroupCreated");

    // 3. Контроль: Боб обязан оказаться в той же группе. Без него ноль
    //    негабаритных кадров означал бы «до отправки меты не дошло».
    let bob_group_id = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::GroupCreated { group_id, .. }) => break group_id,
                Some(_) => continue,
                None => panic!("события Боба закрылись до GroupCreated"),
            }
        }
    })
    .await
    .expect("Боб не вступил в группу — сцена не исполнила отправку меты");
    assert_eq!(alice_group_id, bob_group_id, "group_id обязан совпасть");

    let _ = alice_dest_hash;
    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(10), join_b).await;

    let frames_a = alice_sent.lock().expect("mutex").clone();
    let frames_b = bob_sent.lock().expect("mutex").clone();
    let oversize_a = oversize_single_frames(&frames_a);
    let snap_a = a_metrics.snapshot();
    let snap_b = b_metrics.snapshot();
    println!(
        "кадров у Алисы={} у Боба={}; негабаритных SINGLE у Алисы={:?}; \
         бюджет={}",
        frames_a.len(),
        frames_b.len(),
        oversize_a,
        mtu::ORIGINATOR_WIRE_MAX,
    );
    // Путь, которым мета уехала: придержана до привязки пира и выпущена
    // тиком. Числа здесь не ассертятся — они объясняют, ПОЧЕМУ негабарит
    // возник, и без них ровно один кадр читался бы как случайность.
    println!(
        "путь: pull_started={} pull_bound={} released={} deferred={} \
         rx_у_Боба={}",
        snap_a.pq_bundle_pull_started,
        snap_a.pq_bundle_pull_bound,
        snap_a.opportunistic_released,
        snap_a.opportunistic_release_deferred,
        snap_b.rx,
    );

    assert_eq!(
        oversize_a.len(),
        1,
        "ожидался ровно один негабаритный SINGLE-кадр (групповая мета); \
         получено {oversize_a:?} при бюджете {}",
        mtu::ORIGINATOR_WIRE_MAX,
    );
    assert!(
        oversize_a[0] > mtu::ORIGINATOR_WIRE_MAX * 8,
        "мета {} Б обязана быть кратно за бюджетом {} — если сжалась, \
         пересчитайте посылку строки",
        oversize_a[0],
        mtu::ORIGINATOR_WIRE_MAX,
    );
}
