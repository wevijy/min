// SPDX-License-Identifier: Apache-2.0
//! `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` — **приёмка лечения** на живой
//! сцене: групповая мета больше не уходит одним кадром за MTU, а режется на
//! фрагменты `min:group_meta_frag`, и это снято числом, а не выведено из
//! наличия кода нарезки.
//!
//! ## Чем рука была до лечения
//!
//! Тем же самым, но с обратным ожиданием: она пинила дефект (ровно один
//! негабаритный SINGLE-кадр, 4016 Б на этой сцене против синтетических 2031 —
//! реальные `openmls`-credential'ы несут PQ-материал). Замер 2026-09-02 после
//! send-половины: негабаритных кадров **0**, нарезка Welcome — 19 частей по
//! 208 Б, Боб в группе с тем же `group_id`.
//!
//! ## Различитель
//!
//! Не «дошло / не дошло»: наши транспорты несут кадр любой длины (TCP — HDLC,
//! BLE — своя фрагментация), поэтому группа складывалась и до лечения.
//! Считаются **кадры, разбирающиеся как `Data` к SINGLE-адресату и
//! превысившие** [`mtu::ORIGINATOR_WIRE_MAX`] — ровно тот класс, который не
//! проедет по плечу с честным MTU 500. Кадры к `link_id` (части Resource'а,
//! LP) в счёт не входят по построению: их режет сам Resource.
//!
//! ## Почему ноля недостаточно, и что стоит рядом
//!
//! Ноль негабаритных кадров получился бы и у сцены, которая до отправки меты
//! не дошла. Поэтому рука держит **две справки об исполнении**, и обе
//! обязательны:
//!
//! 1. **Боб оказался в группе с тем же `group_id`** — мета доехала и
//!    разобралась, то есть склейка на приёмной стороне исполнилась;
//! 2. **путь, которым мета уехала, исполнен**, а не «ничего не упало» — без
//!    этого ноль негабарита читался бы и как «мету вообще не слали». До
//!    TASK-170 это была нарезка из `total >= 2` частей со ВСЕМИ индексами;
//!    теперь это прямое плечо пары (раздел ниже), а нарезка, если случилась,
//!    обязана быть целой.
//!
//! ## TASK-170 step 5f-4: the meta rides the pair's direct leg
//!
//! Alice holds Bob's prekey after the bundle pull, so her first message to
//! him carries a pair: one offline envelope, sent as a Resource on a classic
//! Link raised to Bob. Nothing is cut any more. The second proof of execution
//! is that leg, read from the counters: the Link raised, the envelope sent
//! on it, and Bob's ack confirming the pair at Alice. A cut that does happen
//! must still be whole. Measured 2026-10-01: raised=1 direct=1 lost=0,
//! Bob's single-packet ack=1, confirmed=1, cuts=0, oversize frames 0.
//!
//! The cuts=0 of that measurement was a false zero: the fragments go under
//! the pair since step 5f-3, and the decoder here still opened the classic
//! envelope, so it opened nothing. Since step 6д it opens under Bob's pairs
//! read from his sidecar after the stop, and counts what it opened. Measured
//! 2026-10-04, 5 runs of 5: 11 single frames opened, all of them one cut of
//! 11 parts, whole; the direct leg and the ack as before.
//!
//! ## Что показал замер сверх самого размера
//!
//! Счётчики той же руки: `pq_bundle_pull_started=1`, `pull_bound=2`,
//! `opportunistic_released=1` — то есть мета придерживается до привязки пира и
//! выпускается **тиком** `drive_blocked_sends`, а не на арме собранного
//! бандла. Отсюда и место нарезки: она стоит в `send_opportunistic`, через
//! которую проходит и выпуск придержанного, а не на 26 сайтах сборки меты.

#![allow(clippy::print_stdout)]

use std::io;
use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_packet::mtu;
use min_ratchet::pair_registry::PairRegistry;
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

/// `blob_id -> (total, the indices seen)`.
type Cuts = std::collections::HashMap<[u8; 8], (u16, std::collections::HashSet<u16>)>;

/// Нарезки, найденные в кадрах Алисы: `blob_id -> (total, множество
/// присутствующих index)`. Кадры вскрываются ключом Боба под его парами
/// (`pairs`, его sidecar после остановки) — то есть рука утверждает, что
/// видела ИМЕННО фрагменты, а не «кадров стало больше». Второе значение —
/// сколько SINGLE-кадров вскрылось вообще: без него ноль нарезок читался бы
/// и как «декодер ничего не видит».
fn group_meta_fragments(
    frames: &[Vec<u8>],
    recipient: &PrivateIdentity,
    pairs: &mut PairRegistry,
) -> (Cuts, usize) {
    let mut out = Cuts::new();
    let mut opened = 0;
    for f in frames {
        let Some(IncomingPacket::Data(d)) = try_parse_packet(f) else {
            continue;
        };
        if d.target.as_link().is_some() {
            continue;
        }
        let Ok(env) = min_crypto::pair_envelope::open(recipient, &d.encrypted_token, |id| {
            pairs.inbound_seed(id, 0)
        }) else {
            continue;
        };
        opened += 1;
        let plain = env.plaintext;
        let Ok(msg) = min_lxmf::parse(&plain) else {
            continue;
        };
        let Some(frag) = msg.group_meta_frag else {
            continue;
        };
        let e = out
            .entry(frag.blob_id)
            .or_insert((frag.total, Default::default()));
        e.1.insert(frag.index);
    }
    (out, opened)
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
async fn group_meta_leaves_no_oversize_single_packet() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    // Второй хендл того же ключа: сам `bob` уезжает в контекст узла, а
    // расшифровать кадры Алисы иначе нечем.
    let bob_priv = PrivateIdentity::from_private_bytes(&bob.private_bytes());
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
    let db_b = tmp_db("meta-res-b");
    let cancel_b = CancellationToken::new();
    let (evb_tx, evb_rx) = mpsc::channel::<NodeEvent>(1024);
    let (cmd_tx_b, cmd_rx_b) = mpsc::channel::<NodeCommand>(16);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: приглашение без пина стало
    // вопросом, и сцене нужен тот, кто на него отвечает.
    let mut evb_rx = common::events_answering_invites(evb_rx, cmd_tx_b.clone());
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: Store::open(db_b.clone(), None).unwrap(),
        seconds: 0,
        config: fast_announce_config(),
        events_tx: Some(min_node::EventSink::test(evb_tx).with_metrics(Arc::clone(&b_metrics))),
        shutdown: Some(cancel_b.clone()),
        commands: Some(cmd_rx_b),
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
    let (eva_tx, eva_rx) = mpsc::channel::<NodeEvent>(1024);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: приглашение без пина стало
    // вопросом, и сцене нужен тот, кто на него отвечает.
    let mut eva_rx = common::events_answering_invites(eva_rx, cmd_tx.clone());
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

    println!(
        "пара: raised={} direct={} lost={} ack_single_у_Боба={} ack_link_у_Боба={} \
         confirmed={}",
        snap_a.pair_carry_link_raised,
        snap_a.pair_carry_sent_direct,
        snap_a.pair_carry_lost,
        snap_b.pair_ack_sent_single,
        snap_b.pair_ack_sent_link,
        snap_a.pair_ack_confirmed,
    );
    assert!(
        oversize_a.is_empty(),
        "негабаритных SINGLE-кадров обязано не остаться; получено {oversize_a:?} \
         при бюджете {}",
        mtu::ORIGINATOR_WIRE_MAX,
    );

    // Справка об исполнении: путь нарезки ПРОЙДЕН, а не «не упал».
    // Bob's pairs, as his node wrote them on the stop.
    let sidecar = Store::open(db_b, None)
        .unwrap()
        .pair_secrets_load()
        .unwrap()
        .expect("Bob's node wrote his pairs on the stop");
    let mut bob_pairs = PairRegistry::from_bytes(&sidecar).unwrap();
    let (frags, opened) = group_meta_fragments(&frames_a, &bob_priv, &mut bob_pairs);
    println!(
        "вскрыто SINGLE={opened} нарезок={} состав={:?}",
        frags.len(),
        frags
            .iter()
            .map(|(id, (total, seen))| (hex::encode(id), *total, seen.len()))
            .collect::<Vec<_>>(),
    );
    assert!(
        snap_a.pair_carry_sent_direct >= 1 && snap_a.pair_ack_confirmed >= 1,
        "the meta rode the direct leg and Bob confirmed the pair",
    );
    assert_eq!(snap_a.pair_carry_lost, 0);
    assert!(
        opened >= 1,
        "the decoder opened no frame of Alice's: zero cuts would mean «not seen»",
    );
    for (blob_id, (total, seen)) in &frags {
        assert_eq!(
            seen.len(),
            *total as usize,
            "нарезка {} неполна: {} частей из {total}",
            hex::encode(blob_id),
            seen.len(),
        );
    }
}
