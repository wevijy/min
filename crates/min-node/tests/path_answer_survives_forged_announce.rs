// SPDX-License-Identifier: Apache-2.0
//! `PATH-ANSWER-CANCELLED-BY-UNVERIFIED-ANNOUNCE` — приёмка: отложенный ответ
//! на чужой `PathRequest` снимает только визитка, прошедшая `verify()`.
//!
//! ## Что было
//!
//! `pending_path_answers.remove(&announce.destination_hash)` стоял **до**
//! `handle_incoming_announce`, внутри которого и живёт `announce.verify()`.
//! Комментарий на месте оправдывал это тем, что «даже если визитка окажется
//! битой, факт „в эфире уже летает ответ на этот адрес“ верен». Для подделки
//! посылка ложна: такую визитку не примет как ответ ни один другой узел, а наш
//! настоящий ответ уже снят. Атакующий слышит тот же broadcast'нутый
//! `PathRequest`, который завёл запись, и внутри `PATH_REQUEST_GRACE` = 400 мс
//! отвечает мусором.
//!
//! ## Различитель
//!
//! Считаются не все `broadcast`-вызовы, а **кадры, которые и есть ответ**:
//! payload разбирается `AnnouncePacket::from_bytes`, и засчитывается тот, у
//! кого `destination_hash == адрес жертвы` **и** `is_path_response == true`
//! (флаг ставит ровно `path_answer_from_table`). Ретрансляция чужой визитки
//! этим счётчиком не считается по построению — у неё флага нет.
//!
//! Три руки, один рычаг — что прилетает внутри grace:
//!
//! | рука | внутри grace | ответов ждём |
//! |---|---|---|
//! | `quiet` | ничего | 1 — иначе рука не дошла до арма вовсе |
//! | `forged` | визитка жертвы с испорченной подписью | 1 — подделка не имеет права снимать ответ |
//! | `genuine` | настоящая свежая визитка жертвы | 0 — снятие по валидной визитке обязано работать |
//!
//! Рука `genuine` здесь несущая, а не «для полноты»: без неё лечение
//! «никогда не снимать» прошло бы обе первые руки.

#![allow(clippy::print_stdout)]

use std::io;
use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, EventSink, NodeContext, NodeEvent};
use min_packet::{AnnouncePacket, PathRequest};
use min_store::Store;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Что прилетает жертве в окно grace.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum InGrace {
    Nothing,
    ForgedCard,
    GenuineCard,
}

// ------------------------------------------------------------ мок-транспорт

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

// -------------------------------------------------------------------- сцена

/// Свежая подписанная визитка жертвы, пришедшая к нам с одного хопа.
/// `random_hash` = 5 случайных байт || 5 байт UNIX-секунд (формат RNS), и
/// случайная половина у каждого вызова своя — иначе правило приёма
/// (`Record::accepts`) отвергло бы вторую визитку как повтор, и рука `genuine`
/// мерила бы дедуп вместо снятия.
fn victim_card(victim: &PrivateIdentity, dest: &Destination, nonce: u8) -> AnnouncePacket {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("часы")
        .as_secs();
    let mut random_hash = [0u8; 10];
    random_hash[0] = nonce;
    random_hash[1] = nonce.wrapping_mul(31);
    random_hash[5..10].copy_from_slice(&secs.to_be_bytes()[3..8]);
    let mut card = AnnouncePacket::build(victim, dest, random_hash, b"");
    // Пришла к нам от соседа: свой адрес узел не ретранслирует и путь к себе
    // из чужой визитки не строит.
    card.hops = 1;
    card
}

/// Маркер-барьер: `node_loop` разбирает события строго по одному, поэтому
/// приход `PeerConnected` означает, что всё посланное до него разобрано. Без
/// барьера любой ноль читался бы как «не успели посмотреть».
async fn barrier(
    tx: &mpsc::Sender<TransportEvent>,
    rx: &mut mpsc::Receiver<NodeEvent>,
    from: TransportAddr,
) {
    tx.send(TransportEvent::PeerConnected(from))
        .await
        .expect("node_loop жив");
    let hit = tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(ev) = rx.recv().await {
            if matches!(ev, NodeEvent::PeerConnected { .. }) {
                return true;
            }
        }
        false
    })
    .await;
    assert!(matches!(hit, Ok(true)), "маркер-барьер не дошёл: {hit:?}");
}

/// Прогнать узел и вернуть, сколько ответов на `PathRequest` о жертве он
/// выпустил в эфир.
async fn answers_for_victim(in_grace: InGrace) -> usize {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let victim = PrivateIdentity::generate();
    let victim_dest = Destination::single_input(&victim.public(), "lxmf", &["delivery"]).unwrap();
    let victim_hash = victim_dest.hash;

    let mut config = Config::default();
    // Собственная визитка молчит: она не `is_path_response` и в счётчик не
    // попадает, но лишний эфир только мешает читать лог сцены.
    config.announce.self_interval_secs = 3600;

    let cancel = CancellationToken::new();
    let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(4096);
    let (transport_tx, transport_rx) = mpsc::channel::<TransportEvent>(16);
    let sent = Arc::new(Mutex::new(Vec::new()));

    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "path-answer-forgery".to_string(),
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
        addr: "fe80::1".parse::<Ipv6Addr>().unwrap(),
        scope_id: 1,
    };

    // 1. Узел узнаёт путь к жертве — иначе отвечать ему нечем и все три руки
    //    дали бы ноль по одной и той же причине.
    transport_tx
        .send(TransportEvent::Packet {
            from: neighbour,
            packet: Box::new(IncomingPacket::Announce(victim_card(
                &victim,
                &victim_dest,
                1,
            ))),
        })
        .await
        .expect("node_loop жив");
    barrier(&transport_tx, &mut events_rx, neighbour).await;

    // 2. Чужой `PathRequest` о жертве — заводит отложенный ответ на grace.
    transport_tx
        .send(TransportEvent::Packet {
            from: neighbour,
            packet: Box::new(IncomingPacket::PathRequest(PathRequest::new(
                victim_hash,
                [0xA5u8; min_packet::path::TAG_LEN],
            ))),
        })
        .await
        .expect("node_loop жив");

    // 3. Единственный рычаг сцены.
    match in_grace {
        InGrace::Nothing => {}
        InGrace::ForgedCard => {
            let mut forged = victim_card(&victim, &victim_dest, 2);
            forged.signature[0] ^= 0xFF;
            transport_tx
                .send(TransportEvent::Packet {
                    from: neighbour,
                    packet: Box::new(IncomingPacket::Announce(forged)),
                })
                .await
                .expect("node_loop жив");
        }
        InGrace::GenuineCard => {
            transport_tx
                .send(TransportEvent::Packet {
                    from: neighbour,
                    packet: Box::new(IncomingPacket::Announce(victim_card(
                        &victim,
                        &victim_dest,
                        3,
                    ))),
                })
                .await
                .expect("node_loop жив");
        }
    }
    barrier(&transport_tx, &mut events_rx, neighbour).await;

    // 4. Пережить grace (400 мс) и тик добора (500 мс), с запасом.
    tokio::time::sleep(Duration::from_millis(2_000)).await;
    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), join).await;

    let frames = sent.lock().expect("mutex").clone();
    frames
        .iter()
        .filter(|b| {
            AnnouncePacket::from_bytes(b)
                .map(|a| a.destination_hash == victim_hash && a.is_path_response)
                .unwrap_or(false)
        })
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_card_does_not_cancel_the_deferred_path_answer() {
    let quiet = answers_for_victim(InGrace::Nothing).await;
    let forged = answers_for_victim(InGrace::ForgedCard).await;
    let genuine = answers_for_victim(InGrace::GenuineCard).await;
    println!("path answers: quiet={quiet} forged={forged} genuine={genuine}");

    assert_eq!(
        quiet, 1,
        "контрольная рука не выпустила ответ — сцена не исполняет арм F15, \
         остальные два числа читать нельзя"
    );
    assert_eq!(
        forged, 1,
        "визитка с негодной подписью сняла наш отложенный ответ"
    );
    assert_eq!(
        genuine, 0,
        "настоящая визитка обязана снимать ответ — иначе лечение выродилось в \
         «никогда не снимать»"
    );
}
