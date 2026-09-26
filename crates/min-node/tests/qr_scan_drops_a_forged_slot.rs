// SPDX-License-Identifier: Apache-2.0
//! `GROUP-FABRICATED-IN-OWNERS-NAME`, вторая половина (S-a) — рука Q7.
//!
//! ## Что ломается без лечения
//!
//! Слим-визитка ML-DSA-ключа не несёт, поэтому адрес из неё не пересчитать, и
//! кто угодно вправе назвать в визитке ЛЮБОЙ адрес и честно подписать её своим
//! ключом (`min-packet/src/announce.rs`, `verify(None)`). Первая такая визитка
//! занимает слот, а дальше `pinned_core_key` (`min-node/src/handlers.rs`)
//! отвергает настоящую визитку владельца адреса — правильно, если слот занят
//! честно, но слот занял первый, а не настоящий.
//!
//! Сверка ключа при сканировании QR без лечения превратила бы пин из дырки в
//! заклинившую дверь: ключ слота никогда не сойдётся с ключом из QR, токен не
//! уйдёт никогда.
//!
//! ## Приборы и пред-регистрация обоих исходов
//!
//! Счётчиков три, и ни один из них не «упало / не упало»:
//!
//! 1. **Принятые визитки на адрес Alice** — `NodeEvent::AnnounceReceived`
//!    эмитится ровно тогда, когда `handle_incoming_announce` вернул `Some`,
//!    то есть визитка принята. `identity_hash` у слим-визитки `None` по
//!    построению, поэтому «кто занял слот» читается не им, а прибором 2.
//!    - подделка на пустой слот — **1** (иначе сцена не собралась);
//!    - честная визитка при занятом слоте — **0** (это и есть S-a);
//!    - честная визитка после сканирования — **1** при лечении и **0** без
//!      него.
//! 2. **Строка `known_destinations` для адреса Alice** после остановки узла:
//!    `None` сразу после сканирования (слот снят), а после честной визитки —
//!    `Some` с core-ключами **Alice**, не Mallory. Байты сверяются, а не
//!    наличие.
//! 3. **Число отправок, вставших в очередь придержанных**
//!    (`blocked_send_load_all`). Это счётчик «дошло ли до отправки токена»:
//!    при расхождении ключей узел возвращается ДО `send_opportunistic`, и
//!    очередь пуста; при совпадении отправка происходит и придерживается,
//!    потому что адресат известен только по слим-визитке и не PQ-связан
//!    (`node.rs`, ветка `!recipient_pub.is_pq_bound()`). Кадра в эфире в этой
//!    сцене не бывает НИ В ОДНОМ исходе — поэтому считается очередь, а не
//!    эфир, и это сказано здесь, а не подразумевается.
//!
//! Контрфакт (снятие слота выключено — две строки в `AcceptInviteByQr`):
//! прибор 1 даёт **0** на честной визитке и после сканирования тоже, прибор 2
//! — core-ключи Mallory, прибор 3 — **0** отправок на обеих попытках. Пин при
//! этом заклинил.
//!
//! ## Two channels, two barriers
//!
//! The scene drives the node through two independent channels — transport
//! events and `NodeCommand`s — and `node_loop`'s `select!` imposes no order
//! between them. A marker sent into the transport channel therefore certifies
//! only what travelled that same channel; a command sent earlier into `cmd_tx`
//! can still be sitting there unread. Measured on 2026-09-21 over 24
//! concurrent runs of this binary, 48 arm executions: of the 9 red arms, 9
//! came from runs where `cmd_tx` still held the unread `AcceptInviteByQr` at
//! `cancel()` and 0 from runs where it had been taken out. The distinguisher
//! is `cmd_tx.max_capacity() - cmd_tx.capacity()` sampled in the statement
//! before `cancel()`, and re-reading it re-takes the count. So a command is
//! certified by [`command_barrier`], which rides
//! `cmd_tx` itself, and the readings below carry two positive counters of
//! their own: how many commands were certified handled, and how many were
//! left unread when the node was told to stop.
//!
//! Run: `cargo test -p min-node --test qr_scan_drops_a_forged_slot`.

#![allow(clippy::print_stdout)]

use std::io;
use std::net::Ipv6Addr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, EventSink, NodeCommand, NodeContext, NodeEvent};
use min_packet::AnnouncePacket;
use min_store::Store;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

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
    async fn send_to(&self, _addr: TransportAddr, bytes: Vec<u8>) -> io::Result<()> {
        self.sent.lock().expect("mutex").push(bytes);
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        self.rx.recv().await
    }
}

// -------------------------------------------------------------------- сцена

/// Визитка, пришедшая с одного хопа. `random_hash` = 5 случайных || 5 байт
/// UNIX-секунд; случайная половина своя у каждого вызова, иначе правило приёма
/// отвергло бы вторую визитку как повтор и «0 принятых» читалось бы как дедуп.
fn card(signer: &PrivateIdentity, dest: &Destination, nonce: u8) -> AnnouncePacket {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("часы")
        .as_secs();
    let mut random_hash = [0u8; 10];
    random_hash[0] = nonce;
    random_hash[1] = nonce.wrapping_mul(31);
    random_hash[5..10].copy_from_slice(&secs.to_be_bytes()[3..8]);
    let mut c = AnnouncePacket::build(signer, dest, random_hash, b"");
    c.hops = 1;
    c
}

/// Маркер-барьер: `node_loop` разбирает события строго по одному, поэтому
/// приход `PeerConnected` означает, что всё посланное до него разобрано. Без
/// барьера любой ноль читался бы как «не успели посмотреть».
/// Возвращает **всё**, что пришло до маркера. Считать по остатку канала
/// нельзя: барьер сам читает события, и `AnnounceReceived`, съеденный им,
/// дал бы ноль по построению — ровно тот ложный ноль, против которого барьер
/// и заведён.
async fn barrier(
    tx: &mpsc::Sender<TransportEvent>,
    rx: &mut mpsc::Receiver<NodeEvent>,
    from: TransportAddr,
) -> Vec<NodeEvent> {
    tx.send(TransportEvent::PeerConnected(from))
        .await
        .expect("node_loop жив");
    let seen = tokio::time::timeout(Duration::from_secs(30), async {
        let mut seen = Vec::new();
        while let Some(ev) = rx.recv().await {
            let done = matches!(ev, NodeEvent::PeerConnected { .. });
            seen.push(ev);
            if done {
                return Some(seen);
            }
        }
        None
    })
    .await;
    match seen {
        Ok(Some(seen)) => seen,
        other => panic!("маркер-барьер не дошёл: {other:?}"),
    }
}

/// Command-channel barrier: certifies that every command sent before it has
/// been handled to completion, the way [`barrier`] does for transport events.
///
/// `mpsc` keeps order within one channel and `node_loop` handles commands one
/// at a time, so the snapshot event answering this request cannot be emitted
/// before the preceding command's handler returned. `RequestGroupRoles` is
/// picked because it does nothing else: it reads the registry and emits, with
/// no air and no store write, and an unknown group id is an ordinary empty
/// answer rather than an error.
///
/// The transport marker cannot stand in for this: it rides the other channel,
/// and `select!` gives the two no order (see the module doc).
async fn command_barrier(cmd_tx: &mpsc::Sender<NodeCommand>, rx: &mut mpsc::Receiver<NodeEvent>) {
    cmd_tx
        .send(NodeCommand::RequestGroupRoles {
            group_id: b"cmd-barrier".to_vec(),
            dests: Vec::new(),
        })
        .await
        .expect("node_loop жив");
    let seen = tokio::time::timeout(Duration::from_secs(30), async {
        while let Some(ev) = rx.recv().await {
            if matches!(ev, NodeEvent::GroupRolesSnapshot { .. }) {
                return true;
            }
        }
        false
    })
    .await;
    match seen {
        Ok(true) => {}
        other => panic!("command barrier never answered: {other:?}"),
    }
}

/// Сколько принятых визиток на этот адрес в том, что барьер собрал.
/// Читается ПОСЛЕ барьера, поэтому ноль значит «не было», а не «не успели».
fn accepted(seen: &[NodeEvent], dest: [u8; min_identity::ADDRESS_LEN]) -> usize {
    seen.iter()
        .filter(|ev| {
            matches!(
                ev,
                NodeEvent::AnnounceReceived { destination_hash, .. } if *destination_hash == dest
            )
        })
        .count()
}

/// Чем кончился прогон сцены.
struct Readings {
    /// Прибор 1, по шагам сцены.
    forged_accepted: usize,
    genuine_accepted_while_slot_taken: usize,
    genuine_accepted_after_scan: usize,
    /// Прибор 2: `identity_pub` строки `known_destinations` для адреса Alice.
    slot_after: Option<Vec<u8>>,
    /// Прибор 3: сколько отправок встало в очередь придержанных.
    queued_sends: usize,
    /// Proof of execution: how many `AcceptInviteByQr` commands were certified
    /// handled by [`command_barrier`] before the readings were taken. This is
    /// the scene saying it ran the disputed transition, not that nothing fell.
    commands_certified: usize,
    /// The instrument that placed this race in the scene, kept on as a guard:
    /// commands still unread in `cmd_tx` at the moment the node was cancelled.
    /// Anything above zero is a command whose effects the readings below may
    /// simply have missed.
    cmd_left_at_cancel: usize,
    /// Снимок prejoin записан ⇒ `expect_welcome_owner` отработал: в этой сцене
    /// `persist_prejoin` зовёт только он.
    prejoin_written: bool,
    /// Чем сверять прибор 2: core-байты обеих личностей сцены.
    alice_core: Vec<u8>,
    mallory_core: Vec<u8>,
}

/// Прогнать сцену. `second_card` — приходит ли честная визитка Alice ПОСЛЕ
/// сканирования (рука «вылечено») или нет (рука «что видно сразу после скана»).
async fn run_scene(second_card: bool) -> Readings {
    let dave = PrivateIdentity::generate();
    let dave_sign_pub = dave.public().sign_pub_bytes();
    let my_lxmf_dest = Destination::single_input(&dave.public(), "lxmf", &["delivery"]).unwrap();

    let alice = PrivateIdentity::generate();
    let alice_dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let alice_hash = alice_dest.hash;
    let alice_key = alice.public().sign_pub_bytes();

    // Mallory: своя личность, но визитка называет адрес Alice. Так её
    // собирает штатный конструктор — подпись накрывает заявленный адрес, а
    // `verify(None)` адрес не проверяет вовсе.
    let mallory = PrivateIdentity::generate();
    let mut spoof = Destination::single_input(&mallory.public(), "lxmf", &["delivery"]).unwrap();
    spoof.hash = alice_hash;
    spoof.name_hash = alice_dest.name_hash;

    let db: PathBuf = tmp_db("qr-forged-slot");

    let mut config = Config::default();
    config.announce.self_interval_secs = 3600;

    let cancel = CancellationToken::new();
    let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(4096);
    let (transport_tx, transport_rx) = mpsc::channel::<TransportEvent>(16);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let sent = Arc::new(Mutex::new(Vec::new()));

    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "qr-forged-slot".to_string(),
        me: dave,
        my_lxmf_dest,
        my_propagation_dest: None,
        store: Store::open(db.clone(), None).expect("store"),
        seconds: 0,
        config,
        events_tx: Some(EventSink::test(events_tx)),
        shutdown: Some(cancel.clone()),
        commands: Some(cmd_rx),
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

    let feed = |c: AnnouncePacket| {
        let tx = transport_tx.clone();
        async move {
            tx.send(TransportEvent::Packet {
                from: neighbour,
                packet: Box::new(IncomingPacket::Announce(c)),
            })
            .await
            .expect("node_loop жив");
        }
    };

    // 1. Подделка занимает пустой слот.
    feed(card(&mallory, &spoof, 1)).await;
    let seen = barrier(&transport_tx, &mut events_rx, neighbour).await;
    let forged_accepted = accepted(&seen, alice_hash);

    // 2. Настоящая визитка Alice — при занятом слоте отвергается. S-a.
    feed(card(&alice, &alice_dest, 2)).await;
    let seen = barrier(&transport_tx, &mut events_rx, neighbour).await;
    let genuine_accepted_while_slot_taken = accepted(&seen, alice_hash);

    // 3. Dave сканирует QR Alice: ключ из QR не сходится с ключом слота.
    let gid = b"scanned-group-id".to_vec();
    let mut commands_certified = 0usize;
    cmd_tx
        .send(NodeCommand::AcceptInviteByQr {
            inviter_dest_hash: alice_hash,
            inviter_key: alice_key,
            group_id: gid,
            token: [0x7A; 32],
        })
        .await
        .expect("node_loop жив");
    command_barrier(&cmd_tx, &mut events_rx).await;
    commands_certified += 1;

    // 4. Честная визитка приходит снова — слот свободен, она обязана лечь.
    let mut genuine_accepted_after_scan = 0;
    if second_card {
        feed(card(&alice, &alice_dest, 3)).await;
        let seen = barrier(&transport_tx, &mut events_rx, neighbour).await;
        genuine_accepted_after_scan = accepted(&seen, alice_hash);

        // 5. Повтор сканирования: теперь ключи сходятся и токен уходит в
        //    отправку (и придерживается — адресат не PQ-связан).
        cmd_tx
            .send(NodeCommand::AcceptInviteByQr {
                inviter_dest_hash: alice_hash,
                inviter_key: alice_key,
                group_id: b"scanned-group-id".to_vec(),
                token: [0x7A; 32],
            })
            .await
            .expect("node_loop жив");
        command_barrier(&cmd_tx, &mut events_rx).await;
        commands_certified += 1;
    }

    // Read the command channel in the same breath as the cancel: a command
    // still queued here is one the node is about to drop on shutdown, and the
    // readings after it would be about a scene that never happened.
    let cmd_left_at_cancel = cmd_tx.max_capacity() - cmd_tx.capacity();
    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(30), join).await;

    let store = Store::open(db, None).expect("reopen store");
    let slot_after = store
        .known_dest_get(alice_hash)
        .expect("known_dest_get")
        .map(|kd| kd.identity_pub);
    let queued_sends = store
        .blocked_send_load_all()
        .expect("blocked_send_load_all")
        .into_iter()
        .filter(|q| q.peer == alice_hash)
        .map(|q| q.wires.len())
        .sum();
    let prejoin_written = store
        .group_prejoin_load(&dave_sign_pub)
        .expect("group_prejoin_load")
        .is_some();

    Readings {
        forged_accepted,
        genuine_accepted_while_slot_taken,
        genuine_accepted_after_scan,
        slot_after,
        queued_sends,
        commands_certified,
        cmd_left_at_cancel,
        prejoin_written,
        alice_core: alice.public().to_bytes().to_vec(),
        mallory_core: mallory.public().to_bytes().to_vec(),
    }
}

/// Рука Q7, первая половина: сцена S-a собирается, и сканирование QR снимает
/// подложный слот вместо того, чтобы молча упереться в него.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_scan_whose_key_disagrees_with_the_slot_withholds_the_token_and_drops_the_slot() {
    let r = run_scene(false).await;
    println!(
        "Q7-A forged_accepted={} genuine_while_taken={} slot_after={:?} queued={} prejoin={} \
         commands_certified={} cmd_left_at_cancel={}",
        r.forged_accepted,
        r.genuine_accepted_while_slot_taken,
        r.slot_after.as_ref().map(|v| v.len()),
        r.queued_sends,
        r.prejoin_written,
        r.commands_certified,
        r.cmd_left_at_cancel,
    );
    assert_eq!(
        r.commands_certified, 1,
        "the scan was never certified handled: the readings below are about a \
         scene that may not have run",
    );
    assert_eq!(
        r.cmd_left_at_cancel, 0,
        "a command was still unread in cmd_tx when the node was cancelled",
    );
    assert_eq!(
        r.forged_accepted, 1,
        "сцена не собралась: подделка не заняла пустой слот",
    );
    assert_eq!(
        r.genuine_accepted_while_slot_taken, 0,
        "сцена не собралась: честная визитка при занятом слоте не должна проходить (S-a)",
    );
    assert_eq!(
        r.slot_after, None,
        "непроверенный слот не снят при расхождении ключей",
    );
    assert_eq!(
        r.queued_sends, 0,
        "токен ушёл в отправку на ключ, который человек с экрана не читал",
    );
    assert!(
        r.prejoin_written,
        "пин не взведён: снимок prejoin в этой сцене пишет только expect_welcome_owner",
    );
}

/// Рука Q7, вторая половина: после снятия слота честная визитка Alice ложится,
/// и повтор сканирования доводит токен до отправки. Без неё лечение «никогда
/// не отправлять» прошло бы первую половину.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_honest_card_takes_the_freed_slot_and_the_retry_sends_the_token() {
    let r = run_scene(true).await;
    println!(
        "Q7-B forged_accepted={} genuine_while_taken={} genuine_after_scan={} slot_after={:?} \
         queued={} commands_certified={} cmd_left_at_cancel={}",
        r.forged_accepted,
        r.genuine_accepted_while_slot_taken,
        r.genuine_accepted_after_scan,
        r.slot_after.as_ref().map(|v| v.len()),
        r.queued_sends,
        r.commands_certified,
        r.cmd_left_at_cancel,
    );
    assert_eq!(
        r.commands_certified, 2,
        "both scans must be certified handled: the first frees the slot, the \
         second is the one that sends the token",
    );
    assert_eq!(
        r.cmd_left_at_cancel, 0,
        "a command was still unread in cmd_tx when the node was cancelled",
    );
    assert_eq!(r.forged_accepted, 1, "сцена не собралась");
    assert_eq!(r.genuine_accepted_while_slot_taken, 0, "сцена не собралась");
    assert_eq!(
        r.genuine_accepted_after_scan, 1,
        "слот остался занят: честная визитка Alice не легла и после сканирования",
    );
    let slot = r
        .slot_after
        .clone()
        .expect("слот занят честной визиткой Alice");
    assert_eq!(
        slot, r.alice_core,
        "слот держит чьи-то core-ключи, но не Alice",
    );
    assert_ne!(
        slot, r.mallory_core,
        "слот всё ещё держит Mallory — снятие не отработало",
    );
    assert_eq!(
        r.queued_sends, 1,
        "повтор сканирования не довёл токен до отправки — пин заклинил",
    );
}

/// What `cmd_left_at_cancel` above actually reads. The guard is worth its line
/// only if a bounded `mpsc` frees the slot when the value leaves the channel,
/// not when the sender lets go of it — so that is pinned here rather than
/// assumed of a future tokio.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bounded_channel_frees_its_slot_on_recv_not_on_send() {
    let (tx, mut rx) = mpsc::channel::<u8>(4);
    assert_eq!(tx.max_capacity() - tx.capacity(), 0, "empty channel");
    tx.send(7).await.expect("send");
    assert_eq!(
        tx.max_capacity() - tx.capacity(),
        1,
        "sent and not yet taken out must read as an occupied slot",
    );
    assert_eq!(rx.recv().await, Some(7));
    assert_eq!(
        tx.max_capacity() - tx.capacity(),
        0,
        "the slot is freed on recv(), i.e. when the value leaves the channel",
    );
}
