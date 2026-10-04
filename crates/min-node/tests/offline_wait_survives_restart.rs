// SPDX-License-Identifier: Apache-2.0
//! `OFFLINE-WAIT-NOT-DURABLE`: **«письмо ждёт адресата» переживает рестарт.**
//!
//! Соседняя сцена `offline_wait_user_surface` доказала, что состояние вообще
//! выходит наружу. Она же и показывает, где оно живёт: в СОБЫТИИ
//! `SendReceipt { WaitingForPeer }`, которое узел эмитит на каждом отказе
//! офлайн-плеча. В базе такой строки нет — она честно `in_flight`, ровно как
//! отправляемая. Историю чата UI поднимает из базы, поэтому после рестарта
//! пузырь показывает «отправляется».
//!
//! # Что здесь меряется, и почему это ЗАМЕР, а не цитата
//!
//! Величина «окно лжи» в бэклоге записана как «30 с … до часа», и оба числа
//! сняты из кода, а не измерены. На деле это не константа, а **остаток
//! backoff'а на момент старта**: следующая попытка гейтится
//! `next_attempt_at_ms`, и до неё переэмитить событие некому.
//!
//! Сцена ставит `next_attempt_at_ms` руками при погашенном узле и меряет ДВА
//! пути на одном прогоне:
//!
//! | путь | чем чинится пузырь | окно |
//! |---|---|---|
//! | событие (как было) | переэмит на следующей попытке | ≈ остаток backoff'а |
//! | база (эта правка) | отметка в строке, читается сразу | 0 |
//!
//! Точек по T две (3 с и 8 с), а не одна, ровно затем, чтобы отличить «окно
//! равно остатку» от «окно — константа около трёх секунд». Час не гоняем:
//! величину 3600 с даёт `retry::next_backoff`, у которого свои юниты, и
//! смешивать «окно равно остатку» с «остаток бывает часом» в одну руку
//! значило бы час её и гонять.
//!
//! # Honest-boundary
//!
//! Провод — loopback-TCP, крипто и проводка узла настоящие. Пузырь как
//! таковой здесь не рисуется: пара «статус + отметка» → `MsgStatus`
//! проверяется юнитами `min-ffi`, отрисовка — Kotlin-юнитом
//! `StatusMappingTest`. Здесь доказывается, что паре есть из чего собраться
//! после рестарта.

// Печать в stdout — назначение файла: числа окна надо видеть, а не выводить
// из зелёного прогона.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, PublicIdentity};
use min_node::config::{Config, UploadAuth};
use min_node::{node_loop, EventSink, Metrics, NodeCommand, NodeContext, NodeEvent, SendStatus};
use min_store::known_dest::KnownDest;
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// Сколько ждём появления первой отметки. Отказ офлайн-плеча случается на
/// первом же тике очереди (`offline_handoff_after_attempts = 0`), так что
/// это запас, а не расчётное время.
const WAIT_MARK: Duration = Duration::from_secs(20);

/// Личность роли, восстановимая столько раз, сколько нужно: рестарт обязан
/// поднять узел С ТЕМ ЖЕ ключом, а `PrivateIdentity` не `Clone`.
fn ident(tag: &str, role: u8) -> PrivateIdentity {
    let mut seed = [0u8; 32];
    let b = tag.as_bytes();
    seed[..b.len().min(31)].copy_from_slice(&b[..b.len().min(31)]);
    seed[31] = role;
    PrivateIdentity::from_seeds(seed, seed)
}

/// Конфиг Алисы. `node_dest_hex` — единственный рычаг: `None` = дефолт свежей
/// установки, при котором сдать письмо некому.
fn alice_config(node_dest_hex: Option<String>) -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
    c.propagation.node_dest_hex = node_dest_hex;
    c.propagation.upload_auth = UploadAuth::Identify;
    c.outbox.tick_interval_secs = 1;
    c.outbox.unacked_deadline_secs = 1;
    c.outbox.offline_handoff_after_attempts = 0;
    c
}

struct Alice {
    join: tokio::task::JoinHandle<Result<(), std::convert::Infallible>>,
    cancel: CancellationToken,
    commands: mpsc::Sender<NodeCommand>,
    events: mpsc::Receiver<NodeEvent>,
    /// Приёмник событий обязан жить, даже когда рука его не читает.
    #[allow(dead_code)]
    metrics: Arc<Metrics>,
}

/// Поднять Алису на УЖЕ СУЩЕСТВУЮЩЕМ пути к БД: вся сцена держится на том,
/// что до и после рестарта это один Store.
async fn boot_alice(
    db: &std::path::Path,
    me: PrivateIdentity,
    my_dest: Destination,
    transport: min_transport::MultiTransport,
    config: Config,
) -> Alice {
    let cancel = CancellationToken::new();
    let (ev_tx, ev_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(8);
    let metrics = Arc::new(Metrics::default());
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me,
        my_lxmf_dest: my_dest,
        my_propagation_dest: None,
        store: Store::open(db, None).unwrap(),
        seconds: 0,
        config,
        events_tx: Some(EventSink::test(ev_tx).with_metrics(metrics.clone())),
        shutdown: Some(cancel.clone()),
        commands: Some(cmd_rx),
    };
    let join = tokio::spawn(async move { node_loop(transport, ctx).await });
    Alice {
        join,
        cancel,
        commands: cmd_tx,
        events: ev_rx,
        metrics,
    }
}

/// Отметка ожидания у строки `send_id`, если она есть.
fn mark_of(db: &std::path::Path, send_id: &str) -> Option<i64> {
    Store::open(db, None)
        .unwrap()
        .outbox_get_by_send_id(send_id)
        .expect("outbox_get_by_send_id")
        .and_then(|e| e.waiting_peer_since_ms)
}

/// Дождаться, пока отметка появится. Возвращает её значение.
async fn await_mark(db: &std::path::Path, send_id: &str) -> i64 {
    let deadline = tokio::time::Instant::now() + WAIT_MARK;
    loop {
        if let Some(m) = mark_of(db, send_id) {
            return m;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "отметка ожидания так и не появилась за {WAIT_MARK:?} — сцена не \
             дошла до отказа офлайн-плеча, и мерить нечего"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Сколько времени от старта узла до первого `WaitingForPeer` по нашему
/// `send_id`. `None` = за `limit` не пришло.
async fn window_until_event(
    ev: &mut mpsc::Receiver<NodeEvent>,
    send_id: &str,
    limit: Duration,
) -> Option<Duration> {
    let started = tokio::time::Instant::now();
    let deadline = started + limit;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return None;
        }
        match tokio::time::timeout(left, ev.recv()).await {
            Ok(Some(NodeEvent::SendReceipt {
                send_id: got,
                status: SendStatus::WaitingForPeer,
            })) if got == send_id => return Some(started.elapsed()),
            Ok(Some(_)) => continue,
            Ok(None) => return None,
            Err(_) => return None,
        }
    }
}

/// Один прогон при заданном остатке backoff'а `t`.
///
/// Возвращает `(окно события, отметка сразу после старта, отметка до
/// рестарта)`.
async fn run(tag: &str, t: Duration) -> (Option<Duration>, Option<i64>, i64) {
    let alice = ident(tag, 1);
    let bob = ident(tag, 2);
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let db = tmp_db(&format!("alice-{tag}"));
    let send_id = format!("offline-wait-{tag}");

    // Боб известен по визитке (адрес и ключи есть), но в сети его нет, а
    // propagation-нода не настроена — дефолт свежей установки. Сдать письмо
    // некому, и плечо честно отказывает на первом тике.
    {
        let s = Store::open(&db, None).unwrap();
        let (_dk, ek) =
            min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
        s.known_dest_upsert(&KnownDest {
            dest_hash: bob_dest,
            identity_pub: bob.public().hybrid_bytes().expect("hybrid pub"),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms(),
            prekey: Some(min_store::known_dest::PeerPrekey {
                x25519_pub: bob.public().encryption_pub_bytes(),
                mlkem_ek: ek.to_vec(),
                valid_until: u64::MAX,
            }),
        })
        .unwrap();
    }

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let a = boot_alice(
        &db,
        ident(tag, 1),
        alice_lxmf.clone(),
        min_transport::MultiTransport::new(vec![min_transport::Iface::Server(server)]),
        alice_config(None),
    )
    .await;

    assert_eq!(
        mark_of(&db, &send_id),
        None,
        "отметки не должно быть до того, как письмо вообще отправлено"
    );

    a.commands
        .send(NodeCommand::SendLxmf {
            send_id: send_id.clone(),
            recipient_hash: bob_dest,
            title: Vec::new(),
            content: b"to an absent recipient".to_vec(),
            ttl_secs: None,
            reply_quote: None,
            image: None,
            files: Vec::new(),
            channel_id_hex: None,
            rel_from_hex: None,
        })
        .await
        .expect("команда отправки ушла в node_loop");

    let before_restart = await_mark(&db, &send_id).await;
    a.cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), a.join).await;

    // Остаток backoff'а задаём руками: ждать настоящих 30 с ради числа,
    // которое и так параметр, — плата ни за что.
    {
        let s = Store::open(&db, None).unwrap();
        let id = s
            .outbox_get_by_send_id(&send_id)
            .unwrap()
            .expect("строка на месте")
            .id;
        // Строка после отказа офлайн-плеча лежит `in_flight` — ровно то, что
        // требует `outbox_reschedule_unacked`. Побочный `attempts += 1` тут
        // безвреден: он влияет на СЛЕДУЮЩИЙ backoff, а меряем мы окно до
        // ближайшего события.
        assert!(
            s.outbox_reschedule_unacked(id, min_store::now_ms() + t.as_millis() as i64)
                .expect("остаток backoff'а выставлен"),
            "строка не in_flight — сцена не та, что описана"
        );
    }

    let server2 = serve("127.0.0.1:0", None).await.expect("re-bind");
    let mut a2 = boot_alice(
        &db,
        ident(tag, 1),
        alice_lxmf,
        min_transport::MultiTransport::new(vec![min_transport::Iface::Server(server2)]),
        alice_config(None),
    )
    .await;
    // Читаем БАЗУ первым делом: это и есть «что покажет пузырь в момент
    // открытия чата», а не «что покажет через секунду».
    let at_boot = mark_of(&db, &send_id);
    let window = window_until_event(&mut a2.events, &send_id, t + Duration::from_secs(12)).await;

    a2.cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), a2.join).await;
    (window, at_boot, before_restart)
}

/// Главная рука: **база права сразу, событие — только со следующей попыткой.**
///
/// Обе точки по T в одном тесте намеренно: сравнивать их надо друг с другом,
/// а не с числом в голове. Одна точка не отличила бы «окно равно остатку
/// backoff'а» от «окно — константа».
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_database_is_right_at_boot_while_the_event_waits_out_the_backoff() {
    let (w3, boot3, before3) = run("t3", Duration::from_secs(3)).await;
    let (w8, boot8, before8) = run("t8", Duration::from_secs(8)).await;
    println!("T = 3 с: окно события {w3:?}, отметка при старте {boot3:?}");
    println!("T = 8 с: окно события {w8:?}, отметка при старте {boot8:?}");

    // --- Собственно правка: база права в НУЛЕВОЙ момент -----------------
    assert_eq!(
        boot3,
        Some(before3),
        "отметка не пережила рестарт (или подновилась) — пузырь соврёт ровно \
         как до правки"
    );
    assert_eq!(boot8, Some(before8), "то же при T = 8 с");

    // --- Замер окна старого пути ----------------------------------------
    // Он и объясняет, зачем правка нужна: событие не врёт, оно просто
    // приходит поздно, и «поздно» — величина, а не эпитет.
    let w3 = w3.expect("переэмит обязан прийти хотя бы со следующей попыткой");
    let w8 = w8.expect("то же при T = 8 с");
    assert!(
        w3 >= Duration::from_secs(2),
        "окно при T = 3 с схлопнулось до {w3:?} — значит попытка сработала не \
         по backoff'у, и рука меряет не то"
    );
    assert!(
        w8 > w3,
        "окно не растёт вместе с остатком backoff'а ({w8:?} против {w3:?}) — \
         значит это константа, и «до часа» из бэклога ничем не подтверждено"
    );
    assert!(
        w8 >= Duration::from_secs(6),
        "окно при T = 8 с всего {w8:?}"
    );
}

/// Вторая рука: **отметка снимается, когда hand-off наконец собирается.**
///
/// Самая нужная из четырёх и единственная, которая ловит наивную реализацию
/// «выставили и забыли». Такая проходит главную руку целиком и врёт потом:
/// доставленное письмо после следующего рестарта снова заявит ожидание.
///
/// Различитель — ЧТЕНИЕ КОЛОНКИ, а не статуса. Строка к этому моменту
/// `stored_on_node`, то есть по статусу ожидание и так не показалось бы;
/// проверка по статусу была бы зелёной при не снятой отметке.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_mark_is_cleared_once_the_hand_off_finally_works() {
    let tag = "clear";
    let alice = ident(tag, 1);
    let bob = ident(tag, 2);
    let nodec = ident(tag, 3);
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let c_lxmf = Destination::single_input(&nodec.public(), "lxmf", &["delivery"]).unwrap();
    let c_prop = Destination::single_input(&nodec.public(), "lxmf", &["propagation"]).unwrap();
    let alice_core = PublicIdentity::from_bytes(&alice.public_bytes())
        .unwrap()
        .hash();
    let db = tmp_db(&format!("alice-{tag}"));
    let c_db = tmp_db(&format!("c-{tag}"));
    let send_id = format!("offline-wait-{tag}");

    {
        let s = Store::open(&db, None).unwrap();
        let (_dk, ek) =
            min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
        s.known_dest_upsert(&KnownDest {
            dest_hash: bob_dest,
            identity_pub: bob.public().hybrid_bytes().expect("hybrid pub"),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms(),
            prekey: Some(min_store::known_dest::PeerPrekey {
                x25519_pub: bob.public().encryption_pub_bytes(),
                mlkem_ek: ek.to_vec(),
                valid_until: u64::MAX,
            }),
        })
        .unwrap();
    }

    // --- Фаза 1: ноды нет, плечо отказывает, отметка встаёт --------------
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let a = boot_alice(
        &db,
        ident(tag, 1),
        alice_lxmf.clone(),
        min_transport::MultiTransport::new(vec![min_transport::Iface::Server(server)]),
        alice_config(None),
    )
    .await;
    a.commands
        .send(NodeCommand::SendLxmf {
            send_id: send_id.clone(),
            recipient_hash: bob_dest,
            title: Vec::new(),
            content: b"waiting, then handed off".to_vec(),
            ttl_secs: None,
            reply_quote: None,
            image: None,
            files: Vec::new(),
            channel_id_hex: None,
            rel_from_hex: None,
        })
        .await
        .expect("команда отправки");
    let marked = await_mark(&db, &send_id).await;
    a.cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), a.join).await;
    println!("фаза 1: отметка стоит, since = {marked}");

    // --- Фаза 2: нода появилась, hand-off собирается ---------------------
    let mut c_config = Config::default();
    c_config.announce.self_interval_secs = 1;
    c_config.propagation.enabled = true;
    c_config.propagation.enforce_stamps = true;
    c_config.propagation.stamp_cost = 4;
    c_config.propagation.allow_unstamped_from = vec![hex::encode(alice_core)];
    let c_server = serve("127.0.0.1:0", None).await.expect("serve bind C");
    let c_addr = c_server.local_addr.to_string();
    let cancel_c = CancellationToken::new();
    let ctx_c = NodeContext {
        clock: Default::default(),
        identity_name: "node-c".to_string(),
        me: nodec,
        my_lxmf_dest: c_lxmf,
        my_propagation_dest: Some(c_prop.clone()),
        store: Store::open(&c_db, None).unwrap(),
        seconds: 0,
        config: c_config,
        events_tx: None,
        shutdown: Some(cancel_c.clone()),
        commands: None,
    };
    let jc = tokio::spawn(async move { node_loop(c_server, ctx_c).await });

    let a_client = connect_persistent(&c_addr, None).await.expect("A → C");
    let mut a2 = boot_alice(
        &db,
        ident(tag, 1),
        alice_lxmf,
        min_transport::MultiTransport::new(vec![min_transport::Iface::Client(a_client)]),
        alice_config(Some(hex::encode(c_prop.hash))),
    )
    .await;

    // Отметка обязана быть на месте, пока плечо не собралось: иначе рука
    // «сняли» была бы зелёной оттого, что снимать было нечего.
    assert_eq!(
        mark_of(&db, &send_id),
        Some(marked),
        "отметка исчезла раньше hand-off'а — рука мерит не снятие"
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
    let mut stored = false;
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(1), a2.events.recv()).await {
            Ok(Some(NodeEvent::SendReceipt {
                send_id: got,
                status: SendStatus::StoredOnNode,
            })) if got == send_id => {
                stored = true;
                break;
            }
            Ok(Some(_)) | Err(_) => continue,
            Ok(None) => break,
        }
    }

    a2.cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), a2.join).await;
    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;

    assert!(
        stored,
        "hand-off так и не собрался — сцена не дошла до перехода, ради \
         которого написана"
    );
    assert_eq!(
        mark_of(&db, &send_id),
        None,
        "hand-off собрался, а отметка осталась: следующий рестарт покажет \
         «ждём адресата» у письма, которое уже на ноде"
    );
}
