// SPDX-License-Identifier: Apache-2.0
//! `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: **придержанное переживает рестарт
//! узла — обе очереди.**
//!
//! Очередей у узла две, и обе жили только в ОЗУ. Сцены тоже две, и у каждой
//! своя контрольная рука:
//!
//! | сцена | что придержано | инструмент |
//! |---|---|---|
//! | `*_outgoing` | `blocked_sends` — исходящее к непривязанному пиру | счётчик `opportunistic_released` |
//! | `*_inbound` | `HeldInbound` — входящее от непроверяемого отправителя | доставка тела наверх с `verified` |
//!
//! Инструменты разные не по прихоти: у выпуска исходящих счётчика не было
//! вовсе (его завела эта же правка), а у входящих наблюдаемый исход —
//! собственно доставка, и подменять её счётчиком значило бы мерить не то, что
//! обещано пользователю.
//!
//! Очередь `blocked_sends` — отправки к пиру, которого ещё нечем зашифровать:
//! после слим-визитки у нас его core-ключи, но не PQ-бандл, а
//! `min_crypto::pair_envelope::seal` солит HKDF настоящим хешем адресата, поэтому
//! отправленное сейчас он физически не откроет. Очередь разбирается на
//! `PqBundleBound`.
//!
//! До этой сцены очередь жила ТОЛЬКО в ОЗУ (`node.rs`, локаль цикла), и у
//! рестарта не было ни одного различителя: он не проходит ни через один из
//! четырёх `opportunistic_dropped_*`-счётчиков, то есть уносит очередь молча.
//! Пользователю при этом уже показан `Queued` — «ни одна копия не ушла, но и
//! не потеряна».
//!
//! Сцена одна, рук две, и различаются они ТОЛЬКО тем, переживает ли узел Боба
//! рестарт между удержанием и привязкой:
//!
//! | рука | Боб рестартует | что доказывает |
//! |---|---|---|
//! | `survives_restart` | ДА | собственно долговечность |
//! | `no_restart` | НЕТ | **контроль**: сцена вообще способна выпустить очередь |
//!
//! Контрольная рука обязательна: без неё ноль в первой руке одинаково читался
//! бы и как «рестарт потерял очередь», и как «Алиса не подняла бандл, выпускать
//! было нечего».
//!
//! Приёмка — счётчик `opportunistic_released`, а не «прогоны совпали». Он
//! заведён этой же правкой ровно потому, что у выпуска инструмента не было, а у
//! потери было четыре.
//!
//! Honest-boundary: провод — loopback-TCP; радио и BLE — два физических
//! устройства. Крипто, подтяжка бандла и вся проводка узла настоящие.

use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::held_inbound::MAX_HELD_PER_SENDER;
use min_node::{
    node_loop, EventSink, Metrics, NodeCommand, NodeContext, NodeEvent, MAX_BLOCKED_SENDS_PER_PEER,
};
use min_store::Store;
use min_transport::{connect_persistent, serve, Iface, MultiTransport, Transport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// Личность роли, восстановимая столько раз, сколько нужно.
///
/// `PrivateIdentity` намеренно не `Clone` — это секретный ключ. А рестарт по
/// смыслу сцены обязан поднять узел С ТЕМ ЖЕ ключом, иначе это не перезапуск, а
/// другой человек. Сиды выводим из тега сцены, чтобы две руки в одном процессе
/// не оказались одним и тем же Бобом.
fn ident(tag: &str, role: u8) -> PrivateIdentity {
    let mut sign = [0u8; 32];
    let mut enc = [0u8; 32];
    sign[0] = role;
    enc[0] = role.wrapping_add(0x80);
    for (i, b) in tag.bytes().enumerate().take(31) {
        sign[i + 1] = b;
        enc[i + 1] = b ^ 0x5a;
    }
    PrivateIdentity::from_seeds(sign, enc)
}

/// Визитку шлём часто: сцена меряет не период announce, а то, случится ли
/// выпуск после того, как бандл стал доступен.
fn fast_announce() -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
    c
}

/// Сколько ждём выпуска после того, как узел Алисы уже в эфире.
///
/// Внутри окна: визитка, тик `drive_blocked_sends`, Link, запрос бандла и
/// ~7 КБ Resource'ом по loopback. Контрольная рука проходит ту же цепочку и
/// укладывается, поэтому таймаут в другой руке — наблюдение, а не нетерпение.
const RELEASE_WINDOW: Duration = Duration::from_secs(45);

/// Сколько даём Бобу на то, чтобы придержать `kp_req`.
///
/// Удержание синхронно внутри обработки `CreateGroup`; окно нужно только на
/// доставку команды в цикл.
const HOLD_WINDOW: Duration = Duration::from_secs(5);

struct Bob {
    join: tokio::task::JoinHandle<Result<(), std::convert::Infallible>>,
    cancel: CancellationToken,
    commands: mpsc::Sender<NodeCommand>,
    metrics: Arc<Metrics>,
    /// Приёмник обязан жить, даже когда сцена его не читает: `EventSink` шлёт
    /// в него `try_send`, и закрытый канал превратил бы прогон в поток warn'ов.
    /// Входящая сцена читает его — там доставка и есть инструмент.
    events: mpsc::Receiver<NodeEvent>,
}

/// Поднять узел Боба на УЖЕ СУЩЕСТВУЮЩЕМ пути к БД.
///
/// Путь передаётся, а не создаётся внутри: вся сцена держится на том, что до и
/// после рестарта это один и тот же Store.
async fn spawn_bob(
    server: min_transport::ServerHandle,
    db: std::path::PathBuf,
    me: PrivateIdentity,
    my_dest: Destination,
) -> Bob {
    let cancel = CancellationToken::new();
    let (ev_tx, ev_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    // Свежие метрики на КАЖДЫЙ подъём: счётчик обязан отвечать «что случилось
    // ПОСЛЕ рестарта», а не суммировать обе жизни узла.
    let metrics = Arc::new(Metrics::default());
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me,
        my_lxmf_dest: my_dest,
        my_propagation_dest: None,
        store: Store::open(db, None).unwrap(),
        seconds: 0,
        config: fast_announce(),
        events_tx: Some(EventSink::test(ev_tx).with_metrics(metrics.clone())),
        shutdown: Some(cancel.clone()),
        commands: Some(cmd_rx),
    };
    let tb = MultiTransport::new(vec![Iface::Server(server)]);
    let join = tokio::spawn(async move { node_loop(tb, ctx).await });
    Bob {
        join,
        cancel,
        commands: cmd_tx,
        metrics,
        events: ev_rx,
    }
}

/// Узел Алисы: клиент к Бобу. Своих команд не получает — её работа только
/// показать визитку и отдать бандл по запросу.
async fn spawn_alice(
    bob_addr: &str,
    db: std::path::PathBuf,
    me: PrivateIdentity,
    my_dest: Destination,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<Result<(), std::convert::Infallible>> {
    let client = connect_persistent(bob_addr, None)
        .await
        .expect("alice connect");
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me,
        my_lxmf_dest: my_dest,
        my_propagation_dest: None,
        store: Store::open(db, None).unwrap(),
        seconds: 0,
        config: fast_announce(),
        events_tx: None,
        shutdown: Some(cancel),
        commands: None,
    };
    let ta = MultiTransport::new(vec![Iface::Client(client)]);
    tokio::spawn(async move { node_loop(ta, ctx).await })
}

/// `restart = true` — Боб перезапускается между удержанием и приходом Алисы.
///
/// Возвращает `opportunistic_released` того узла Боба, который ДОЖИЛ до
/// привязки: в руке с рестартом это второй подъём.
async fn run_scene(tag: &str, restart: bool) -> u64 {
    let alice_lxmf =
        Destination::single_input(&ident(tag, 1).public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf =
        Destination::single_input(&ident(tag, 2).public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest = alice_lxmf.hash;

    let bob_db = tmp_db(&format!("bob-{tag}"));
    let alice_db = tmp_db(&format!("alice-{tag}"));

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    // Адрес переменный: после рестарта Боб слушает ДРУГОЙ порт. Так и надо —
    // слушающий сокет старого процесса освобождается не синхронно с отменой
    // токена, и повторный bind в тот же порт падал бы `AddrInUse`. Порт для
    // сцены безразличен: она про то, пережила ли рестарт очередь в Store, а
    // Алиса и в жизни находит узел заново.
    let mut bob_addr = server.local_addr.to_string();
    let mut bob_node = spawn_bob(server, bob_db.clone(), ident(tag, 2), bob_lxmf.clone()).await;

    // --- Алиса показывается и уходит ---
    //
    // Так у Боба появляется путь к ней и её core-ключи, но НЕ бандл: слим-
    // визитка его не несёт (`ANNOUNCE-A5`), а подтянуть его сейчас не у кого —
    // узел Алисы уже погашен. Это и есть штатное «пир известен, шифровать
    // нечем».
    let cancel_a1 = CancellationToken::new();
    let ja1 = spawn_alice(
        &bob_addr,
        alice_db.clone(),
        ident(tag, 1),
        alice_lxmf.clone(),
        cancel_a1.clone(),
    )
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    cancel_a1.cancel();
    let _ = ja1.await;

    // --- Боб заводит группу и зовёт Алису ---
    //
    // `CreateGroup` шлёт `kp_req` оппортунистически каждому initial member'у.
    // Алиса не `is_pq_bound()` ⇒ отправка придерживается.
    bob_node
        .commands
        .send(NodeCommand::CreateGroup {
            name: "restart-survivors".to_string(),
            initial_members: vec![alice_dest],
        })
        .await
        .expect("CreateGroup доставлена");
    tokio::time::sleep(HOLD_WINDOW).await;

    // --- Рука с рестартом: гасим Боба и поднимаем на ТОМ ЖЕ Store ---
    if restart {
        bob_node.cancel.cancel();
        let _ = bob_node.join.await;
        // Порт освобождается вместе со старым сервером; новый слушает тот же
        // адрес, иначе клиент Алисы во второй раз никуда не подключится.
        let server2 = serve("127.0.0.1:0", None).await.expect("re-bind bob");
        bob_addr = server2.local_addr.to_string();
        bob_node = spawn_bob(server2, bob_db.clone(), ident(tag, 2), bob_lxmf.clone()).await;
    }

    // --- Алиса возвращается: теперь бандл есть у кого спросить ---
    let cancel_a2 = CancellationToken::new();
    let ja2 = spawn_alice(
        &bob_addr,
        alice_db,
        ident(tag, 1),
        alice_lxmf,
        cancel_a2.clone(),
    )
    .await;

    // Ждём выпуска, но не дольше окна: ноль здесь — наблюдение.
    let deadline = tokio::time::Instant::now() + RELEASE_WINDOW;
    let mut released = 0u64;
    while tokio::time::Instant::now() < deadline {
        released = bob_node.metrics.snapshot().opportunistic_released;
        if released > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    cancel_a2.cancel();
    bob_node.cancel.cancel();
    let _ = ja2.await;
    let _ = bob_node.join.await;
    released
}

/// Контроль: без рестарта очередь выпускается. Без этой руки ноль в основной
/// руке нельзя отличить от «сцена не складывается».
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn released_without_restart_outgoing() {
    let released = run_scene("no-restart", false).await;
    assert!(
        released > 0,
        "контрольная рука: придержанное обязано выпуститься после привязки, \
         получено opportunistic_released = {released}"
    );
}

/// Основная рука: та же сцена, но узел Боба между удержанием и привязкой
/// перезапущен.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn survives_restart_outgoing() {
    let released = run_scene("restart", true).await;
    assert!(
        released > 0,
        "придержанная отправка не пережила рестарт узла: \
         opportunistic_released = {released} у поднятого заново Боба"
    );
}

/// Исход входящей сцены. Проверенность отдельно от доставки: SEC-5 срезает
/// тело у непроверенного отправителя, и «дошло» без `verified` означало бы
/// пустой пузырь, а не разобранное после привязки письмо.
#[derive(Debug)]
struct Inbound {
    delivered: Option<Vec<u8>>,
    verified: bool,
}

/// Письмо приходит от того, о ком Боб не знает НИЧЕГО, и потому придерживается
/// (`A5-UNKNOWN-SOURCE-DROPS-GROUP-MSG`). `restart = true` — между удержанием и
/// появлением отправителя узел Боба перезапущен.
///
/// Письмо кладёт в эфир САМ тест, третьим TCP-клиентом: порядок «письмо раньше
/// визитки» так задаётся, а не выпрашивается у планировщика — узла Алисы в этот
/// момент ещё нет.
async fn run_inbound_scene(tag: &str, restart: bool) -> Inbound {
    let alice = ident(tag, 1);
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf =
        Destination::single_input(&ident(tag, 2).public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest = alice_lxmf.hash;
    let bob_dest = bob_lxmf.hash;

    let body = b"held before the restart".to_vec();
    let raw = min_lxmf::build_with_fields(&alice, bob_dest, 1_700_000_000.0, &body, None, None);
    // TASK-170 §8: a single packet opens only under a pair. Bob holds one
    // from Alice in his sidecar, as after her transfer; her card is what he
    // lacks, and that is the question of this scene.
    let letter =
        common::seal_under_scene_pair(&ident(tag, 2).public(), &alice_dest, &raw).to_bytes();

    let bob_db = tmp_db(&format!("bob-in-{tag}"));
    let alice_db = tmp_db(&format!("alice-in-{tag}"));
    Store::open(bob_db.clone(), None)
        .unwrap()
        .pair_secrets_save(&common::scene_inbound_pairs(&ident(tag, 2), &[alice_dest]).to_bytes())
        .expect("bob's pair sidecar");

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let mut bob_addr = server.local_addr.to_string();
    let mut bob_node = spawn_bob(server, bob_db.clone(), ident(tag, 2), bob_lxmf.clone()).await;

    // --- письмо от незнакомца ---
    let injector = connect_persistent(&bob_addr, None)
        .await
        .expect("injector connect");
    let injector = MultiTransport::new(vec![Iface::Client(injector)]);
    tokio::time::sleep(Duration::from_secs(1)).await;
    injector.broadcast(letter).await;
    // Пауза достаточна, чтобы приём успел придержать письмо и записать его в
    // зеркало. Только после этого — рестарт.
    tokio::time::sleep(HOLD_WINDOW).await;

    if restart {
        bob_node.cancel.cancel();
        let _ = bob_node.join.await;
        let server2 = serve("127.0.0.1:0", None).await.expect("re-bind bob");
        bob_addr = server2.local_addr.to_string();
        bob_node = spawn_bob(server2, bob_db.clone(), ident(tag, 2), bob_lxmf.clone()).await;
    }

    // --- отправитель появляется: теперь его есть чем проверить ---
    let cancel_a = CancellationToken::new();
    let ja = spawn_alice(
        &bob_addr,
        alice_db,
        ident(tag, 1),
        alice_lxmf,
        cancel_a.clone(),
    )
    .await;

    let got = tokio::time::timeout(RELEASE_WINDOW, async {
        loop {
            match bob_node.events.recv().await {
                Some(NodeEvent::LxmfReceived {
                    source_hash,
                    content,
                    verified,
                    ..
                }) if source_hash == alice_dest => break (content, verified),
                Some(_) => continue,
                None => panic!("события Боба закрылись до доставки"),
            }
        }
    })
    .await;

    cancel_a.cancel();
    bob_node.cancel.cancel();
    let _ = ja.await;
    let _ = bob_node.join.await;

    match got {
        Ok((content, verified)) => Inbound {
            delivered: Some(content),
            verified,
        },
        Err(_) => Inbound {
            delivered: None,
            verified: false,
        },
    }
}

/// Контроль входящей сцены: без рестарта придержанное разбирается, как только
/// приезжает визитка отправителя. Без этой руки молчание основной руки
/// одинаково читалось бы как «рестарт потерял письмо» и как «двигатель
/// придержанных вообще не работает».
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn delivered_without_restart_inbound() {
    let out = run_inbound_scene("no-restart", false).await;
    assert_eq!(
        out.delivered.as_deref(),
        Some(&b"held before the restart"[..]),
        "контроль провалился: сцена не доставляет придержанное даже без рестарта"
    );
    assert!(out.verified);
}

/// Основная рука: то же письмо, но узел Боба между удержанием и приходом
/// визитки перезапущен.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn survives_restart_inbound() {
    let out = run_inbound_scene("restart", true).await;
    assert_eq!(
        out.delivered.as_deref(),
        Some(&b"held before the restart"[..]),
        "придержанное входящее не пережило рестарт узла: после подъёма его \
         никто не разобрал, хотя визитка отправителя приехала"
    );
    assert!(
        out.verified,
        "тело дошло непроверенным — это пустой пузырь после SEC-5, \
         а не разобранное после привязки письмо"
    );
}

/// Третья рука исходящей очереди: **зеркало, не влезшее в потолок, усекается,
/// а не сносится целиком.**
///
/// Ветка потолка НА ПОДЪЁМЕ — единственное, что слайс добавил и чего не видит
/// ни одна из четырёх рук выше: все они подают меньше потолка. А исход у неё
/// нетривиальный. Наивное «не влезло ⇒ снять очередь пира» стирает и то, что
/// в ОЗУ всё-таки легло: обратно в зеркало оно не пишется, и долговечность
/// теряется ровно у тех очередей, ради которых зеркало заведено. Наивное
/// «снять и дописать уцелевших» ломает другое — `blocked_send_push` ставит
/// отметку `now_ms`, то есть дарит усечённой очереди полный срок годности
/// заново.
///
/// Поэтому проверяются ОБА свойства сразу: сколько строк осталось и с какой
/// отметкой. Число строк без отметки не отличило бы усечение от перезаписи.
///
/// Переполненный спул кладём руками, пока узел погашен: сцена, которая
/// накопила бы девять придержанных отправок штатным путём, стоила бы девяти
/// не отвеченных подтяжек бандла и мерила бы совсем другое.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_trims_the_mirror_to_the_cap_and_keeps_the_marks() {
    let tag = "trim";
    let alice_lxmf =
        Destination::single_input(&ident(tag, 1).public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf =
        Destination::single_input(&ident(tag, 2).public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest = alice_lxmf.hash;
    let bob_db = tmp_db(&format!("bob-{tag}"));
    let alice_db = tmp_db(&format!("alice-{tag}"));

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let bob_addr = server.local_addr.to_string();
    let bob_node = spawn_bob(server, bob_db.clone(), ident(tag, 2), bob_lxmf.clone()).await;

    // Алиса показывается и уходит: у Боба есть её адрес и core-ключи, но не
    // бандл. Это важно для самой проверки, а не только для удержания — на
    // подъёме двигатель увидит `NeedsBundle` и очередь СОХРАНИТ. Будь Алиса
    // незнакомой, он выбросил бы её по `Unknown` раньше, чем сцена успела бы
    // посмотреть на зеркало, и рука мерила бы уборку, а не усечение.
    let cancel_a = CancellationToken::new();
    let ja = spawn_alice(
        &bob_addr,
        alice_db,
        ident(tag, 1),
        alice_lxmf,
        cancel_a.clone(),
    )
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    cancel_a.cancel();
    let _ = ja.await;

    bob_node.cancel.cancel();
    let _ = bob_node.join.await;

    // Спул сверх потолка, отметки заведомо старые и РАЗНЫЕ: одинаковые не
    // отличили бы «сохранили первую» от «сохранили какую-то».
    const EXTRA: usize = 5;
    let overfull = MAX_BLOCKED_SENDS_PER_PEER + EXTRA;
    // Отметки — по НАСТОЯЩИМ стенным часам, минута назад. Взятые от эпохи, они
    // дают возраст в полвека: подъём честно переносит его, `BLOCKED_SEND_TTL`
    // срабатывает первым же тиком, и рука меряет срок годности вместо
    // усечения. Проверено прогоном — так и было.
    let base_ms = min_store::now_ms() - 60_000;
    {
        let s = Store::open(bob_db.clone(), None).unwrap();
        s.blocked_send_clear_peer(&alice_dest).unwrap();
        for i in 0..overfull {
            s.blocked_send_push(&alice_dest, &[i as u8; 16], base_ms + i as i64)
                .unwrap();
        }
        assert_eq!(s.blocked_send_count().unwrap(), overfull as u64);
    }

    let server2 = serve("127.0.0.1:0", None).await.expect("re-bind bob");
    let bob2 = spawn_bob(server2, bob_db.clone(), ident(tag, 2), bob_lxmf).await;
    // Подъём синхронен внутри `node_loop`; окно нужно только на то, чтобы цикл
    // до него дошёл.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let snap = bob2.metrics.snapshot();
    let refused = snap.opportunistic_restore_refused;
    assert_eq!(
        snap.opportunistic_dropped_expired, 0,
        "очередь протухла на подъёме — значит отметки в спуле не свежие, и \
         рука мерит срок годности, а не усечение"
    );
    bob2.cancel.cancel();
    let _ = bob2.join.await;

    assert_eq!(
        refused, EXTRA as u64,
        "потолок на подъёме обязан назвать отказ ЧИСЛОМ: без счётчика эта \
         ветка не видна ни одному прогону"
    );

    let s = Store::open(bob_db, None).unwrap();
    let left = s.blocked_send_load_all().unwrap();
    let mine: Vec<_> = left.into_iter().filter(|q| q.peer == alice_dest).collect();
    assert_eq!(
        mine.len(),
        1,
        "очередь пира исчезла из зеркала целиком — усечение выродилось в снос"
    );
    assert_eq!(
        mine[0].wires.len(),
        MAX_BLOCKED_SENDS_PER_PEER,
        "в зеркале осталось не столько строк, сколько потолок пустил в ОЗУ"
    );
    assert_eq!(
        mine[0].wires[0],
        vec![0u8; 16],
        "уцелеть обязано НАЧАЛО очереди: в ОЗУ ушёл префикс"
    );
    assert_eq!(
        mine[0].since_ms, base_ms,
        "отметка свежая — значит уцелевших переписали заново, и усечённая \
         очередь получила полный срок годности с нуля"
    );
}

/// Шестая рука, и близнец пятой на ВХОДЯЩЕЙ очереди: **зеркало входящих,
/// не влезшее в потолок, усекается, а не сносится целиком.**
///
/// Существует она потому, что близнеца оказалось недостаточно, и это главное,
/// что стоит про неё знать. Подложенный ИСХОДНЫЙ дефект — `trim_sender` →
/// `clear_sender`, то есть ровно «снести всё вместо усечения», — не покрасил
/// НИ ОДНОГО из двадцати трёх прогонов: ни пяти рук этого файла, ни
/// одиннадцати юнитов `held_inbound`, ни семи юнитов `hold_spool`. Тот же
/// подлог на исходящей роняет пятую руку.
///
/// Причина пробела — не редкость ветки, а форма покрытия. У входящей очереди
/// обе половины сторожатся ПОРОЗНЬ: юниты `held_inbound` держат ОЗУ-половину
/// (`restore` возвращает префикс), юниты `hold_spool` держат SQL-половину
/// (`trim_sender` оставляет первые N). Шов, где одна вызывает другую
/// (`node.rs`, ветка `got < want` входящего подъёма), не держал никто, а две
/// половины по отдельности читаются как покрытое целое.
///
/// Симптом того же, видимый механически: `held_inbound_restore_refused`
/// заведён, проведён в снапшот — и не назван ни одним `assert`. Счётчик,
/// который никто не читает, инструментом не является.
///
/// Отправитель здесь синтетический и заведомо НЕЗНАКОМЫЙ, в отличие от Алисы
/// в пятой руке. Так и нужно: у входящей очереди «о пире не известно ничего»
/// (`PqReadiness::Unknown`) — это состояние ПОКОЯ, двигатель в нём не тянет
/// бандл и очередь не трогает. Знакомый отправитель, наоборот, немедленно
/// увёл бы её в разбор, и рука померила бы выпуск вместо усечения.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inbound_restore_trims_the_mirror_to_the_cap_and_keeps_the_marks() {
    let tag = "trim-in";
    let bob_lxmf =
        Destination::single_input(&ident(tag, 2).public(), "lxmf", &["delivery"]).unwrap();
    let stranger = Destination::single_input(&ident(tag, 1).public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let bob_db = tmp_db(&format!("bob-{tag}"));

    // Спул сверх потолка кладём при погашенном узле — как в пятой руке, и по
    // той же причине: сцена, накопившая бы тринадцать придержанных штатным
    // путём, потребовала бы тринадцати неразобранных писем от незнакомца и
    // мерила бы приёмные потолки, а не подъёмные.
    //
    // Отметки старые, но по НАСТОЯЩИМ стенным часам и РАЗНЫЕ: от эпохи они
    // дают возраст в полвека, `HELD_INBOUND_TTL` срабатывает первым тиком, и
    // рука меряет срок годности; одинаковые не отличили бы «уцелела первая»
    // от «уцелела какая-то».
    const EXTRA: usize = 5;
    let overfull = MAX_HELD_PER_SENDER + EXTRA;
    let base_ms = min_store::now_ms() - 60_000;
    {
        let s = Store::open(bob_db.clone(), None).unwrap();
        for i in 0..overfull {
            s.held_inbound_push(&stranger, &[i as u8; 16], base_ms + i as i64)
                .unwrap();
        }
        assert_eq!(s.held_inbound_count().unwrap(), overfull as u64);
    }

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let bob = spawn_bob(server, bob_db.clone(), ident(tag, 2), bob_lxmf).await;
    // Подъём синхронен внутри `node_loop`; окно нужно только на то, чтобы
    // цикл до него дошёл.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let snap = bob.metrics.snapshot();
    let refused = snap.held_inbound_restore_refused;
    assert_eq!(
        snap.held_inbound_expired, 0,
        "очередь протухла на подъёме — значит отметки в спуле не свежие, и \
         рука мерит срок годности, а не усечение"
    );
    bob.cancel.cancel();
    let _ = bob.join.await;

    assert_eq!(
        refused, EXTRA as u64,
        "потолок на подъёме входящих обязан назвать отказ ЧИСЛОМ: без счётчика \
         эта ветка не видна ни одному прогону"
    );

    let s = Store::open(bob_db, None).unwrap();
    let left = s.held_inbound_load_all().unwrap();
    let mine: Vec<_> = left.into_iter().filter(|q| q.peer == stranger).collect();
    assert_eq!(
        mine.len(),
        1,
        "очередь отправителя исчезла из зеркала целиком — усечение выродилось \
         в снос"
    );
    assert_eq!(
        mine[0].wires.len(),
        MAX_HELD_PER_SENDER,
        "в зеркале осталось не столько строк, сколько потолок пустил в ОЗУ"
    );
    assert_eq!(
        mine[0].wires[0],
        vec![0u8; 16],
        "уцелеть обязано НАЧАЛО очереди: `restore` останавливается на первой \
         не влезшей записи именно для того, чтобы остаток был префиксом"
    );
    assert_eq!(
        mine[0].since_ms, base_ms,
        "отметка свежая — значит уцелевших переписали заново, и усечённая \
         очередь получила полный срок годности с нуля"
    );
}
