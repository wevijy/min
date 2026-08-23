//! `PKT-F10b-UPLOAD-REJECT-SILENT`: **отказ в заливке доезжает до клиента.**
//!
//! Коды отказа у `/get` появились раньше (`PKT-F10d` G1, `SyncStatus`), но у
//! заливки не было даже канала: `ingest_propagation_envelope` возвращал `bool`,
//! который умирал в `tracing`. Клиент видел ровно то же, что при обрыве связи, —
//! и «нода не берёт бесплатно» было неотличимо от «не долетело».
//!
//! # Сцена
//!
//! Два полных `node_loop`, оба конца настоящие:
//!   node-C — propagation-нода (TCP-server), `enforce_stamps = true`,
//!            `allow_unstamped_from` = рычаг сцены;
//!   node-A — клиент (TCP-client), `upload_auth = "identify"` ⇒ грузит
//!            неоплаченный `ver=3` и называется по `LINKIDENTIFY`. Адресат B в
//!            сети не существует никогда, поэтому единственный путь сообщения —
//!            офлайн-плечо: delivery-тик → `try_pq_offline_propagation` →
//!            Link+Resource на C.
//!
//! # Контрфакт встроен в сцену, а не приписан к ней
//!
//! Между двумя руками меняется **ровно один рычаг** — стоит ли ключ A в
//! `allow_unstamped_from` ноды. Всё остальное (тот же клиент, тот же конверт
//! `ver=3`, тот же транспорт, тот же `enforce_stamps = true`) совпадает байт в
//! байт. Поэтому отказ в первой руке отвечает за неоплату, а не за путь заливки:
//! во второй руке тот же самый путь заканчивается сохранённым конвертом.
//!
//! # Проверяются ОБА конца
//!
//! «Отказ отправлен» прошло бы и при сломанном «отказ услышан», поэтому
//! утверждение первой руки — не про пакет на wire, а про `SendStatus::Failed`
//! с ТОЧНОЙ причиной, дошедший до UI-канала клиента; хранилище ноды при этом
//! пусто. Вторая рука держит обратное: причина не эмитится, конверт лежит.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, PublicIdentity};
use min_node::config::{Config, UploadAuth};
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent, SendStatus};
use min_store::known_dest::KnownDest;
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Тестовая цена PoW. Ни одна рука её не платит (`upload_auth = identify`), но
/// нода обязана быть настроена осмысленно: продуктовые 13 бит в e2e — налог.
const UPLOAD_STAMP_COST: u32 = 4;

/// Сколько ждём исхода заливки. Складывается из визитки C (1 с), ACK-дедлайна
/// строки (1 с) и тика очереди (1 с) с запасом на loopback-handshake.
///
/// **Число выбрано замером, а не на глаз** (3 прогона подряд, все зелёные):
/// отвергающая рука отдаёт вердикт за ~4 с, то есть окно держит ×6 запаса.
/// Контрольная рука выжигает его целиком — «отказа не было» проверяемо только
/// временем, и поэтому файл идёт ~30 с.
const VERDICT_WAIT: Duration = Duration::from_secs(25);

/// Сколько наблюдаем сцену ПОСЛЕ терминального статуса. Шесть тиков очереди
/// (`tick_interval_secs = 1`) — столько шансов даётся повторной заливке
/// показаться. См. `Verdict::statuses`.
const SETTLE_WAIT: Duration = Duration::from_secs(6);

fn tmp_db(tag: &str) -> std::path::PathBuf {
    // Различитель пути — не только роль узла. Обе руки сцены живут в ОДНОМ
    // процессе и стартуют параллельно, поэтому `pid` у них общий, а `now_ms`
    // совпадает, стоит машине быть занятой: путь совпал ⇒ БД одна на двоих ⇒
    // вторая рука падает на `UNIQUE constraint failed: outbox.send_id`
    // (`send_id` в сцене — фиксированный литерал). Замерено: 0 падений из 4
    // прогонов `cargo test -p min-node` без соседнего тест-бинарника и 2 из 3
    // с ним. Счётчик уникален внутри процесса и потому чинит именно это, не
    // полагаясь на разрешение часов.
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "min-f10b-reject-{tag}-{}-{}-{}",
        std::process::id(),
        min_store::now_ms(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("messages.db")
}

/// Первый ТЕРМИНАЛЬНЫЙ статус, который клиент узнал про свою заливку.
/// `Delivered` здесь — не успех, а именно та ложь, ради которой существует
/// `PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF`: транспортный proof самой ноды,
/// выданный за вручение адресату.
#[derive(Debug, PartialEq, Eq)]
enum Terminal {
    Failed(String),
    StoredOnNode,
    Delivered,
}

/// Что клиент узнал про свою заливку, что осталось на ноде и что записано
/// в его собственной очереди.
struct Verdict {
    /// Первый терминальный `SendReceipt` про НАШ send_id.
    terminal: Option<Terminal>,
    /// Сколько конвертов легло в очередь ноды для B.
    stored_for_bob: usize,
    /// Статус строки очереди у A после того, как всё улеглось. Читается из
    /// БД, а не из события: `PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF` держал
    /// строку `delivered_lxmf` НАВСЕГДА (поправка жила только в транзиентном
    /// UI-событии, потому что `outbox_mark_dead_unless_queued` берёт лишь
    /// `msg_hash IS NULL`, а secure-очередь его проставляет).
    outbox_status: Option<min_store::outbox::Status>,
    /// Все статусы НАШЕЙ заливки в порядке появления, включая нетерминальные.
    ///
    /// `PROP-UPLOAD-REPEATS-STORED-ENVELOPE` различается ТОЛЬКО
    /// последовательностью: повторная заливка уже принятого конверта — это
    /// второй `Sending` ПОСЛЕ `StoredOnNode`. По одному терминальному статусу
    /// (что и ловили обе руки до сих пор) она неотличима от нормы.
    statuses: Vec<String>,
}

/// Стабильное имя статуса для последовательности. Причину `Failed` не
/// разворачиваем: здесь важен вид события, а не его текст.
fn status_name(status: &SendStatus) -> String {
    match status {
        SendStatus::Queued => "Queued",
        SendStatus::Sending => "Sending",
        SendStatus::StoredOnNode => "StoredOnNode",
        SendStatus::Delivered { .. } => "Delivered",
        SendStatus::Failed { .. } => "Failed",
        other => {
            return format!("{other:?}");
        }
    }
    .to_string()
}

/// Обе руки целиком: единственный параметр — впущен ли ключ A оператором ноды.
async fn upload_scene(uploader_is_allow_listed: bool) -> Verdict {
    let alice = PrivateIdentity::generate(); // A — клиент-отправитель
    let bob = PrivateIdentity::generate(); // B — адресат, в сети не появляется
    let node = PrivateIdentity::generate(); // C — propagation-нода

    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest = bob_lxmf.hash;
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let c_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let c_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"]).unwrap();

    // Хеш ЯДРА ключей A — ровно то, что доказывает `LINKIDENTIFY` и что нода
    // ищет в `allow_unstamped_from` (не адрес: он считается с ML-DSA-ключом).
    let alice_core_hash = PublicIdentity::from_bytes(&alice.public_bytes())
        .unwrap()
        .hash();

    // --- node-C: propagation-нода, анти-спам включён ---
    let c_db = tmp_db("c");
    let mut c_config = Config::default();
    c_config.announce.self_interval_secs = 1;
    c_config.propagation.enabled = true;
    c_config.propagation.enforce_stamps = true;
    c_config.propagation.stamp_cost = UPLOAD_STAMP_COST;
    c_config.propagation.allow_unstamped_from = if uploader_is_allow_listed {
        vec![hex::encode(alice_core_hash)]
    } else {
        Vec::new()
    };

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let c_addr = server.local_addr.to_string();
    let cancel_c = CancellationToken::new();
    let ctx_c = NodeContext {
        clock: Default::default(),
        identity_name: "node-c".to_string(),
        me: node,
        my_lxmf_dest: c_lxmf,
        my_propagation_dest: Some(c_prop.clone()),
        store: Store::open(&c_db, None).unwrap(),
        seconds: 0,
        config: c_config,
        events_tx: None,
        shutdown: Some(cancel_c.clone()),
        commands: None,
    };
    let jc = tokio::spawn(async move { node_loop(server, ctx_c).await });

    // --- node-A: клиент. Знает B по визитке (с офлайн пре-ключом), но в сети
    //     B нет ⇒ прямой путь не сложится ни разу. ---
    let a_db = tmp_db("a");
    {
        let s = Store::open(&a_db, None).unwrap();
        let (_bob_dk, bob_ek) =
            min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
        s.known_dest_upsert(&KnownDest {
            dest_hash: bob_dest,
            identity_pub: bob.public().hybrid_bytes().expect("hybrid pub"),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms(),
            // Без пре-ключа офлайн-плечо честно откажется собираться
            // (`OfflineDecline::NoPrekey`) и сцены бы не было.
            mlkem_prekey: Some(bob_ek.to_vec()),
        })
        .unwrap();
    }
    let mut a_config = Config::default();
    a_config.announce.self_interval_secs = 1;
    a_config.propagation.node_dest_hex = Some(hex::encode(c_prop.hash));
    // Платим ИМЕНЕМ, а не работой: конверт уезжает `ver=3`, а право на него
    // даёт (или не даёт) список оператора — тот самый рычаг сцены.
    a_config.propagation.upload_auth = UploadAuth::Identify;
    // Офлайн-плечо должно сработать на первом же тике: сцена про отказ ноды,
    // а не про лестницу повторов.
    a_config.outbox.tick_interval_secs = 1;
    a_config.outbox.unacked_deadline_secs = 1;
    a_config.outbox.offline_handoff_after_attempts = 0;

    let cancel_a = CancellationToken::new();
    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(8);
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: Store::open(&a_db, None).unwrap(),
        seconds: 0,
        config: a_config,
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let a_client = connect_persistent(&c_addr, None)
        .await
        .expect("A connect to C");
    let ja = tokio::spawn(async move { node_loop(a_client, ctx_a).await });

    // A обязан сначала услышать propagation-визитку C: без неё
    // `offline_target` честно отказывается (`NodeUnreachable`) и заливки не
    // будет вовсе.
    let wait_prop_announce = async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == c_prop.hash => break,
                Some(_) => continue,
                None => panic!("A events закрыты до визитки C"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), wait_prop_announce)
        .await
        .expect("A услышал propagation-визитку C");

    let send_id = "upload-reject-1".to_string();
    cmd_tx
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

    // Ждём ПЕРВЫЙ терминальный статус, каким бы он ни был. Ловить только
    // `Failed` значило бы не увидеть главного дефекта: успешная рука отдавала
    // `Delivered`, и тест, который его не ищет, читает ложь как молчание.
    let mut statuses: Vec<String> = Vec::new();
    let terminal = {
        let seen = &mut statuses;
        let wait_terminal = async {
            loop {
                match eva_rx.recv().await {
                    Some(NodeEvent::SendReceipt {
                        send_id: got,
                        status,
                    }) if got == send_id => {
                        seen.push(status_name(&status));
                        match status {
                            SendStatus::Failed { reason } => break Terminal::Failed(reason),
                            SendStatus::StoredOnNode => break Terminal::StoredOnNode,
                            SendStatus::Delivered { .. } => break Terminal::Delivered,
                            _ => continue,
                        }
                    }
                    Some(_) => continue,
                    None => panic!("A events закрыты до вердикта"),
                }
            }
        };
        tokio::time::timeout(VERDICT_WAIT, wait_terminal).await.ok()
    };

    // Дать книжке очереди улечься — и увидеть, что происходит ПОСЛЕ
    // терминального статуса: повторная заливка начинается именно там, а прежний
    // `sleep` её только пережидал, ничего не записывая.
    //
    // Окно выбрано по частоте механизма, а не на глаз: тик очереди в сцене — 1 с
    // (`tick_interval_secs = 1`), значит за `SETTLE_WAIT` повтор получает шесть
    // попыток. Меньше одной попытки окно быть не имеет права — тогда «повтора не
    // было» означало бы «не успели посмотреть».
    if terminal.is_some() {
        let seen = &mut statuses;
        let settle = async {
            loop {
                match eva_rx.recv().await {
                    Some(NodeEvent::SendReceipt {
                        send_id: got,
                        status,
                    }) if got == send_id => seen.push(status_name(&status)),
                    Some(_) => continue,
                    None => break,
                }
            }
        };
        let _ = tokio::time::timeout(SETTLE_WAIT, settle).await;
    }

    cancel_a.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), ja).await;
    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;

    let stored_for_bob = Store::open(&c_db, None)
        .unwrap()
        .propagation_list_for_dest(&bob_dest)
        .expect("propagation_list_for_dest")
        .len();

    let outbox_status = Store::open(&a_db, None)
        .unwrap()
        .outbox_get_by_send_id(&send_id)
        .expect("outbox_get_by_send_id")
        .map(|e| e.status);

    Verdict {
        terminal,
        stored_for_bob,
        outbox_status,
        statuses,
    }
}

/// Основная рука: A не впущен оператором, платить работой не стал ⇒ нода
/// обязана НАЗВАТЬ причину, а не промолчать.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unpaid_upload_is_refused_with_a_named_reason_the_uploader_receives() {
    let verdict = upload_scene(false).await;

    assert_eq!(
        verdict.terminal,
        Some(Terminal::Failed(
            min_node::propagation::UploadReject::InvalidStamp
                .reason()
                .to_string()
        )),
        "клиент обязан УСЛЫШАТЬ отказ и назвать его причину, а не молча ждать"
    );
    assert_eq!(
        verdict.stored_for_bob, 0,
        "отвергнутый конверт в очередь ноды не лёг"
    );
    assert_ne!(
        verdict.outbox_status,
        Some(min_store::outbox::Status::DeliveredLxmf),
        "отвергнутая заливка не имеет права остаться `delivered_lxmf` в БД: \
         именно эта запись переживала транзиентную поправку в UI"
    );
}

/// Контрфакт: тот же клиент, тот же неоплаченный `ver=3`, тот же путь заливки —
/// сменился ОДИН рычаг, список оператора. Отказа быть не должно, конверт должен
/// лечь. Без этой руки правка «шли отказ всегда» прошла бы предыдущий тест.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_unpaid_upload_is_accepted_when_the_operator_let_the_uploader_in() {
    let verdict = upload_scene(true).await;

    assert_eq!(
        verdict.stored_for_bob, 1,
        "конверт впущенного загружающего лёг в очередь ноды"
    );
    // Главное утверждение единицы: адресат B в этой сцене НЕ СУЩЕСТВУЕТ в сети
    // ни разу, значит доставки не было ни в каком смысле. `Delivered` здесь —
    // ложь по построению сцены, а не спорная трактовка.
    assert_eq!(
        verdict.terminal,
        Some(Terminal::StoredOnNode),
        "принятая нодой заливка обязана читаться как «лежит на ноде», а не как \
         доставка: адресат в этой сцене не появлялся вовсе"
    );
    assert_eq!(
        verdict.outbox_status,
        Some(min_store::outbox::Status::StoredOnNode),
        "и в БД та же правда, иначе повтор пойдёт по ложному следу"
    );

    // `PROP-UPLOAD-REPEATS-STORED-ENVELOPE`: конверт, который нода уже приняла
    // на хранение, не имеет права уехать второй раз. Утверждение — про
    // ПОСЛЕДОВАТЕЛЬНОСТЬ, а не про счётчик: `stored_for_bob == 1` выше не
    // различает повтор, если нода дедуплицирует его у себя, а трафик и работа
    // отправителя при этом потрачены.
    let sendings = verdict
        .statuses
        .iter()
        .filter(|s| s.as_str() == "Sending")
        .count();
    assert_eq!(
        sendings, 1,
        "конверт уезжает РОВНО один раз; вся последовательность: {:?}",
        verdict.statuses
    );
}
