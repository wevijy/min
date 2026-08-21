//! `PREKEY-NO-USER-SURFACE`: **что видно СНАРУЖИ, пока письмо ждёт адресата.**
//!
//! Запись бэклога говорит: «пре-ключа нет, письмо ждёт возвращения адресата»
//! видно только в логе и счётчике `offline_seal_no_prekey`, а наружу это
//! обычный `Queued`. Прибор проверяет ровно это утверждение и заодно — цену
//! той формулировки, в которой оно сказано.
//!
//! # Сцена
//!
//! Взята готовая двухузловая сцена `propagation_upload_reject_e2e`: A —
//! клиент, C — propagation-нода (впустила A в `allow_unstamped_from`, чтобы
//! PoW не участвовал в замере), B — адресат, которого в сети НЕТ ни разу.
//! Единственный путь сообщения — офлайн-плечо, и оно либо собирается, либо
//! честно отказывается.
//!
//! # Одна ось на три положения
//!
//! Базовая рука [`Arm::Ready`] — плечо собирается. Каждая из двух других
//! убирает из неё РОВНО ОДИН пререквизит:
//!
//! * [`Arm::NoNode`] — нет propagation-ноды в конфиге. Это **дефолт свежего
//!   телефона**: `node_dest_hex` по умолчанию `None`
//!   (`config.rs`), а Android пишет его в `config.toml` только когда
//!   пользователь вручную вставил адрес узла (`NodeConfig.toml`).
//! * [`Arm::NoPrekey`] — нода есть, а офлайн пре-ключа адресата нет. Это
//!   случай, который называет запись.
//!
//! Всё остальное у трёх рук совпадает, включая TCP-соединение A→C и ожидание
//! propagation-визитки C: снимается конфиг клиента, а не сцена.
//!
//! # Что именно меряется
//!
//! Не «дошло ли», а **что узнал наблюдатель за окном** [`OBSERVE`]: полный
//! список `SendStatus`, доехавших до UI-канала по нашему `send_id`; статус
//! строки в БД; значение счётчика `offline_seal_no_prekey`. Ноль без
//! различителя читался бы как «такого не бывает», поэтому базовая рука в
//! наборе обязательна: она показывает, что канал вообще способен доносить
//! разные исходы.

// Печать в stdout/stderr здесь — НАЗНАЧЕНИЕ файла (бинарь/пример/тест), а не
// отладочный след. Правило «в библиотеке только tracing» (workspace-линт
// print_stdout) к нему не относится, поэтому снято адресно, а не глобально.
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

/// Окно наблюдения после команды отправки. Базовая рука укладывается в ~4 с
/// (замер соседней сцены `propagation_upload_reject_e2e`), поэтому 12 с — ×3
/// запаса для неё и одновременно больше десяти тиков очереди для отказных:
/// «событий не было» проверяемо только временем.
const OBSERVE: Duration = Duration::from_secs(12);

/// Тестовая цена PoW. Ни одна рука её не платит (`upload_auth = identify`),
/// но нода обязана быть настроена осмысленно.
const UPLOAD_STAMP_COST: u32 = 4;

fn tmp_db(tag: &str) -> std::path::PathBuf {
    // `TEST-TMPDB-TAG-IS-ROLE-NOT-ARM`: роль узла — не различитель. Руки
    // сцены живут в одном процессе, `pid` у них общий, `now_ms` совпадает под
    // нагрузкой. Счётчик уникален внутри процесса и потому чинит именно это.
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "min-offline-surface-{tag}-{}-{}-{}",
        std::process::id(),
        min_store::now_ms(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("messages.db")
}

/// Положение единственного рычага сцены.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arm {
    /// Базовая: нода настроена и слышна, офлайн пре-ключ адресата известен.
    Ready,
    /// Из базовой убрана нода — дефолт свежей установки.
    NoNode,
    /// Из базовой убран пре-ключ — случай, который называет запись.
    NoPrekey,
}

impl Arm {
    fn node_configured(self) -> bool {
        self != Arm::NoNode
    }
    fn prekey_known(self) -> bool {
        self != Arm::NoPrekey
    }
}

/// Что узнал наблюдатель за окном.
#[derive(Debug)]
struct Seen {
    /// Все `SendStatus` по нашему `send_id`, по порядку прихода.
    statuses: Vec<&'static str>,
    /// Статус строки очереди у A после окна — то, что переживёт перезапуск.
    outbox_status: Option<min_store::outbox::Status>,
    /// Счётчик `offline_seal_no_prekey` на конец окна.
    no_prekey_counter: u64,
    /// Сколько конвертов для B легло в очередь ноды C.
    stored_for_bob: usize,
}

/// Имя варианта — сравнивать наблюдения, а не разбирать полезную нагрузку.
fn name(s: &SendStatus) -> &'static str {
    match s {
        SendStatus::Queued => "Queued",
        SendStatus::Resolving => "Resolving",
        SendStatus::Sending => "Sending",
        SendStatus::StoredOnNode => "StoredOnNode",
        SendStatus::WaitingForPeer => "WaitingForPeer",
        SendStatus::Delivered { .. } => "Delivered",
        SendStatus::Failed { .. } => "Failed",
    }
}

async fn observe(arm: Arm) -> Seen {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let node = PrivateIdentity::generate();

    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest = bob_lxmf.hash;
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let c_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let c_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"]).unwrap();

    let alice_core_hash = PublicIdentity::from_bytes(&alice.public_bytes())
        .unwrap()
        .hash();

    // --- C: propagation-нода, одинаковая во всех трёх руках ---
    let c_db = tmp_db("c");
    let mut c_config = Config::default();
    c_config.announce.self_interval_secs = 1;
    c_config.propagation.enabled = true;
    c_config.propagation.enforce_stamps = true;
    c_config.propagation.stamp_cost = UPLOAD_STAMP_COST;
    c_config.propagation.allow_unstamped_from = vec![hex::encode(alice_core_hash)];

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

    // --- A: клиент. Знает B по визитке; пре-ключ — рычаг. ---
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
            mlkem_prekey: arm.prekey_known().then(|| bob_ek.to_vec()),
        })
        .unwrap();
    }
    let mut a_config = Config::default();
    a_config.announce.self_interval_secs = 1;
    a_config.propagation.node_dest_hex = arm.node_configured().then(|| hex::encode(c_prop.hash));
    a_config.propagation.upload_auth = UploadAuth::Identify;
    a_config.outbox.tick_interval_secs = 1;
    a_config.outbox.unacked_deadline_secs = 1;
    a_config.outbox.offline_handoff_after_attempts = 0;

    let cancel_a = CancellationToken::new();
    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(8);
    let metrics = Arc::new(Metrics::default());
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: Store::open(&a_db, None).unwrap(),
        seconds: 0,
        config: a_config,
        events_tx: Some(EventSink::test(eva_tx).with_metrics(metrics.clone())),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let a_client = connect_persistent(&c_addr, None)
        .await
        .expect("A connect to C");
    let ja = tokio::spawn(async move { node_loop(a_client, ctx_a).await });

    // Ждём визитку C во ВСЕХ руках, включая ту, где нода не в конфиге:
    // снимается конфиг клиента, а не готовность сцены.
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

    let send_id = "offline-surface-1".to_string();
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

    // Окно выжигается ЦЕЛИКОМ во всех руках: «больше ничего не пришло» —
    // утверждение о времени, и обрывать его на первом статусе нельзя.
    let mut statuses: Vec<&'static str> = Vec::new();
    let deadline = tokio::time::Instant::now() + OBSERVE;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, eva_rx.recv()).await {
            Ok(Some(NodeEvent::SendReceipt {
                send_id: got,
                status,
            })) if got == send_id => {
                statuses.push(name(&status));
            }
            Ok(Some(_)) => continue,
            Ok(None) => break,
            Err(_) => break,
        }
    }

    let no_prekey_counter = metrics.snapshot().offline_seal_no_prekey;

    cancel_a.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), ja).await;
    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;

    let outbox_status = Store::open(&a_db, None)
        .unwrap()
        .outbox_get_by_send_id(&send_id)
        .expect("outbox_get_by_send_id")
        .map(|e| e.status);

    let stored_for_bob = Store::open(&c_db, None)
        .unwrap()
        .propagation_list_for_dest(&bob_dest)
        .expect("propagation_list_for_dest")
        .len();

    Seen {
        statuses,
        outbox_status,
        no_prekey_counter,
        stored_for_bob,
    }
}

/// Три руки одним блоком: их надо сравнивать друг с другом, а не с числом
/// в голове, поэтому наблюдения печатаются целиком.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_letter_is_told_apart_from_one_being_sent() {
    let ready = observe(Arm::Ready).await;
    let no_node = observe(Arm::NoNode).await;
    let no_prekey = observe(Arm::NoPrekey).await;

    println!("рука Ready     : {ready:?}");
    println!("рука NoNode    : {no_node:?}");
    println!("рука NoPrekey  : {no_prekey:?}");

    // --- Контроль: канал доносит РАЗНЫЕ исходы --------------------------
    // Без этой руки совпадение двух отказных читалось бы как «прибор не
    // смотрит», а не как «состояния одинаковы».
    assert!(
        ready.statuses.contains(&"StoredOnNode"),
        "базовая рука обязана донести исход собравшегося плеча: {ready:?}"
    );
    assert!(
        ready.stored_for_bob >= 1,
        "и конверт обязан реально лечь на ноду, иначе базовая рука бутафорская: {ready:?}"
    );
    assert!(
        !ready.statuses.contains(&"WaitingForPeer"),
        "плечо собралось — ждать нечего; иначе статус выдавался бы всем подряд: {ready:?}"
    );

    // --- Собственно правка ---------------------------------------------
    // Рука, которую называет запись бэклога.
    assert!(
        no_prekey.statuses.contains(&"WaitingForPeer"),
        "«пре-ключа нет» обязано выйти наружу, а не только в лог и счётчик: {no_prekey:?}"
    );
    // Рука, которой запись НЕ называет, — и она же стоит по умолчанию на
    // свежем телефоне (`node_dest_hex = None`). До правки обе давали ровно
    // `["Queued"]`, то есть лечение, привязанное к пре-ключу, этой руке не
    // досталось бы вовсе.
    assert!(
        no_node.statuses.contains(&"WaitingForPeer"),
        "«ноды нет» — дефолт установки, и ждёт письмо ровно так же: {no_node:?}"
    );

    // --- Что осталось прежним, и это названо честно ---------------------
    // Счётчик именной: он по-прежнему отвечает ровно за свою причину, и
    // новый статус его не размывает.
    assert!(
        no_prekey.no_prekey_counter > 0,
        "счётчик причины цел: {no_prekey:?}"
    );
    assert_eq!(
        no_node.no_prekey_counter, 0,
        "и не срабатывает на чужой причине: {no_node:?}"
    );
    // Долговременная часть НЕ изменилась: в БД обе руки — `in_flight`,
    // неотличимо от отправляемой строки. Статус транзиентен, историю чата UI
    // поднимает из БД ⇒ после перезапуска пузырь до первого отказа
    // офлайн-плеча снова покажет «в пути». Это граница правки, а не её
    // недосмотр, и она пришпилена здесь, чтобы её нельзя было проглядеть.
    assert_eq!(
        no_node.outbox_status,
        Some(min_store::outbox::Status::InFlight),
        "durable-половина не тронута — см. OFFLINE-WAIT-NOT-DURABLE"
    );
    assert_eq!(
        no_prekey.outbox_status,
        Some(min_store::outbox::Status::InFlight),
        "durable-половина не тронута — см. OFFLINE-WAIT-NOT-DURABLE"
    );
}
