// SPDX-License-Identifier: Apache-2.0
//! `PREKEY-NO-USER-SURFACE` + `SIM-OFFLINE-DECLINE-ONLY-COUNTS-PREKEY`:
//! **что видно СНАРУЖИ, пока письмо ждёт адресата, и ПОЧЕМУ оно ждёт.**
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
//! # Одна ось на шесть положений
//!
//! Базовая рука [`Arm::Ready`] — плечо собирается. Каждая из пяти остальных
//! убирает из неё РОВНО ОДИН пререквизит, и вместе они перечисляют все пять
//! причин отказа (`OfflineDecline`):
//!
//! * [`Arm::NoNode`] — нет propagation-ноды в конфиге. Это **дефолт свежего
//!   телефона**: `node_dest_hex` по умолчанию `None`
//!   (`config.rs`), а Android пишет его в `config.toml` только когда
//!   пользователь вручную вставил адрес узла (`NodeConfig.toml`).
//! * [`Arm::NodeUnreachable`] — нода названа адресом, который никто не анонсит.
//! * [`Arm::NodeDeclines`] — нода слышна и сказала визиткой «почту не храню».
//! * [`Arm::RecipientUnknown`] — об адресате не известно ключей.
//! * [`Arm::NoPrekey`] — нода есть, а офлайн пре-ключа адресата нет. Это
//!   случай, который называет запись.
//!
//! Всё остальное у шести рук совпадает, включая TCP-соединение A→C и ожидание
//! propagation-визитки C: снимается один рычаг, а не сцена.
//!
//! Порядок рук — порядок проверок в `offline_target`, и он существен. Причины
//! проверяются цепочкой, ранняя маскирует поздние: чтобы рука `NoPrekey`
//! мерила пре-ключ, все предыдущие пререквизиты обязаны быть на месте.
//!
//! # Что именно меряется
//!
//! Не «дошло ли», а **что узнал наблюдатель за окном** [`OBSERVE`]: полный
//! список `SendStatus`, доехавших до UI-канала по нашему `send_id`; статус
//! строки в БД; **все пять** счётчиков причин отказа. Пять, а не один: ноль в
//! чужой клетке отвечает на вопрос «какая причина» ровно столько же, сколько
//! ненулевое число в своей, и приёмка — «ненулевой ровно один» — без остальных
//! четырёх не формулируется. Базовая рука в наборе обязательна: она
//! показывает, что канал вообще способен доносить разные исходы.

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

mod common;
use common::tmp_db;

/// Окно наблюдения после команды отправки. Базовая рука укладывается в ~4 с
/// (замер соседней сцены `propagation_upload_reject_e2e`), поэтому 12 с — ×3
/// запаса для неё и одновременно больше десяти тиков очереди для отказных:
/// «событий не было» проверяемо только временем.
const OBSERVE: Duration = Duration::from_secs(12);

/// Тестовая цена PoW. Ни одна рука её не платит (`upload_auth = identify`),
/// но нода обязана быть настроена осмысленно.
const UPLOAD_STAMP_COST: u32 = 4;

/// Положение единственного рычага сцены.
///
/// `SIM-OFFLINE-DECLINE-ONLY-COUNTS-PREKEY`: рук стало шесть, по одной на
/// каждую причину отказа плюс базовая. Порядок вариантов — порядок проверок в
/// `offline_target`, и он существен: ранняя причина маскирует поздние, так что
/// «убрать ровно один пререквизит» для поздней руки значит оставить все ранние
/// на месте.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arm {
    /// Базовая: нода настроена, слышна, принимает почту; адресат известен, и
    /// офлайн пре-ключ у него есть.
    Ready,
    /// Из базовой убрана нода — дефолт свежей установки.
    NoNode,
    /// Нода названа адресом, который в сети никто не анонсит.
    NodeUnreachable,
    /// Нода слышна и объявила в визитке, что почту не хранит.
    NodeDeclines,
    /// Об адресате не известно даже ключей — записи в адресной книге нет.
    RecipientUnknown,
    /// Из базовой убран пре-ключ — случай, который называет запись.
    NoPrekey,
}

impl Arm {
    /// Имя счётчика, который рука обязана поднять. `None` у базовой: у неё
    /// плечо собирается, и подниматься не должно ничему.
    fn expected(self) -> Option<&'static str> {
        match self {
            Arm::Ready => None,
            Arm::NoNode => Some("no_node"),
            Arm::NodeUnreachable => Some("node_unreachable"),
            Arm::NodeDeclines => Some("node_declines"),
            Arm::RecipientUnknown => Some("recipient_unknown"),
            Arm::NoPrekey => Some("no_prekey"),
        }
    }
    /// Адрес ноды в конфиге A: настоящий C, никем не анонсированный или никакой.
    fn node_dest_hex(self, real: &str, unheard: &str) -> Option<String> {
        match self {
            Arm::NoNode => None,
            Arm::NodeUnreachable => Some(unheard.to_string()),
            _ => Some(real.to_string()),
        }
    }
    /// Хранит ли C чужую почту. Флаг едет в её PN-визитке, поэтому A узнаёт
    /// отказ из эфира, а не из своего конфига.
    fn node_stores_mail(self) -> bool {
        self != Arm::NodeDeclines
    }
    fn recipient_known(self) -> bool {
        self != Arm::RecipientUnknown
    }
    fn prekey_known(self) -> bool {
        self != Arm::NoPrekey
    }
}

/// Пять счётчиков причин на конец окна — в порядке проверок `offline_target`.
type Declines = [(&'static str, u64); 5];

fn declines_of(s: &min_node::MetricsSnapshot) -> Declines {
    [
        ("no_node", s.offline_seal_no_node),
        ("node_unreachable", s.offline_seal_node_unreachable),
        ("node_declines", s.offline_seal_node_declines),
        ("recipient_unknown", s.offline_seal_recipient_unknown),
        ("no_prekey", s.offline_seal_no_prekey),
    ]
}

/// Что узнал наблюдатель за окном.
#[derive(Debug)]
struct Seen {
    /// Все `SendStatus` по нашему `send_id`, по порядку прихода.
    statuses: Vec<&'static str>,
    /// Статус строки очереди у A после окна — то, что переживёт перезапуск.
    outbox_status: Option<min_store::outbox::Status>,
    /// Все пять счётчиков причин на конец окна. Пятью, а не одним, потому
    /// что вопрос руки — «какая причина», и ноль в чужой клетке отвечает на
    /// него ровно столько же, сколько ненулевое число в своей.
    declines: Declines,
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

    // Адрес, который в сети не анонсит никто: рычаг руки `NodeUnreachable`.
    // Личность настоящая, просто её узел не поднят — так путь к ней не
    // появится ни от кого, включая релеи.
    let unheard = Destination::single_input(
        &PrivateIdentity::generate().public(),
        "lxmf",
        &["propagation"],
    )
    .unwrap()
    .hash;

    // --- C: propagation-нода. Рычаг у неё один — хранит ли она почту ---
    let c_db = tmp_db("c");
    let mut c_config = Config::default();
    c_config.announce.self_interval_secs = 1;
    c_config.propagation.enabled = arm.node_stores_mail();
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
    if arm.recipient_known() {
        let s = Store::open(&a_db, None).unwrap();
        let (_bob_dk, bob_ek) =
            min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
        s.known_dest_upsert(&KnownDest {
            dest_hash: bob_dest,
            identity_pub: bob.public().hybrid_bytes().expect("hybrid pub"),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms(),
            prekey: arm
                .prekey_known()
                .then(|| min_store::known_dest::PeerPrekey {
                    x25519_pub: bob.public().encryption_pub_bytes(),
                    mlkem_ek: bob_ek.to_vec(),
                    valid_until: u64::MAX,
                }),
        })
        .unwrap();
    }
    let mut a_config = Config::default();
    a_config.announce.self_interval_secs = 1;
    a_config.propagation.node_dest_hex =
        arm.node_dest_hex(&hex::encode(c_prop.hash), &hex::encode(unheard));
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

    // Ждём визитку C во ВСЕХ руках, включая те, где A на неё не смотрит:
    // снимается рычаг руки, а не готовность сцены. Визитку C шлёт по
    // `my_propagation_dest`, а флаг «храню почту» кладёт в неё содержимым, —
    // поэтому рука `NodeDeclines` ждёт её ровно так же, как базовая.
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

    let declines = declines_of(&metrics.snapshot());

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
        declines,
        stored_for_bob,
    }
}

/// Ровно один счётчик причин ненулевой, и это тот, который назвала рука.
///
/// Обязательная приёмка разложения: остаток означал бы, что отказ ушёл мимо
/// разложения или попал сразу в две клетки. Проверяется на КАЖДОЙ руке,
/// включая базовую, где ненулевых не должно быть вовсе.
fn only_reason(arm: Arm, seen: &Seen) {
    let hot: Vec<&str> = seen
        .declines
        .iter()
        .filter(|(_, n)| *n > 0)
        .map(|(k, _)| *k)
        .collect();
    match arm.expected() {
        None => assert!(
            hot.is_empty(),
            "{arm:?}: плечо собралось, а причины отказа посчитаны: {:?}",
            seen.declines
        ),
        Some(want) => assert_eq!(
            hot,
            vec![want],
            "{arm:?}: ожидалась ровно одна причина `{want}`, счётчики {:?}",
            seen.declines
        ),
    }
}

/// Шесть рук одним блоком: их надо сравнивать друг с другом, а не с числом
/// в голове, поэтому наблюдения печатаются целиком.
///
/// Arms share nothing — each has its own C listener on port 0, its own
/// stores and identities — so they burn their [`OBSERVE`] windows side by
/// side (TASK-181): the scene costs one window, not six.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_letter_is_told_apart_from_one_being_sent() {
    let (ready, no_node, unreachable, declines, unknown, no_prekey) = tokio::join!(
        observe(Arm::Ready),
        observe(Arm::NoNode),
        observe(Arm::NodeUnreachable),
        observe(Arm::NodeDeclines),
        observe(Arm::RecipientUnknown),
        observe(Arm::NoPrekey),
    );

    println!("рука Ready            : {ready:?}");
    println!("рука NoNode           : {no_node:?}");
    println!("рука NodeUnreachable  : {unreachable:?}");
    println!("рука NodeDeclines     : {declines:?}");
    println!("рука RecipientUnknown : {unknown:?}");
    println!("рука NoPrekey         : {no_prekey:?}");

    // --- Контроль: канал доносит РАЗНЫЕ исходы --------------------------
    // Без этой руки совпадение отказных читалось бы как «прибор не смотрит»,
    // а не как «состояния одинаковы».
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

    // --- `PREKEY-NO-USER-SURFACE`: состояние выходит наружу -------------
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

    // --- `SIM-OFFLINE-DECLINE-ONLY-COUNTS-PREKEY`: причина названа -------
    // До разложения ноль в единственном счётчике читался как «плечо не
    // отказывало», хотя отказать оно умеет пятью способами. Теперь у каждой
    // руки своя клетка, и чужие обязаны молчать: ноль в клетке `no_prekey`
    // на руке `NoNode` — это «до пре-ключа не дошли», и перепутать его с
    // «с пре-ключами порядок» нельзя, только если считать все пять.
    only_reason(Arm::Ready, &ready);
    only_reason(Arm::NoNode, &no_node);
    only_reason(Arm::NodeUnreachable, &unreachable);
    only_reason(Arm::NodeDeclines, &declines);
    only_reason(Arm::RecipientUnknown, &unknown);
    only_reason(Arm::NoPrekey, &no_prekey);

    // Ни одна отказная рука не должна донести конверт до ноды — иначе рычаг
    // снял не то, что назван, и счётчик считал бы отказ несостоявшегося плеча.
    for (arm, seen) in [
        ("NoNode", &no_node),
        ("NodeUnreachable", &unreachable),
        ("NodeDeclines", &declines),
        ("RecipientUnknown", &unknown),
        ("NoPrekey", &no_prekey),
    ] {
        assert_eq!(
            seen.stored_for_bob, 0,
            "{arm}: плечо отказало, а конверт всё-таки лёг на ноду: {seen:?}"
        );
    }

    // --- Долговременная половина ----------------------------------------
    // Строка остаётся `in_flight` — статуса «ждём адресата» в `outbox.status`
    // нет и быть не может. Отличает её отметка `waiting_peer_since_ms`,
    // заведённая `OFFLINE-WAIT-NOT-DURABLE`; здесь пришпилен именно статус,
    // потому что рука меряет наружную поверхность, а пару «статус + отметка»
    // разбирают юниты `min-ffi`.
    assert_eq!(
        no_node.outbox_status,
        Some(min_store::outbox::Status::InFlight),
        "статус строки не тот, на котором держится чтение по паре"
    );
    assert_eq!(
        no_prekey.outbox_status,
        Some(min_store::outbox::Status::InFlight),
        "статус строки не тот, на котором держится чтение по паре"
    );
}
