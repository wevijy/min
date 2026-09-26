// SPDX-License-Identifier: Apache-2.0
//! ANNOUNCE-A4 capstone: **отправка сама добывает недостающие PQ-ключи.**
//!
//! A3b проводил бандл по проводу, но только по явной команде. Здесь проверяется
//! то, ради чего механизм строился: Алиса знает Боба ТОЛЬКО core-only (это всё,
//! что даёт слим-визитка после A5), пишет ему обычное 1-1 сообщение — и узел сам
//! проходит цепочку `подтяжка бандла → проверка против адреса (S8c) → MLS-
//! handshake → доставка`, без единого announce в эфире.
//!
//! **Оба узла молчат** (`announce.rate_cap_percent = 0`) — модель мира после
//! слима, а не удобство теста: с толстой визиткой Алиса выучила бы ML-DSA-ключ
//! Боба из эфира, и тест доказывал бы не тот путь.
//!
//! Знание пиров друг о друге засеяно core-only в обе стороны — и подтяжка
//! срабатывает в обе: у Алисы её запускает ОТПРАВКА, у Боба — входящий
//! handshake. Вторая половина не украшение: подпись сверяется через
//! `lxmf_source_hash`, который выводится из полной identity отправителя, а у
//! core-only её пересчитать нельзя. Без подтяжки у Боба сообщение приходило бы
//! неподтверждённым, и SEC-5 срезал бы тело — пустой пузырь вместо письма.
//!
//! Сцена одна ([`run_lazy_pull_scene`]), рук четыре — первые три различаются
//! ТОЛЬКО состоянием отметки намерения у Боба, то есть у отвечающей стороны:
//! отметки нет / она свежая / она старше `PREKEY_WANTED_TTL_MS`. Средняя рука
//! контрольная: без неё «протухшая отметка не тянет часть Б» неотличимо от
//! «гейт не пропускает вообще ничего». Четвёртая (`SIM-AB-SPLIT-NO-CONFIG-LEVER`)
//! держит ту же «отметки нет» руку, но с `pq_bundle_eager_prekey = true` — рычаг
//! для A/B-замера, обходящий гейт целиком, а не сдвигающий его срок годности.
//!
//! Honest-boundary: «провод» = mock-BLE пара (mpsc + фрагментация), радио — 2
//! физических устройства. Крипто, кодеки и вся проводка узла настоящие.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, PublicIdentity};
use min_node::config::Config;
use min_node::node::PREKEY_WANTED_TTL_MS;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::known_dest::KnownDest;
use min_store::Store;
use min_transport::{mock_ble_pair, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::{tmp_db, E2E_STAGE_TIMEOUT};

/// Узел, который не шлёт announce: cap = 0% полосы ⇒ `can_send` всегда false.
fn silent_config() -> Config {
    let mut c = Config::default();
    c.announce.rate_cap_percent = 0.0;
    c
}

/// То же, но с `SIM-AB-SPLIT-NO-CONFIG-LEVER`: часть Б тянется независимо от
/// `prekey_wanted_is_set` — рука A/B-замера, а не продакшн-дефолт.
fn silent_config_eager_prekey() -> Config {
    let mut c = silent_config();
    c.ratchet.pq_bundle_eager_prekey = true;
    c
}

/// Записать пира так, как его знает получатель слим-визитки: адрес и
/// core-ключи, никакого PQ-материала.
fn seed_core_only(store: &Store, peer_pub: &PublicIdentity, dest_hash: [u8; 24]) {
    let core = PublicIdentity::from_bytes(&peer_pub.to_bytes()).unwrap();
    assert!(!core.is_pq_bound());
    store
        .known_dest_upsert(&KnownDest {
            dest_hash,
            identity_pub: core.stored_bytes(),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms(),
            prekey: None,
        })
        .unwrap();
}

/// Сколько ждём у Боба события [`NodeEvent::PqPrekeyBound`] ПОСЛЕ того, как
/// письмо уже доставлено.
///
/// Решение гейта принимается раньше доставки — на привязке части А, — значит к
/// этому моменту запрос части Б либо ушёл в эфир, либо нет, и окно покрывает
/// лишь передачу 5003 Б по mock-BLE. Величина откалибрована рукой «свежая
/// отметка» на той же сцене: она проходит сцену ЦЕЛИКОМ (подтяжка обеих
/// частей, handshake, доставка) за ~2 с, то есть событие успевает прийти ещё
/// до начала этого окна. Отсутствие события в других руках — наблюдение, а не
/// нетерпение.
const PREKEY_BOUND_GRACE: Duration = Duration::from_secs(15);

/// Наблюдаемые исходы сцены — то, чем руки различаются. Всё, что от руки НЕ
/// зависит (доставка, `verified`, привязка части А в обе стороны, часть Б у
/// отправителя), проверяется внутри самой сцены: расхождение там означало бы
/// сломанный механизм целиком, а не сработавший срок годности.
#[derive(Debug)]
struct SceneOutcome {
    /// Часть Б Алисы доехала до Боба — ровно то, что решает гейт.
    bob_stored_alice_prekey: bool,
    /// Событие о привязке пре-ключа у Боба. Наблюдение в реальном времени:
    /// один лишь диск после остановки узлов отвечал бы «ещё не доехало» так же,
    /// как «не запрашивалось».
    bob_prekey_bound_event: bool,
    /// Считается ли отметка намерения Боба живой к концу сцены (по тому же
    /// сроку годности, что и у гейта).
    bob_intent_alive: bool,
}

/// Прогон сцены A4 «отправка сама добывает недостающие ключи» с заданным
/// состоянием отметки намерения У БОБА — то есть у того, кто в этой сцене
/// только отвечает.
///
/// `bob_intent_age_ms`:
/// - `None` — отметки нет вовсе: Боб Алисе никогда не писал;
/// - `Some(age)` — Боб когда-то ей писал, и с тех пор прошло `age`.
///
/// `bob_eager` — `SIM-AB-SPLIT-NO-CONFIG-LEVER`: Боб запущен с
/// `pq_bundle_eager_prekey = true`, то есть обязан тянуть часть Б независимо
/// от `bob_intent_age_ms`.
async fn run_lazy_pull_scene(
    tag: &str,
    bob_intent_age_ms: Option<i64>,
    bob_eager: bool,
) -> SceneOutcome {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_pub = alice.public();
    let bob_pub = bob.public();
    let alice_lxmf = Destination::single_input(&alice_pub, "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob_pub, "lxmf", &["delivery"]).unwrap();
    let alice_dest_hash = alice_lxmf.hash;
    let bob_dest_hash = bob_lxmf.hash;
    let (_bob_dk, bob_seed_ek) =
        min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());

    let pair = mock_ble_pair();

    // --- node-B (адресат): знает Алису core-only ---
    let b_db = tmp_db(&format!("b-{tag}"));
    let store_b = Store::open(&b_db, None).unwrap();
    seed_core_only(&store_b, &alice_pub, alice_dest_hash);
    if let Some(age_ms) = bob_intent_age_ms {
        // Боб когда-то писал Алисе: `note_prekey_intent` оставил отметку с
        // временем ТОГО действия и с тех пор её не трогал.
        store_b
            .prekey_wanted_mark(alice_dest_hash, min_store::now_ms() - age_ms)
            .unwrap();
    }
    let cancel_b = CancellationToken::new();
    // События Боба вычёрпываются в неограниченную очередь С МОМЕНТА СТАРТА и
    // разбираются потом. Прямое чтение `evb_rx` в нужный момент выглядит проще,
    // но пока сцена ждёт события у Алисы (до 60 с), очередь Боба никто не
    // читает: `PqPrekeyBound` — не reliable-событие, `emit` шлёт его
    // `try_send`'ом и при переполнении буфера ДРОПАЕТ. Уронило бы это ровно
    // контрольную руку — ту, что отличает «TTL сработал» от «гейт мёртв».
    let (evb_tx, mut evb_raw) = mpsc::channel::<NodeEvent>(256);
    let (evb_all_tx, mut evb_rx) = mpsc::unbounded_channel::<NodeEvent>();
    let drain_b = tokio::spawn(async move {
        while let Some(ev) = evb_raw.recv().await {
            if evb_all_tx.send(ev).is_err() {
                break;
            }
        }
    });
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: store_b,
        seconds: 0,
        config: if bob_eager {
            silent_config_eager_prekey()
        } else {
            silent_config()
        },
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let transport_b = MultiTransport::new(vec![Iface::Ble(pair.b)]);
    let join_b = tokio::spawn(async move { node_loop(transport_b, ctx_b).await });

    // --- node-A (отправитель): знает Боба ТОЛЬКО core-only ---
    let a_db = tmp_db(&format!("a-{tag}"));
    let store_a = Store::open(&a_db, None).unwrap();
    seed_core_only(&store_a, &bob_pub, bob_dest_hash);
    assert!(
        store_a.known_dest_prekey(bob_dest_hash).unwrap().is_none(),
        "стартовое состояние: офлайн пре-ключа Боба нет"
    );

    let cancel_a = CancellationToken::new();
    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(16);
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: store_a,
        seconds: 0,
        config: silent_config(),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let transport_a = MultiTransport::new(vec![Iface::Ble(pair.a)]);
    let join_a = tokio::spawn(async move { node_loop(transport_a, ctx_a).await });

    // Обычная отправка 1-1 — никаких команд про бандл. Всё остальное узел
    // обязан сделать сам.
    let body = "ключей нет, а письмо дойдёт".as_bytes().to_vec();
    cmd_tx
        .send(NodeCommand::SendLxmf {
            send_id: "a4-lazy-1".to_string(),
            recipient_hash: bob_dest_hash,
            title: Vec::new(),
            content: body.clone(),
            ttl_secs: None,
            reply_quote: None,
            image: None,
            files: Vec::new(),
            channel_id_hex: None,
            rel_from_hex: None,
        })
        .await
        .unwrap();

    // Отправитель: подтяжка обязана случиться САМА, до сессии.
    let bound = tokio::time::timeout(E2E_STAGE_TIMEOUT, async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::PqBundleBound { dest_hash }) => break dest_hash,
                Some(NodeEvent::PqBundleFailed { dest_hash, reason }) => panic!(
                    "подтяжка провалилась для {}: {reason}",
                    hex::encode(dest_hash)
                ),
                Some(NodeEvent::SecureSessionEstablished { dest_hash, .. }) => panic!(
                    "сессия с {} поднялась ДО проверки личности — гейт A4 не сработал",
                    hex::encode(dest_hash)
                ),
                Some(_) => continue,
                None => panic!("события node-A закрылись до PqBundleBound"),
            }
        }
    })
    .await
    .expect("отправка обязана сама подтянуть PQ-бандл адресата");
    assert_eq!(bound, bob_dest_hash);

    // Адресат: сообщение дошло — то есть после подтяжки handshake поднялся сам.
    // `verified` здесь — не косметика, а несущая проверка слайса. Подпись
    // сверяется через `lxmf_source_hash`, который выводится из ПОЛНОЙ identity
    // отправителя; у core-only её пересчитать нельзя, поэтому без подтяжки на
    // стороне Боба сообщение приходило бы неподтверждённым, а SEC-5 срезал бы
    // тело — ровно это и наблюдалось до гейта отвечающего (пустой пузырь).
    //
    // Часть Б у Боба ловится ТУТ ЖЕ: она может привязаться и раньше письма, а
    // цикл ниже иначе съел бы её событие и рука «свежая отметка» читалась бы
    // как «не запрашивал».
    let mut bob_prekey_bound_event = false;
    let received = tokio::time::timeout(E2E_STAGE_TIMEOUT, async {
        loop {
            match evb_rx.recv().await {
                Some(NodeEvent::PqPrekeyBound { dest_hash }) => {
                    bob_prekey_bound_event |= dest_hash == alice_dest_hash;
                }
                Some(NodeEvent::LxmfReceived {
                    source_hash,
                    content,
                    verified,
                    ..
                }) => break (source_hash, content, verified),
                Some(_) => continue,
                None => panic!("события node-B закрылись до LxmfReceived"),
            }
        }
    })
    .await
    .expect("Боб должен получить сообщение после автоматической подтяжки");
    assert_eq!(received.0, alice_dest_hash, "отправитель — Алиса");
    assert_eq!(received.1, body);
    assert!(
        received.2,
        "подпись Алисы проверена — значит Боб успел подтянуть её бандл ДО того, \
         как принял сообщение (иначе SEC-5 срезал бы тело)"
    );

    // Письмо доехало ⇒ гейт части Б у Боба уже отработал (он стоит на привязке
    // части А, то есть строго раньше). Осталось дождаться самой передачи.
    if !bob_prekey_bound_event {
        bob_prekey_bound_event = tokio::time::timeout(PREKEY_BOUND_GRACE, async {
            loop {
                match evb_rx.recv().await {
                    Some(NodeEvent::PqPrekeyBound { dest_hash })
                        if dest_hash == alice_dest_hash =>
                    {
                        break true
                    }
                    Some(_) => continue,
                    None => break false,
                }
            }
        })
        .await
        .unwrap_or(false);
    }

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(10), join_b).await;
    drain_b.abort();

    // Второй гейт слайса: офлайн PQ-путь снабжён. До A4 статический ML-KEM
    // пре-ключ приезжал ТОЛЬКО в толстой визитке; теперь его приносит бандл, и
    // `P3-C` (конверт на propagation-ноду) переживает слим announce.
    // PREKEY-ROTATION S2: the key Alice must hold is Bob's CURRENT slot as his
    // node persisted it — not a key derived from his identity seed.
    let bob_spk = min_ratchet::prekey_rotation::OfflinePrekeyStore::from_bytes(
        &Store::open(&b_db, None)
            .unwrap()
            .own_prekeys_load()
            .unwrap()
            .expect("Bob's node persisted its prekey slots"),
    )
    .unwrap()
    .current();
    assert_ne!(
        bob_spk.mlkem_ek, bob_seed_ek,
        "part B no longer carries the seed-derived key"
    );
    let reopened_a = Store::open(&a_db, None).unwrap();
    let row = reopened_a.known_dest_get(bob_dest_hash).unwrap().unwrap();
    assert!(row.is_pq_bound(), "личность Боба проверена и сохранена");
    assert_eq!(
        row.prekey,
        Some(min_store::known_dest::PeerPrekey {
            x25519_pub: bob_spk.x25519_pub,
            mlkem_ek: bob_spk.mlkem_ek.to_vec(),
            valid_until: bob_spk.valid_until,
        }),
        "офлайн пре-ключ Боба сохранён — вход для PQ-конверта (P3-C)"
    );

    // Симметрия: подтяжка сработала и у отвечающего, причём его никто не
    // просил — триггером был входящий handshake. Проверка переживает рестарт,
    // значит второго контакта бандл стоить не будет.
    let reopened_b = Store::open(&b_db, None).unwrap();
    let row_b = reopened_b.known_dest_get(alice_dest_hash).unwrap().unwrap();
    assert!(
        row_b.is_pq_bound(),
        "Боб проверил личность Алисы по её бандлу, а не по визитке"
    );

    // Обратное направление: Алиса — отправитель, её намерение свежее, часть Б
    // у неё есть (`row.prekey == bob_spk` выше). Это тоже свойство
    // сцены, а не руки: сломайся оно — различие рук стало бы бессмысленным.
    assert!(
        reopened_a
            .prekey_wanted_is_set(bob_dest_hash, min_store::now_ms(), PREKEY_WANTED_TTL_MS)
            .unwrap(),
        "отправка — осознанное действие: намерение по адресату обязано быть отмечено"
    );

    SceneOutcome {
        bob_stored_alice_prekey: row_b.prekey.is_some(),
        bob_prekey_bound_event,
        bob_intent_alive: reopened_b
            .prekey_wanted_is_set(alice_dest_hash, min_store::now_ms(), PREKEY_WANTED_TTL_MS)
            .unwrap(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secure_send_to_core_only_peer_pulls_bundle_then_delivers() {
    // `BUNDLE-B-LAZY-PULL`: здесь симметрия подтяжки КОНЧАЕТСЯ — это гейт
    // слайса, а не побочный эффект. Бобу бандл понадобился ровно чтобы
    // проверить подпись Алисы (`lxmf_source_hash` выводится из полной
    // identity); писать ей он не собирался, и её офлайн пре-ключ не прочтёт
    // никогда — единственный потребитель `known_dest_prekey` это
    // `offline_target`, то есть запечатывание конверта ОТПРАВИТЕЛЕМ.
    //
    // До слайса Боб платил за часть Б 5003 Б на каждое такое знакомство. Здесь
    // это ноль, и ноль — наблюдаемый: `is_pq_bound()` внутри сцены остаётся
    // true, то есть часть А доехала, а не «подтяжка вообще не сработала».
    let out = run_lazy_pull_scene("no-intent", None, false).await;
    assert!(
        !out.bob_stored_alice_prekey,
        "отвечающий подтянул офлайн пре-ключ отправителя — 5003 Б за байты, \
         которые он не прочтёт: гейт `prekey_wanted` не сработал"
    );
    assert!(!out.bob_prekey_bound_event);
    assert!(
        !out.bob_intent_alive,
        "Боб только отвечал на входящее — намерения писать у него не возникало"
    );
}

/// **Контрольная рука** к сроку годности: та же сцена, отметка поставлена
/// только что. Без неё «протухшая отметка не тянет часть Б» неотличимо от
/// «гейт сломан целиком» — ровно так однажды и обнулился «безопасный» фолбэк.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn responder_with_a_fresh_intent_pulls_part_b() {
    let out = run_lazy_pull_scene("fresh-intent", Some(0), false).await;
    assert!(
        out.bob_prekey_bound_event,
        "свежее намерение обязано пропустить часть Б — иначе меряется не срок \
         годности, а сломанный гейт"
    );
    assert!(out.bob_stored_alice_prekey, "часть Б доехала и сохранена");
    assert!(out.bob_intent_alive);
}

/// `PREKEY-WANTED-NEVER-EXPIRES`: Боб писал Алисе однажды — и с тех пор прошло
/// больше срока годности. Отвечая ей теперь, он тянет часть А (нужна подпись)
/// и НЕ тянет часть Б: намерение годичной давности перестало быть намерением.
///
/// До TTL эта отметка стояла вечно, и 5003 Б уходили при КАЖДОЙ новой привязке
/// бандла — а привязка повторяется на каждой смене/пере-проверке личности.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn responder_intent_older_than_the_ttl_no_longer_pulls_part_b() {
    let out = run_lazy_pull_scene("stale-intent", Some(PREKEY_WANTED_TTL_MS + 1), false).await;
    assert!(
        !out.bob_prekey_bound_event,
        "протухшее намерение всё ещё тянет часть Б — срок годности не применён"
    );
    assert!(!out.bob_stored_alice_prekey);
    assert!(
        !out.bob_intent_alive,
        "отметка старше TTL обязана перестать считаться намерением"
    );
}

/// `SIM-AB-SPLIT-NO-CONFIG-LEVER`: та же «no-intent»-рука (Боб Алисе никогда
/// не писал), но Боб запущен с `pq_bundle_eager_prekey = true` — рычаг обязан
/// перекрыть `prekey_wanted_is_set` целиком, а не только сдвинуть срок
/// годности. Без рычага эта рука совпадала бы с
/// `secure_send_to_core_only_peer_pulls_bundle_then_delivers` (часть Б НЕ
/// тянется); различие между двумя прогонами и есть замер лычага.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn responder_with_eager_prekey_config_pulls_part_b_without_any_intent() {
    let out = run_lazy_pull_scene("eager-no-intent", None, true).await;
    assert!(
        out.bob_prekey_bound_event,
        "pq_bundle_eager_prekey обязан тянуть часть Б даже без отметки намерения"
    );
    assert!(out.bob_stored_alice_prekey, "часть Б доехала и сохранена");
    assert!(
        !out.bob_intent_alive,
        "рычаг не должен сам заводить отметку намерения — он обходит гейт, не подделывает его"
    );
}
