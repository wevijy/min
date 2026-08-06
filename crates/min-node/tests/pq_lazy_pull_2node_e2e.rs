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
//! Honest-boundary: «провод» = mock-BLE пара (mpsc + фрагментация), радио — 2
//! физических устройства. Крипто, кодеки и вся проводка узла настоящие.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, PublicIdentity};
use min_node::config::Config;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::known_dest::KnownDest;
use min_store::Store;
use min_transport::{mock_ble_pair, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn tmp_db(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "min-a4-lazy-{tag}-{}-{}",
        std::process::id(),
        min_store::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("messages.db")
}

/// Узел, который не шлёт announce: cap = 0% полосы ⇒ `can_send` всегда false.
fn silent_config() -> Config {
    let mut c = Config::default();
    c.announce.rate_cap_percent = 0.0;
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
            mlkem_prekey: None,
        })
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secure_send_to_core_only_peer_pulls_bundle_then_delivers() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_pub = alice.public();
    let bob_pub = bob.public();
    let alice_lxmf = Destination::single_input(&alice_pub, "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob_pub, "lxmf", &["delivery"]).unwrap();
    let alice_dest_hash = alice_lxmf.hash;
    let bob_dest_hash = bob_lxmf.hash;
    let (_bob_dk, bob_prekey) =
        min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());

    let pair = mock_ble_pair();

    // --- node-B (адресат): знает Алису core-only ---
    let b_db = tmp_db("b");
    let store_b = Store::open(&b_db, None).unwrap();
    seed_core_only(&store_b, &alice_pub, alice_dest_hash);
    let cancel_b = CancellationToken::new();
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: store_b,
        seconds: 0,
        config: silent_config(),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let transport_b = MultiTransport::new(vec![Iface::Ble(pair.b)]);
    let join_b = tokio::spawn(async move { node_loop(transport_b, ctx_b).await });

    // --- node-A (отправитель): знает Боба ТОЛЬКО core-only ---
    let a_db = tmp_db("a");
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
    let bound = tokio::time::timeout(Duration::from_secs(60), async {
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
    let received = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            match evb_rx.recv().await {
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

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(10), join_b).await;

    // Второй гейт слайса: офлайн PQ-путь снабжён. До A4 статический ML-KEM
    // пре-ключ приезжал ТОЛЬКО в толстой визитке; теперь его приносит бандл, и
    // `P3-C` (конверт на propagation-ноду) переживает слим announce.
    let reopened_a = Store::open(&a_db, None).unwrap();
    let row = reopened_a.known_dest_get(bob_dest_hash).unwrap().unwrap();
    assert!(row.is_pq_bound(), "личность Боба проверена и сохранена");
    assert_eq!(
        row.mlkem_prekey.as_deref(),
        Some(&bob_prekey[..]),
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

    // `BUNDLE-B-LAZY-PULL`: и вот здесь симметрия КОНЧАЕТСЯ — это гейт слайса,
    // а не побочный эффект. Бобу бандл понадобился ровно чтобы проверить
    // подпись Алисы (`lxmf_source_hash` выводится из полной identity); писать
    // ей он не собирался, и её офлайн пре-ключ не прочтёт никогда —
    // единственный потребитель `known_dest_prekey` это `offline_target`, то
    // есть запечатывание конверта ОТПРАВИТЕЛЕМ.
    //
    // До слайса Боб платил за часть Б 4963 Б на каждое такое знакомство. Здесь
    // это ноль, и ноль — наблюдаемый: `is_pq_bound()` выше остаётся true, то
    // есть часть А доехала, а не «подтяжка вообще не сработала».
    assert!(
        row_b.mlkem_prekey.is_none(),
        "отвечающий подтянул офлайн пре-ключ отправителя — 4963 Б за байты, \
         которые он не прочтёт: гейт `prekey_wanted` не сработал"
    );
    assert!(
        !reopened_b.prekey_wanted_is_set(alice_dest_hash).unwrap(),
        "Боб только отвечал на входящее — намерения писать у него не возникало"
    );

    // Обратное направление уже проверено выше (`row.mlkem_prekey == bob_prekey`):
    // Алиса — отправитель, её намерение отмечено, часть Б у неё есть.
    assert!(
        reopened_a.prekey_wanted_is_set(bob_dest_hash).unwrap(),
        "отправка — осознанное действие: намерение по адресату обязано быть отмечено"
    );
}
