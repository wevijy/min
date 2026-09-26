// SPDX-License-Identifier: Apache-2.0
//! ANNOUNCE-A3b capstone: **два полных `node_loop`'а подтягивают PQ-бандл по
//! Link'у и привязывают его к адресу.**
//!
//! A3a доказал кодек юнит-тестами; здесь проверяется то, что юнит-тест
//! проверить не может — что механизм работает поверх живого узла: команда →
//! `LinkRequest` → `LinkProof` → запрос 26 Б отдельным Link-контекстом →
//! ответ 6915 Б Resource'ом (чанки + ARQ) → проверка против адреса (S8c) →
//! запись в `known_destinations`.
//!
//! **Оба узла молчат в эфир** (`announce.rate_cap_percent = 0`) — это не
//! удобство теста, а модель мира после слима (A5): PQ-ключи из визитки узнать
//! нельзя, единственный источник — бандл по запросу. Без этого Алиса выучила бы
//! ML-DSA-ключ Боба из его же announce, и тест доказывал бы не тот путь.
//!
//! Honest-boundary: «провод» = mock-BLE пара (mpsc + фрагментация), радио — 2
//! физических устройства. Крипто, кодеки и вся проводка узла здесь настоящие.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, PublicIdentity};
use min_node::config::Config;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::known_dest::KnownDest;
use min_store::Store;
use min_transport::{mock_ble_pair, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// Узел, который не шлёт announce: cap = 0% полосы ⇒ `can_send` всегда false.
fn silent_config() -> Config {
    let mut c = Config::default();
    c.announce.rate_cap_percent = 0.0;
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pq_bundle_pull_2node_binds_peer_against_address() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest_hash = bob_lxmf.hash;
    let bob_identity_hash = bob_lxmf.identity_hash;
    let bob_mldsa_pub = bob.mldsa_public_bytes();
    let (_bob_dk, bob_seed_ek) =
        min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
    // Core-only взгляд на Боба: то, что даёт слим-визитка (X25519‖Ed25519).
    let bob_core = PublicIdentity::from_bytes(&bob.public().to_bytes()).unwrap();
    assert!(!bob_core.is_pq_bound());

    let pair = mock_ble_pair();

    // --- node-B (отвечающий) ---
    let b_db = tmp_db("b");
    let store_b = Store::open(&b_db, None).unwrap();
    let cancel_b = CancellationToken::new();
    let (evb_tx, _evb_rx) = mpsc::channel::<NodeEvent>(256);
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

    // --- node-A (запрашивающий): знает Боба ТОЛЬКО core-only ---
    let a_db = tmp_db("a");
    let store_a = Store::open(&a_db, None).unwrap();
    store_a
        .known_dest_upsert(&KnownDest {
            dest_hash: bob_dest_hash,
            identity_pub: bob_core.stored_bytes(),
            next_hop: None,
            hops: 0,
            last_seen_ms: min_store::now_ms(),
            prekey: None,
        })
        .unwrap();
    assert!(
        !store_a
            .known_dest_get(bob_dest_hash)
            .unwrap()
            .unwrap()
            .is_pq_bound(),
        "стартовое состояние Алисы: путь знаем, PQ-ключей нет"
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

    cmd_tx
        .send(NodeCommand::RequestPqBundle {
            dest_hash: bob_dest_hash,
        })
        .await
        .unwrap();

    let bound = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::PqBundleBound { dest_hash }) => break dest_hash,
                Some(NodeEvent::PqBundleFailed { dest_hash, reason }) => {
                    panic!(
                        "подтяжка провалилась для {}: {reason}",
                        hex::encode(dest_hash)
                    )
                }
                Some(_) => continue,
                None => panic!("события node-A закрылись до PqBundleBound"),
            }
        }
    })
    .await
    .expect("Алиса должна привязать PQ-бандл Боба");
    assert_eq!(bound, bob_dest_hash);

    // S4: знакомство двухступенчатое. `PqBundleBound` = часть А (адрес стал
    // проверяемым, сессию поднимать можно), а офлайновый пре-ключ приезжает
    // частью Б следом — её и ждём, иначе проверка ниже гонялась бы с фоновой
    // подтяжкой и падала бы «иногда».
    let prekey_bound = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::PqPrekeyBound { dest_hash }) => break dest_hash,
                Some(NodeEvent::PqBundleFailed { dest_hash, reason }) => {
                    panic!(
                        "подтяжка части Б провалилась для {}: {reason}",
                        hex::encode(dest_hash)
                    )
                }
                Some(_) => continue,
                None => panic!("события node-A закрылись до PqPrekeyBound"),
            }
        }
    })
    .await
    .expect("Алиса должна привязать офлайновый пре-ключ Боба (часть Б)");
    assert_eq!(prekey_bound, bob_dest_hash);

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), join_a).await;
    let _ = tokio::time::timeout(Duration::from_secs(10), join_b).await;

    // Итог на диске: пир перестал быть core-only, и ключи — ИМЕННО Боба.
    // Событие само по себе этого не доказывает: оно говорит «проверка прошла»,
    // а переживёт ли результат рестарт — вопрос к записи.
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
    let reopened = Store::open(&a_db, None).unwrap();
    let row = reopened.known_dest_get(bob_dest_hash).unwrap().unwrap();
    assert!(row.is_pq_bound(), "запись о Бобе должна стать bound");
    assert_eq!(
        row.prekey,
        Some(min_store::known_dest::PeerPrekey {
            x25519_pub: bob_spk.x25519_pub,
            mlkem_ek: bob_spk.mlkem_ek.to_vec(),
            valid_until: bob_spk.valid_until,
        }),
        "офлайн пре-ключ Боба сохранён (вход для PQ-конверта, P3-C)"
    );
    let stored = PublicIdentity::from_stored_bytes(&row.identity_pub).unwrap();
    assert_eq!(
        stored.mldsa_public(),
        Some(&bob_mldsa_pub),
        "сохранён ML-DSA-ключ Боба"
    );
    // Замыкание уравнения адреса: сохранённая identity пересчитывается в тот
    // самый адрес, бандл которого мы просили.
    assert_eq!(stored.hash(), bob_identity_hash);
}
