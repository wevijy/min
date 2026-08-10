//! FT-1 — 2-node loopback integ-test для PathRequest-answer + ResolveContact.
//!
//! ## Что проверяем
//!
//! Корневая причина FT-1: контакт, добавленный через QR, несёт только
//! dest_hash (без pub-ключа). Отправитель не может разрешить path/identity
//! получателя, пока не придёт его announce; периодический announce-тик может
//! разойтись по времени с первой отправкой → сообщение парк'ится в MISS →
//! получатель не получает ничего.
//!
//! Фикс (две части, обе здесь):
//! - **ResolveContact** (Alice): broadcast PathRequest к Bob'у при QR-add.
//! - **own-dest PathRequest-answer** (Bob): нода, получив PathRequest на СВОЙ
//!   destination, отвечает self-announce'ом (RNS-семантика). Без этого ответа
//!   PathRequest Alice оставался бы без реакции (раньше: "relay-only, no
//!   response", node.rs).
//!
//! ## Изоляция теста
//!
//! Периодический self-announce заглушён (`self_interval_secs` огромный),
//! чтобы ЕДИНСТВЕННЫЙ способ для Alice узнать Bob'а был — Bob отвечает на
//! PathRequest. Если бы тик работал, тест прошёл бы и без фикса (false-green).
//!
//! ## Сценарий
//!
//! 1. Поднять node-B (server) + node-A (client) поверх loopback-TCP, БЕЗ
//!    периодических announce'ов.
//! 2. Alice шлёт `ResolveContact{bob_dest}` → broadcast PathRequest.
//! 3. Bob получает PathRequest на свой dest → отвечает self-announce'ом.
//! 4. Assert: Alice видит `AnnounceReceived{destination_hash == bob_dest}`
//!    (path HIT) в течение таймаута. Без фикса — timeout (PathRequest без
//!    ответа, тик не сработал).

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{connect_persistent, serve};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn tmp_db(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "min-pra-{tag}-{}-{}",
        std::process::id(),
        min_store::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("messages.db")
}

/// Заглушить периодический self-announce: только PathRequest-answer может
/// доставить announce Bob'а к Alice в окне теста.
fn no_periodic_announce_config() -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 3600;
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn path_request_for_own_dest_triggers_self_announce_reply() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest_hash = bob_lxmf.hash;

    // --- node-B (server) ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let bob_addr = server.local_addr.to_string();
    let store_b = Store::open(tmp_db("b"), None).unwrap();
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
        config: no_periodic_announce_config(),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let join_b = tokio::spawn(async move { node_loop(server, ctx_b).await });
    // Дренируем события Bob'а, чтобы канал не заполнялся.
    let bdrain = tokio::spawn(async move { while evb_rx.recv().await.is_some() {} });

    // Изоляция: дать Bob'у пройти immediate-announce-тик БЕЗ подключённых
    // пиров (0 receivers → skip), чтобы Alice его НЕ услышала. Дальше тик не
    // фаерится 3600s → единственный путь учить Bob'а = PathRequest-answer.
    // `TEST-SLEEP-W2` (замер 2026-08-10): без него 3 из 3 — но это **ложная
    // зелень, а не улика**. Запас держит ИЗОЛЯЦИЮ сцены (см. шапку: если
    // Alice услышит тиковый announce Bob'а, тест пройдёт и без фикса), а
    // снятие меняет предмет теста, а не только его длительность.
    tokio::time::sleep(Duration::from_millis(600)).await;

    // --- node-A (client) ---
    let alice_client = connect_persistent(&bob_addr, None)
        .await
        .expect("alice connect");
    let store_a = Store::open(tmp_db("a"), None).unwrap();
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
        config: no_periodic_announce_config(),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx),
    };
    let join_a = tokio::spawn(async move { node_loop(alice_client, ctx_a).await });

    // Дать обоим нодам подняться + установить TCP-сессию (peer connect).
    // `TEST-SLEEP-W2` (замер 2026-08-10): без него 3 из 3, но снятие
    // отправляет PathRequest в ещё не установленную TCP-сессию — зелень
    // держится на скорости машины, а не на инварианте.
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Alice добавляет Bob'а "по QR": ResolveContact → broadcast PathRequest.
    cmd_tx
        .send(NodeCommand::ResolveContact {
            dest_hash: bob_dest_hash,
        })
        .await
        .expect("send ResolveContact");

    // Assert: Alice узнаёт Bob'а ТОЛЬКО через PathRequest-answer (тик заглушён).
    let saw_bob = async {
        loop {
            match eva_rx.recv().await {
                Some(NodeEvent::AnnounceReceived {
                    destination_hash, ..
                }) if destination_hash == bob_dest_hash => break,
                Some(_) => continue,
                None => panic!("node-A events closed before bob announce"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), saw_bob)
        .await
        .expect("Alice должна узнать Bob'а через PathRequest-answer");

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = join_a.await;
    let _ = join_b.await;
    bdrain.abort();
}
