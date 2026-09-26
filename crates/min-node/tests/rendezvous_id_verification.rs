// SPDX-License-Identifier: Apache-2.0
//! NET-RENDEZVOUS item 2 (§3.8.4 п.6): `min-cli run --server --expect-id`
//! опирается на [`resolve_via_path_request_with_retries`] — тот же механизм,
//! которым `min send --to` без `--to-pub` уже резолвит публичный ключ
//! получателя. Этот тест проверяет сам механизм на реальном TCP, а не только
//! то, что `min-cli` его вызывает: путь через одиночный `TcpAnnounceClient`
//! (а не полный `node_loop`) нигде в остальном тест-парке не покрыт —
//! `path_request_answer_2node.rs` проверяет ту же станцию-ответчика, но
//! резолвер со стороны клиента там не участвует.
//!
//! ## Сценарий
//!
//! Bob поднят полным `node_loop` (единственный способ ответить на
//! PathRequest собственным self-announce'ом — эта логика внутри node_loop, а
//! не в `TcpAnnounceClient`). Периодический self-announce заглушён
//! (`self_interval_secs` = 1 час), иначе тест позеленел бы и без
//! PathRequest-ответа — та же изоляция, что в `path_request_answer_2node.rs`.
//!
//! Alice — голый `TcpAnnounceClient::connect`, ровно то, чем `min-cli`
//! пользуется в `run_client`/`send`, а не `node_loop`.
//!
//! Два случая:
//! - `id` совпадает с dest_hash Bob'а → резолвится, вернувшийся
//!   `PublicIdentity` соответствует его identity.
//! - `id` — случайный, никем не занятый hash → таймаут (fail-closed): именно
//!   это `run_client` превращает в отказ подключения с видимой ошибкой.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::pathfinder::resolve_via_path_request_with_retries;
use min_node::{node_loop, NodeContext};
use min_store::Store;
use min_transport::{serve, TcpAnnounceClient};
use tokio_util::sync::CancellationToken;

mod common;
use common::tmp_db;

/// Заглушить периодический self-announce — см. шапку файла и
/// `path_request_answer_2node.rs::no_periodic_announce_config`.
fn no_periodic_announce_config() -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 3600;
    c
}

/// `PrivateIdentity` намеренно не `Clone` (SEC-4, zeroize) — наружу отдаём
/// только байты публичного ключа, их и сверяем в тесте.
async fn spawn_bob() -> (
    String,
    [u8; 64],
    [u8; min_identity::ADDRESS_LEN],
    CancellationToken,
) {
    let bob = PrivateIdentity::generate();
    let bob_pub_bytes = bob.public().to_bytes();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest_hash = bob_lxmf.hash;

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let bob_addr = server.local_addr.to_string();
    let store_b = Store::open(tmp_db("rendezvous-bob"), None).unwrap();
    let cancel_b = CancellationToken::new();
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: store_b,
        seconds: 0,
        config: no_periodic_announce_config(),
        events_tx: None,
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    tokio::spawn(async move { node_loop(server, ctx_b).await });

    (bob_addr, bob_pub_bytes, bob_dest_hash, cancel_b)
}

/// Успешный случай: `id` из ссылки совпадает с тем, кто ответил.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expect_id_matching_dest_resolves_and_verifies() {
    let (bob_addr, bob_pub_bytes, bob_dest_hash, cancel_b) = spawn_bob().await;

    let mut alice_client = TcpAnnounceClient::connect(&bob_addr, None)
        .await
        .expect("alice connect");

    let resolved = resolve_via_path_request_with_retries(
        &mut alice_client,
        bob_dest_hash,
        Duration::from_secs(3),
    )
    .await
    .expect("id из ссылки должен подтвердиться path-response'ом от Bob'а");

    // Справка об исполнении: сверка не по факту Ok(_), а по конкретному
    // содержимому — вернувшийся ключ должен быть ИМЕННО ключом Bob'а, не
    // просто "какой-то верифицированный announce".
    assert_eq!(
        resolved.to_bytes(),
        bob_pub_bytes,
        "резолвнутый identity должен совпадать с identity Bob'а"
    );

    cancel_b.cancel();
}

/// Fail-closed случай: `id` не принадлежит никому на связи → таймаут, не
/// тихое "продолжаем без проверки". Именно это `run_client` превращает в
/// `anyhow::bail!` ("узел не подтверждён").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expect_id_for_unrelated_dest_times_out() {
    let (bob_addr, _bob, _bob_dest_hash, cancel_b) = spawn_bob().await;

    let mut alice_client = TcpAnnounceClient::connect(&bob_addr, None)
        .await
        .expect("alice connect");

    // Hash, для которого никто на линии не отвечает: не dest Bob'а, и Bob не
    // relay'ит announce'ы третьих лиц в этом сценарии (их и нет).
    let unrelated_hash = [0x42u8; min_identity::ADDRESS_LEN];

    let result = resolve_via_path_request_with_retries(
        &mut alice_client,
        unrelated_hash,
        Duration::from_millis(500),
    )
    .await;

    assert!(
        result.is_err(),
        "не относящийся к делу id обязан не подтвердиться, а не тихо пройти"
    );

    cancel_b.cancel();
}
