// SPDX-License-Identifier: Apache-2.0
//! SEC-5: при `verified=false` plaintext-поля LxmfOutcome (content/title/
//! reply_quote/image/files) НЕ пробрасываются наверх caller'у. Сохраняется
//! только metadata (source_hash/timestamp/verified=false) — caller видит
//! «пришло unverified от X», но не его тело. Защита от content-injection
//! якобы от контакта (активный MITM до шифрования announce).
//!
//! Сценарий: у ноды ЕСТЬ проверенный ключ на адрес отправителя, но подпись
//! пришедшего сообщения к нему не сходится ⇒ `verified=false`. Без SEC-5 fix
//! content ушёл бы наверх.
//!
//! `A5-UNKNOWN-SOURCE-DROPS-GROUP-MSG`: раньше сцена собиралась ПУСТОЙ
//! `PathTable` — «отправителя не знаем вовсе». Этот случай до SEC-5 больше не
//! доходит: непроверяемого отправителя приём **придерживает** до привязки
//! (`handlers.rs`, ветка `needs_bundle`), иначе групповое сообщение
//! уничтожалось молча — замер 3 срыва из 20. Предмет теста от этого не
//! сдвинулся, а стал точнее: SEC-5 защищает от content-injection якобы от
//! контакта, то есть ровно от случая «ключ у нас есть, подпись чужая».

use min_crypto::encrypt as identity_encrypt;
use min_identity::ADDRESS_LEN;
use min_identity::{Destination, PrivateIdentity};
use min_node::config::PropagationConfig;
use min_node::handlers::handle_incoming_data;
use min_node::propagation::PropagationGate;
use min_packet::{DataPacket, CONTEXT_NONE};
use min_path::PathTable;
use min_store::Store;

/// Нода БЕЗ анти-спама (`enforce_stamps = false`) — валидная прод-конфигурация,
/// а не тестовая лазейка: эти тесты про диспетчеризацию и replay, не про оплату
/// входа. Сам `PKT-F10b` проверяется в `propagation_stamp.rs`.
fn no_stamp_gate() -> PropagationGate {
    PropagationGate::from_config(&PropagationConfig {
        enforce_stamps: false,
        ..Default::default()
    })
}

fn prop_datapacket(
    node: &PrivateIdentity,
    node_lxmf_hash: [u8; ADDRESS_LEN],
    plaintext: &[u8],
) -> DataPacket {
    let envelope = identity_encrypt(&node.public(), plaintext);
    DataPacket::new(node_lxmf_hash, envelope, CONTEXT_NONE)
}

#[test]
fn unverified_lxmf_strips_content_and_attachments() {
    let store = Store::open_in_memory().unwrap();
    let node = PrivateIdentity::generate();
    let node_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();

    // Alice подписывает сообщение, а в PathTable на ЕЁ адресе лежит проверенный
    // ключ mallory — состояние «ключ на этот адрес у нас есть, подпись к нему
    // не сходится». Это и есть подделка под контакт (для verified=true путь
    // сравнения см. recipient_lxmf_* тесты в propagation_node.rs).
    let alice = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let mallory = PrivateIdentity::generate();
    let mut table = PathTable::new();
    table.record(
        &min_packet::AnnouncePacket::build(&alice, &alice_lxmf, [0x42; 10], b""),
        mallory.public(),
    );
    assert!(
        table
            .get(&alice_lxmf.hash)
            .is_some_and(|e| e.public_identity.is_pq_bound()),
        "заготовка теста: ключ обязан быть привязанным, иначе сработает \
         удержание, а не SEC-5"
    );

    let raw = min_lxmf::build_with_ttl(
        &alice,
        node_lxmf.hash,
        1700.0,
        b"forged-content-bytes",
        None,
    );

    let pkt = prop_datapacket(&node, node_lxmf.hash, &raw);
    let out = handle_incoming_data(
        min_node::Clock::real(),
        &pkt,
        &node,
        &node_lxmf.hash,
        None, // delivery-dest, не propagation
        &table,
        Some(&store),
        true, // FT-net4: background_delivery (store не залочен в тесте)
        &no_stamp_gate(),
        &mut min_node::nonce_cache::NonceTracker::new(),
    );

    let lxmf = out.lxmf.expect("LxmfOutcome эмитится и для unverified");
    assert!(
        !lxmf.verified,
        "подпись не сходится с ключом ⇒ verified=false"
    );
    // Metadata сохранены (caller-aware что пришло от X). source_hash =
    // delivery-dest отправителя (python-LXMF compat), не identity-hash.
    assert_eq!(
        lxmf.source_hash,
        Destination::single_input(&alice.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash,
    );
    assert_eq!(lxmf.timestamp, 1700.0);
    // SEC-5 strip: plaintext-поля пусты.
    assert!(lxmf.content.is_empty(), "content stripped");
    assert!(lxmf.title.is_empty(), "title stripped");
    assert!(lxmf.reply_quote.is_none(), "reply_quote stripped");
    assert!(lxmf.image.is_none(), "image stripped");
    assert!(lxmf.files.is_empty(), "files stripped");
    // Inbox-инсёрта тоже нет (unverified branch не вызывает inbox_insert).
    assert!(store.inbox_list(10).unwrap().is_empty());
}
