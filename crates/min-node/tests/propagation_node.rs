//! Шаг 4.5 Phase 2b — propagation NODE ingestion path.
//!
//! Тестирует реальный dispatch `handle_incoming_link_data` по `target_kind`
//! и `0xC0`-batch ingestion в очередь, БЕЗ полного LR/LP-handshake. Handshake
//! покрыт для delivery-пути отдельно; `target_kind`-логика = простая equality
//! в `handle_incoming_link_request`. Сессия конструируется напрямую с
//! известным `derived_key`, payload Token-шифруется этим ключом — точный
//! wire-путь `node_loop` для Link-data.

use std::time::Instant;

use min_crypto::Token;
use min_identity::{Destination, PrivateIdentity};
use min_node::handlers::handle_incoming_link_data;
use min_node::link_state::{
    LinkRegistry, LinkRole, LinkSession, LinkState, LinkTargetKind,
};
use min_packet::{DataPacket, CONTEXT_NONE};
use min_store::Store;

const LINK_ID: [u8; 16] = [0x77; 16];
const KEY: [u8; 64] = [0xCD; 64];

fn session(kind: LinkTargetKind) -> LinkSession {
    let now = Instant::now();
    LinkSession {
        link_id: LINK_ID,
        derived_key: KEY,
        role: LinkRole::Responder,
        target_kind: kind,
        state: LinkState::Active,
        activated_at: now,
        last_inbound: now,
        last_keepalive_sent: None,
    }
}

/// Зашифрованный Link-DataPacket с `0xC0 || msgpack([timebase,[m1,m2]])`.
fn batch_datapacket(messages: &[Vec<u8>]) -> DataPacket {
    let mut plain = vec![0xC0u8];
    plain.extend_from_slice(&min_lxmf::encode_propagation_batch(1700.0, messages));
    let token = Token::from_derived_key(&KEY).unwrap();
    let encrypted = token.encrypt(&plain);
    DataPacket::new_for_link(LINK_ID, encrypted, CONTEXT_NONE)
}

fn two_msgs_for(bob: &PrivateIdentity) -> ([u8; 16], Vec<Vec<u8>>) {
    let alice = PrivateIdentity::generate();
    let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let m1 = min_lxmf::build(&alice, bob_dest, 1.0, b"queued-1");
    let m2 = min_lxmf::build(&alice, bob_dest, 2.0, b"queued-2");
    (bob_dest, vec![m1, m2])
}

/// Propagation-Link: `0xC0`-batch попадает в `propagation_queue`.
#[test]
fn propagation_link_data_ingests_batch() {
    let store = Store::open_in_memory().unwrap();
    let bob = PrivateIdentity::generate();
    let (bob_dest, msgs) = two_msgs_for(&bob);

    let mut reg = LinkRegistry::new();
    reg.insert(session(LinkTargetKind::Propagation));

    handle_incoming_link_data(
        &batch_datapacket(&msgs),
        &mut reg,
        Some(&store),
        1000,
    );

    let q = store.propagation_list_for_dest(&bob_dest).unwrap();
    assert_eq!(q.len(), 2, "оба сообщения должны попасть в очередь");
    // Внутри одной batch received_at_ms одинаков → порядок = transient_id-hash
    // (NOTE-1), не insertion. Проверяем по множеству, не по позиции.
    let payloads: std::collections::HashSet<&Vec<u8>> =
        q.iter().map(|e| &e.payload).collect();
    assert!(payloads.contains(&msgs[0]) && payloads.contains(&msgs[1]));
    assert!(q[0].stamp_value.is_none(), "SEC-2 accept-all → stamp None");

    // Идемпотентность: повторная доставка той же пачки — дедуп по transient_id.
    handle_incoming_link_data(&batch_datapacket(&msgs), &mut reg, Some(&store), 2000);
    assert_eq!(
        store.propagation_list_for_dest(&bob_dest).unwrap().len(),
        2,
        "дубликаты не должны множить очередь"
    );
}

/// Delivery-Link (target_kind=Delivery): тот же payload НЕ ингестится —
/// dispatch обязан различать назначение сессии.
#[test]
fn delivery_link_data_does_not_ingest() {
    let store = Store::open_in_memory().unwrap();
    let bob = PrivateIdentity::generate();
    let (bob_dest, msgs) = two_msgs_for(&bob);

    let mut reg = LinkRegistry::new();
    reg.insert(session(LinkTargetKind::Delivery));

    handle_incoming_link_data(
        &batch_datapacket(&msgs),
        &mut reg,
        Some(&store),
        1000,
    );

    assert!(
        store.propagation_list_for_dest(&bob_dest).unwrap().is_empty(),
        "delivery-link не должен ингестить в propagation-очередь"
    );
}
