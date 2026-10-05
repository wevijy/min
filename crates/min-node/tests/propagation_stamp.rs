// SPDX-License-Identifier: Apache-2.0
//! `PKT-F10b`: оплата входа в propagation-очередь, проверенная на РЕАЛЬНОМ
//! пути приёма — `handle_incoming_link_data` по Link'у с `target_kind =
//! Propagation`.
//!
//! Юниты в `min_node::propagation::ingest_policy_tests` проверяют саму
//! политику; здесь проверяется её проводка, а именно то, чего юнит увидеть не
//! может: решение «этот загружающий впущен» берётся из реестра сессий, куда
//! ключ попадает только через `LINKIDENTIFY`. Разъедься эти две половины —
//! нода либо требовала бы работу с впущенного, либо (хуже) пускала бы даром
//! любого, кто просто назвался.

use std::time::Instant;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::PropagationConfig;
use min_node::handlers::handle_incoming_link_data;
use min_node::link_state::{LinkRegistry, LinkRole, LinkSession, LinkState, LinkTargetKind};
use min_node::nonce_cache::NonceTracker;
use min_node::propagation::PropagationGate;
use min_packet::{DataPacket, CONTEXT_NONE};
use min_store::Store;
use zeroize::Zeroizing;

const LINK_ID: [u8; 16] = [0x5A; 16];
const KEY: [u8; 64] = [0x3C; 64];
/// Стоимость для тестов: перебор обязан укладываться в миллисекунды.
/// Продуктовая (13) мерится отдельно — здесь проверяется механизм.
const COST: u32 = 4;

/// Сессия propagation-Link'а. `verified_identity` = то, что доказал
/// `LINKIDENTIFY`; `None` — загружающий анонимен.
fn session(verified_identity: Option<[u8; 64]>) -> LinkSession {
    let now = Instant::now();
    LinkSession {
        link_id: LINK_ID,
        derived_key: Zeroizing::new(KEY),
        role: LinkRole::Responder,
        target_kind: LinkTargetKind::Propagation,
        state: LinkState::Active,
        activated_at: now,
        last_inbound: now,
        last_keepalive_sent: None,
        awaiting_reply_since: None,
        verified_identity,
        rtt: None,
        responder_lp_wire: None,
        source: None,
        pq: Default::default(),
    }
}

fn link_packet(envelope: &[u8]) -> DataPacket {
    let encrypted =
        min_crypto::seal_link(&KEY, &LINK_ID, LinkRole::Responder.rx_dir(), 0, envelope);
    DataPacket::new_for_link(LINK_ID, encrypted, CONTEXT_NONE)
}

fn recipient() -> (PrivateIdentity, [u8; ADDRESS_LEN]) {
    let bob = PrivateIdentity::generate();
    let dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    (bob, dest)
}

/// Статические пре-ключи получателя — ровно то, что отправитель узнаёт из
/// PQ-бандла: долговременный X25519 + детерминированный ML-KEM ek.
fn prekeys_of(bob: &PrivateIdentity) -> ([u8; 32], [u8; 1568]) {
    let (_dk, ek) = min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
    (bob.public().encryption_pub_bytes(), ek)
}

fn unstamped(bob: &PrivateIdentity, dest: [u8; ADDRESS_LEN], body: &[u8]) -> Vec<u8> {
    let (x25519, ek) = prekeys_of(bob);
    min_ratchet::offline_envelope::seal_offline_envelope(&dest, &x25519, &ek, body)
        .expect("seal ver=3")
}

fn stamped(bob: &PrivateIdentity, dest: [u8; ADDRESS_LEN], body: &[u8]) -> Vec<u8> {
    let (x25519, ek) = prekeys_of(bob);
    let mut envelope = min_ratchet::offline_envelope::seal_offline_envelope_stamped_body(
        &dest, &x25519, &ek, body,
    )
    .expect("seal ver=4 body");
    let material = min_node::stamp::envelope_stamp_material(&envelope);
    envelope.extend_from_slice(&min_node::stamp::generate_envelope_stamp(&material, COST));
    envelope
}

fn enforcing_gate(allow: Vec<String>) -> PropagationGate {
    PropagationGate::from_config(&PropagationConfig {
        enabled: true,
        enforce_stamps: true,
        stamp_cost: COST,
        allow_unstamped_from: allow,
        ..Default::default()
    })
}

/// Прогнать конверт по Link-пути и вернуть длину очереди получателя.
fn ingest_over_link(
    envelope: &[u8],
    verified_identity: Option<[u8; 64]>,
    gate: &PropagationGate,
    dest: &[u8; ADDRESS_LEN],
) -> usize {
    let store = Store::open_in_memory().unwrap();
    let mut reg = LinkRegistry::new();
    let _ = reg.insert(session(verified_identity));
    let mut nonce_tracker = NonceTracker::new();

    handle_incoming_link_data(
        min_node::Clock::real(),
        &link_packet(envelope),
        &mut reg,
        Some(&store),
        &mut nonce_tracker,
        1000,
        gate,
    );
    store.propagation_list_for_dest(dest).unwrap().len()
}

/// Незнакомец без штампа — в очередь не попадает. Это и есть весь `PKT-F10b`:
/// до него нода принимала всё, что дошло по Link'у.
#[test]
fn anonymous_unstamped_upload_is_refused_over_link() {
    let (bob, dest) = recipient();
    let envelope = unstamped(&bob, dest, b"free ride over link");
    assert_eq!(
        ingest_over_link(&envelope, None, &enforcing_gate(Vec::new()), &dest),
        0,
        "неоплаченный конверт от анонима не должен занимать место в очереди"
    );
}

/// Тот же путь, тот же аноним, но с оплатой — принимается. Пара с тестом выше
/// разделяет «механизм отвергает неоплаченное» и «механизм отвергает всё».
#[test]
fn anonymous_stamped_upload_is_accepted_over_link() {
    let (bob, dest) = recipient();
    let envelope = stamped(&bob, dest, b"paid over link");
    assert_eq!(
        ingest_over_link(&envelope, None, &enforcing_gate(Vec::new()), &dest),
        1,
        "оплаченный конверт проходит без всякого имени"
    );
}

/// Впущенный оператором ключ грузит без работы — но только потому, что его
/// доказал `LINKIDENTIFY` и он стоит в списке.
#[test]
fn allow_listed_identified_uploader_skips_the_work() {
    let (bob, dest) = recipient();
    let envelope = unstamped(&bob, dest, b"listed uploader");

    let uploader = PrivateIdentity::generate();
    let pubkey64 = uploader.public_bytes();
    let core_hash = min_identity::PublicIdentity::from_bytes(&pubkey64)
        .unwrap()
        .hash();
    let gate = enforcing_gate(vec![hex::encode(core_hash)]);

    assert_eq!(
        ingest_over_link(&envelope, Some(pubkey64), &gate, &dest),
        1,
        "ключ доказан и впущен ⇒ работа не требуется"
    );

    // Тот же ключ, но список пуст — имя само по себе пропуском не является.
    assert_eq!(
        ingest_over_link(
            &envelope,
            Some(pubkey64),
            &enforcing_gate(Vec::new()),
            &dest
        ),
        0,
        "назваться может кто угодно; пускает список, а не факт имени"
    );
}
