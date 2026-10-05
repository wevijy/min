// SPDX-License-Identifier: Apache-2.0
//! Шаг 4.5 Phase 2b — propagation NODE ingestion path.
//!
//! Тестирует реальный dispatch `handle_incoming_link_data` по `target_kind`
//! и `0xC0`-batch ingestion в очередь, БЕЗ полного LR/LP-handshake. Handshake
//! покрыт для delivery-пути отдельно; `target_kind`-логика = простая equality
//! в `handle_incoming_link_request`. Сессия конструируется напрямую с
//! известным `derived_key`, payload Token-шифруется этим ключом — точный
//! wire-путь `node_loop` для Link-data.

mod common;

use min_identity::ADDRESS_LEN;
use std::time::{Duration, Instant};

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::config::PropagationConfig;
use min_node::handlers::{
    build_self_announce, handle_incoming_data, handle_incoming_data_paired,
    handle_incoming_link_data,
};
use min_node::link_state::{LinkRegistry, LinkRole, LinkSession, LinkState, LinkTargetKind};
use min_node::nonce_cache::NonceTracker;
use min_node::propagation::PropagationGate;
use min_node::{node_loop, NodeContext};
use min_packet::{AnnouncePacket, DataPacket, CONTEXT_NONE};
use min_path::PathTable;
use min_store::Store;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

/// Нода БЕЗ анти-спама (`enforce_stamps = false`) — валидная прод-конфигурация,
/// а не тестовая лазейка: эти тесты про диспетчеризацию и replay, не про оплату
/// входа. Сам `PKT-F10b` проверяется в `propagation_stamp.rs`.
fn no_stamp_gate() -> PropagationGate {
    PropagationGate::from_config(&PropagationConfig {
        enforce_stamps: false,
        ..Default::default()
    })
}

const LINK_ID: [u8; 16] = [0x77; 16];
const KEY: [u8; 64] = [0xCD; 64];

/// `PKT-F18`: живой офлайн-конверт ровно один — PQ `ver=3`. Тесты строят его,
/// а не снятый `ver=2`: иначе они доказывали бы транспорт для формата, которого
/// production не отправляет.
fn pq_envelope_for(recipient: &PrivateIdentity, dest: [u8; ADDRESS_LEN], body: &[u8]) -> Vec<u8> {
    let (_dk, ek) =
        min_ratchet::pqxdh::derive_static_mlkem_from_seed(&recipient.mlkem_derivation_seed());
    min_ratchet::offline_envelope::seal_offline_envelope(
        &dest,
        &recipient.public().encryption_pub_bytes(),
        &ek,
        body,
    )
    .expect("seal ver=3 envelope")
}

fn session(kind: LinkTargetKind) -> LinkSession {
    let now = Instant::now();
    LinkSession {
        link_id: LINK_ID,
        derived_key: Zeroizing::new(KEY),
        role: LinkRole::Responder,
        target_kind: kind,
        state: LinkState::Active,
        activated_at: now,
        last_inbound: now,
        last_keepalive_sent: None,
        awaiting_reply_since: None,
        verified_identity: None,
        rtt: None,
        responder_lp_wire: None,
        source: None,
        pq: Default::default(),
    }
}

/// Зашифрованный Link-DataPacket с `0xC0 || msgpack([timebase,[m1,m2]])`.
/// Payload запечатан `seal_link` (Link AEAD).
fn batch_datapacket(messages: &[Vec<u8>]) -> DataPacket {
    let mut plain = vec![0xC0u8];
    plain.extend_from_slice(&min_lxmf::encode_propagation_batch(1700.0, messages).unwrap());
    // WIRE-CRYPTO-2 S4: session role=Responder ⇒ peer (sender) dir = rx_dir =
    // LINK_DIR_INITIATOR. seal_link заменяет Token+WireToken-обёртку.
    let encrypted = min_crypto::seal_link(&KEY, &LINK_ID, LinkRole::Responder.rx_dir(), 0, &plain);
    DataPacket::new_for_link(LINK_ID, encrypted, CONTEXT_NONE)
}

fn two_msgs_for(bob: &PrivateIdentity) -> ([u8; ADDRESS_LEN], Vec<Vec<u8>>) {
    let alice = PrivateIdentity::generate();
    let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let m1 = min_lxmf::build(&alice, bob_dest, 1.0, b"queued-1");
    let m2 = min_lxmf::build(&alice, bob_dest, 2.0, b"queued-2");
    (bob_dest, vec![m1, m2])
}

/// **C-S2 SEC-3:** Link-propagation приезжает конвертом (после `PKT-F18` —
/// только PQ `0xC0||ver=3||…`), нода ingest'ит opaque без parse'а. Legacy
/// `0xC0`-batch отбрасывается под CC-1 (отдельный тест ниже).
fn envelope_link_datapacket(envelope: &[u8]) -> DataPacket {
    // WIRE-CRYPTO-2 S4: session role=Responder ⇒ peer (sender) dir = rx_dir =
    // LINK_DIR_INITIATOR. seal_link заменяет Token+WireToken-обёртку.
    let encrypted =
        min_crypto::seal_link(&KEY, &LINK_ID, LinkRole::Responder.rx_dir(), 0, envelope);
    DataPacket::new_for_link(LINK_ID, encrypted, CONTEXT_NONE)
}

#[test]
fn propagation_link_envelope_ingests_opaque() {
    let store = Store::open_in_memory().unwrap();
    let bob = PrivateIdentity::generate();
    let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let alice = PrivateIdentity::generate();
    let lxmf_raw = min_lxmf::build(&alice, bob_dest, 1.0, b"via-link-prop");
    let envelope = pq_envelope_for(&bob, bob_dest, &lxmf_raw);

    let mut reg = LinkRegistry::new();
    let _ = reg.insert(session(LinkTargetKind::Propagation));
    let mut nonce_tracker = NonceTracker::new();

    handle_incoming_link_data(
        min_node::Clock::real(),
        &envelope_link_datapacket(&envelope),
        &mut reg,
        Some(&store),
        &mut nonce_tracker,
        1000,
        &no_stamp_gate(),
    );

    let q = store.propagation_list_for_dest(&bob_dest).unwrap();
    assert_eq!(q.len(), 1, "envelope ingested как opaque payload");
    assert_eq!(
        q[0].payload, envelope,
        "stored payload = byte-identical envelope"
    );
    // Privacy инвариант: нода держит opaque — ни X25519-priv получателя, ни его
    // ML-KEM-dk у неё нет, поэтому своими ключами она конверт не открывает.
    let node_pretend = PrivateIdentity::generate();
    let (node_dk, _ek) =
        min_ratchet::pqxdh::derive_static_mlkem_from_seed(&node_pretend.mlkem_derivation_seed());
    assert!(
        min_ratchet::offline_envelope::open_offline_envelope(
            &node_pretend,
            &node_dk,
            &q[0].payload
        )
        .is_err(),
        "случайная нода не может открыть envelope"
    );
}

#[test]
fn propagation_link_legacy_batch_dropped_under_cc1() {
    // Legacy plain `0xC0||msgpack`-batch — receive-side drop'ает под CC-1
    // (production sender больше не строит этот формат; нет fallback'а).
    let store = Store::open_in_memory().unwrap();
    let bob = PrivateIdentity::generate();
    let (bob_dest, msgs) = two_msgs_for(&bob);

    let mut reg = LinkRegistry::new();
    let _ = reg.insert(session(LinkTargetKind::Propagation));
    let mut nonce_tracker = NonceTracker::new();

    handle_incoming_link_data(
        min_node::Clock::real(),
        &batch_datapacket(&msgs),
        &mut reg,
        Some(&store),
        &mut nonce_tracker,
        1000,
        &no_stamp_gate(),
    );

    assert!(
        store
            .propagation_list_for_dest(&bob_dest)
            .unwrap()
            .is_empty(),
        "legacy plain-batch не должен ингеститься"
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
    let _ = reg.insert(session(LinkTargetKind::Delivery));

    let mut nonce_tracker = NonceTracker::new();
    handle_incoming_link_data(
        min_node::Clock::real(),
        &batch_datapacket(&msgs),
        &mut reg,
        Some(&store),
        &mut nonce_tracker,
        1000,
        &no_stamp_gate(),
    );

    assert!(
        store
            .propagation_list_for_dest(&bob_dest)
            .unwrap()
            .is_empty(),
        "delivery-link не должен ингестить в propagation-очередь"
    );
}

// ─── [ARCH-2] Phase 3 Slice 1: plain-DataPacket propagation ingest ───

fn batch_plain(messages: &[Vec<u8>]) -> Vec<u8> {
    let mut p = vec![0xC0u8];
    p.extend_from_slice(&min_lxmf::encode_propagation_batch(1700.0, messages).unwrap());
    p
}

// C-S2 SEC-3 (CC-1 clean break): legacy plain-DataPacket propagation
// (identity-encrypt-to-node + 0xC0-batch plaintext на ноде) убран. Тесты
// `plain_datapacket_to_propagation_dest_ingests_batch`,
// `plain_datapacket_wrong_prefix_dropped_but_proof_emitted` удалены.
// Envelope-путь покрывается `tests/propagation_envelope_e2e.rs` (C-S5).

/// Без `my_propagation_dest_hash` (нода не в propagation-режиме) пакет на
/// любой dest = «не наш» → ничего не ингестится, PROOF не эмитится.
#[test]
fn datapacket_not_our_dest_is_ignored() {
    let store = Store::open_in_memory().unwrap();
    let node = PrivateIdentity::generate();
    let node_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let node_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"]).unwrap();
    let bob = PrivateIdentity::generate();
    let (bob_dest, msgs) = two_msgs_for(&bob);

    // The token is never opened: the destination is not ours.
    let pkt = DataPacket::new(node_prop.hash, batch_plain(&msgs), CONTEXT_NONE);
    let out = handle_incoming_data(
        min_node::Clock::real(),
        &pkt,
        &node,
        &node_lxmf.hash,
        None, // propagation отключена
        &PathTable::new(),
        Some(&store),
        true, // FT-net4: background_delivery (store не залочен)
        &no_stamp_gate(),
        &mut min_node::nonce_cache::NonceTracker::new(),
    );

    assert!(out.proofs.is_empty(), "не наш dest → ноль PROOF");
    assert!(out.lxmf.is_none());
    assert!(store
        .propagation_list_for_dest(&bob_dest)
        .unwrap()
        .is_empty());
}

/// MSGR-EPHEMERAL E2-wire recipient: входящий LXMF с `fields[0xFD]
/// ["min:ttl_s"]` → `handle_incoming_data` декодит ttl (E2-codec) →
/// `inbox_set_expires(received_at + ttl)` (from-received) → sweep
/// (`purge_expired`, как в node_loop E1b-node-1) удаляет именно
/// ephemeral-строку; не-ephemeral (ttl=None) — выживает. Pure-Rust
/// e2e (advisor: proportionate vs ненадёжный two-node Compose).
#[test]
fn recipient_lxmf_ttl_sets_inbox_expiry_then_swept() {
    let store = Store::open_in_memory().unwrap();
    let node = PrivateIdentity::generate();
    let node_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();

    // Отправитель Alice должен быть в PathTable, иначе source_pub не
    // найден → verify пропускается → inbox_insert не вызывается.
    let alice = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let mut table = PathTable::new();
    table.record(
        &build_self_announce(&alice, b"alice", &alice_lxmf, min_node::Clock::real()),
        alice.public(),
    );
    let mut pairs = common::scene_inbound_pairs(&node, &[alice_lxmf.hash]);

    // Сообщение 1: ttl=1s (исчезающее). Сообщение 2: ttl=None (обычное).
    let eph = min_lxmf::build_with_ttl(&alice, node_lxmf.hash, 1.0, b"eph-hi", Some(1));
    let keep = min_lxmf::build_with_ttl(&alice, node_lxmf.hash, 2.0, b"keep-hi", None);

    let t0 = min_store::now_ms();
    for raw in [&eph, &keep] {
        let pkt = common::seal_under_scene_pair(&node.public(), &alice_lxmf.hash, raw);
        let out = handle_incoming_data_paired(
            min_node::Clock::real(),
            &pkt,
            &node,
            &node_lxmf.hash,
            None, // delivery-dest (не propagation)
            &table,
            Some(&store),
            true, // FT-net4: background_delivery (store не залочен)
            &no_stamp_gate(),
            &mut min_node::nonce_cache::NonceTracker::new(),
            Some(&mut pairs),
        );
        assert_eq!(out.proofs.len(), 2, "verified → Packet-PROOF + Lxmf-PROOF");
        assert!(out.lxmf.is_some(), "delivery → LxmfReceived");
    }
    assert_eq!(store.inbox_list(10).unwrap().len(), 2, "обе строки в inbox");

    // Sweep в «будущем» (t0 + 5s > received_at + ttl(1s); strict `<`,
    // E1a): ephemeral-строка удалена, keep-строка (NULL expires) цела.
    let removed = store.purge_expired(t0 + 5_000).unwrap();
    assert_eq!(removed, 1, "ровно ephemeral-строка истекла");
    let rest = store.inbox_list(10).unwrap();
    assert_eq!(rest.len(), 1, "не-ephemeral выжила");
    assert_eq!(rest[0].content, b"keep-hi", "выжило именно keep-сообщение");
}

/// MSGR-REPLY R2 recipient: входящий LXMF с `fields[0xFD]["min:reply"]`
/// → `handle_incoming_data` декодит цитату (R1 codec) → `LxmfOutcome
/// .reply_quote` (→ `NodeEvent::LxmfReceived` в node_loop). Pure-Rust
/// e2e (proportionate; зеркало E2-wire recipient-теста). Сообщение без
/// reply ⇒ `None` (regression-safe).
#[test]
fn recipient_lxmf_reply_quote_propagates_to_outcome() {
    let store = Store::open_in_memory().unwrap();
    let node = PrivateIdentity::generate();
    let node_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let alice = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let mut table = PathTable::new();
    table.record(
        &build_self_announce(&alice, b"alice", &alice_lxmf, min_node::Clock::real()),
        alice.public(),
    );
    let mut pairs = common::scene_inbound_pairs(&node, &[alice_lxmf.hash]);

    // Сообщение с цитатой + контрольное без.
    let with_reply = min_lxmf::build_with_fields(
        &alice,
        node_lxmf.hash,
        1.0,
        b"my answer",
        None,
        Some("the quoted original"),
    );
    let plain = min_lxmf::build_with_fields(&alice, node_lxmf.hash, 2.0, b"hi", None, None);

    let out1 = handle_incoming_data_paired(
        min_node::Clock::real(),
        &common::seal_under_scene_pair(&node.public(), &alice_lxmf.hash, &with_reply),
        &node,
        &node_lxmf.hash,
        None,
        &table,
        Some(&store),
        true, // FT-net4: background_delivery (store не залочен)
        &no_stamp_gate(),
        &mut min_node::nonce_cache::NonceTracker::new(),
        Some(&mut pairs),
    );
    let lxmf1 = out1.lxmf.expect("delivery → LxmfReceived");
    assert_eq!(
        lxmf1.reply_quote.as_deref(),
        Some("the quoted original"),
        "recipient декодит min:reply в LxmfOutcome (R2)"
    );
    assert_eq!(lxmf1.content, b"my answer");

    let out2 = handle_incoming_data_paired(
        min_node::Clock::real(),
        &common::seal_under_scene_pair(&node.public(), &alice_lxmf.hash, &plain),
        &node,
        &node_lxmf.hash,
        None,
        &table,
        Some(&store),
        true, // FT-net4: background_delivery (store не залочен)
        &no_stamp_gate(),
        &mut min_node::nonce_cache::NonceTracker::new(),
        Some(&mut pairs),
    );
    assert_eq!(
        out2.lxmf.expect("delivery").reply_quote,
        None,
        "сообщение без цитаты ⇒ None (regression-safe)"
    );
}

/// PQ-BODY-1 **P2-A.2** (было: optimistic-delete `announce_flushes_
/// propagation_queue`): на Announce получателя propagation-нода больше НЕ
/// шлёт конверт одним пакетом с немедленным delete. Теперь она инициирует
/// **direct-Link** (LinkRequest broadcast) и хранит конверт до **Resource-
/// proof** (delete-on-proof). Здесь — детерминированная половина: без LP от
/// получателя (`CapturingTransport` не отвечает) конверт ОСТАЁТСЯ в очереди,
/// а среди broadcast'ов есть LinkRequest. Полный proof→delete round-trip —
/// `propagation_resource_delivery_e2e.rs` (2 node_loop поверх TCP).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn announce_initiates_delivery_link_and_retains_until_proof() {
    let dir = std::env::temp_dir().join(format!(
        "min-prop-deliv-{}-{}",
        std::process::id(),
        min_store::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("messages.db");

    let node_id = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice = PrivateIdentity::generate();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

    // Pre-seed: оффлайн-конверт alice→bob в очереди (opaque `0xC0`).
    let raw = min_lxmf::build(&alice, bob_lxmf.hash, 1.0, b"offline-msg");
    let envelope = pq_envelope_for(&bob, bob_lxmf.hash, &raw);
    let tid = min_lxmf::transient_id(&raw);
    {
        let s = Store::open(&db, None).unwrap();
        assert!(s
            .propagation_store(&tid, &bob_lxmf.hash, &envelope, 1000, None)
            .unwrap());
    }

    let node_lxmf = Destination::single_input(&node_id.public(), "lxmf", &["delivery"]).unwrap();
    let node_prop = Destination::single_input(&node_id.public(), "lxmf", &["propagation"]).unwrap();
    let mut config = Config::default();
    config.propagation.enabled = true;

    let store = Store::open(&db, None).unwrap();
    let cancel = CancellationToken::new();
    let (ev_tx, _ev_rx) = mpsc::channel(64);
    let (tr_tx, tr_rx) = mpsc::channel(16);
    let (sent_tx, mut sent_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "node".to_string(),
        me: node_id,
        my_lxmf_dest: node_lxmf,
        my_propagation_dest: Some(node_prop),
        store,
        seconds: 0,
        config,
        events_tx: Some(min_node::EventSink::test(ev_tx)),
        shutdown: Some(cancel.clone()),
        commands: None,
    };
    let join = tokio::spawn(async move {
        node_loop(
            CapturingTransport {
                rx: tr_rx,
                sent: sent_tx,
            },
            ctx,
        )
        .await
    });

    // Bob анонсится (self-signed → handle_incoming_announce verify + path_table).
    let ann = build_self_announce(&bob, b"bob", &bob_lxmf, min_node::Clock::real());
    tr_tx
        .send(TransportEvent::Packet {
            from: TransportAddr::Tcp("127.0.0.1:9".parse().unwrap()),
            packet: Box::new(IncomingPacket::Announce(ann)),
        })
        .await
        .unwrap();

    // `TEST-SLEEP-W2` (замер 2026-08-10): без него 2 из 3 — сторожит.
    tokio::time::sleep(Duration::from_millis(300)).await;
    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), join).await;

    // Delete-on-proof: без LP получателя конверт НЕ удалён.
    let s2 = Store::open(&db, None).unwrap();
    let q = s2.propagation_list_for_dest(&bob_lxmf.hash).unwrap();
    assert_eq!(
        q.len(),
        1,
        "конверт остаётся до Resource-proof (не optimistic-delete)"
    );
    assert_eq!(q[0].payload, envelope, "хранимый конверт не тронут");

    // Среди broadcast'ов есть LinkRequest → доставка пошла Link+Resource,
    // а не single-packet (announce'ы как LinkRequest не парсятся).
    let mut saw_link_request = false;
    while let Ok(raw) = sent_rx.try_recv() {
        if min_packet::LinkRequest::from_bytes(&raw).is_ok() {
            saw_link_request = true;
        }
    }
    assert!(
        saw_link_request,
        "P2-A.2: на Announce нода инициирует direct-Link (LinkRequest broadcast)"
    );
    std::fs::remove_dir_all(&dir).ok();
}

// ─── 2b-3d: propagation-нода анонсит свой lxmf.propagation dest (discovery) ───

/// Захватывающий транспорт: `broadcast` копит wire-байты в unbounded-канал
/// (тест дренирует и парсит). `recv` паркуется до cancel.
struct CapturingTransport {
    rx: mpsc::Receiver<TransportEvent>,
    sent: mpsc::UnboundedSender<Vec<u8>>,
}
impl Transport for CapturingTransport {
    async fn broadcast(&self, b: Vec<u8>) -> usize {
        let _ = self.sent.send(b);
        1
    }
    async fn broadcast_except(&self, _e: TransportAddr, b: Vec<u8>) -> usize {
        let _ = self.sent.send(b);
        1
    }
    async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        self.rx.recv().await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn propagation_node_announces_both_delivery_and_propagation_dests() {
    let node = PrivateIdentity::generate();
    let node_lxmf = Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let node_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"]).unwrap();
    let lxmf_hash = node_lxmf.hash;
    let prop_hash = node_prop.hash;

    let mut config = Config::default();
    config.propagation.enabled = true;
    config.announce.self_interval_secs = 1; // быстрый tick для теста

    let store = Store::open_in_memory().unwrap();
    let cancel = CancellationToken::new();
    let (ev_tx, _ev_rx) = mpsc::channel(64);
    let (_tr_tx, tr_rx) = mpsc::channel(8);
    let (sent_tx, mut sent_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let ctx = NodeContext {
        clock: Default::default(),
        identity_name: "node".to_string(),
        me: node,
        my_lxmf_dest: node_lxmf,
        my_propagation_dest: Some(node_prop),
        store,
        seconds: 0,
        config,
        events_tx: Some(min_node::EventSink::test(ev_tx)),
        shutdown: Some(cancel.clone()),
        commands: None,
    };
    let join = tokio::spawn(async move {
        node_loop(
            CapturingTransport {
                rx: tr_rx,
                sent: sent_tx,
            },
            ctx,
        )
        .await
    });

    // Первый announce_tick срабатывает сразу; ждём ещё цикл для надёжности.
    // `TEST-SLEEP-W2` (замер 2026-08-10): без него 2 из 3 — сторожит.
    tokio::time::sleep(Duration::from_millis(1300)).await;
    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), join).await;

    let mut saw_delivery = false;
    let mut saw_propagation = false;
    while let Ok(raw) = sent_rx.try_recv() {
        if let Ok(ann) = AnnouncePacket::from_bytes(&raw) {
            if ann.destination_hash == lxmf_hash {
                saw_delivery = true;
            }
            if ann.destination_hash == prop_hash {
                saw_propagation = true;
            }
        }
    }
    assert!(saw_delivery, "нода должна анонсить lxmf.delivery");
    assert!(
        saw_propagation,
        "2b-3d: propagation-нода должна анонсить lxmf.propagation (discovery)"
    );
}
