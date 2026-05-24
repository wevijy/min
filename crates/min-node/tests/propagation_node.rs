//! Шаг 4.5 Phase 2b — propagation NODE ingestion path.
//!
//! Тестирует реальный dispatch `handle_incoming_link_data` по `target_kind`
//! и `0xC0`-batch ingestion в очередь, БЕЗ полного LR/LP-handshake. Handshake
//! покрыт для delivery-пути отдельно; `target_kind`-логика = простая equality
//! в `handle_incoming_link_request`. Сессия конструируется напрямую с
//! известным `derived_key`, payload Token-шифруется этим ключом — точный
//! wire-путь `node_loop` для Link-data.

use std::time::{Duration, Instant};

use min_crypto::{encrypt as identity_encrypt, Token, WireToken, WRAPPER_VERSION_V1};
use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::handlers::{
    build_self_announce, handle_incoming_data, handle_incoming_link_data,
};
use min_node::nonce_cache::NonceTracker;
use min_path::PathTable;
use min_node::link_state::{
    LinkRegistry, LinkRole, LinkSession, LinkState, LinkTargetKind,
};
use min_node::{node_loop, NodeContext};
use min_packet::{AnnouncePacket, DataPacket, CONTEXT_NONE};
use min_store::Store;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

const LINK_ID: [u8; 16] = [0x77; 16];
const KEY: [u8; 64] = [0xCD; 64];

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
    }
}

/// Зашифрованный Link-DataPacket с `0xC0 || msgpack([timebase,[m1,m2]])`.
/// C-S1b (scope=2 non-Resource Link-data): payload обёрнут `WireToken::wrap`.
fn batch_datapacket(messages: &[Vec<u8>]) -> DataPacket {
    let mut plain = vec![0xC0u8];
    plain.extend_from_slice(&min_lxmf::encode_propagation_batch(1700.0, messages));
    // SEC-11: KEY: [u8; 64] — type-enforced AES-256.
    let token = Token::from_derived_key_256(&KEY);
    let encrypted_inner = token.encrypt(&plain);
    let encrypted = WireToken::wrap(&encrypted_inner, WRAPPER_VERSION_V1, 0, &KEY);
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

    let mut nonce_tracker = NonceTracker::new();
    handle_incoming_link_data(
        &batch_datapacket(&msgs),
        &mut reg,
        Some(&store),
        &mut nonce_tracker,
        1000,
        false,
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
    // `batch_datapacket` рандомизирует IV каждый вызов → разный nonce_id →
    // anti-replay не дропнет; propagation-уровневый transient_id-дедуп работает.
    handle_incoming_link_data(
        &batch_datapacket(&msgs),
        &mut reg,
        Some(&store),
        &mut nonce_tracker,
        2000,
        false,
    );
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

    let mut nonce_tracker = NonceTracker::new();
    handle_incoming_link_data(
        &batch_datapacket(&msgs),
        &mut reg,
        Some(&store),
        &mut nonce_tracker,
        1000,
        false,
    );

    assert!(
        store.propagation_list_for_dest(&bob_dest).unwrap().is_empty(),
        "delivery-link не должен ингестить в propagation-очередь"
    );
}

// ─── [ARCH-2] Phase 3 Slice 1: plain-DataPacket propagation ingest ───

/// Identity-encrypted DataPacket к `node_prop_hash` с произвольным plaintext
/// (как клиент шлёт propagation-push: тот же конверт что обычный LXMF send).
fn prop_datapacket(
    node: &PrivateIdentity,
    node_prop_hash: [u8; 16],
    plaintext: &[u8],
) -> DataPacket {
    let envelope = identity_encrypt(&node.public(), plaintext);
    DataPacket::new(node_prop_hash, envelope, CONTEXT_NONE)
}

fn batch_plain(messages: &[Vec<u8>]) -> Vec<u8> {
    let mut p = vec![0xC0u8];
    p.extend_from_slice(&min_lxmf::encode_propagation_batch(1700.0, messages));
    p
}

/// Plain-DataPacket на propagation-dest ноды → ингест в очередь; Packet-PROOF
/// эмитится (ack клиенту), Lxmf-PROOF/LxmfReceived НЕ эмитятся.
#[test]
fn plain_datapacket_to_propagation_dest_ingests_batch() {
    let store = Store::open_in_memory().unwrap();
    let node = PrivateIdentity::generate();
    let node_lxmf =
        Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let node_prop =
        Destination::single_input(&node.public(), "lxmf", &["propagation"]).unwrap();
    let bob = PrivateIdentity::generate();
    let (bob_dest, msgs) = two_msgs_for(&bob);

    let pkt = prop_datapacket(&node, node_prop.hash, &batch_plain(&msgs));
    let out = handle_incoming_data(
        &pkt,
        &node,
        &node_lxmf.hash,
        Some(&node_prop.hash),
        &PathTable::new(),
        Some(&store),
        false,
    );

    assert_eq!(out.proofs.len(), 1, "Packet-PROOF = ack клиенту");
    assert!(out.lxmf.is_none(), "propagation-путь не эмитит LxmfReceived");
    let q = store.propagation_list_for_dest(&bob_dest).unwrap();
    assert_eq!(q.len(), 2);

    // Идемпотентность: повтор → дедуп по transient_id.
    let _ = handle_incoming_data(
        &prop_datapacket(&node, node_prop.hash, &batch_plain(&msgs)),
        &node,
        &node_lxmf.hash,
        Some(&node_prop.hash),
        &PathTable::new(),
        Some(&store),
        false,
    );
    assert_eq!(store.propagation_list_for_dest(&bob_dest).unwrap().len(), 2);
}

/// Без `my_propagation_dest_hash` (нода не в propagation-режиме) пакет на
/// propagation-dest = «не наш» → ничего не ингестится, PROOF не эмитится.
#[test]
fn plain_datapacket_propagation_disabled_is_not_ours() {
    let store = Store::open_in_memory().unwrap();
    let node = PrivateIdentity::generate();
    let node_lxmf =
        Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let node_prop =
        Destination::single_input(&node.public(), "lxmf", &["propagation"]).unwrap();
    let bob = PrivateIdentity::generate();
    let (bob_dest, msgs) = two_msgs_for(&bob);

    let pkt = prop_datapacket(&node, node_prop.hash, &batch_plain(&msgs));
    let out = handle_incoming_data(
        &pkt,
        &node,
        &node_lxmf.hash,
        None, // propagation отключена
        &PathTable::new(),
        Some(&store),
        false,
    );

    assert!(out.proofs.is_empty(), "не наш dest → ноль PROOF");
    assert!(out.lxmf.is_none());
    assert!(store.propagation_list_for_dest(&bob_dest).unwrap().is_empty());
}

/// Неверный dispatch-префикс (`0xC1` вместо `0xC0`) → batch отбрасывается,
/// очередь пуста, но Packet-PROOF всё равно эмитится (decrypt удался).
#[test]
fn plain_datapacket_wrong_prefix_dropped_but_proof_emitted() {
    let store = Store::open_in_memory().unwrap();
    let node = PrivateIdentity::generate();
    let node_lxmf =
        Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let node_prop =
        Destination::single_input(&node.public(), "lxmf", &["propagation"]).unwrap();
    let bob = PrivateIdentity::generate();
    let (bob_dest, msgs) = two_msgs_for(&bob);

    let mut bad = vec![0xC1u8]; // неверный префикс
    bad.extend_from_slice(&min_lxmf::encode_propagation_batch(1.0, &msgs));
    let pkt = prop_datapacket(&node, node_prop.hash, &bad);
    let out = handle_incoming_data(
        &pkt,
        &node,
        &node_lxmf.hash,
        Some(&node_prop.hash),
        &PathTable::new(),
        Some(&store),
        false,
    );

    assert_eq!(out.proofs.len(), 1, "decrypt удался → Packet-PROOF есть");
    assert!(out.lxmf.is_none());
    assert!(store.propagation_list_for_dest(&bob_dest).unwrap().is_empty());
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
    let node_lxmf =
        Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();

    // Отправитель Alice должен быть в PathTable, иначе source_pub не
    // найден → verify пропускается → inbox_insert не вызывается.
    let alice = PrivateIdentity::generate();
    let alice_lxmf =
        Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let mut table = PathTable::new();
    table.record(
        &build_self_announce(&alice, "alice", &alice_lxmf),
        alice.public(),
    );

    // Сообщение 1: ttl=1s (исчезающее). Сообщение 2: ttl=None (обычное).
    let eph = min_lxmf::build_with_ttl(&alice, node_lxmf.hash, 1.0, b"eph-hi", Some(1));
    let keep = min_lxmf::build_with_ttl(&alice, node_lxmf.hash, 2.0, b"keep-hi", None);

    let t0 = min_store::now_ms();
    for raw in [&eph, &keep] {
        let pkt = prop_datapacket(&node, node_lxmf.hash, raw);
        let out = handle_incoming_data(
            &pkt,
            &node,
            &node_lxmf.hash,
            None, // delivery-dest (не propagation)
            &table,
            Some(&store),
            false,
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
    let node_lxmf =
        Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let alice = PrivateIdentity::generate();
    let alice_lxmf =
        Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let mut table = PathTable::new();
    table.record(
        &build_self_announce(&alice, "alice", &alice_lxmf),
        alice.public(),
    );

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

    let out1 = handle_incoming_data(
        &prop_datapacket(&node, node_lxmf.hash, &with_reply),
        &node,
        &node_lxmf.hash,
        None,
        &table,
        Some(&store),
        false,
    );
    let lxmf1 = out1.lxmf.expect("delivery → LxmfReceived");
    assert_eq!(
        lxmf1.reply_quote.as_deref(),
        Some("the quoted original"),
        "recipient декодит min:reply в LxmfOutcome (R2)"
    );
    assert_eq!(lxmf1.content, b"my answer");

    let out2 = handle_incoming_data(
        &prop_datapacket(&node, node_lxmf.hash, &plain),
        &node,
        &node_lxmf.hash,
        None,
        &table,
        Some(&store),
        false,
    );
    assert_eq!(
        out2.lxmf.expect("delivery").reply_quote, None,
        "сообщение без цитаты ⇒ None (regression-safe)"
    );
}

/// Одно-направленный мок-транспорт для node_loop-драйва: `recv` паркуется
/// на канале (loop жив до cancel), send/broadcast — no-op.
struct MemTransport {
    rx: mpsc::Receiver<TransportEvent>,
}
impl Transport for MemTransport {
    async fn broadcast(&self, _b: Vec<u8>) -> usize {
        0
    }
    async fn broadcast_except(&self, _e: TransportAddr, _b: Vec<u8>) -> usize {
        0
    }
    async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        self.rx.recv().await
    }
}

/// Delivery-on-Announce (Phase 2b-3): propagation-нода при Announce
/// получателя сбрасывает его очередь (build → broadcast → optimistic
/// delete). Проверяем через temp-file store: после Announce очередь пуста.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn announce_flushes_propagation_queue() {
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
    let bob_lxmf =
        Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();

    // Pre-seed: оффлайн-сообщение alice→bob в очереди.
    let raw = min_lxmf::build(&alice, bob_lxmf.hash, 1.0, b"offline-msg");
    {
        let s = Store::open(&db, None).unwrap();
        let tid = min_lxmf::transient_id(&raw);
        assert!(s
            .propagation_store(&tid, &bob_lxmf.hash, &raw, 1000, None)
            .unwrap());
    }

    let node_lxmf =
        Destination::single_input(&node_id.public(), "lxmf", &["delivery"]).unwrap();
    let node_prop =
        Destination::single_input(&node_id.public(), "lxmf", &["propagation"]).unwrap();
    let mut config = Config::default();
    config.propagation.enabled = true;

    let store = Store::open(&db, None).unwrap();
    let cancel = CancellationToken::new();
    let (ev_tx, _ev_rx) = mpsc::channel(64);
    let (tr_tx, tr_rx) = mpsc::channel(16);
    let ctx = NodeContext {
        identity_name: "node".to_string(),
        me: node_id,
        my_lxmf_dest: node_lxmf,
        my_propagation_dest: Some(node_prop),
        store,
        seconds: 0,
        config,
        events_tx: Some(ev_tx),
        shutdown: Some(cancel.clone()),
        commands: None,
    };
    let join = tokio::spawn(async move { node_loop(MemTransport { rx: tr_rx }, ctx).await });

    // Bob анонсится (self-signed → handle_incoming_announce verify + path_table).
    let ann = build_self_announce(&bob, "bob", &bob_lxmf);
    tr_tx
        .send(TransportEvent::Packet {
            from: TransportAddr::Tcp("127.0.0.1:9".parse().unwrap()),
            packet: Box::new(IncomingPacket::Announce(ann)),
        })
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(300)).await;
    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(3), join).await;

    let s2 = Store::open(&db, None).unwrap();
    assert!(
        s2.propagation_list_for_dest(&bob_lxmf.hash)
            .unwrap()
            .is_empty(),
        "очередь должна быть сброшена после Announce получателя"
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
    let node_lxmf =
        Destination::single_input(&node.public(), "lxmf", &["delivery"]).unwrap();
    let node_prop =
        Destination::single_input(&node.public(), "lxmf", &["propagation"]).unwrap();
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
        identity_name: "node".to_string(),
        me: node,
        my_lxmf_dest: node_lxmf,
        my_propagation_dest: Some(node_prop),
        store,
        seconds: 0,
        config,
        events_tx: Some(ev_tx),
        shutdown: Some(cancel.clone()),
        commands: None,
    };
    let join = tokio::spawn(async move {
        node_loop(CapturingTransport { rx: tr_rx, sent: sent_tx }, ctx).await
    });

    // Первый announce_tick срабатывает сразу; ждём ещё цикл для надёжности.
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
