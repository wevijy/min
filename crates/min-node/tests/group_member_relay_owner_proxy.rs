//! GROUP-ROLES S5 closure: welcome-relay owner-anchor (закрывает
//! `owner-sig-welcome-relay`; супершид unsigned proxy-v1).
//!
//! Сценарий: Alice (owner) добавляет Bob (member). Затем Alice добавляет
//! Carol → welcome_for_carol + commit_for_bob. Bob применяет commit (теперь
//! current member). Alice шлёт `min:mls_welcome_relay` **с self-certifying
//! anchor** (owner-pubkey + подпись над `DOMAIN ‖ sha256(welcome)`).
//! Bob форвардит welcome к Carol, перенося anchor НЕИЗМЕННЫМ. Carol
//! верифицирует подпись и деривит owner = delivery-dest Alice из pubkey
//! (НЕ Bob).
//!
//! Forgery закрыта криптографически: relayer без owner-ключа anchor не
//! подделает, а unsigned `mls_welcome_owner_override` больше НЕ является
//! источником доверия (receiver его игнорирует для anchor-пути). Без этого
//! compromised-relayer мог бы подменить owner'а → fake-kicks F9 mls_kicked.

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::events::LxmfOutcome;
use min_node::group_session::GroupRegistry;
use min_node::handle_incoming_group_meta;
use min_packet::DataPacket;
use min_path::{PathEntry, PathTable};
use min_transport::{Transport, TransportAddr};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

mod common;

/// MockTransport — фиксирует все broadcast'ы Bob'а, чтобы достать его
/// forwarded `min:mls_welcome` к Carol.
struct MockTransport {
    broadcasts: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl MockTransport {
    fn new() -> (Self, Arc<Mutex<Vec<Vec<u8>>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        (
            MockTransport {
                broadcasts: log.clone(),
            },
            log,
        )
    }
}

impl Transport for MockTransport {
    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        self.broadcasts.lock().unwrap().push(bytes);
        1
    }
    async fn broadcast_except(&self, _except: TransportAddr, bytes: Vec<u8>) -> usize {
        self.broadcasts.lock().unwrap().push(bytes);
        1
    }
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> std::io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<min_transport::TransportEvent> {
        None
    }
}

fn seed_path(table: &mut PathTable, target_pub: &PublicIdentity, target_dest: [u8; ADDRESS_LEN]) {
    let entry = PathEntry {
        public_identity: target_pub.clone(),
        hops: 1,
        transport_id: None,
        app_data: Vec::new(),
        last_seen: std::time::Instant::now(),
        announce_wire: None,
    };
    table.seed(target_dest, entry);
}

fn make_welcome_relay_outcome(
    sender: &PrivateIdentity,
    recipient: [u8; ADDRESS_LEN],
    target_dest: [u8; ADDRESS_LEN],
    welcome_bytes: &[u8],
    group_id: &[u8],
) -> LxmfOutcome {
    // GROUP-ROLES S5: owner (= sender) подписывает self-certifying anchor над
    // welcome'ом; relayer форвардит его неизменным. S8c: anchor owner_pubkey =
    // 2016B hybrid (parser требует HYBRID_IDENTITY_LEN, иначе drop).
    let owner_pubkey = sender.public_hybrid_bytes();
    let owner_sig = sender.sign(&min_node::welcome_owner_anchor_msg(welcome_bytes));
    let wire = min_lxmf::build_mls_welcome_relay_anchored(
        sender,
        recipient,
        5.0,
        &target_dest,
        welcome_bytes,
        group_id,
        &owner_pubkey,
        &owner_sig,
    );
    let parsed = min_lxmf::parse(&wire).expect("parse relay");
    min_lxmf::verify(&parsed, &sender.public(), &wire).expect("verify relay");
    LxmfOutcome::from_parsed(parsed, true)
}

#[tokio::test]
async fn carol_records_alice_as_owner_after_bob_relay() {
    // --- Identities + dest_hashes ---
    // ВАЖНО: handle_welcome receiver-side записывает owner_dest_hash =
    // source_hash отправителя welcome'а (= identity_hash, НЕ LXMF
    // destination_hash). Это существующая конвенция handle_welcome'а в
    // node.rs (см. (3) arm) — она же используется F9 mls_kicked'ом для
    // sender-equals-owner-check. Здесь мы лишь следим что receiver
    // выбирает override.unwrap_or(source_hash) корректно.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let alice_id: [u8; ADDRESS_LEN] = alice.public().hash();
    let bob_id: [u8; ADDRESS_LEN] = bob.public().hash();
    let carol_id: [u8; ADDRESS_LEN] = carol.public().hash();
    let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let carol_dest = Destination::single_input(&carol.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let alice_dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;

    // --- Alice creates group(Bob); Bob handle_welcome → owner=alice_id. ---
    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[bob_id], &mut alice_store, 1_000)
        .unwrap();

    let mut bob_store = min_store::Store::open_in_memory().unwrap();
    let mut bob_reg = GroupRegistry::new();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .unwrap();
    let out_b = alice_reg
        .handle_kp_response(bob_id, &bob_kp, &mut alice_store)
        .unwrap()
        .unwrap();
    // Bob эмулирует receiver-side handle_welcome flow: owner = identity_hash
    // Alice (= sender source_hash в реальном handler'е).
    bob_reg
        .handle_welcome(&bob, &out_b.welcome_bytes, Some(alice_id), &mut bob_store)
        .unwrap();
    assert_eq!(
        bob_reg.group_owner_dest_hash(&gid),
        Some(alice_id),
        "Bob записал Alice (identity_hash) как owner после direct-welcome"
    );

    // --- Alice добавляет Carol → welcome_for_carol + commit_for_bob. ---
    // ВАЖНО: Carol's registry создаём ДО handle_kp_request и переиспользуем
    // в handle_welcome (openmls private init-key живёт в singleton-Identity
    // внутри registry; отдельная registry для KP уничтожит keystore).
    let mut carol_store = min_store::Store::open_in_memory().unwrap();
    let mut carol_reg = GroupRegistry::new();
    alice_reg
        .register_pending_invite(&alice, &gid, carol_id, 2_000)
        .unwrap();
    let carol_kp = carol_reg
        .handle_kp_request(&carol, alice.public().hash(), 1_000)
        .unwrap();
    let out_c = alice_reg
        .handle_kp_response(carol_id, &carol_kp, &mut alice_store)
        .unwrap()
        .unwrap();
    // Bob применяет commit → теперь current member на новой epoch'е.
    // HUNT-C2: actor = owner (alice_id) ⇒ owner-pin авторизует Add.
    bob_reg
        .apply_commit_for_group(
            &bob,
            &out_c.commit_bytes,
            &alice_id,
            &alice_id,
            &mut bob_store,
        )
        .unwrap()
        .unwrap();
    assert!(bob_reg.am_member_of(&gid));

    // --- Bob получает welcome_relay (от Alice, target=Carol). ---
    let mut bob_path = PathTable::new();
    seed_path(&mut bob_path, &carol.public(), carol_dest);
    seed_path(&mut bob_path, &alice.public(), alice_dest);

    let (transport, broadcasts) = MockTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(16);

    let outcome =
        make_welcome_relay_outcome(&alice, bob_dest, carol_dest, &out_c.welcome_bytes, &gid);
    let handled = handle_incoming_group_meta(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx.clone())),
        &mut bob_store,
        &bob,
        &transport,
        &bob_path,
        &mut bob_reg,
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "relay arm matched");

    // --- Извлекаем Bob's forwarded packet, расшифровываем как Carol. ---
    let pkts = broadcasts.lock().unwrap().clone();
    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: Welcome-relay за
    // `ORIGINATOR_WIRE_MAX` уезжает нарезкой, поэтому «ровно один» считается
    // по СООБЩЕНИЯМ, а разбирается склейка. Кадр `pkts[0]` теперь лишь
    // фрагмент — парсить его как LXMF было бы проверкой оболочки нарезки, а
    // не пересланного Welcome.
    let msgs = common::group_meta_messages(&pkts, &carol);
    assert_eq!(msgs.len(), 1, "ровно один forward к Carol");
    let dp = DataPacket::from_bytes(&pkts[0]).expect("DataPacket::from_bytes");
    assert_eq!(
        dp.target,
        min_packet::DataTarget::Single(carol_dest),
        "адрес = Carol"
    );
    let lxmf_wire = msgs.into_iter().next().expect("склеенное сообщение");
    let lxmf = min_lxmf::parse(&lxmf_wire).expect("parse forwarded LXMF");
    min_lxmf::verify(&lxmf, &bob.public(), &lxmf_wire)
        .expect("verify forwarded LXMF (signed by Bob = relayer)");

    // wire-уровень: source == Bob (relayer, delivery-dest), но owner-override
    // == Alice (opaque-токен, как Bob записал в свой GroupEntry на L139).
    assert_eq!(
        lxmf.source_hash, bob_dest,
        "wire-source = relayer Bob (delivery-dest)"
    );
    assert_eq!(
        lxmf.mls_welcome_owner_override,
        Some(alice_id),
        "owner-override (unsigned hint) указывает на Alice как Bob записал её"
    );
    // GROUP-ROLES S5: forward несёт self-certifying anchor (Bob переслал его
    // от Alice неизменным — Bob его НЕ подписывал и подделать не мог).
    let anchor = lxmf
        .welcome_owner_sig
        .as_ref()
        .expect("forward несёт owner-anchor");
    assert_eq!(
        anchor.owner_pubkey,
        alice.public_hybrid_bytes(),
        "anchor pubkey = Alice (реальный owner, 2016B hybrid), не Bob",
    );
    assert!(
        PublicIdentity::from_hybrid_bytes(&anchor.owner_pubkey)
            .unwrap()
            .verify(
                &min_node::welcome_owner_anchor_msg(&out_c.welcome_bytes),
                &anchor.owner_sig
            ),
        "anchor-подпись Alice валидна над welcome'ом",
    );

    // --- Carol обрабатывает welcome через тот же handler-семейство. ---
    let (transport_c, _broadcasts_c) = MockTransport::new();
    let (events_tx_c, _events_rx_c) = mpsc::channel(16);
    let carol_path = PathTable::new();

    let carol_outcome = LxmfOutcome::from_parsed(lxmf, true);
    let handled = handle_incoming_group_meta(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx_c.clone())),
        &mut carol_store,
        &carol,
        &transport_c,
        &carol_path,
        &mut carol_reg,
        &carol_outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "Carol mls_welcome arm matched");

    // --- Главный assert GROUP-ROLES S5: Carol записала Alice как owner,
    // деривя его из ВЕРИФИЦИРОВАННОГО anchor-pubkey ⇒ owner = delivery-dest
    // Alice (alice_dest), НЕ identity_hash и НЕ relayer Bob. Это и есть
    // закрытие `owner-sig-welcome-relay`: relayer без owner-ключа не подделает
    // anchor, а unsigned override больше не является источником доверия. ---
    assert_eq!(
        carol_reg.group_owner_dest_hash(&gid),
        Some(alice_dest),
        "Carol записала РЕАЛЬНОГО owner'а Alice (delivery-dest из anchor-pubkey)",
    );
    assert_ne!(
        carol_reg.group_owner_dest_hash(&gid),
        Some(bob_id),
        "Carol НЕ записала Bob (relayer) как owner",
    );
    let _ = (alice_id, bob_dest); // silence unused — пригодились для read'абельности teста
}

#[tokio::test]
async fn carol_records_alice_from_anchored_direct_welcome() {
    // SEC-1-P1b: прежний фолбэк «нет якоря ⇒ owner = source_hash» снят —
    // именно он позволял члену группы прислать Welcome от себя и стать
    // владельцем (drop-ветка проверяется в `welcome_owner_anchor_strip.rs`).
    // Прямой путь owner→новичок теперь несёт anchor, и здесь проверяется
    // он: Carol выводит Alice из pubkey в anchor'е, а не из отправителя.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let bob_id: [u8; ADDRESS_LEN] = bob.public().hash();
    let carol_id: [u8; ADDRESS_LEN] = carol.public().hash();
    let carol_dest = Destination::single_input(&carol.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let alice_dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;

    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[bob_id], &mut alice_store, 1_000)
        .unwrap();
    let mut bob_reg = GroupRegistry::new();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .unwrap();
    let _out_b = alice_reg
        .handle_kp_response(bob_id, &bob_kp, &mut alice_store)
        .unwrap()
        .unwrap();
    // Carol's registry persistent (openmls private init-key для KP).
    let mut carol_store = min_store::Store::open_in_memory().unwrap();
    let mut carol_reg = GroupRegistry::new();
    alice_reg
        .register_pending_invite(&alice, &gid, carol_id, 2_000)
        .unwrap();
    let carol_kp = carol_reg
        .handle_kp_request(&carol, alice.public().hash(), 1_000)
        .unwrap();
    let out_c = alice_reg
        .handle_kp_response(carol_id, &carol_kp, &mut alice_store)
        .unwrap()
        .unwrap();

    // Direct-welcome от Alice к Carol: с anchor'ом, без unsigned override
    // (owner'у подсказывать нечего — pubkey в anchor'е и есть ответ).
    let alice_sig = alice.sign(&min_node::welcome_owner_anchor_msg(&out_c.welcome_bytes));
    let wire = min_lxmf::build_mls_welcome_anchored(
        &alice,
        carol_dest,
        5.0,
        &out_c.welcome_bytes,
        &alice.public_hybrid_bytes(),
        &alice_sig,
    );
    let parsed = min_lxmf::parse(&wire).unwrap();
    assert!(
        parsed.mls_welcome_owner_override.is_none(),
        "anchored direct welcome НЕ выписывает unsigned override"
    );
    min_lxmf::verify(&parsed, &alice.public(), &wire).unwrap();
    let outcome = LxmfOutcome::from_parsed(parsed, true);

    let (transport_c, _broadcasts_c) = MockTransport::new();
    let (events_tx_c, _events_rx_c) = mpsc::channel(16);
    let carol_path = PathTable::new();

    let handled = handle_incoming_group_meta(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx_c.clone())),
        &mut carol_store,
        &carol,
        &transport_c,
        &carol_path,
        &mut carol_reg,
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "direct welcome arm matched");
    assert_eq!(
        carol_reg.group_owner_dest_hash(&gid),
        Some(alice_dest),
        "owner выведен из anchor-pubkey = delivery-dest Alice (direct path)",
    );
}

#[tokio::test]
async fn carol_drops_welcome_with_tampered_owner_anchor() {
    // GROUP-ROLES S5 fail-closed: welcome несёт owner-anchor, но подпись
    // ПОВРЕЖДЕНА (имитация tampering/corruption relayer'ом). Carol ОБЯЗАНА
    // отвергнуть welcome целиком — НЕ откатываться на relayer/override
    // (это был бы тот самый forgery-вектор).
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let bob_id: [u8; ADDRESS_LEN] = bob.public().hash();
    let carol_id: [u8; ADDRESS_LEN] = carol.public().hash();
    let alice_id: [u8; ADDRESS_LEN] = alice.public().hash();
    let carol_dest = Destination::single_input(&carol.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;

    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[bob_id], &mut alice_store, 1_000)
        .unwrap();
    let mut bob_reg = GroupRegistry::new();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .unwrap();
    let _ = alice_reg
        .handle_kp_response(bob_id, &bob_kp, &mut alice_store)
        .unwrap()
        .unwrap();
    let mut carol_store = min_store::Store::open_in_memory().unwrap();
    let mut carol_reg = GroupRegistry::new();
    alice_reg
        .register_pending_invite(&alice, &gid, carol_id, 2_000)
        .unwrap();
    let carol_kp = carol_reg
        .handle_kp_request(&carol, alice.public().hash(), 1_000)
        .unwrap();
    let out_c = alice_reg
        .handle_kp_response(carol_id, &carol_kp, &mut alice_store)
        .unwrap()
        .unwrap();

    // Anchored welcome к Carol, но с ПОВРЕЖДЁННОЙ подписью (флипнут байт).
    // S8c: pubkey валиден (2016B hybrid) ⇒ anchor переживает parse; fail-closed
    // даёт именно проверка подписи, а не drop по длине pubkey.
    let owner_pubkey = alice.public_hybrid_bytes();
    let mut owner_sig = alice.sign(&min_node::welcome_owner_anchor_msg(&out_c.welcome_bytes));
    owner_sig[0] ^= 0x01; // tampering
    let wire = min_lxmf::build_mls_welcome_owner_proxy_anchored(
        &alice,
        carol_dest,
        5.0,
        &out_c.welcome_bytes,
        &alice_id,
        &owner_pubkey,
        &owner_sig,
    );
    let parsed = min_lxmf::parse(&wire).unwrap();
    min_lxmf::verify(&parsed, &alice.public(), &wire).unwrap();
    let outcome = LxmfOutcome::from_parsed(parsed, true);

    let (transport_c, _bc) = MockTransport::new();
    let (events_tx_c, _rx) = mpsc::channel(16);
    let carol_path = PathTable::new();
    let handled = handle_incoming_group_meta(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx_c.clone())),
        &mut carol_store,
        &carol,
        &transport_c,
        &carol_path,
        &mut carol_reg,
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "welcome arm matched (consumed)");

    // Fail-closed: Carol НЕ вступила в группу (подпись не прошла).
    assert!(
        !carol_reg.am_member_of(&gid),
        "Carol отвергла welcome с битым owner-anchor (fail-closed, не joined)",
    );
    assert_eq!(
        carol_reg.group_owner_dest_hash(&gid),
        None,
        "Carol не записала НИ owner'а (group не создана)",
    );
}
