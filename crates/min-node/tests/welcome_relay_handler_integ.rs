//! GROUP-FS F6 S5a: direct-call integ test для S4 receiver welcome_relay
//! arm. Mock transport ловит broadcasts; Bob (как existing group member)
//! получает welcome_relay → форвардит `min:mls_welcome` к target.
//!
//! Закрывает honest-debt от S4 (e2e через ноду требовал AddGroupMember
//! который не работает без Alice знающей Carol'ин path; здесь
//! direct-call минимум сценария).

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::events::LxmfOutcome;
use min_node::group_session::GroupRegistry;
use min_node::handle_incoming_group_meta;
use min_path::{PathEntry, PathTable};
use min_transport::{Transport, TransportAddr};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

/// MockTransport — фиксирует все broadcast'ы для assertions.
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

/// Полный fixture: Alice owner, Bob member (epoch=2 после Alice add Carol),
/// Carol's welcome_bytes готовы. Возвращает всё что нужно тестам.
struct Fixture {
    alice: PrivateIdentity,
    bob: PrivateIdentity,
    carol: PrivateIdentity,
    bob_dest: [u8; ADDRESS_LEN],
    carol_dest: [u8; ADDRESS_LEN],
    alice_dest: [u8; ADDRESS_LEN],
    welcome_bytes_for_carol: Vec<u8>,
    bob_reg: GroupRegistry,
    bob_store: min_store::Store,
    gid: Vec<u8>,
}

fn make_fixture() -> Fixture {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let bob_src: [u8; ADDRESS_LEN] = bob.public().hash();
    let carol_src: [u8; ADDRESS_LEN] = carol.public().hash();
    let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let carol_dest = Destination::single_input(&carol.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let alice_dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;

    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[bob_src], &mut alice_store, 1_000)
        .unwrap();

    // Bob joins
    let mut bob_store = min_store::Store::open_in_memory().unwrap();
    let mut bob_reg = GroupRegistry::new();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .unwrap();
    let out_b = alice_reg
        .handle_kp_response(bob_src, &bob_kp, &mut alice_store)
        .unwrap()
        .unwrap();
    bob_reg
        .handle_welcome(
            &bob,
            &out_b.welcome_bytes,
            Some(alice.public().hash()),
            &mut bob_store,
        )
        .unwrap();

    // Alice adds Carol → производит welcome_bytes_for_carol + commit для Bob.
    alice_reg
        .register_pending_invite(&alice, &gid, carol_src, 2_000)
        .unwrap();
    let carol_kp = {
        let mut carol_reg = GroupRegistry::new();
        carol_reg
            .handle_kp_request(&carol, alice.public().hash(), 1_000)
            .unwrap()
    };
    let out_c = alice_reg
        .handle_kp_response(carol_src, &carol_kp, &mut alice_store)
        .unwrap()
        .unwrap();
    // Bob применяет commit → теперь Bob на epoch=2 (current member).
    // HUNT-C2: actor = owner (alice) ⇒ owner-pin авторизует Add.
    let alice_owner = alice.public().hash();
    bob_reg
        .apply_commit_for_group(
            &out_c.commit_bytes,
            &alice_owner,
            &alice_owner,
            &mut bob_store,
        )
        .unwrap()
        .unwrap();
    assert!(bob_reg.am_member_of(&gid));

    Fixture {
        alice,
        bob,
        carol,
        bob_dest,
        carol_dest,
        alice_dest,
        welcome_bytes_for_carol: out_c.welcome_bytes,
        bob_reg,
        bob_store,
        gid,
    }
}

/// SEC-1-P1b: relay без owner-anchor'а больше не форвардится (см.
/// `unanchored_relay_is_not_forwarded`), поэтому все сцены, которые проверяют
/// ДРУГИЕ причины дропа, обязаны нести валидный anchor — иначе они проходили
/// бы «за чужой счёт». `sender` здесь = owner группы, он же его и подписывает.
fn make_lxmf_outcome_with_relay(
    sender: &PrivateIdentity,
    recipient: [u8; ADDRESS_LEN],
    target_dest: [u8; ADDRESS_LEN],
    welcome_bytes: &[u8],
    group_id: &[u8],
    verified: bool,
) -> LxmfOutcome {
    let owner_sig = sender.sign(&min_node::welcome_owner_anchor_msg(welcome_bytes));
    let wire = min_lxmf::build_mls_welcome_relay_anchored(
        sender,
        recipient,
        5.0,
        &target_dest,
        welcome_bytes,
        group_id,
        &sender.public_hybrid_bytes(),
        &owner_sig,
    );
    let parsed = min_lxmf::parse(&wire).expect("parse relay");
    if verified {
        min_lxmf::verify(&parsed, &sender.public(), &wire).expect("verify");
    }
    LxmfOutcome::from_parsed(parsed, verified)
}

#[tokio::test]
async fn bob_member_forwards_welcome_relay_to_carol() {
    let mut fx = make_fixture();
    // PathTable Bob'а: Carol + Alice direct-peers.
    let mut bob_path = PathTable::new();
    seed_path(&mut bob_path, &fx.carol.public(), fx.carol_dest);
    seed_path(&mut bob_path, &fx.alice.public(), fx.alice_dest);

    let (transport, broadcasts) = MockTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(16);

    let outcome = make_lxmf_outcome_with_relay(
        &fx.alice,
        fx.bob_dest,
        fx.carol_dest,
        &fx.welcome_bytes_for_carol,
        &fx.gid,
        /* verified = */ true,
    );

    let handled = handle_incoming_group_meta(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx.clone())),
        &mut fx.bob_store,
        &fx.bob,
        &transport,
        &bob_path,
        &mut fx.bob_reg,
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "relay arm вернул handled=true");

    let pkts = broadcasts.lock().unwrap();
    assert_eq!(pkts.len(), 1, "ровно один forward packet к Carol");
    assert!(
        pkts[0].windows(ADDRESS_LEN).any(|w| w == fx.carol_dest),
        "DataPacket destination = Carol'ин dest_hash",
    );
    let _ = fx.gid;
}

#[tokio::test]
async fn unanchored_relay_is_not_forwarded() {
    // SEC-1-P1b: relay без `min:welcome_owner_sig` форвардить нечем. Собрать
    // anchor самим = подписать своим ключом = стать «owner'ом» у новичка,
    // ровно та подмена, от которой anchor и защищает.
    let mut fx = make_fixture();
    let mut bob_path = PathTable::new();
    seed_path(&mut bob_path, &fx.carol.public(), fx.carol_dest);
    seed_path(&mut bob_path, &fx.alice.public(), fx.alice_dest);
    let (transport, broadcasts) = MockTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(16);

    let wire = min_lxmf::build_mls_welcome_relay(
        &fx.alice,
        fx.bob_dest,
        5.0,
        &fx.carol_dest,
        &fx.welcome_bytes_for_carol,
        &fx.gid,
    );
    let parsed = min_lxmf::parse(&wire).expect("parse relay");
    min_lxmf::verify(&parsed, &fx.alice.public(), &wire).expect("verify");
    let outcome = LxmfOutcome::from_parsed(parsed, true);

    let handled = handle_incoming_group_meta(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx.clone())),
        &mut fx.bob_store,
        &fx.bob,
        &transport,
        &bob_path,
        &mut fx.bob_reg,
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "relay arm matched (но дропнут)");
    assert!(
        broadcasts.lock().unwrap().is_empty(),
        "relay без owner-anchor не форвардится",
    );
}

#[tokio::test]
async fn nonmember_silently_drops_relay() {
    // Forge-protection: Eve (НЕ member группы) получает welcome_relay для
    // группы Alice+Bob. Eve's am_member_of = false → silent drop, ноль
    // forward'ов.
    let fx = make_fixture(); // используем welcome_bytes Alice'ы для группы где Eve нет
    let eve = PrivateIdentity::generate();
    let eve_dest = Destination::single_input(&eve.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let mut eve_store = min_store::Store::open_in_memory().unwrap();
    let mut eve_reg = GroupRegistry::new(); // ПУСТОЙ — Eve не member ничего
    let mut eve_path = PathTable::new();
    seed_path(&mut eve_path, &fx.carol.public(), fx.carol_dest);
    seed_path(&mut eve_path, &fx.alice.public(), fx.alice_dest);
    let (transport, broadcasts) = MockTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(16);

    let outcome = make_lxmf_outcome_with_relay(
        &fx.alice,
        eve_dest,
        fx.carol_dest,
        &fx.welcome_bytes_for_carol,
        &fx.gid,
        true,
    );

    let handled = handle_incoming_group_meta(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx.clone())),
        &mut eve_store,
        &eve,
        &transport,
        &eve_path,
        &mut eve_reg,
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "matched relay arm (но silently dropped)");
    assert!(
        broadcasts.lock().unwrap().is_empty(),
        "Eve (не member) НЕ форвардит — forge-protection",
    );
}

#[tokio::test]
async fn unverified_relay_stripped_by_sec5() {
    // SEC-5 strip: unverified LxmfMessage → welcome_relay=None в from_parsed
    // ⇒ relay arm не срабатывает, ноль forward'ов.
    let mut fx = make_fixture();
    let mut bob_path = PathTable::new();
    seed_path(&mut bob_path, &fx.carol.public(), fx.carol_dest);
    let (transport, broadcasts) = MockTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(16);

    let outcome = make_lxmf_outcome_with_relay(
        &fx.alice,
        fx.bob_dest,
        fx.carol_dest,
        &fx.welcome_bytes_for_carol,
        &fx.gid,
        /* verified = */ false,
    );
    assert!(outcome.welcome_relay.is_none(), "SEC-5 strip → None");

    let handled = handle_incoming_group_meta(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx.clone())),
        &mut fx.bob_store,
        &fx.bob,
        &transport,
        &bob_path,
        &mut fx.bob_reg,
        &outcome,
        &mut Default::default(),
    )
    .await;
    // is_meta=true (title/content пустые), но ни одна arm не matched
    // (поскольку welcome_relay=None, kp_request=false, и т.п.) → false.
    assert!(!handled, "SEC-5 strip → no arm matched → false");
    assert!(broadcasts.lock().unwrap().is_empty(), "no forward");
}

#[tokio::test]
async fn unknown_group_id_in_wire_silently_dropped() {
    // Forge-protection: relay содержит group_id в wire. Если group_id
    // незнаком (мы НЕ член этой группы) — silent drop, ноль forward'ов.
    // Атакер не может форс'ить нас relay'ить через любой (target,welcome):
    // он должен попасть group_id'ом в нашу группу.
    let mut fx = make_fixture();
    let mut bob_path = PathTable::new();
    seed_path(&mut bob_path, &fx.carol.public(), fx.carol_dest);
    let (transport, broadcasts) = MockTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(16);

    let unknown_gid = vec![0xDEu8; 32]; // не наша группа
    let outcome = make_lxmf_outcome_with_relay(
        &fx.alice,
        fx.bob_dest,
        fx.carol_dest,
        &fx.welcome_bytes_for_carol,
        &unknown_gid,
        true,
    );
    let handled = handle_incoming_group_meta(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx.clone())),
        &mut fx.bob_store,
        &fx.bob,
        &transport,
        &bob_path,
        &mut fx.bob_reg,
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "arm matched (но silently dropped)");
    assert!(
        broadcasts.lock().unwrap().is_empty(),
        "unknown group_id → forge-protection drop",
    );
}
