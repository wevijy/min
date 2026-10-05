// SPDX-License-Identifier: Apache-2.0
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
use min_node::node::handle_incoming_group_meta_paired;
use min_path::{PathEntry, PathTable};
use min_transport::{Transport, TransportAddr};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

mod common;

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
    commit_bytes_for_bob: Vec<u8>,
    bob_reg: GroupRegistry,
    bob_store: min_store::Store,
    /// Carol ДО вступления: её pre-join identity уже потрачена на KeyPackage,
    /// поэтому реестр нужен тот же самый, а не свежий.
    carol_reg: GroupRegistry,
    carol_store: min_store::Store,
    gid: Vec<u8>,
}

fn make_fixture() -> Fixture {
    make_fixture_inner(/* bob_applies_commit = */ true)
}

/// То же, но Bob ещё НЕ применял commit добавления Carol'ы: сцена для
/// проверки, что оба действия делаются с ОДНОГО пакета залпа.
fn make_fixture_before_bob_commit() -> Fixture {
    make_fixture_inner(false)
}

fn make_fixture_inner(bob_applies_commit: bool) -> Fixture {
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
    // Owner пинится LXMF-dest'ом, а не identity-хешем: продакшн пишет в
    // `owner_dest_hash` ровно `lxmf_dest_hash_of(owner_pubkey)`
    // (`accept_welcome`), и по нему же авторизуется входящий Commit
    // (`source_hash` LXMF = delivery-dest). Пин identity-хешем делал сцену
    // самосогласованной, но не похожей на провод.
    bob_reg
        .handle_welcome(&bob, &out_b.welcome_bytes, Some(alice_dest), &mut bob_store)
        .unwrap();

    // Alice adds Carol → производит welcome_bytes_for_carol + commit для Bob.
    alice_reg
        .register_pending_invite(&alice, &gid, carol_src, 2_000)
        .unwrap();
    let carol_store = min_store::Store::open_in_memory().unwrap();
    let mut carol_reg = GroupRegistry::new();
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: Carol scanned Alice's QR, so
    // her Welcome joins on arrival. This file measures the relay path — who
    // forwards what to whom — and a question in the middle of it would move
    // the subject; consent is measured in `group_unpinned_invite_consent.rs`.
    carol_reg.expect_welcome_owner(
        alice_dest,
        alice.public().sign_pub_bytes(),
        gid.clone(),
        1_000,
    );
    let carol_kp = carol_reg
        .handle_kp_request(&carol, alice.public().hash(), 1_000)
        .unwrap();
    let out_c = alice_reg
        .handle_kp_response(carol_src, &carol_kp, &mut alice_store)
        .unwrap()
        .unwrap();
    // Bob применяет commit → теперь Bob на epoch=2 (current member).
    // HUNT-C2: actor = owner (alice) ⇒ owner-pin авторизует Add.
    let alice_owner = alice_dest;
    if bob_applies_commit {
        bob_reg
            .apply_commit_for_group(
                &bob,
                &out_c.commit_bytes,
                &alice_owner,
                &alice_owner,
                &alice.public().sign_pub_bytes(),
                &mut bob_store,
                0,
            )
            .unwrap()
            .unwrap();
    }
    assert!(bob_reg.am_member_of(&gid));

    Fixture {
        alice,
        bob,
        carol,
        bob_dest,
        carol_dest,
        alice_dest,
        welcome_bytes_for_carol: out_c.welcome_bytes,
        commit_bytes_for_bob: out_c.commit_bytes,
        bob_reg,
        bob_store,
        carol_reg,
        carol_store,
        gid,
    }
}

/// Welcome-relay from `sender` (the owner in every scene here). Since
/// GROUP-BURST-ANCHOR-FROM-RATCHET-TREE the relay carries no owner field: the
/// Welcome bytes name their owner themselves, so the carrier adds nothing.
fn make_lxmf_outcome_with_relay(
    sender: &PrivateIdentity,
    recipient: [u8; ADDRESS_LEN],
    target_dest: [u8; ADDRESS_LEN],
    welcome_bytes: &[u8],
    group_id: &[u8],
    verified: bool,
) -> LxmfOutcome {
    let wire = min_lxmf::build_mls_welcome_relay(
        sender,
        recipient,
        5.0,
        &target_dest,
        welcome_bytes,
        group_id,
        &[recipient; min_lxmf::WELCOME_FORWARDERS],
    )
    .expect("fits the cap");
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

    let handled = handle_incoming_group_meta_paired(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx.clone())),
        &mut fx.bob_store,
        &fx.bob,
        &transport,
        &bob_path,
        &mut fx.bob_reg,
        &mut common::scene_pairs(&fx.bob, &bob_path),
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "relay arm вернул handled=true");

    let pkts = broadcasts.lock().unwrap();
    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: Welcome не влезает в
    // `ORIGINATOR_WIRE_MAX` и уезжает нарезкой, поэтому «ровно один» теперь
    // про СООБЩЕНИЕ, а не про кадр. Незавершённая нарезка склейкой не
    // отдаётся — недосланная часть краснеет здесь же.
    assert_eq!(
        common::group_meta_messages(&pkts, &fx.carol, &fx.bob.public()).len(),
        1,
        "ровно один forward к Carol"
    );
    assert!(
        pkts.iter()
            .all(|p| p.windows(ADDRESS_LEN).any(|w| w == fx.carol_dest)),
        "DataPacket destination = Carol'ин dest_hash у КАЖДОГО кадра нарезки",
    );
    let _ = fx.gid;
}

/// TASK-234: a member the owner did not name among the forwarders forwards
/// nothing — only the named few spend the wire.
#[tokio::test]
async fn a_member_the_owner_did_not_name_does_not_forward() {
    let mut fx = make_fixture();
    let mut bob_path = PathTable::new();
    seed_path(&mut bob_path, &fx.carol.public(), fx.carol_dest);
    seed_path(&mut bob_path, &fx.alice.public(), fx.alice_dest);
    let (transport, broadcasts) = MockTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(16);

    let someone_else = [0x77u8; ADDRESS_LEN];
    let wire = min_lxmf::build_mls_welcome_relay(
        &fx.alice,
        fx.bob_dest,
        5.0,
        &fx.carol_dest,
        &fx.welcome_bytes_for_carol,
        &fx.gid,
        &[someone_else; min_lxmf::WELCOME_FORWARDERS],
    )
    .expect("fits the cap");
    let parsed = min_lxmf::parse(&wire).expect("parse relay");
    min_lxmf::verify(&parsed, &fx.alice.public(), &wire).expect("verify");
    let outcome = LxmfOutcome::from_parsed(parsed, true);

    let handled = handle_incoming_group_meta_paired(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx.clone())),
        &mut fx.bob_store,
        &fx.bob,
        &transport,
        &bob_path,
        &mut fx.bob_reg,
        &mut common::scene_pairs(&fx.bob, &bob_path),
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "relay arm matched");
    assert_eq!(
        common::group_meta_messages(&broadcasts.lock().unwrap(), &fx.carol, &fx.bob.public()).len(),
        0,
        "Bob is not named, so Carol gets no copy from him"
    );
}

/// D4a: the relayer forwards the owner's Welcome bytes unchanged as a plain
/// `min:mls_welcome`, with no owner field, no relay envelope and no Commit.
/// The newcomer reads the owner from the binding inside those bytes, so the
/// forward must not re-wrap or trim them.
#[tokio::test]
async fn forwarded_welcome_is_the_owners_bytes_unchanged() {
    let mut fx = make_fixture();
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
        true,
    );

    let handled = handle_incoming_group_meta_paired(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx.clone())),
        &mut fx.bob_store,
        &fx.bob,
        &transport,
        &bob_path,
        &mut fx.bob_reg,
        &mut common::scene_pairs(&fx.bob, &bob_path),
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "relay arm matched");

    let pkts = broadcasts.lock().unwrap();
    let messages = common::group_meta_messages(&pkts, &fx.carol, &fx.bob.public());
    assert_eq!(messages.len(), 1, "ровно один forward к Carol");
    let forward = min_lxmf::parse(&messages[0]).expect("parse forward");
    assert_eq!(
        forward.source_hash, fx.bob_dest,
        "форвард подписан переносчиком (Bob), а не выдаёт себя за Alice"
    );
    assert_eq!(
        forward.mls_welcome.as_deref(),
        Some(fx.welcome_bytes_for_carol.as_slice()),
        "форвард несёт байты Welcome'а владельца без изменений"
    );
    assert!(
        forward.welcome_relay.is_none() && forward.mls_commit.is_none(),
        "форвард — простой `min:mls_welcome`, без relay-обёртки и Commit'а"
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

    let handled = handle_incoming_group_meta_paired(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx.clone())),
        &mut eve_store,
        &eve,
        &transport,
        &eve_path,
        &mut eve_reg,
        &mut common::scene_pairs(&eve, &eve_path),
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

    let handled = handle_incoming_group_meta_paired(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx.clone())),
        &mut fx.bob_store,
        &fx.bob,
        &transport,
        &bob_path,
        &mut fx.bob_reg,
        &mut common::scene_pairs(&fx.bob, &bob_path),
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
    let handled = handle_incoming_group_meta_paired(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx.clone())),
        &mut fx.bob_store,
        &fx.bob,
        &transport,
        &bob_path,
        &mut fx.bob_reg,
        &mut common::scene_pairs(&fx.bob, &bob_path),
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

/// Пакет ЗАЛПА add-member: тот же `min:mls_welcome_relay`, но в одном LXMF с
/// `min:mls_commit`. No owner field rides along (owner binding).
fn make_add_burst_outcome(
    owner: &PrivateIdentity,
    recipient: [u8; ADDRESS_LEN],
    target_dest: [u8; ADDRESS_LEN],
    welcome_bytes: &[u8],
    group_id: &[u8],
    commit_bytes: &[u8],
) -> LxmfOutcome {
    let wire = min_lxmf::build_mls_add_burst(
        owner,
        recipient,
        5.0,
        &target_dest,
        welcome_bytes,
        group_id,
        commit_bytes,
        &[recipient; min_lxmf::WELCOME_FORWARDERS],
    )
    .expect("fits the cap");
    let parsed = min_lxmf::parse(&wire).expect("parse add-burst");
    min_lxmf::verify(&parsed, &owner.public(), &wire).expect("verify");
    LxmfOutcome::from_parsed(parsed, true)
}

/// `GROUP-BURST-SORTS-RECIPIENTS`, сторона старого члена: ОДИН пакет обязан
/// сделать оба дела — применить Commit и форварднуть Welcome новичку.
///
/// Проверяется именно это, потому что арм commit'а стоит в диспетчере ПЕРЕД
/// армом relay'я: проглоти он пакет целиком, новичок не получил бы ничего, а
/// на замере длин дефект выглядел бы закрытым.
#[tokio::test]
async fn one_burst_packet_makes_bob_apply_commit_and_forward() {
    let mut fx = make_fixture_before_bob_commit();
    let mut bob_path = PathTable::new();
    seed_path(&mut bob_path, &fx.carol.public(), fx.carol_dest);
    seed_path(&mut bob_path, &fx.alice.public(), fx.alice_dest);

    let (transport, broadcasts) = MockTransport::new();
    let (events_tx, mut events_rx) = mpsc::channel(16);

    let outcome = make_add_burst_outcome(
        &fx.alice,
        fx.bob_dest,
        fx.carol_dest,
        &fx.welcome_bytes_for_carol,
        &fx.gid,
        &fx.commit_bytes_for_bob,
    );

    let handled = handle_incoming_group_meta_paired(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx.clone())),
        &mut fx.bob_store,
        &fx.bob,
        &transport,
        &bob_path,
        &mut fx.bob_reg,
        &mut common::scene_pairs(&fx.bob, &bob_path),
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "пакет залпа поглощён group-meta диспетчером");

    let mut commit_applied = false;
    while let Ok(ev) = events_rx.try_recv() {
        if matches!(ev, min_node::NodeEvent::GroupCommitApplied { .. }) {
            commit_applied = true;
        }
    }
    assert!(
        commit_applied,
        "Commit из пакета залпа не применён — старый член застрянет на прежней epoch'е"
    );

    let pkts = broadcasts.lock().unwrap();
    // Счёт по СООБЩЕНИЯМ — см. разбор у первой руки этого файла.
    assert_eq!(
        common::group_meta_messages(&pkts, &fx.carol, &fx.bob.public()).len(),
        1,
        "с того же пакета обязан уйти ровно один forward к Carol'е"
    );
    // `GROUP-CONTROL-NO-APPLY-ACK`: Bob (existing member) also unicasts his
    // own "applied" ack for the Commit back to whoever delivered it — Alice
    // here (`make_add_burst_outcome` signs the burst as her). Checked by
    // reassembled message count, not frame count: the Welcome forward to
    // Carol already exceeds `ORIGINATOR_WIRE_MAX` on its own (see
    // `GROUP-WIRE-NO-SIZE-GATE` above) and rides several `min:group_meta_frag`
    // frames, while the ack's own bytes are far under that cap and need none.
    assert_eq!(
        common::group_meta_messages(&pkts, &fx.alice, &fx.bob.public()).len(),
        1,
        "Bob обязан unicast-подтвердить применённый Commit тому, кто его прислал",
    );
    assert!(
        pkts.iter().all(|p| {
            p.windows(ADDRESS_LEN).any(|w| w == fx.carol_dest)
                || p.windows(ADDRESS_LEN).any(|w| w == fx.alice_dest)
        }),
        "DataPacket destination = Carol'ин (forward) или Alice'ин (ack) dest_hash \
         у КАЖДОГО кадра — третьего адресата в этой сцене нет",
    );
}

/// `GROUP-BURST-SORTS-RECIPIENTS`, сторона новичка: он вступает ПРЯМО из
/// пакета залпа, без релеера в сцене.
///
/// Раньше ему уезжал отдельный `min:mls_welcome` — по нему релей и отличал
/// новичка от старожила. Теперь пакет тот же самый, а роль новичок читает
/// сам: `target_dest_hash` = он. Форвардить себе нечего, поэтому в эфир не
/// уходит ничего.
#[tokio::test]
async fn carol_joins_straight_from_the_burst_packet() {
    let mut fx = make_fixture_before_bob_commit();
    let carol_path = PathTable::new();

    let (transport, broadcasts) = MockTransport::new();
    let (events_tx, mut events_rx) = mpsc::channel(16);

    assert!(
        !fx.carol_reg.am_member_of(&fx.gid),
        "до приёма Carol в группе не состоит — иначе замер ничего не показывает"
    );

    let outcome = make_add_burst_outcome(
        &fx.alice,
        fx.carol_dest,
        fx.carol_dest,
        &fx.welcome_bytes_for_carol,
        &fx.gid,
        &fx.commit_bytes_for_bob,
    );

    let handled = handle_incoming_group_meta_paired(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx.clone())),
        &mut fx.carol_store,
        &fx.carol,
        &transport,
        &carol_path,
        &mut fx.carol_reg,
        &mut common::scene_pairs(&fx.carol, &carol_path),
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "пакет залпа поглощён group-meta диспетчером");

    assert!(
        fx.carol_reg.am_member_of(&fx.gid),
        "Carol не вступила из пакета залпа — прямой путь owner→новичок оборван"
    );
    let mut group_created = false;
    while let Ok(ev) = events_rx.try_recv() {
        if matches!(ev, min_node::NodeEvent::GroupCreated { .. }) {
            group_created = true;
        }
    }
    assert!(
        group_created,
        "GroupCreated не эмитится — UI группы не увидит"
    );

    assert!(
        broadcasts.lock().unwrap().is_empty(),
        "новичок не форвардит Welcome сам себе"
    );
}

/// `GROUP-SIZE-CEILING-IS-SILENT` шаг 2, ПРИЁМНАЯ сторона: залп, приехавший
/// нарезкой и несущий Welcome за потолком одиночного пакета, обязан быть
/// собран, разобран и форварднут новичку байт-в-байт.
///
/// Что именно сторожит рука: `handle_incoming_group_meta` разбирает СКЛЕЙКУ
/// фрагментов. Разбери он её потолками одиночного пакета — `welcome_relay`
/// вырезался бы, Bob не форварднул бы ничего, и снаружи это выглядело бы
/// ровно как «Welcome не доехал». Различитель — не «что-то ушло», а те же
/// 12 000 байт, собранные обратно на стороне Carol.
///
/// Welcome здесь синтетический, и это не срез угла: relay-арм его не
/// разбирает вовсе — `group_id` берётся из тройки wire'а, а не пикается из
/// Welcome'а (тот шифрует `group_info`). Синтетика даёт точную длину, а
/// настоящий MLS-артефакт такой длины потребовал бы группы на 40 человек,
/// ничего к утверждению не добавив.
#[tokio::test]
async fn a_carried_welcome_survives_the_fragment_carrier() {
    let mut fx = make_fixture_before_bob_commit();
    let mut bob_path = PathTable::new();
    seed_path(&mut bob_path, &fx.carol.public(), fx.carol_dest);
    seed_path(&mut bob_path, &fx.alice.public(), fx.alice_dest);

    // Несжимаемая начинка: повторяющийся байт схлопнулся бы в носителе, и
    // рука прошла бы однокадровую ветку вместо многокадровой.
    let big_welcome: Vec<u8> = (0..12_000u32)
        .map(|i| {
            let mut x = i.wrapping_mul(2_654_435_761);
            x ^= x >> 13;
            x = x.wrapping_mul(1_274_126_177);
            (x >> 24) as u8
        })
        .collect();
    assert!(
        (big_welcome.len() as u64) > min_lxmf::MAX_WELCOME_BYTES
            && (big_welcome.len() as u64) <= min_lxmf::MAX_WELCOME_CARRIED_BYTES,
        "предусловие сцены: Welcome обязан лежать МЕЖДУ двумя потолками",
    );

    let burst = min_lxmf::build_mls_add_burst(
        &fx.alice,
        fx.bob_dest,
        5.0,
        &fx.carol_dest,
        &big_welcome,
        &fx.gid,
        &fx.commit_bytes_for_bob,
        &[fx.bob_dest; min_lxmf::WELCOME_FORWARDERS],
    )
    .expect("залп обязан собираться под носимым потолком");
    // Контроль прибора: строгий разбор этого же залпа поля НЕ видит — значит
    // зелень ниже говорит именно о разборе склейки, а не о том, что Welcome
    // и так пролез бы.
    assert!(
        min_lxmf::parse(&burst)
            .expect("parse")
            .welcome_relay
            .is_none(),
        "контроль: потолок одиночного пакета обязан вырезать тройку",
    );

    let (transport, broadcasts) = MockTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(256);
    let chunk_len = min_node::GROUP_META_FRAG_CHUNK_BYTES;
    let data: Vec<&[u8]> = burst.chunks(chunk_len).collect();
    // Паритет — как у `send_group_meta_segmented`: XOR частей, добитых
    // нулями до полной ширины. Правило «последняя часть из трёх и более —
    // паритет» принадлежит продукту (`group_session::data_parts`), и
    // отправить нарезку без него значило бы отдать приёмнику обрезанный wire.
    let parity = {
        let mut acc = vec![0u8; chunk_len];
        for chunk in &data {
            for (o, b) in acc.iter_mut().zip(chunk.iter()) {
                *o ^= *b;
            }
        }
        acc
    };
    let total = data.len() + 1;
    assert!(
        total > 40,
        "предусловие сцены: залп обязан резаться на десятки частей, вышло {total}",
    );
    let blob_id = [0xA7u8; min_lxmf::GROUP_META_FRAG_ID_LEN];
    for (index, chunk) in data
        .iter()
        .copied()
        .chain(std::iter::once(parity.as_slice()))
        .enumerate()
    {
        let frag_wire = min_lxmf::build_group_meta_frag(
            &fx.alice,
            fx.bob_dest,
            6.0,
            &blob_id,
            index as u16,
            total as u16,
            chunk,
        );
        let parsed = min_lxmf::parse(&frag_wire).expect("parse fragment");
        min_lxmf::verify(&parsed, &fx.alice.public(), &frag_wire).expect("verify fragment");
        let outcome = LxmfOutcome::from_parsed(parsed, /* verified = */ true);
        let handled = handle_incoming_group_meta_paired(
            min_node::Clock::real(),
            &Some(min_node::EventSink::test(events_tx.clone())),
            &mut fx.bob_store,
            &fx.bob,
            &transport,
            &bob_path,
            &mut fx.bob_reg,
            &mut common::scene_pairs(&fx.bob, &bob_path),
            &outcome,
            &mut Default::default(),
        )
        .await;
        assert!(
            handled,
            "фрагмент обязан поглощаться group-meta диспетчером"
        );
    }

    // Собрать обратно то, что Bob отправил Carol. Сборщик — общий с
    // остальными интеграционными руками: у нарезки одно правило на всех.
    let frames = broadcasts.lock().unwrap().clone();
    let messages = common::group_meta_messages(&frames, &fx.carol, &fx.bob.public());
    // Справка об исполнении: сколько кадров ушло и сколько сообщений из них
    // собралось. Ноль здесь означал бы «форвард не исполнился», а не «Welcome
    // не тот».
    assert!(
        frames.len() > 40,
        "форвард не исполнился: кадров всего {}",
        frames.len(),
    );
    assert_eq!(
        messages.len(),
        1,
        "Carol'е обязано собраться ровно одно сообщение, собралось {}",
        messages.len(),
    );
    let got = min_lxmf::parse_carried(&messages[0]).expect("parse forwarded");
    assert_eq!(
        got.mls_welcome.as_deref(),
        Some(big_welcome.as_slice()),
        "форварднутый Welcome обязан совпасть байт-в-байт",
    );
}
