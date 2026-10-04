// SPDX-License-Identifier: Apache-2.0
//! `F4-PREJOIN-STATE-NOT-PERSISTED`: pre-join состояние узла обязано пережить
//! рестарт процесса.
//!
//! Вступившие группы рестарт переживают (`GroupRegistry::restore_from_store`),
//! а всё, что происходит ДО вступления, жило только в RAM. Дороже всех
//! `identity` — singleton pre-join `Identity`, в провайдере которой оседают
//! **приватные init-key** всех выданных нами KeyPackage'ей. Отдал KeyPackage →
//! рестарт → приехавший Welcome не декодируется, и приглашение умирает
//! **молча**: приглашающий уже провернул epoch и считает нас членом.
//! Замер до правки — ровно это: `Library("No matching key package was found
//! in the key store.")`.
//!
//! **Почему сцена идёт через `handle_incoming_group_meta`, а не через реестр
//! напрямую.** Запись снимка живёт в вызывающем (сигнатуру `handle_kp_request`
//! с её тридцатью тест-сайтами правка не трогает), поэтому реестровый тест
//! проверял бы механизм и не заметил бы, если провязку однажды снимут. Здесь
//! входом служит настоящий `min:kp_req` с провода.

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::events::LxmfOutcome;
use min_node::group_session::GroupRegistry;
use min_node::node::handle_incoming_group_meta_paired;
use min_path::{PathEntry, PathTable};
use min_transport::{Transport, TransportAddr};
use std::sync::{Arc, Mutex};

mod common;

/// Ловит broadcast'ы: ответный `min:kp_resp` уезжает именно так.
struct MockTransport {
    broadcasts: Arc<Mutex<Vec<Vec<u8>>>>,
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
    table.seed(
        target_dest,
        PathEntry {
            public_identity: target_pub.clone(),
            hops: 1,
            transport_id: None,
            app_data: Vec::new(),
            last_seen: std::time::Instant::now(),
            announce_wire: None,
        },
    );
}

fn lxmf_dest(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&id.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
}

/// Входящий `min:kp_req` от Alice — ровно то, что приходит по проводу.
fn kp_request_from(sender: &PrivateIdentity, recipient: [u8; ADDRESS_LEN]) -> LxmfOutcome {
    let wire = min_lxmf::build_kp_request(sender, recipient, 5.0);
    let parsed = min_lxmf::parse(&wire).expect("parse kp_req");
    min_lxmf::verify(&parsed, &sender.public(), &wire).expect("verify");
    LxmfOutcome::from_parsed(parsed, /* verified = */ true)
}

/// Боб отдаёт KeyPackage через настоящий обработчик входящего kp_req.
async fn bob_answers_kp_request(
    bob: &PrivateIdentity,
    bob_reg: &mut GroupRegistry,
    bob_store: &mut min_store::Store,
    alice: &PrivateIdentity,
) -> Vec<u8> {
    let mut path = PathTable::new();
    seed_path(&mut path, &alice.public(), lxmf_dest(alice));
    let transport = MockTransport {
        broadcasts: Arc::new(Mutex::new(Vec::new())),
    };
    let outcome = kp_request_from(alice, lxmf_dest(bob));
    let handled = handle_incoming_group_meta_paired(
        min_node::Clock::real(),
        &None,
        bob_store,
        bob,
        &transport,
        &path,
        bob_reg,
        &mut common::scene_pairs(bob, &path),
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(
        handled,
        "kp_req обязан быть поглощён group-meta обработчиком"
    );

    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: считаем СООБЩЕНИЯ, а не
    // кадры. kp_resp несёт KeyPackage и вылезает за `ORIGINATOR_WIRE_MAX`,
    // поэтому уезжает нарезкой; «кадров ровно один» стало утверждением о
    // размере сообщения, а не о том, что ответ один. Склейка через
    // `common::group_meta_messages` краснеет и от лишнего ответа, и от
    // недосланной части.
    let msgs =
        common::group_meta_messages(&transport.broadcasts.lock().unwrap(), alice, &bob.public());
    assert_eq!(msgs.len(), 1, "ровно один kp_resp в эфир");

    // Те же байты KeyPackage'а, что уехали в kp_resp: повтор от ТОГО ЖЕ
    // источника ничего не чеканит и отдаёт выданное (`KP-REQ-NO-RATE-LIMIT`).
    // Разбирать зашифрованный kp_resp ради них было бы дороже и хрупче.
    bob_reg
        .handle_kp_request(bob, lxmf_dest(alice), min_node::Clock::real().unix_ms_i64())
        .expect("повтор отдаёт уже выданный KeyPackage")
}

#[tokio::test]
async fn prejoin_identity_survives_restart() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_src: [u8; ADDRESS_LEN] = lxmf_dest(&bob);

    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();

    let gid = alice_reg
        .create_group(&alice, &[bob_src], &mut alice_store, 1_000)
        .expect("create_group");

    // Боб выдаёт KeyPackage — приватный init-key оседает в его pre-join
    // identity, и вместе с ним обязан лечь снимок.
    let mut bob_reg = GroupRegistry::new();
    let kp = bob_answers_kp_request(&bob, &mut bob_reg, &mut bob_store, &alice).await;

    // ─── рестарт Боба: реестр умирает, store переживает ───
    drop(bob_reg);
    let mut bob_reg = GroupRegistry::new();
    bob_reg
        .restore_from_store(&bob, &bob_store)
        .expect("restore_from_store");

    let out = alice_reg
        .handle_kp_response(bob_src, &kp, &mut alice_store)
        .expect("kp_resp")
        .expect("Some(HandleKpRespOut)");

    let joined = bob_reg
        .handle_welcome(&bob, &out.welcome_bytes, None, &mut bob_store)
        .expect("приглашение обязано пережить рестарт приглашённого");
    assert_eq!(joined.group_id, gid);

    // Вступил — значит обязан читать. «Член, который ничего не расшифровывает»
    // здесь был бы тем же молчаливым исходом, ради которого тест и написан.
    let ct = alice_reg
        .session_mut(&gid)
        .expect("сессия Алисы")
        .encrypt(b"hello")
        .expect("encrypt");
    assert_eq!(
        bob_reg
            .session_mut(&gid)
            .expect("сессия Боба")
            .decrypt(&ct)
            .expect("decrypt"),
        b"hello"
    );
}

/// Контрольная рука к предыдущему: незапертый store обязан ЗАПИСАТЬ снимок, а
/// не просто «не упасть». Без неё «приглашение доехало» неотличимо от «оно и
/// так доезжало».
#[tokio::test]
async fn kp_request_writes_a_versioned_snapshot() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut bob_reg = GroupRegistry::new();
    let key = bob.public().sign_pub_bytes().to_vec();

    assert!(
        bob_store.group_prejoin_load(&key).expect("load").is_none(),
        "до первого kp_req писать нечего — identity создаётся лениво"
    );

    bob_answers_kp_request(&bob, &mut bob_reg, &mut bob_store, &alice).await;
    let first = bob_store
        .group_prejoin_load(&key)
        .expect("load")
        .expect("снимок обязан лечь");
    assert_eq!(first.version, 1);

    // Второй источник ⇒ новый KeyPackage ⇒ новая версия снимка. Повтор от того
    // же источника версию НЕ двигал бы (`KP-REQ-NO-RATE-LIMIT` отдаёт тот же
    // KP), поэтому источник здесь другой.
    let carol = PrivateIdentity::generate();
    bob_answers_kp_request(&bob, &mut bob_reg, &mut bob_store, &carol).await;
    assert_eq!(
        bob_store
            .group_prejoin_load(&key)
            .expect("load")
            .expect("снимок")
            .version,
        2,
        "каждая выдача приватного материала обязана двигать version"
    );
}

/// **Главное требование задачи, и оно про ЗАПИСЬ, а не про чтение.** Запертый
/// Tier-2 DEK (`SEC-9`, экран заблокирован) обязан оставлять выдачу
/// KeyPackage'а рабочей: до персистентности она в этой ситуации спокойно шла
/// через RAM, и естественный `?` на `Err(Locked)` превратил бы запертый экран
/// в «вас нельзя пригласить в группу».
#[tokio::test]
async fn kp_request_survives_locked_dek() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut bob_reg = GroupRegistry::new();

    bob_store.lock();
    assert!(bob_store.is_locked());

    let kp = bob_answers_kp_request(&bob, &mut bob_reg, &mut bob_store, &alice).await;
    assert!(
        !kp.is_empty(),
        "запертый DEK не имеет права отменить выдачу KeyPackage'а"
    );
    assert_eq!(
        bob_reg.pending_keypackage_count(),
        1,
        "RAM остаётся авторитетным источником при запертом store'е"
    );
}
