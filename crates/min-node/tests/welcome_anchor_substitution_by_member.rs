//! `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` часть 3 — **проверка посылки**,
//! а не лечение.
//!
//! Эта же рука отвечает на `MLS-WELCOME-RELAY-UNVERIFIED` (P1, была помечена
//! «нужен дизайн»): релей действительно не может сверить содержимое Welcome'а
//! — `group_info` зашифрован, и это структурно. Но сверять его релею и НЕ
//! НАДО, и вот замер: подмену ловит получатель по leaf 0. Дизайн-вопрос снят
//! замером, а не дизайном. Не покрыто здесь одно — **повтор валидного старого
//! Welcome'а** после истечения дедуп-окна (`WELCOME_DEDUP_TTL_MS` = 5 мин);
//! это отдельная рука, и она не написана.
//!
//! Посылка части 3 звучала так: форвардить `min:mls_welcome_relay` должны
//! только владелец и админы, иначе «авторизация расходится с транспортом».
//! Но owner-anchor подписывает `DOMAIN ‖ sha256(welcome_bytes)`, а сами
//! `welcome_bytes` лежат у ЛЮБОГО relayer'а в открытом виде — значит подписать
//! их своим ключом может кто угодно, и подпись будет валидна (об этом прямо
//! сказано в комментарии `node.rs` над проверкой anchor'а). Закрывать подмену
//! должна сверка pubkey'я из anchor'а с создателем группы (**leaf 0**) внутри
//! MLS-состояния — `join_welcome` / `handle_welcome_from_creator`.
//!
//! Красная рука: рядовой участник Bob подменяет anchor своим ключом и шлёт
//! Welcome новичку Carol. Вопрос ровно один — **ловится подмена содержимым
//! или нет**. Оба исхода читаются заранее:
//! * поймано ⇒ переносчик не покупает авторизации, посылка части 3 мертва
//!   (сужение релеев покупает только меньше метаданных);
//! * не поймано ⇒ дыра, и она важнее самой части 3.
//!
//! Сцена намеренно **не-QR**: `expected_welcome_owner_count() == 0`, то есть
//! `welcome_owner_allowed` возвращает allow (TOFU не работает) и вся тяжесть
//! ложится на leaf 0. Это и был названный узкий путь.
//!
//! Положительный контроль (`owner_anchor_on_the_same_scene_joins`) обязателен:
//! без него «Carol не вступила» неотличимо от «сцена вообще не доезжает».
//!
//! Рука НЕ зависит от ролевого гейта части 3 (он в дереве, но не закоммичен):
//! Bob здесь ничего не форвардит через хендлер — он строит собственный
//! `min:mls_welcome` из байтов, которые у relayer'а есть по построению
//! (их пересылку демонстрирует `group_member_relay_owner_proxy.rs`).

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::events::LxmfOutcome;
use min_node::group_session::GroupRegistry;
use min_node::handle_incoming_group_meta;
use min_transport::{Transport, TransportAddr};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

mod common;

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

/// Сцена: Alice — владелец, Bob — рядовой участник, Carol — новичок,
/// на которого Alice уже выпустила Welcome.
struct Scene {
    alice: PrivateIdentity,
    bob: PrivateIdentity,
    carol: PrivateIdentity,
    gid: Vec<u8>,
    welcome_for_carol: Vec<u8>,
    carol_store: min_store::Store,
    carol_reg: GroupRegistry,
    carol_dest: [u8; ADDRESS_LEN],
    alice_dest: [u8; ADDRESS_LEN],
    bob_dest: [u8; ADDRESS_LEN],
}

fn build_scene() -> Scene {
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
    let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;

    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[bob_id], &mut alice_store, 1_000)
        .unwrap();

    // Bob вступает по-настоящему: он current member, а не посторонний.
    let mut bob_store = min_store::Store::open_in_memory().unwrap();
    let mut bob_reg = GroupRegistry::new();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .unwrap();
    let out_b = alice_reg
        .handle_kp_response(bob_id, &bob_kp, &mut alice_store)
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
    assert!(bob_reg.am_member_of(&gid), "Bob — участник группы");
    assert_eq!(
        bob_reg.role_of(&gid, &bob_dest),
        Some(min_node::roles::Role::Member),
        "Bob именно РЯДОВОЙ участник (не owner, не admin)",
    );

    // Alice добавляет Carol → welcome_for_carol.
    let carol_store = min_store::Store::open_in_memory().unwrap();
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

    // Названный узкий путь: не-QR join ⇒ активных ожиданий ноль ⇒
    // `welcome_owner_allowed` отвечает allow, TOFU не участвует.
    assert_eq!(
        carol_reg.expected_welcome_owner_count(),
        0,
        "сцена не-QR: TOFU-ожиданий нет, держит только leaf 0",
    );

    Scene {
        alice,
        bob,
        carol,
        gid,
        welcome_for_carol: out_c.welcome_bytes,
        carol_store,
        carol_reg,
        carol_dest,
        alice_dest,
        bob_dest,
    }
}

async fn feed_carol(scene: &mut Scene, wire: &[u8], signer: &min_identity::PublicIdentity) -> bool {
    let parsed = min_lxmf::parse(wire).expect("parse welcome");
    min_lxmf::verify(&parsed, signer, wire).expect("verify welcome");
    let outcome = LxmfOutcome::from_parsed(parsed, true);
    let (transport, _bc) = MockTransport::new();
    let (events_tx, _rx) = mpsc::channel(16);
    let path = min_path::PathTable::new();
    handle_incoming_group_meta(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx)),
        &mut scene.carol_store,
        &scene.carol,
        &transport,
        &path,
        &mut scene.carol_reg,
        &outcome,
        &mut Default::default(),
    )
    .await
}

#[tokio::test]
async fn member_resigned_anchor_is_rejected_by_leaf0() {
    let mut scene = build_scene();

    // Подмена: Bob подписывает ТОТ ЖЕ welcome СВОИМ ключом и выдаёт себя
    // за владельца. Подпись математически валидна — anchor от неё не спасает.
    let bob_sig = scene.bob.sign(&min_node::welcome_owner_anchor_msg(
        &scene.welcome_for_carol,
    ));
    let bob_pubkey = scene.bob.public_hybrid_bytes();
    assert!(
        min_identity::PublicIdentity::from_hybrid_bytes(&bob_pubkey)
            .unwrap()
            .verify(
                &min_node::welcome_owner_anchor_msg(&scene.welcome_for_carol),
                &bob_sig
            ),
        "подделанный anchor КРИПТОГРАФИЧЕСКИ валиден — значит его \
         одного недостаточно, и вопрос именно к leaf 0",
    );
    let wire = min_lxmf::build_mls_welcome_anchored(
        &scene.bob,
        scene.carol_dest,
        5.0,
        &scene.welcome_for_carol,
        &bob_pubkey,
        &bob_sig,
    );

    let bob_pub = scene.bob.public();
    let handled = feed_carol(&mut scene, &wire, &bob_pub).await;
    assert!(handled, "welcome arm сработал (сообщение потреблено)");

    // ГЛАВНЫЙ ЗАМЕР. Оба исхода читаются одинаково; здесь фиксируется факт.
    assert!(
        !scene.carol_reg.am_member_of(&scene.gid),
        "Carol НЕ вступила: pubkey из подменённого anchor'а не совпал с \
         создателем группы (leaf 0)",
    );
    assert_eq!(
        scene.carol_reg.group_owner_dest_hash(&scene.gid),
        None,
        "Carol не записала Bob владельцем — группы у неё нет вовсе",
    );
    assert_ne!(
        scene.carol_reg.group_owner_dest_hash(&scene.gid),
        Some(scene.bob_dest),
        "Bob не стал владельцем группы через подмену anchor'а",
    );
}

#[tokio::test]
async fn owner_anchor_on_the_same_scene_joins() {
    // Положительный контроль: та же сцена, тот же путь, единственная разница —
    // anchor подписан НАСТОЯЩИМ владельцем. Без этой руки отрицательный
    // результат выше неотличим от «сцена не доезжает по другой причине».
    let mut scene = build_scene();

    let alice_sig = scene.alice.sign(&min_node::welcome_owner_anchor_msg(
        &scene.welcome_for_carol,
    ));
    let wire = min_lxmf::build_mls_welcome_anchored(
        &scene.alice,
        scene.carol_dest,
        5.0,
        &scene.welcome_for_carol,
        &scene.alice.public_hybrid_bytes(),
        &alice_sig,
    );

    let alice_pub = scene.alice.public();
    let handled = feed_carol(&mut scene, &wire, &alice_pub).await;
    assert!(handled, "welcome arm сработал");
    assert!(
        scene.carol_reg.am_member_of(&scene.gid),
        "контроль: с настоящим anchor'ом Carol вступает",
    );
    assert_eq!(
        scene.carol_reg.group_owner_dest_hash(&scene.gid),
        Some(scene.alice_dest),
        "контроль: владелец выведен из anchor-pubkey = Alice",
    );
}

#[tokio::test]
async fn the_check_that_fires_is_named_leaf0() {
    // Справка об исполнении: две руки выше показывают ЧТО произошло
    // («не вступила» / «вступила»), но не ЧЕМ поймано. Здесь тот же вход
    // подаётся на слой ниже — `handle_welcome_from_creator`, который и несёт
    // сверку с leaf 0, — и читается текст отказа. Без этого «не вступила»
    // неотличимо от отказа по любой другой причине (дедуп, парсинг, TTL).
    let mut scene = build_scene();
    let bob_pub = scene.bob.public();
    let bob_dest = scene.bob_dest;
    let err = scene
        .carol_reg
        .handle_welcome_from_creator(
            &scene.carol,
            &scene.welcome_for_carol,
            &bob_pub,
            bob_dest,
            &mut scene.carol_store,
        )
        .expect_err("подменённый создатель обязан быть отвергнут");
    let text = err.to_string();
    assert!(
        text.contains("leaf 0"),
        "отказ пришёл ИМЕННО от сверки с создателем группы, а не откуда-то \
         ещё; фактический текст: {text}",
    );
}

#[tokio::test]
async fn relay_form_addressed_to_us_is_closed_by_the_same_check() {
    // Производственных входов в `accept_welcome` два, а не один: обычный
    // `min:mls_welcome` (арм 3) и залповая форма `min:mls_welcome_relay`
    // с `target_dest_hash` = мы (арм 4b). Рука выше прогнала первый; здесь
    // второй, тем же подменённым якорем. Утверждение «на ВСЕХ путях» иначе
    // держалось бы на чтении кода, а не на приборе.
    let mut scene = build_scene();

    let bob_sig = scene.bob.sign(&min_node::welcome_owner_anchor_msg(
        &scene.welcome_for_carol,
    ));
    let wire = min_lxmf::build_mls_welcome_relay_anchored(
        &scene.bob,
        scene.carol_dest,
        5.0,
        &scene.carol_dest,
        &scene.welcome_for_carol,
        &scene.gid,
        &scene.bob.public_hybrid_bytes(),
        &bob_sig,
    );

    let bob_pub = scene.bob.public();
    let handled = feed_carol(&mut scene, &wire, &bob_pub).await;
    assert!(handled, "relay arm сработал");
    assert!(
        !scene.carol_reg.am_member_of(&scene.gid),
        "залповая форма закрыта тем же leaf 0, а не отдельной проверкой",
    );
}
