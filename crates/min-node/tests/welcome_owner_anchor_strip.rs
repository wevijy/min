//! `SEC-1-P1b-WELCOME-ANCHOR-STRIP`: член группы выдаёт себя за owner'а.
//!
//! `owner_dest_hash`, записанный при join'е, — это пин авторизации
//! (`apply_commit_for_group`): commit'ы от owner'а проходят, чужие нет. Кто
//! попал в этот пин, тот и распоряжается составом группы. Welcome, который
//! его задаёт, приходит от произвольного члена — и до правки у получателя не
//! было НИ ОДНОГО способа проверить, кто автор группы:
//!
//! - **strip** — член шлёт новичку обычный `min:mls_welcome` от себя, без
//!   `min:welcome_owner_sig`; ветка `None ⇒ lxmf.source_hash` пишет его;
//! - **re-anchor** — член подписывает те же `welcome_bytes` СВОИМ ключом и
//!   кладёт свой pubkey в anchor. Подпись валидна (anchor самосертифицирован
//!   относительно welcome'а, а не относительно группы), owner_dest выводится
//!   из ключа атакующего.
//!
//! Вторая половина показывает, почему «требовать anchor» само по себе ничего
//! не закрывает: welcome_bytes у relayer'а на руках, переподписать их может
//! кто угодно. Различить автора можно только по самой MLS-группе — creator
//! сидит на leaf 0, и после join'а он первый в `other_members_credentials()`.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::events::LxmfOutcome;
use min_node::group_session::GroupRegistry;
use min_node::{handle_incoming_group_meta, welcome_owner_anchor_msg};
use min_path::PathTable;
use min_transport::{Transport, TransportAddr};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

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

fn lxmf_dest(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&id.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
}

/// Alice — owner, Bob — член (он же атакующий), Carol — новичок, для которого
/// Alice выпустила Welcome.
struct Scene {
    alice: PrivateIdentity,
    bob: PrivateIdentity,
    carol: PrivateIdentity,
    /// Реестр Carol'ы, в котором лежит приватный init-key её KeyPackage'а:
    /// join возможен только из него (`join_from_welcome` потребляет Identity).
    carol_reg: GroupRegistry,
    carol_store: min_store::Store,
    welcome_for_carol: Vec<u8>,
    gid: Vec<u8>,
}

fn scene() -> Scene {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let bob_src: [u8; ADDRESS_LEN] = bob.public().hash();
    let carol_src: [u8; ADDRESS_LEN] = carol.public().hash();

    let mut alice_store = min_store::Store::open_in_memory().unwrap();
    let mut alice_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[bob_src], &mut alice_store, 1_000)
        .unwrap();

    let mut bob_reg = GroupRegistry::new();
    let mut bob_store = min_store::Store::open_in_memory().unwrap();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .unwrap();
    let out_b = alice_reg
        .handle_kp_response(bob_src, &bob_kp, &mut alice_store)
        .unwrap()
        .unwrap();
    bob_reg
        .handle_welcome(&bob, &out_b.welcome_bytes, None, &mut bob_store)
        .unwrap();

    alice_reg
        .register_pending_invite(&alice, &gid, carol_src, 2_000)
        .unwrap();
    let mut carol_reg = GroupRegistry::new();
    let carol_store = min_store::Store::open_in_memory().unwrap();
    let carol_kp = carol_reg
        .handle_kp_request(&carol, alice.public().hash(), 1_000)
        .unwrap();
    let out_c = alice_reg
        .handle_kp_response(carol_src, &carol_kp, &mut alice_store)
        .unwrap()
        .unwrap();

    Scene {
        alice,
        bob,
        carol,
        carol_reg,
        carol_store,
        welcome_for_carol: out_c.welcome_bytes,
        gid,
    }
}

/// Прогнать входящий welcome-LXMF через ноду Carol'ы, вернуть, кого она
/// записала владельцем группы.
async fn carol_owner_after(
    s: &mut Scene,
    wire: Vec<u8>,
    sender_pub: &min_identity::PublicIdentity,
) -> Option<[u8; ADDRESS_LEN]> {
    let parsed = min_lxmf::parse(&wire).expect("parse welcome");
    min_lxmf::verify(&parsed, sender_pub, &wire).expect("sender подписал сам себя");
    let outcome = LxmfOutcome::from_parsed(parsed, true);

    let (transport, _broadcasts) = MockTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(16);

    handle_incoming_group_meta(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx)),
        &mut s.carol_store,
        &s.carol,
        &transport,
        &PathTable::new(),
        &mut s.carol_reg,
        &outcome,
        &mut Default::default(),
    )
    .await;

    s.carol_reg.group_owner_dest_hash(&s.gid)
}

/// Вариант 1 — снятый якорь: Bob шлёт Welcome от себя без
/// `min:welcome_owner_sig`.
#[tokio::test]
async fn member_stripping_the_anchor_cannot_become_owner() {
    let mut s = scene();
    let wire = min_lxmf::build_mls_welcome(&s.bob, lxmf_dest(&s.carol), 5.0, &s.welcome_for_carol);
    let bob_pub = s.bob.public();
    let owner = carol_owner_after(&mut s, wire, &bob_pub).await;

    assert_ne!(
        owner,
        Some(lxmf_dest(&s.bob)),
        "член группы снял якорь и стал owner'ом в пине авторизации Carol'ы"
    );
    assert!(
        owner.is_none(),
        "Welcome без якоря обязан быть отброшен целиком, а не принят с чужим \
         owner'ом: получили {owner:?}"
    );
}

/// Вариант 2 — переподписанный якорь: Bob подписывает те же `welcome_bytes`
/// своим ключом. Подпись валидна, поэтому «требовать якорь» этот вход не
/// закрывает — закрывает только сверка с creator'ом группы.
#[tokio::test]
async fn member_re_anchoring_with_own_key_cannot_become_owner() {
    let mut s = scene();
    let bob_dest = lxmf_dest(&s.bob);
    let bob_sig = s.bob.sign(&welcome_owner_anchor_msg(&s.welcome_for_carol));
    let wire = min_lxmf::build_mls_welcome_owner_proxy_anchored(
        &s.bob,
        lxmf_dest(&s.carol),
        5.0,
        &s.welcome_for_carol,
        &bob_dest,
        &s.bob.public_hybrid_bytes(),
        &bob_sig,
    );
    let bob_pub = s.bob.public();
    let owner = carol_owner_after(&mut s, wire, &bob_pub).await;

    assert_ne!(
        owner,
        Some(bob_dest),
        "член группы переподписал якорь своим ключом и стал owner'ом"
    );
    assert!(
        owner.is_none(),
        "якорь не от creator'а группы обязан быть отброшен: получили {owner:?}"
    );
}

/// `WELCOME-DEDUP-MARKS-BEFORE-ANCHOR-CHECK`: член группы не может отменить
/// вступление новичка, опередив владельца копией без якоря.
///
/// Отметка «эти байты уже видели» стояла ПЕРЕД тремя гейтами подлинности,
/// поэтому Bob'у хватало прислать Carol те же `welcome_bytes` обычным
/// `min:mls_welcome` от себя: его копию отбрасывал гейт «нет якоря», но байты
/// уже были помечены на `WELCOME_DEDUP_TTL_MS` = 5 минут, и подлинная копия
/// Alice, приехавшая следом, гасла молча.
///
/// Достижимость — не гипотеза: владелец рассылает один и тот же залп и
/// новичку, и каждому члену, поэтому `welcome_bytes` лежат у Bob'а дословно —
/// в этом весь смысл member-relay. Сцена [`scene`] это и строит.
///
/// Рука утверждает, что **исполнила оба перехода**: первый Welcome обязан
/// быть отброшен (иначе она не дошла до дедупа), второй — принят.
#[tokio::test]
async fn member_racing_with_an_unanchored_copy_cannot_cancel_the_join() {
    let mut s = scene();

    // 1. Bob опережает владельца: те же байты, но без якоря.
    let forged =
        min_lxmf::build_mls_welcome(&s.bob, lxmf_dest(&s.carol), 5.0, &s.welcome_for_carol);
    let bob_pub = s.bob.public();
    let after_forged = carol_owner_after(&mut s, forged, &bob_pub).await;
    assert!(
        after_forged.is_none(),
        "справка об исполнении: копия без якоря обязана быть отброшена, \
         иначе рука не дошла до дедупа; получили {after_forged:?}"
    );

    // 2. Подлинный якорь владельца приезжает следом — теми же байтами.
    let alice_sig = s
        .alice
        .sign(&welcome_owner_anchor_msg(&s.welcome_for_carol));
    let genuine = min_lxmf::build_mls_welcome_owner_proxy_anchored(
        &s.bob,
        lxmf_dest(&s.carol),
        5.0,
        &s.welcome_for_carol,
        &lxmf_dest(&s.alice),
        &s.alice.public_hybrid_bytes(),
        &alice_sig,
    );
    let bob_pub = s.bob.public();
    let owner = carol_owner_after(&mut s, genuine, &bob_pub).await;

    assert_eq!(
        owner,
        Some(lxmf_dest(&s.alice)),
        "подлинный Welcome владельца обязан пройти после отброшенной копии; \
         его отсутствие = член группы отменил вступление одним пакетом"
    );
}

/// Контроль: подлинный якорь owner'а проходит и пишет ИМЕННО Alice.
/// Без него первые два теста прошли бы и на «дропаем всё подряд».
#[tokio::test]
async fn owner_anchor_from_the_creator_is_accepted() {
    let mut s = scene();
    let alice_sig = s
        .alice
        .sign(&welcome_owner_anchor_msg(&s.welcome_for_carol));
    let wire = min_lxmf::build_mls_welcome_owner_proxy_anchored(
        &s.bob,
        lxmf_dest(&s.carol),
        5.0,
        &s.welcome_for_carol,
        &lxmf_dest(&s.alice),
        &s.alice.public_hybrid_bytes(),
        &alice_sig,
    );
    let bob_pub = s.bob.public();
    let owner = carol_owner_after(&mut s, wire, &bob_pub).await;

    assert_eq!(
        owner,
        Some(lxmf_dest(&s.alice)),
        "перешедший через Bob'а якорь Alice обязан дать Alice в owner-пине"
    );
}
