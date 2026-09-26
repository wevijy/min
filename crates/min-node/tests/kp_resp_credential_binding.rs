// SPDX-License-Identifier: Apache-2.0
//! `KP-RESP-CREDENTIAL-NOT-BOUND-TO-SENDER`: `min:kp_resp` вклеивает в группу
//! лист **только своего отправителя**.
//!
//! Механизм строки. `handle_kp_response` добавляет любой присланный
//! KeyPackage и привязывает его credential к адресу приславшего;
//! `min_ratchet::Session::add_member` проверяет лишь самоподпись KP, то есть
//! «этот KeyPackage подлинный», а не «он принадлежит тому, кто прислал».
//! Чужой KeyPackage добывается одним `min:kp_req` к жертве — `handle_kp_request`
//! его выдаёт кому угодно.
//!
//! Последствие, которое здесь и проверяется: приглашённый Боб отвечает
//! владельцу KeyPackage'ом **Кэрол**, которая ни в какой группе не состоит.
//! Владелец вклеивает лист Кэрол, fan-out резолвит её credential в её адрес
//! ⇒ непричастный человек получает шифротекст группы и её `group_id`;
//! настоящее приглашение Боба при этом умирает молча (приватной половины
//! init-key нет ни у кого), а карта владельца отравлена ровно так, как
//! запрещает докстринг `learn_member_credentials`.
//!
//! Рука бьёт по **продакшн-пути** (`handle_incoming_group_meta`), а не по
//! реестру напрямую: announce-проверенный ключ отправителя живёт в
//! `path_table`, и гейт может стоять только там, где он доступен.

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::events::LxmfOutcome;
use min_node::group_session::GroupRegistry;
use min_node::handle_incoming_group_meta;
use min_path::{PathEntry, PathTable};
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

fn seed_path(table: &mut PathTable, who: &PublicIdentity, dest: [u8; ADDRESS_LEN]) {
    table.seed(
        dest,
        PathEntry {
            public_identity: who.clone(),
            hops: 1,
            transport_id: None,
            app_data: Vec::new(),
            last_seen: std::time::Instant::now(),
            announce_wire: None,
        },
    );
}

fn lxmf_dest(who: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&who.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
}

/// Собрать подписанный `min:kp_resp` от `sender` к `to` с указанными
/// KeyPackage-байтами и превратить его в `LxmfOutcome` так же, как это
/// делает приёмный тракт.
fn kp_resp_outcome(sender: &PrivateIdentity, to: [u8; ADDRESS_LEN], kp: &[u8]) -> LxmfOutcome {
    let wire = min_lxmf::build_kp_response(sender, to, 2.0, kp);
    let parsed = min_lxmf::parse(&wire).expect("parse kp_resp");
    min_lxmf::verify(&parsed, &sender.public(), &wire).expect("verify kp_resp");
    LxmfOutcome::from_parsed(parsed, /* verified = */ true)
}

/// Сцена: Алиса-владелец пригласила Боба; Кэрол ни при чём, но её
/// KeyPackage добыт. Возвращает всё, что нужно обеим рукам.
struct Scene {
    alice: PrivateIdentity,
    alice_reg: GroupRegistry,
    alice_store: min_store::Store,
    alice_path: PathTable,
    gid: Vec<u8>,
    bob: PrivateIdentity,
    bob_src: [u8; ADDRESS_LEN],
    bob_kp: Vec<u8>,
    carol_kp: Vec<u8>,
    carol_cred: Vec<u8>,
}

fn scene() -> Scene {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();

    // `source_hash` входящего LXMF = delivery-dest отправителя, и
    // `path_table` ключёван им же — сцена обязана совпадать с продакшном.
    let bob_src = lxmf_dest(&bob);
    let carol_src = lxmf_dest(&carol);

    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut alice_reg = GroupRegistry::new();
    let gid = alice_reg
        .create_group(&alice, &[bob_src], &mut alice_store, 1_000)
        .expect("create_group");

    let mut bob_reg = GroupRegistry::new();
    let bob_kp = bob_reg
        .handle_kp_request(&bob, lxmf_dest(&alice), 1_000)
        .expect("bob kp_req");

    // Кэрол отдаёт KeyPackage тому, кто спросил, — этого и хватает атакующему.
    let mut carol_reg = GroupRegistry::new();
    let carol_kp = carol_reg
        .handle_kp_request(&carol, bob_src, 1_000)
        .expect("carol kp_req");
    let carol_cred =
        min_ratchet::peek_keypackage_credential(&carol_kp).expect("credential из KP Кэрол");
    assert_eq!(
        carol_cred.as_slice(),
        carol.public().sign_pub_bytes().as_slice(),
        "предпосылка сцены: credential в KP = байты Ed25519-pubkey владельца KP",
    );

    let mut alice_path = PathTable::new();
    seed_path(&mut alice_path, &bob.public(), bob_src);
    seed_path(&mut alice_path, &carol.public(), carol_src);

    Scene {
        alice,
        alice_reg,
        alice_store,
        alice_path,
        gid,
        bob,
        bob_src,
        bob_kp,
        carol_kp,
        carol_cred,
    }
}

async fn feed_kp_resp(s: &mut Scene, outcome: &LxmfOutcome) -> bool {
    let (transport, _broadcasts) = MockTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(64);
    handle_incoming_group_meta(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx)),
        &mut s.alice_store,
        &s.alice,
        &transport,
        &s.alice_path,
        &mut s.alice_reg,
        outcome,
        &mut Default::default(),
    )
    .await
}

/// Красная рука. На дереве ДО правки эта сцена давала: в группе Алисы
/// появлялся лист Кэрол (`other_members_credentials` = 1 запись, её
/// credential), карта Алисы связывала адрес **Боба** с credential'ом
/// **Кэрол**, а pending-приглашение Боба потреблялось (`pending_count` 1 → 0)
/// — то есть настоящее приглашение умирало молча.
#[tokio::test]
async fn kp_resp_with_a_third_partys_keypackage_is_rejected() {
    let mut s = scene();
    assert_eq!(s.alice_reg.pending_count(), 1, "приглашение Боба висит");

    let carol_kp = s.carol_kp.clone();
    let alice_dest = lxmf_dest(&s.alice);
    let outcome = kp_resp_outcome(&s.bob, alice_dest, &carol_kp);
    let handled = feed_kp_resp(&mut s, &outcome).await;
    assert!(
        handled,
        "kp_resp-арм обязан поглотить событие в любом случае"
    );

    assert!(
        s.alice_reg.other_members_credentials(&s.gid).is_empty(),
        "лист третьего лица вклеен в группу: {:?}",
        s.alice_reg.other_members_credentials(&s.gid),
    );
    assert_eq!(
        s.alice_reg.member_credential(&s.gid, &s.bob_src),
        None,
        "карта владельца связала адрес Боба с чужим credential'ом",
    );
    assert_ne!(
        s.alice_reg.member_credential(&s.gid, &s.bob_src),
        Some(s.carol_cred.as_slice()),
        "адрес Боба указывает на credential Кэрол",
    );
    assert_eq!(
        s.alice_reg.pending_count(),
        1,
        "отвергнутый ответ съел настоящее приглашение — оно умерло молча",
    );
}

/// Положительный контроль на той же сцене: гейт не режет честный ответ.
/// Без него «ничего не вклеилось» доказывало бы лишь то, что путь не
/// исполнялся вовсе.
#[tokio::test]
async fn kp_resp_with_the_senders_own_keypackage_still_joins() {
    let mut s = scene();
    let bob_kp = s.bob_kp.clone();
    let alice_dest = lxmf_dest(&s.alice);
    let outcome = kp_resp_outcome(&s.bob, alice_dest, &bob_kp);
    let handled = feed_kp_resp(&mut s, &outcome).await;
    assert!(handled, "kp_resp-арм поглотил событие");

    let bob_cred = min_ratchet::peek_keypackage_credential(&s.bob_kp).expect("credential Боба");
    assert_eq!(
        s.alice_reg.other_members_credentials(&s.gid),
        vec![bob_cred.clone()],
        "честный ответ обязан добавить в группу ровно лист Боба",
    );
    assert_eq!(
        s.alice_reg.member_credential(&s.gid, &s.bob_src),
        Some(bob_cred.as_slice()),
        "карта владельца связала адрес Боба с его же credential'ом",
    );
    assert_eq!(
        s.alice_reg.pending_count(),
        0,
        "приглашение потреблено успешным вступлением",
    );
}
