//! `MLS-WELCOME-RELAY-UNVERIFIED`: свидетель, а не лечение.
//!
//! Строка помечена `🔒 design` — «нужен дизайн, а не правка», и правка здесь
//! действительно не делается. Тест существует, чтобы у дизайн-решения было
//! **число на текущем дереве**, а не пересказ кода.
//!
//! Что измеряется. Гейт forge-protection на релее (`node.rs`, арм 4b) звучит
//! `am_member_of(group_id)` — то есть проверяет членство **релеера**, а не
//! отправителя пакета. `group_id` едет открытым текстом в каждом relay-кадре,
//! поэтому он известен всякому, кто такой кадр видел. Следствие: посторонний
//! (не член группы) отправляет члену `min:mls_welcome_relay` с произвольными
//! `welcome_bytes` и самодельным anchor'ом — и член форвардит их указанной
//! жертве.
//!
//! Что при этом НЕ ломается: получатель отвергнет такой Welcome четырьмя
//! гейтами (`accept_welcome`: наличие anchor'а, валидность подписи, TOFU-пин,
//! и дальше leaf-0 creator внутри MLS-состояния). То есть цена дефекта —
//! использование честных узлов как пересылочного плеча, а не взлом группы.
//!
//! Тест помечен `#[ignore]`, потому что он утверждает **дефектное** поведение:
//! оставить его активным значило бы закрасить дефект зелёным. Когда дизайн
//! приедет — инвертировать assert и снять `ignore`.
//! Прогон: `cargo test -p min-node --test welcome_relay_sender_unverified
//! -- --ignored`.

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::events::LxmfOutcome;
use min_node::group_session::GroupRegistry;
use min_node::{handle_incoming_group_meta, welcome_owner_anchor_msg};
use min_path::{PathEntry, PathTable};
use min_transport::{Transport, TransportAddr};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

/// Считает ВСЁ, что ушло в эфир: релей отправляет через `send_opportunistic`,
/// а тот выбирает `send_to` либо broadcast — мимо любой одной половины.
struct CountingTransport {
    sent: Arc<Mutex<usize>>,
}

impl CountingTransport {
    fn new() -> (Self, Arc<Mutex<usize>>) {
        let sent = Arc::new(Mutex::new(0usize));
        (CountingTransport { sent: sent.clone() }, sent)
    }
}

impl Transport for CountingTransport {
    async fn broadcast(&self, _bytes: Vec<u8>) -> usize {
        *self.sent.lock().unwrap() += 1;
        1
    }
    async fn broadcast_except(&self, _except: TransportAddr, _bytes: Vec<u8>) -> usize {
        *self.sent.lock().unwrap() += 1;
        1
    }
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> std::io::Result<()> {
        *self.sent.lock().unwrap() += 1;
        Ok(())
    }
    async fn recv(&mut self) -> Option<min_transport::TransportEvent> {
        None
    }
}

fn lxmf_dest(who: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&who.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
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

#[tokio::test]
#[ignore = "свидетель дефекта MLS-WELCOME-RELAY-UNVERIFIED: утверждает текущее \
            (дефектное) поведение; инвертировать вместе с дизайн-решением"]
async fn a_stranger_can_drive_a_members_relay() {
    // Боб — член группы (владелец собственной): `am_member_of` у него истинно.
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let mallory = PrivateIdentity::generate();

    let mut bob_store = min_store::Store::open_in_memory().expect("store");
    let mut bob_reg = GroupRegistry::new();
    let gid = bob_reg
        .create_group(&bob, &[], &mut bob_store, 1_000)
        .expect("create_group");

    let carol_dest = lxmf_dest(&carol);
    let mut bob_path = PathTable::new();
    seed_path(&mut bob_path, &carol.public(), carol_dest);
    seed_path(&mut bob_path, &mallory.public(), lxmf_dest(&mallory));

    // Мэллори не состоит в группе и не имеет к ней отношения; `group_id` она
    // знает потому, что он едет открытым текстом. Welcome — произвольные
    // байты, anchor — её собственный, подписанный её же ключом.
    let welcome_bytes = b"not a welcome at all".to_vec();
    let anchor_sig = mallory.sign(&welcome_owner_anchor_msg(&welcome_bytes));
    let wire = min_lxmf::build_mls_welcome_relay_anchored(
        &mallory,
        lxmf_dest(&bob),
        2.0,
        &carol_dest,
        &welcome_bytes,
        &gid,
        &mallory.public_hybrid_bytes(),
        &anchor_sig,
    );
    let parsed = min_lxmf::parse(&wire).expect("parse relay");
    min_lxmf::verify(&parsed, &mallory.public(), &wire).expect("verify relay");
    let outcome = LxmfOutcome::from_parsed(parsed, /* verified = */ true);

    let (transport, sent) = CountingTransport::new();
    let (events_tx, _events_rx) = mpsc::channel(64);
    let handled = handle_incoming_group_meta(
        min_node::Clock::real(),
        &Some(min_node::EventSink::test(events_tx)),
        &mut bob_store,
        &bob,
        &transport,
        &bob_path,
        &mut bob_reg,
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "relay-арм обязан поглотить событие");

    let n = *sent.lock().unwrap();
    assert_eq!(
        n, 1,
        "число пересылок по требованию постороннего (ожидание свидетеля — 1)",
    );
}
