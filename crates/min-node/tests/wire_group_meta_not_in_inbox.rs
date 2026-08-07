//! `GROUP-META-JUNK-INBOX`: групповая мета не должна оседать пустой
//! строкой в 1-1 inbox'е.
//!
//! Оба приёмника (`handle_incoming_data` — одиночный пакет,
//! `ingest_link_lxmf` — груз, собранный Resource'ом) решают «класть ли в
//! inbox» по одному и тому же критерию `is_meta_msg`, и оба перечисляют
//! мета-поля СПИСКОМ. В списке девять полей 1-1 (read_to, reaction,
//! edit_ref, delete, typing, noss, ss_taken, role_change, member_block) и
//! ни одного группового. Групповое сообщение — тоже пустой meta-LXMF
//! (content и title пустые, груз в `fields[0xFD]`), поэтому критерий его
//! не узнаёт и кладёт в 1-1 историю пустую строку — по одной на КАЖДОЕ
//! принятое групповое сообщение, приглашение, Commit и kp-обмен.
//!
//! Класс не новый: те же комментарии рядом с критерием фиксируют, что он
//! уже дважды чинился точечно — «пустая строка на каждый chat-open/флип»
//! (FT-net3 bug-3, добавили noss/ss_taken) и «на каждый role-change/block
//! fan-out» (FT-net regression v11, добавили role_change/member_block).
//! Групповые поля не добавил никто, поэтому здесь перечисляется весь
//! класс сразу, а не очередное одно поле.

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::clock::Clock;
use min_path::PathTable;

fn lxmf_dest(identity: &PublicIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(identity, "lxmf", &["delivery"])
        .expect("destination")
        .hash
}

/// PathTable со знанием отправителя — иначе `verified` = false и приёмник
/// обнулит групповые поля, то есть тест проверял бы не то.
fn table_knowing(sender: &PrivateIdentity) -> PathTable {
    let mut t = PathTable::new();
    t.seed(
        lxmf_dest(&sender.public()),
        min_path::PathEntry {
            public_identity: sender.public(),
            hops: 1,
            transport_id: None,
            app_data: Vec::new(),
            last_seen: std::time::Instant::now(),
            announce_wire: None,
        },
    );
    t
}

/// Прогнать подписанный LXMF через Resource-приёмник и вернуть число
/// строк, осевших в 1-1 inbox'е.
fn inbox_rows_after_ingest(sender: &PrivateIdentity, signed: &[u8]) -> usize {
    let me = PrivateIdentity::generate();
    let store = min_store::Store::open_in_memory().unwrap();
    let table = table_knowing(sender);

    let outcome = min_node::handlers::ingest_link_lxmf(
        Clock::real(),
        signed,
        &table,
        Some(&store),
        &me,
        false,
        None,
    );
    assert!(
        outcome.is_some(),
        "LXMF обязан распарситься — иначе тест меряет разбор, а не критерий",
    );
    store.inbox_list(1_000).unwrap().len()
}

#[test]
fn group_app_msg_leaves_no_row_in_direct_inbox() {
    let sender = PrivateIdentity::generate();
    let recipient = PrivateIdentity::generate();
    let dest = lxmf_dest(&recipient.public());
    let group_id = vec![0x5Au8; 16];
    let ciphertext = vec![0xA7u8; 200];

    let signed =
        min_lxmf::build_mls_app_msg(&sender, dest, 1_700_000_000.0, &group_id, &ciphertext);
    assert_eq!(
        inbox_rows_after_ingest(&sender, &signed),
        0,
        "групповое app-сообщение НЕ должно оставлять строку в 1-1 inbox'е",
    );
}

#[test]
fn group_commit_leaves_no_row_in_direct_inbox() {
    let sender = PrivateIdentity::generate();
    let recipient = PrivateIdentity::generate();
    let dest = lxmf_dest(&recipient.public());
    let commit = vec![0x33u8; 700];

    let signed = min_lxmf::build_mls_commit(&sender, dest, 1_700_000_000.0, &commit);
    assert_eq!(
        inbox_rows_after_ingest(&sender, &signed),
        0,
        "Commit НЕ должен оставлять строку в 1-1 inbox'е",
    );
}

#[test]
fn group_welcome_leaves_no_row_in_direct_inbox() {
    let sender = PrivateIdentity::generate();
    let recipient = PrivateIdentity::generate();
    let dest = lxmf_dest(&recipient.public());
    let welcome = vec![0x11u8; 800];
    let owner_pubkey = sender.public().sign_pub_bytes();
    let owner_sig = [0x22u8; 64];

    let signed = min_lxmf::build_mls_welcome_anchored(
        &sender,
        dest,
        1_700_000_000.0,
        &welcome,
        &owner_pubkey,
        &owner_sig,
    );
    assert_eq!(
        inbox_rows_after_ingest(&sender, &signed),
        0,
        "Welcome НЕ должен оставлять строку в 1-1 inbox'е",
    );
}

/// Обратная сторона критерия: обычное 1-1 сообщение обязано ОСТАТЬСЯ.
/// Без этой руки «починка» вида «не класть ничего» прошла бы тест.
#[test]
fn ordinary_direct_message_still_lands_in_inbox() {
    let sender = PrivateIdentity::generate();
    let recipient = PrivateIdentity::generate();
    let dest = lxmf_dest(&recipient.public());

    let signed = min_lxmf::build(&sender, dest, 1_700_000_000.0, b"real direct message");
    assert_eq!(
        inbox_rows_after_ingest(&sender, &signed),
        1,
        "обычное 1-1 сообщение обязано попасть в inbox",
    );
}

/// Roster-мета — тот же класс. Проверяется отдельно, потому что fan-out
/// `SendRosterRemove` рассылает её КАЖДОМУ оставшемуся члену: без этой
/// руки каждое исключение оставляло бы у всех по пустой строке.
#[test]
fn roster_meta_leaves_no_row_in_direct_inbox() {
    let sender = PrivateIdentity::generate();
    let recipient = PrivateIdentity::generate();
    let dest = lxmf_dest(&recipient.public());
    let rid_hex = "11223344556677889900aabbccddeeff";
    let member_hex = hex::encode([0x44u8; 64]);

    let leave = min_lxmf::build_roster_leave(&sender, dest, 1_700_000_000.0, rid_hex);
    assert_eq!(
        inbox_rows_after_ingest(&sender, &leave),
        0,
        "roster-leave НЕ должен оставлять строку в 1-1 inbox'е",
    );

    let remove =
        min_lxmf::build_roster_remove(&sender, dest, 1_700_000_000.0, rid_hex, &member_hex);
    assert_eq!(
        inbox_rows_after_ingest(&sender, &remove),
        0,
        "roster-remove НЕ должен оставлять строку в 1-1 inbox'е",
    );
}

/// Квитанция о доставке — тоже пустая мета и тоже не в историю.
#[test]
fn delivery_ack_leaves_no_row_in_direct_inbox() {
    let sender = PrivateIdentity::generate();
    let recipient = PrivateIdentity::generate();
    let dest = lxmf_dest(&recipient.public());
    let msg_hash = [0x77u8; min_lxmf::DELIVERY_ACK_LEN];

    let ack = min_lxmf::build_delivery_ack(&sender, dest, 1_700_000_000.0, &msg_hash);
    assert_eq!(
        inbox_rows_after_ingest(&sender, &ack),
        0,
        "delivery-ACK НЕ должен оставлять строку в 1-1 inbox'е",
    );
}
