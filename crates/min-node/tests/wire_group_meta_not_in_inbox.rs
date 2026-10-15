// SPDX-License-Identifier: Apache-2.0
//! `GROUP-META-JUNK-INBOX`: group meta must not settle as an empty
//! row in the 1-1 inbox.
//!
//! Both receivers (`handle_incoming_data` — a single packet,
//! `ingest_link_lxmf` — a payload assembled by a Resource) decide "whether to put it into
//! the inbox" by the same criterion `is_meta_msg`, and both enumerate the meta fields
//! as a LIST. The list has nine 1-1 fields (read_to, reaction,
//! edit_ref, delete, typing, noss, ss_taken, role_change, member_block) and
//! not one group field. A group message is also an empty meta-LXMF
//! (content and title empty, payload in `fields[0xFD]`), so the criterion
//! does not recognise it and puts an empty row into the 1-1 history — one for EVERY
//! accepted group message, invitation, Commit and kp exchange.
//!
//! The class is not new: the comments next to the criterion record that it
//! was already patched point by point twice — "an empty row on every chat-open/flip"
//! (FT-net3 bug-3, noss/ss_taken added) and "on every role-change/block
//! fan-out" (FT-net regression v11, role_change/member_block added).
//! No one added the group fields, so the whole class is enumerated here at once,
//! not a single extra field.

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::clock::Clock;
use min_path::PathTable;

fn lxmf_dest(identity: &PublicIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(identity, "lxmf", &["delivery"])
        .expect("destination")
        .hash
}

/// A PathTable with knowledge of the sender — otherwise `verified` = false and the receiver
/// would zero the group fields, i.e. the test would check the wrong thing.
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

/// Run a signed LXMF through the Resource receiver and return the number of
/// rows settled in the 1-1 inbox.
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
        "LXMF must parse — otherwise the test measures parsing, not the criterion",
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
        "a group app message must NOT leave a row in the 1-1 inbox",
    );
}

#[test]
fn group_commit_leaves_no_row_in_direct_inbox() {
    let sender = PrivateIdentity::generate();
    let recipient = PrivateIdentity::generate();
    let dest = lxmf_dest(&recipient.public());
    let commit = vec![0x33u8; 700];

    let signed =
        min_lxmf::build_mls_commit(&sender, dest, 1_700_000_000.0, &commit).expect("fits the cap");
    assert_eq!(
        inbox_rows_after_ingest(&sender, &signed),
        0,
        "a Commit must NOT leave a row in the 1-1 inbox",
    );
}

#[test]
fn group_welcome_leaves_no_row_in_direct_inbox() {
    let sender = PrivateIdentity::generate();
    let recipient = PrivateIdentity::generate();
    let dest = lxmf_dest(&recipient.public());
    let welcome = vec![0x11u8; 800];

    let signed = min_lxmf::build_mls_welcome(&sender, dest, 1_700_000_000.0, &welcome)
        .expect("fits the cap");
    assert_eq!(
        inbox_rows_after_ingest(&sender, &signed),
        0,
        "a Welcome must NOT leave a row in the 1-1 inbox",
    );
}

/// The reverse side of the criterion: an ordinary 1-1 message must REMAIN.
/// Without this arm a "fix" of the kind "don't put anything" would pass the test.
#[test]
fn ordinary_direct_message_still_lands_in_inbox() {
    let sender = PrivateIdentity::generate();
    let recipient = PrivateIdentity::generate();
    let dest = lxmf_dest(&recipient.public());

    let signed = min_lxmf::build(&sender, dest, 1_700_000_000.0, b"real direct message");
    assert_eq!(
        inbox_rows_after_ingest(&sender, &signed),
        1,
        "a regular 1-1 message must reach the inbox",
    );
}

/// Roster meta — the same class. Checked separately, because the fan-out of
/// `SendRosterRemove` sends it to EACH remaining member: without this
/// arm every removal would leave an empty row at everyone.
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
        "roster-leave must NOT leave a row in the 1-1 inbox",
    );

    let remove =
        min_lxmf::build_roster_remove(&sender, dest, 1_700_000_000.0, rid_hex, &member_hex);
    assert_eq!(
        inbox_rows_after_ingest(&sender, &remove),
        0,
        "roster-remove must NOT leave a row in the 1-1 inbox",
    );
}

/// A delivery receipt — also empty meta and also not in the history.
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
        "delivery-ACK must NOT leave a row in the 1-1 inbox",
    );
}

/// TASK-361: a pair bug-report request — empty meta too; the code reaches
/// the outcome, not the history.
#[test]
fn diag_pair_leaves_no_row_in_direct_inbox() {
    let sender = PrivateIdentity::generate();
    let recipient = PrivateIdentity::generate();
    let dest = lxmf_dest(&recipient.public());
    let code = [0x5Cu8; min_lxmf::DIAG_PAIR_CODE_LEN];

    let ask = min_lxmf::build_diag_pair(&sender, dest, 1_700_000_000.0, &code);
    assert_eq!(
        inbox_rows_after_ingest(&sender, &ask),
        0,
        "diag-pair must NOT leave a row in the 1-1 inbox",
    );

    let store = min_store::Store::open_in_memory().unwrap();
    let outcome = min_node::handlers::ingest_link_lxmf(
        Clock::real(),
        &ask,
        &table_knowing(&sender),
        Some(&store),
        &recipient,
        false,
        None,
    )
    .expect("LXMF parses");
    assert_eq!(outcome.diag_pair, Some(code));
}
