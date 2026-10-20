// SPDX-License-Identifier: Apache-2.0
//! TASK-433: a received reply names its target, and the receive path keeps
//! the reference instead of the text its sender quoted.
use super::*;
use min_identity::{Destination, PrivateIdentity};
use min_packet::AnnouncePacket;
use min_store::erase::ChatMessage;
use min_store::reply::ReplyTo;

const TARGET_TS: f64 = 10.0;
const SECRET: &str = "REPLY-REF-MARKER-77c2: the code is 0412";

fn make_announce(me: &PrivateIdentity) -> AnnouncePacket {
    let dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    AnnouncePacket {
        destination_hash: dest.hash,
        public_key: me.public().to_bytes(),
        name_hash: [0u8; 10],
        random_hash: [0u8; 10],
        signature: [0u8; 64],
        app_data: Vec::new(),
        hops: 0,
        transport_id: None,
        is_path_response: false,
    }
}

/// What Bob holds after Alice's message at [`TARGET_TS`] was erased on his
/// device and her reply to it, quoting its text, arrived afterwards.
struct Received {
    reply_quote: Option<Vec<u8>>,
    reply_to: Option<ReplyTo>,
    shown: Option<String>,
}

fn reply_after_erasure(reply_to: Option<min_lxmf::ReplyTarget>, erase: bool) -> Received {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let store = min_store::Store::open_in_memory().unwrap();
    let mut table = PathTable::new();
    table.record(&make_announce(&alice), alice.public());

    let receive = |raw: &[u8]| {
        let (data, mut pairs) = under_test_pair(
            &bob,
            bob_lxmf.hash,
            make_announce(&alice).destination_hash,
            raw,
        );
        handle_incoming_data_paired(
            Clock::real(),
            &data,
            &bob,
            &bob_lxmf.hash,
            None,
            &table,
            Some(&store),
            true,
            &no_stamp_gate(),
            &mut NonceTracker::new(),
            Some(&mut pairs),
        )
    };
    let attach = || min_lxmf::Attach::Inline {
        image: None,
        files: &[],
    };
    receive(&min_lxmf::build_with_attach(
        &alice,
        bob_lxmf.hash,
        TARGET_TS,
        SECRET.as_bytes(),
        None,
        None,
        None,
        attach(),
    ));
    if erase {
        store
            .erase_direct(
                alice_lxmf.hash,
                &ChatMessage::ReceivedAt(TARGET_TS),
                false,
                2_000,
            )
            .unwrap();
    }
    let outcome = receive(&min_lxmf::build_with_attach(
        &alice,
        bob_lxmf.hash,
        12.0,
        b"what code?",
        None,
        Some(SECRET),
        reply_to,
        attach(),
    ));
    let lxmf = outcome.lxmf.expect("the reply parsed");
    let (_, shown) =
        crate::reply_ref::incoming_quote(&store, alice_lxmf.hash, lxmf.reply_to, lxmf.reply_quote);
    let row = store
        .inbox_list(10)
        .unwrap()
        .into_iter()
        .find(|r| r.content == b"what code?")
        .expect("the reply is stored");
    Received {
        reply_quote: row.reply_quote,
        reply_to: row.reply_to,
        shown,
    }
}

/// AC#1 at the receive path: the reply arrives after the erasure and
/// brings none of the erased text back, in the row or in the event.
#[test]
fn a_reply_after_the_erasure_brings_no_erased_text() {
    let got = reply_after_erasure(Some(min_lxmf::ReplyTarget::Sent(TARGET_TS)), true);
    assert_eq!(got.reply_quote, None, "the sender's snippet was stored");
    assert_eq!(
        got.reply_to,
        Some(ReplyTo {
            lxmf_ts: TARGET_TS,
            mine: false
        }),
        "the sender's message is the peer's here"
    );
    assert_eq!(got.shown, None, "the event quotes the erased text");
}

/// Control: the target is still here, so the reply quotes this device's
/// copy of it.
#[test]
fn a_reply_to_a_kept_message_quotes_this_devices_copy() {
    let got = reply_after_erasure(Some(min_lxmf::ReplyTarget::Sent(TARGET_TS)), false);
    assert_eq!(got.reply_quote, None);
    assert_eq!(got.shown.as_deref(), Some(SECRET));
}

/// Counterfactual: the same reply in the old format, without a reference,
/// keeps the sender's snippet, as before TASK-433. This is the leak the
/// reference closes.
#[test]
fn an_old_format_reply_after_the_erasure_still_carries_its_snippet() {
    let got = reply_after_erasure(None, true);
    assert_eq!(got.reply_to, None);
    assert_eq!(got.reply_quote.as_deref(), Some(SECRET.as_bytes()));
    assert_eq!(got.shown.as_deref(), Some(SECRET));
}
