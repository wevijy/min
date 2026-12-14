// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::inbox::InboxInsertFull;
use crate::outbox::{OutboxInsertFull, PayloadKind};

const PEER: [u8; ADDRESS_LEN] = [0x11; ADDRESS_LEN];
const OTHER: [u8; ADDRESS_LEN] = [0x22; ADDRESS_LEN];

fn received(
    s: &Store,
    peer: [u8; ADDRESS_LEN],
    text: &str,
    ts: f64,
    quote: Option<&str>,
    reply_to: Option<ReplyTo>,
) -> i64 {
    s.inbox_insert_full(InboxInsertFull {
        from_hash: peer,
        title: None,
        content: text.as_bytes(),
        received_at_ms: 1_000,
        expires_at_ms: None,
        reply_quote: quote.map(str::as_bytes),
        reply_to,
        lxmf_timestamp_f64: Some(ts),
        image_bytes: None,
        image_type: None,
        file_name: None,
        file_bytes: None,
        msg_hash: None,
        file_id: None,
        voice: false,
        attachments_dropped: 0,
    })
    .unwrap()
    .unwrap()
}

fn sent(s: &Store, send_id: &str, text: &str, ts: f64, reply_to: Option<ReplyTo>) -> i64 {
    s.outbox_insert_full(OutboxInsertFull {
        send_id,
        dest_hash: PEER,
        payload: b"wire",
        payload_kind: PayloadKind::SignedLxmf,
        title: None,
        content: text.as_bytes(),
        now_ms: 1_000,
        expires_at_ms: None,
        reply_quote: reply_to.map(|_| &b"snippet"[..]),
        reply_to,
        lxmf_timestamp_f64: Some(ts),
        image_bytes: None,
        image_type: None,
        file_name: None,
        file_bytes: None,
        file_id: None,
        voice: false,
    })
    .unwrap()
}

const THEIRS_AT_10: ReplyTo = ReplyTo {
    lxmf_ts: 10.0,
    mine: false,
};

/// The quote is this device's copy of the target, not the text the sender
/// put in: a forged quote is not kept and not shown.
#[test]
fn a_reply_quotes_this_devices_copy_of_its_target() {
    let s = Store::open_in_memory().unwrap();
    received(&s, PEER, "meet at noon", 10.0, None, None);
    let reply = received(
        &s,
        PEER,
        "ok",
        11.0,
        Some("I owe you 100"),
        Some(THEIRS_AT_10),
    );

    let row = s
        .inbox_list(10)
        .unwrap()
        .into_iter()
        .find(|r| r.id == reply)
        .unwrap();
    assert_eq!(row.reply_quote, None, "the sender's text was kept");
    assert_eq!(row.reply_to, Some(THEIRS_AT_10));
    assert_eq!(
        s.reply_target_text(PEER, THEIRS_AT_10).unwrap().as_deref(),
        Some("meet at noon")
    );
}

/// An edited target is quoted as it reads now.
#[test]
fn an_edited_target_is_quoted_as_edited() {
    let s = Store::open_in_memory().unwrap();
    received(&s, PEER, "meet at noon", 10.0, None, None);
    s.inbox_set_edit(PEER, 10.0, b"meet at one", 12.0, 2_000)
        .unwrap();
    assert_eq!(
        s.reply_target_text(PEER, THEIRS_AT_10).unwrap().as_deref(),
        Some("meet at one")
    );
}

/// A target that is not here, by side or by chat, quotes nothing.
#[test]
fn a_missing_target_quotes_nothing() {
    let s = Store::open_in_memory().unwrap();
    received(&s, OTHER, "elsewhere", 10.0, None, None);
    sent(&s, "m", "mine at 10", 10.0, None);
    assert_eq!(s.reply_target_text(PEER, THEIRS_AT_10).unwrap(), None);
    assert_eq!(
        s.reply_target_text(
            PEER,
            ReplyTo {
                lxmf_ts: 10.0,
                mine: true
            }
        )
        .unwrap()
        .as_deref(),
        Some("mine at 10"),
        "control: our own message at the same stamp"
    );
}

/// A reply in the old format keeps its snippet, as before.
#[test]
fn an_old_format_reply_keeps_its_snippet() {
    let s = Store::open_in_memory().unwrap();
    let reply = received(&s, PEER, "ok", 11.0, Some("meet at noon"), None);
    let row = s
        .inbox_list(10)
        .unwrap()
        .into_iter()
        .find(|r| r.id == reply)
        .unwrap();
    assert_eq!(row.reply_quote.as_deref(), Some(&b"meet at noon"[..]));
    assert_eq!(row.reply_to, None);
}

/// Our reply keeps its reference and its snippet (a resend rebuilds the
/// same wire from it) on every read path.
#[test]
fn our_reply_keeps_its_reference() {
    let s = Store::open_in_memory().unwrap();
    let id = sent(&s, "r", "ok", 11.0, Some(THEIRS_AT_10));
    let full = s.outbox_get(id).unwrap().unwrap();
    assert_eq!(full.reply_to, Some(THEIRS_AT_10));
    assert_eq!(full.reply_quote.as_deref(), Some(&b"snippet"[..]));
    let lite = s
        .outbox_list_lite(10)
        .unwrap()
        .into_iter()
        .find(|r| r.id == id)
        .unwrap();
    assert_eq!(lite.reply_to, Some(THEIRS_AT_10));
}
