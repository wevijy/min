// SPDX-License-Identifier: Apache-2.0
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection};

use super::*;
use crate::inbox::InboxInsertFull;
use crate::outbox::{OutboxInsertFull, PayloadKind};
use crate::reply::ReplyTo;
use crate::MIGRATIONS;

const PEER: [u8; ADDRESS_LEN] = [0x11; ADDRESS_LEN];
const OTHER: [u8; ADDRESS_LEN] = [0x22; ADDRESS_LEN];
const DEK: [u8; 32] = [0x5A; 32];

fn temp_db(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "min-store-erase-{tag}-{}-{}.db",
        std::process::id(),
        rand::random::<u64>()
    ))
}

fn cleanup(db: &Path) {
    let _ = std::fs::remove_file(db);
    let _ = std::fs::remove_file(db.with_extension("db-journal"));
    let _ = std::fs::remove_dir_all(crate::files::files_dir_for(db));
}

fn received(
    s: &Store,
    peer: [u8; ADDRESS_LEN],
    text: &str,
    ts: f64,
    quote: Option<&str>,
) -> Option<i64> {
    s.inbox_insert_full(received_args(peer, text.as_bytes(), ts, quote, None))
        .unwrap()
}

fn received_args<'a>(
    peer: [u8; ADDRESS_LEN],
    text: &'a [u8],
    ts: f64,
    quote: Option<&'a str>,
    file_id: Option<&'a [u8; min_crypto::file_seal::FILE_ID_LEN]>,
) -> InboxInsertFull<'a> {
    InboxInsertFull {
        from_hash: peer,
        title: None,
        content: text,
        received_at_ms: 1_000,
        expires_at_ms: None,
        reply_to: None,
        reply_quote: quote.map(str::as_bytes),
        lxmf_timestamp_f64: Some(ts),
        image_bytes: None,
        image_type: None,
        file_name: None,
        file_bytes: None,
        msg_hash: None,
        file_id,
        voice: false,
        attachments_dropped: 0,
    }
}

fn sent(
    s: &Store,
    peer: [u8; ADDRESS_LEN],
    send_id: &str,
    text: &str,
    ts: Option<f64>,
    quote: Option<&str>,
) -> i64 {
    s.outbox_insert_full(OutboxInsertFull {
        send_id,
        dest_hash: peer,
        payload: b"wire",
        payload_kind: PayloadKind::SignedLxmf,
        title: None,
        content: text.as_bytes(),
        now_ms: 1_000,
        expires_at_ms: None,
        reply_to: None,
        reply_quote: quote.map(str::as_bytes),
        lxmf_timestamp_f64: ts,
        image_bytes: None,
        image_type: None,
        file_name: None,
        file_bytes: None,
        file_id: None,
        voice: false,
    })
    .unwrap()
}

fn rows(s: &Store, table: &str) -> i64 {
    s.conn
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

fn quote_of(s: &Store, table: &str, id: i64) -> Option<Vec<u8>> {
    s.conn
        .query_row(
            &format!("SELECT reply_quote FROM {table} WHERE id = ?1"),
            params![id],
            |r| r.get(0),
        )
        .unwrap()
}

/// How many times `needle` occurs in the bytes of `path`.
fn occurrences(path: &Path, needle: &[u8]) -> usize {
    let hay = std::fs::read(path).unwrap();
    hay.windows(needle.len()).filter(|w| *w == needle).count()
}

/// Write a message with `marker` in its text and in a quote of it, erase it,
/// and count `marker` in the database file before and after.
fn marker_in_file_around_erase(secure_delete: bool) -> (usize, usize) {
    let db = temp_db("bytes");
    let marker = b"ERASE-MARKER-7f3c9a";
    let text = format!(
        "{}: meet at the north gate",
        std::str::from_utf8(marker).unwrap()
    );
    let (before, after) = {
        let s = Store::open(&db, None).unwrap();
        if !secure_delete {
            s.conn.execute_batch("PRAGMA secure_delete = OFF;").unwrap();
        }
        received(&s, PEER, &text, 10.0, None).unwrap();
        let reply = sent(&s, PEER, "r1", "ok", Some(11.0), Some(&text));
        let before = occurrences(&db, marker);
        s.erase_direct(PEER, &ChatMessage::ReceivedAt(10.0), false, 2_000)
            .unwrap();
        assert_eq!(
            quote_of(&s, "outbox", reply),
            None,
            "the quote kept the text"
        );
        assert_eq!(rows(&s, "outbox"), 1, "the reply itself must stay");
        (before, occurrences(&db, marker))
    };
    cleanup(&db);
    (before, after)
}

#[test]
fn secure_delete_is_on() {
    let db = temp_db("pragma");
    let on: i64 = {
        let s = Store::open(&db, None).unwrap();
        s.conn
            .query_row("PRAGMA secure_delete", [], |r| r.get(0))
            .unwrap()
    };
    cleanup(&db);
    assert_eq!(on, 1);
}

/// The text is gone from the file, not just from the table. Without a DEK
/// the store writes plaintext, so a byte search sees what a seized phone
/// would show.
#[test]
fn an_erased_message_leaves_no_bytes_in_the_database_file() {
    let (before, after) = marker_in_file_around_erase(true);
    assert!(before >= 2, "control: the marker is in the file ({before})");
    assert_eq!(after, 0, "the erased text is still in the file");
}

/// Counterfactual arm: the same erase with `secure_delete` off leaves the
/// text in the freed space, so the pragma is what clears it.
#[test]
fn without_secure_delete_the_text_survives_in_free_space() {
    let (before, after) = marker_in_file_around_erase(false);
    assert!(before >= 2, "control: the marker is in the file ({before})");
    assert!(after >= 1, "the arm did not reproduce the residue");
}

#[test]
fn erasing_takes_the_file_and_its_key() {
    let db = temp_db("file");
    let (sealed_path_existed, file_row_left, sealed_left) = {
        let s = Store::open(&db, Some(DEK)).unwrap();
        let dir = s.files_dir().unwrap();
        let sealed = crate::files::seal_into_dir(&dir, &b"photo bytes"[..]).unwrap();
        s.file_insert(&sealed, "p.jpg", "image/jpeg", 1_000)
            .unwrap();
        s.inbox_insert_full(received_args(
            PEER,
            b"look",
            10.0,
            None,
            Some(&sealed.file_id),
        ))
        .unwrap()
        .unwrap();
        let sealed_files = || {
            std::fs::read_dir(&dir)
                .unwrap()
                .filter(|e| e.as_ref().unwrap().path().is_file())
                .count()
        };
        let existed = sealed_files();
        s.erase_direct(PEER, &ChatMessage::ReceivedAt(10.0), false, 2_000)
            .unwrap();
        (
            existed,
            s.file_info(&sealed.file_id).unwrap().is_some(),
            sealed_files(),
        )
    };
    cleanup(&db);
    assert_eq!(
        sealed_path_existed, 1,
        "control: the sealed file was on disk"
    );
    assert!(!file_row_left, "the files row (key, name, preview) stayed");
    assert_eq!(sealed_left, 0, "the sealed file stayed on disk");
}

/// A quote is a copy of the text, the whole of it or its head as the wire
/// caps it; both go. A quote of another text and the same text quoted in
/// another chat stay.
#[test]
fn quotes_of_the_erased_text_go_others_stay() {
    let db = temp_db("quotes");
    let s = Store::open(&db, Some(DEK)).unwrap();
    let text = "x".repeat(300);
    received(&s, PEER, &text, 10.0, None).unwrap();
    let whole = sent(&s, PEER, "a", "re whole", Some(11.0), Some(&text));
    let head = received(&s, PEER, "re head", 12.0, Some(&text[..120])).unwrap();
    let unrelated = sent(&s, PEER, "b", "re other", Some(13.0), Some("hello"));
    let elsewhere = received(&s, OTHER, "re elsewhere", 14.0, Some(&text)).unwrap();

    let out = s
        .erase_direct(PEER, &ChatMessage::ReceivedAt(10.0), false, 2_000)
        .unwrap();

    assert_eq!(out.rows, 1);
    assert_eq!(quote_of(&s, "outbox", whole), None);
    assert_eq!(quote_of(&s, "inbox", head), None);
    assert!(
        quote_of(&s, "outbox", unrelated).is_some(),
        "unrelated quote"
    );
    assert!(quote_of(&s, "inbox", elsewhere).is_some(), "another chat");
    drop(s);
    cleanup(&db);
}

/// A reply in the old format names no message on the wire (`min:reply` is
/// a snippet of text), so its quote is matched by its text; a reply that
/// names its target goes by reference
/// (`a_quote_by_reference_goes_with_its_own_target_only`). Two messages of one chat with the same text are
/// one text: erasing either takes the quote, even one that replied to the
/// message that stays.
#[test]
fn a_quote_goes_with_any_message_of_the_same_text() {
    let db = temp_db("same-text");
    let s = Store::open(&db, Some(DEK)).unwrap();
    received(&s, PEER, "ok", 10.0, None).unwrap();
    let kept = received(&s, PEER, "ok", 20.0, None).unwrap();
    let reply_to_kept = sent(&s, PEER, "a", "re", Some(21.0), Some("ok"));

    let out = s
        .erase_direct(PEER, &ChatMessage::ReceivedAt(10.0), false, 2_000)
        .unwrap();

    assert_eq!(out.rows, 1);
    assert!(
        s.inbox_list(10).unwrap().iter().any(|row| row.id == kept),
        "control: the other message stays"
    );
    assert_eq!(
        quote_of(&s, "outbox", reply_to_kept),
        None,
        "the quote of the message that stays went too"
    );
    drop(s);
    cleanup(&db);
}

/// The peer's request may outrun its message across the mesh: the
/// tombstone keeps the message from appearing when it arrives.
#[test]
fn a_request_before_the_message_keeps_it_out() {
    let s = Store::open_in_memory().unwrap();
    let out = s
        .erase_direct(PEER, &ChatMessage::ReceivedAt(10.0), false, 2_000)
        .unwrap();
    assert_eq!(out.rows, 0);
    assert!(!out.notify, "not asked");

    assert_eq!(received(&s, PEER, "late", 10.0, None), None, "tombstoned");
    assert!(
        received(&s, PEER, "other", 10.5, None).is_some(),
        "control: another message of the chat"
    );
    assert!(
        received(&s, OTHER, "other chat", 10.0, None).is_some(),
        "control: the same stamp in another chat"
    );
}

#[test]
fn erasing_twice_changes_nothing_more() {
    let s = Store::open_in_memory().unwrap();
    received(&s, PEER, "hi", 10.0, None).unwrap();
    let first = s
        .erase_direct(PEER, &ChatMessage::ReceivedAt(10.0), true, 2_000)
        .unwrap();
    let second = s
        .erase_direct(PEER, &ChatMessage::ReceivedAt(10.0), true, 3_000)
        .unwrap();
    assert_eq!((first.rows, second.rows), (1, 0));
    assert_eq!(rows(&s, "inbox"), 0);
    assert_eq!(rows(&s, "direct_tombstones"), 1);
    assert_eq!(s.delete_requests_due(10).unwrap().len(), 1);
}

#[test]
fn our_message_by_send_id_is_tombstoned_by_its_stamp() {
    let s = Store::open_in_memory().unwrap();
    sent(&s, PEER, "s1", "mine", Some(20.0), None);
    let out = s
        .erase_direct(PEER, &ChatMessage::SentId("s1".into()), true, 2_000)
        .unwrap();
    assert_eq!(
        (out.mine, out.lxmf_ts, out.rows, out.notify),
        (true, Some(20.0), 1, true)
    );
    assert_eq!(rows(&s, "outbox"), 0);
    assert!(s.direct_tombstoned(PEER, true, 20.0).unwrap());
    assert!(!s.direct_tombstoned(PEER, false, 20.0).unwrap());
    let due = s.delete_requests_due(10).unwrap();
    assert_eq!(
        due,
        vec![DeleteRequestDue {
            peer: PEER,
            mine: true,
            lxmf_ts: 20.0
        }]
    );
    let id = s.delete_request_enqueue(&due[0], b"meta", 3_000).unwrap();
    assert!(id.is_some());
    assert!(s.delete_requests_due(10).unwrap().is_empty());
    assert!(
        s.outbox_list(10).unwrap().is_empty(),
        "the request row shows in no history"
    );
    let row = s.outbox_get(id.unwrap()).unwrap().unwrap();
    assert_eq!(row.payload, b"meta");
    assert_eq!(row.send_id.as_deref(), Some(due[0].send_id().as_str()));

    // Asked again: the request is due again and queued once.
    s.erase_direct(PEER, &ChatMessage::SentAt(20.0), true, 4_000)
        .unwrap();
    let again = s.delete_requests_due(10).unwrap();
    assert_eq!(again.len(), 1);
    assert_eq!(
        s.delete_request_enqueue(&again[0], b"meta", 5_000).unwrap(),
        None
    );
    assert!(s.delete_requests_due(10).unwrap().is_empty());
}

/// A message that never left the device needs no request, and one with no
/// stamp leaves no tombstone.
#[test]
fn a_message_never_sent_is_just_erased() {
    let s = Store::open_in_memory().unwrap();
    let id = sent(&s, PEER, "s2", "draft", None, None);
    s.conn
        .execute(
            "UPDATE outbox SET status = 'awaiting_transport' WHERE id = ?1",
            params![id],
        )
        .unwrap();
    let out = s
        .erase_direct(PEER, &ChatMessage::SentId("s2".into()), true, 2_000)
        .unwrap();
    assert_eq!((out.rows, out.notify, out.lxmf_ts), (1, false, None));
    assert_eq!(rows(&s, "outbox"), 0);
    assert_eq!(rows(&s, "direct_tombstones"), 0);
}

/// Erasing reads the text under the DEK: a locked store keeps the request
/// as a pending tombstone and finishes it after the unlock.
#[test]
fn a_locked_store_erases_after_the_unlock() {
    let db = temp_db("locked");
    let mut s = Store::open(&db, Some(DEK)).unwrap();
    received(&s, PEER, "secret", 10.0, None).unwrap();
    s.lock();
    let out = s
        .erase_direct(PEER, &ChatMessage::ReceivedAt(10.0), false, 2_000)
        .unwrap();
    assert!(out.pending);
    assert_eq!(out.waiting, 1, "the row waits for the unlock");
    assert_eq!(rows(&s, "inbox"), 1, "control: nothing erased while locked");
    let absent = s
        .erase_direct(PEER, &ChatMessage::ReceivedAt(11.0), false, 2_000)
        .unwrap();
    assert_eq!(
        (absent.pending, absent.waiting),
        (true, 0),
        "a message not here waits for nothing"
    );
    assert!(matches!(s.erase_pending(), Err(StoreError::Locked)));

    s.unlock(DEK);
    assert_eq!(s.erase_pending().unwrap(), 1);
    assert_eq!(rows(&s, "inbox"), 0);
    assert_eq!(s.erase_pending().unwrap(), 0, "settled");
    drop(s);
    cleanup(&db);
}

#[test]
fn an_erased_group_message_does_not_come_back() {
    let s = Store::open_in_memory().unwrap();
    let group = [0x61u8; 16];
    let key = b"sender-credential";
    let id = s
        .group_inbox_insert(&group, OTHER, key, false, b"hello group", 500, 1_000)
        .unwrap()
        .unwrap();
    assert!(
        !s.group_erase(&[0x62u8; 16], id, 2_000).unwrap(),
        "other group"
    );
    assert!(s.group_erase(&group, id, 2_000).unwrap());
    assert_eq!(rows(&s, "group_inbox"), 0);
    assert!(!s.group_erase(&group, id, 2_000).unwrap(), "already gone");

    let again = s
        .group_inbox_insert(&group, OTHER, key, false, b"hello group", 500, 1_500)
        .unwrap();
    assert_eq!(again, None, "a catch-up copy came back");
    assert!(
        s.group_inbox_insert(&group, OTHER, key, false, b"next", 501, 1_600)
            .unwrap()
            .is_some(),
        "control: the next message of the sender"
    );
}

/// v56 → v57: the rows deleted the old way keep their content until the
/// first unlocked pass erases them; rows with no stamp go at once.
#[test]
fn migration_turns_soft_deletes_into_pending_tombstones() {
    let db = temp_db("migrate");
    {
        let conn = Connection::open(&db).unwrap();
        Store::configure(&conn).unwrap();
        conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
            .unwrap();
        for &(n, sql) in MIGRATIONS.iter().filter(|&&(n, _)| n <= 56) {
            conn.execute_batch(sql).unwrap();
            conn.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                params![n],
            )
            .unwrap();
        }
        for (ts, deleted) in [
            (Some(10.0), Some(900i64)),
            (None, Some(901)),
            (Some(12.0), None),
        ] {
            conn.execute(
                "INSERT INTO inbox (from_hash, content, received_at_ms, read, \
                 lxmf_timestamp_f64, deleted_at_ms) VALUES (?1, ?2, 1, 0, ?3, ?4)",
                params![&PEER[..], b"old".as_ref(), ts, deleted],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO outbox (dest_hash, payload, status, attempts, created_at_ms, \
             next_attempt_at_ms, content, lxmf_timestamp_f64, deleted_at_ms) \
             VALUES (?1, x'00', 'delivered_lxmf', 0, 1, 1, ?2, 20.0, 902)",
            params![&PEER[..], b"mine".as_ref()],
        )
        .unwrap();
    }

    let s = Store::open(&db, None).unwrap();
    assert_eq!(
        rows(&s, "inbox"),
        2,
        "the soft delete with no stamp is gone"
    );
    assert!(s.direct_tombstoned(PEER, false, 10.0).unwrap());
    assert!(s.direct_tombstoned(PEER, true, 20.0).unwrap());
    assert!(!s.direct_tombstoned(PEER, false, 12.0).unwrap(), "live row");

    assert_eq!(s.erase_pending().unwrap(), 2);
    assert_eq!(rows(&s, "inbox"), 1, "only the live row stays");
    assert_eq!(rows(&s, "outbox"), 0);
    drop(s);
    cleanup(&db);
}

/// A peer's reply that names its target (TASK-433).
fn received_reply(
    s: &Store,
    peer: [u8; ADDRESS_LEN],
    text: &str,
    ts: f64,
    quote: Option<&str>,
    reply_to: ReplyTo,
) -> Option<i64> {
    let mut args = received_args(peer, text.as_bytes(), ts, quote, None);
    args.reply_to = Some(reply_to);
    s.inbox_insert_full(args).unwrap()
}

/// Our reply that names its target (TASK-433).
fn sent_reply(
    s: &Store,
    peer: [u8; ADDRESS_LEN],
    send_id: &str,
    ts: f64,
    quote: &str,
    reply_to: ReplyTo,
) -> i64 {
    s.outbox_insert_full(OutboxInsertFull {
        send_id,
        dest_hash: peer,
        payload: b"wire",
        payload_kind: PayloadKind::SignedLxmf,
        title: None,
        content: b"re",
        now_ms: 1_000,
        expires_at_ms: None,
        reply_to: Some(reply_to),
        reply_quote: Some(quote.as_bytes()),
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

/// We delete our message for everyone, then the peer's reply to it arrives
/// (`with_reference`: the reply names it; otherwise the old format, a bare
/// snippet). Returns how often the deleted text's marker is in the
/// database file, the reply's stored quote, and the quote shown for it.
fn late_reply(with_reference: bool) -> (usize, Option<Vec<u8>>, Option<String>) {
    let db = temp_db("late-reply");
    let marker = b"LATE-REPLY-MARKER-4e1d";
    let text = format!("{}: the code is 0412", std::str::from_utf8(marker).unwrap());
    let target = ReplyTo {
        lxmf_ts: 10.0,
        mine: true,
    };
    let out = {
        let s = Store::open(&db, None).unwrap();
        sent(&s, PEER, "m", &text, Some(10.0), None);
        s.erase_direct(PEER, &ChatMessage::SentAt(10.0), true, 2_000)
            .unwrap();
        let reply = if with_reference {
            received_reply(&s, PEER, "what code?", 12.0, Some(&text), target)
        } else {
            received(&s, PEER, "what code?", 12.0, Some(&text))
        }
        .unwrap();
        let shown = s.reply_target_text(PEER, target).unwrap();
        (
            occurrences(&db, marker),
            quote_of(&s, "inbox", reply),
            shown,
        )
    };
    cleanup(&db);
    out
}

/// TASK-433 AC#1: the peer was offline when we deleted our message for
/// everyone, and its reply to it arrives later, through the storage node.
/// The tombstone keeps no text; the reply names the message, and the store
/// keeps no copy of the text the peer quoted.
#[test]
fn a_reply_after_the_tombstone_brings_no_deleted_text() {
    let (in_file, stored_quote, shown) = late_reply(true);
    assert_eq!(
        stored_quote, None,
        "the reply keeps the deleted text as its quote"
    );
    assert_eq!(in_file, 0, "the deleted text is back in the database file");
    assert_eq!(shown, None, "a deleted target shows as missing");
}

/// Counterfactual arm: a reply in the old format names no target, and its
/// snippet is all the store has, so it keeps it (the behaviour as before).
/// The reference is what keeps the deleted text out.
#[test]
fn an_old_format_reply_after_the_tombstone_keeps_its_snippet() {
    let (in_file, stored_quote, _) = late_reply(false);
    assert!(stored_quote.is_some(), "the old format lost its snippet");
    assert!(in_file >= 1, "the arm did not reproduce the old behaviour");
}

/// A reply that names its target keeps its quote when another message of
/// the same text goes, and loses it when its own target does.
#[test]
fn a_quote_by_reference_goes_with_its_own_target_only() {
    let db = temp_db("same-text-ref");
    let s = Store::open(&db, Some(DEK)).unwrap();
    received(&s, PEER, "ok", 10.0, None).unwrap();
    received(&s, PEER, "ok", 20.0, None).unwrap();
    let target = ReplyTo {
        lxmf_ts: 20.0,
        mine: false,
    };
    let ours = sent_reply(&s, PEER, "a", 21.0, "ok", target);

    s.erase_direct(PEER, &ChatMessage::ReceivedAt(10.0), false, 2_000)
        .unwrap();
    assert!(
        quote_of(&s, "outbox", ours).is_some(),
        "the quote went with another message of its text"
    );
    assert_eq!(
        s.reply_target_text(PEER, target).unwrap().as_deref(),
        Some("ok")
    );

    s.erase_direct(PEER, &ChatMessage::ReceivedAt(20.0), false, 2_000)
        .unwrap();
    assert_eq!(
        quote_of(&s, "outbox", ours),
        None,
        "the quote outlived its target"
    );
    assert_eq!(s.reply_target_text(PEER, target).unwrap(), None);
    drop(s);
    cleanup(&db);
}

/// How many outbox rows carry the edit of our message to `peer` at `ts`.
fn edit_rows(s: &Store, peer: [u8; ADDRESS_LEN], ts: f64) -> i64 {
    s.conn
        .query_row(
            "SELECT COUNT(*) FROM outbox WHERE send_id = ?1",
            params![crate::edit_request_send_id(peer, ts)],
            |r| r.get(0),
        )
        .unwrap()
}

/// TASK-507: our edited message, erased. Its edit row (TASK-432) carries
/// the edited text in a signed LXMF; it goes with the message, its bytes
/// with it, and another chat's edit of the same stamp stays.
#[test]
fn erasing_a_message_erases_its_pending_edit() {
    let db = temp_db("edit");
    let marker = b"EDIT-MARKER-4e1b20";
    let (before, after, left, other) = {
        let s = Store::open(&db, None).unwrap();
        sent(&s, PEER, "m1", "original", Some(30.0), None);
        let mut signed = b"signed edit: ".to_vec();
        signed.extend_from_slice(marker);
        s.edit_request_enqueue(PEER, 30.0, &signed, 2_000).unwrap();
        s.edit_request_enqueue(OTHER, 30.0, b"other chat", 2_000)
            .unwrap();
        let before = occurrences(&db, marker);
        s.erase_direct(PEER, &ChatMessage::SentAt(30.0), false, 3_000)
            .unwrap();
        (
            before,
            occurrences(&db, marker),
            edit_rows(&s, PEER, 30.0),
            edit_rows(&s, OTHER, 30.0),
        )
    };
    cleanup(&db);
    assert!(before >= 1, "control: the marker is in the file ({before})");
    assert_eq!(other, 1, "another chat's edit row must stay");
    assert_eq!(left, 0, "the erased message's edit row stayed");
    assert_eq!(after, 0, "the edited text is still in the file");
}

/// The same under a locked store: the tombstone waits, and the unlock
/// erases the edit row with the message.
#[test]
fn a_locked_store_erases_the_edit_row_after_the_unlock() {
    let mut s = Store::open_in_memory().unwrap();
    s.unlock(DEK);
    sent(&s, PEER, "m1", "original", Some(31.0), None);
    s.edit_request_enqueue(PEER, 31.0, b"edited", 2_000)
        .unwrap();
    s.lock();
    let out = s
        .erase_direct(PEER, &ChatMessage::SentAt(31.0), false, 3_000)
        .unwrap();
    assert!(out.pending, "control: a locked store only tombstones");
    s.unlock(DEK);
    s.erase_pending().unwrap();
    assert_eq!(
        edit_rows(&s, PEER, 31.0),
        0,
        "the edit row outlived the unlock"
    );
}

/// TASK-587 item 5: a peer picks how many tombstones we keep — one per
/// delete request, with or without the message, and nothing ever drops
/// them. Edits have a bound (`held_edits.rs`); tombstones must too.
#[test]
fn tombstones_a_peer_asks_for_are_bounded() {
    let s = Store::open_in_memory().unwrap();
    const ASKED: usize = 10_000;
    for i in 0..ASKED {
        s.erase_direct_for_peer(PEER, &ChatMessage::ReceivedAt(i as f64), 2_000)
            .unwrap();
    }
    let kept = rows(&s, "direct_tombstones");
    assert!(kept > 0, "control: tombstones are written");
    assert!(
        (kept as usize) < ASKED,
        "{kept} tombstones kept for {ASKED} requests about nothing"
    );
    assert_eq!(kept as usize, TOMBSTONES_PER_PEER);
}

/// TASK-639, the cure's own question: the bound keeps what a tombstone is
/// for. After a flood of requests about nothing, the newest deletion still
/// keeps a late copy of its message out; ours and those with a request
/// still due to the peer are never dropped.
#[test]
fn a_bounded_tombstone_still_keeps_a_late_copy_out() {
    let s = Store::open_in_memory().unwrap();
    received(&s, PEER, "ours to keep out", 5_000_000.0, None).unwrap();
    sent(&s, PEER, "s1", "mine", Some(7.0), None);
    s.erase_direct(PEER, &ChatMessage::SentId("s1".into()), true, 1_000)
        .unwrap();
    for i in 0..(TOMBSTONES_PER_PEER + 100) {
        s.erase_direct_for_peer(PEER, &ChatMessage::ReceivedAt(i as f64 + 100.0), 2_000)
            .unwrap();
    }
    s.erase_direct_for_peer(PEER, &ChatMessage::ReceivedAt(5_000_000.0), 3_000)
        .unwrap();
    assert_eq!(rows(&s, "inbox"), 0, "control: the message was erased");
    assert!(
        received(&s, PEER, "ours to keep out", 5_000_000.0, None).is_none(),
        "a late copy of the newest deletion came back"
    );
    let ours: i64 = s
        .conn
        .query_row(
            "SELECT COUNT(*) FROM direct_tombstones WHERE mine = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(ours, 1, "our own tombstone was dropped");
}

/// TASK-639: settled tombstones of a peer's messages age out after
/// [`TOMBSTONE_TTL_MS`]; one still pending its erasure does not.
#[test]
fn settled_tombstones_age_out() {
    let s = Store::open_in_memory().unwrap();
    s.erase_direct_for_peer(PEER, &ChatMessage::ReceivedAt(10.0), 1_000)
        .unwrap();
    s.conn
        .execute(
            "INSERT INTO direct_tombstones \
             (peer, mine, lxmf_ts, erased_at_ms, pending, notify, by_peer) \
             VALUES (?1, 0, 11.0, 1000, 1, 0, 1)",
            params![&PEER[..]],
        )
        .unwrap();
    assert_eq!(s.tombstones_gc(1_000 + TOMBSTONE_TTL_MS - 1).unwrap(), 0);
    assert_eq!(s.tombstones_gc(1_000 + TOMBSTONE_TTL_MS).unwrap(), 1);
    assert_eq!(rows(&s, "direct_tombstones"), 1, "the pending one stays");
}

/// TASK-646: the bounds take only what a peer asked for. The user erased
/// a message of the peer's (delete for me); the peer's flood of requests
/// over its cap, and the TTL, leave that tombstone, so a late copy of the
/// message stays out. Before the origin was recorded, the flood pushed it
/// out like any of the peer's own.
#[test]
fn a_peer_flood_does_not_evict_the_users_own_erasure() {
    let s = Store::open_in_memory().unwrap();
    received(&s, PEER, "the user deleted this", 7.0, None).unwrap();
    s.erase_direct(PEER, &ChatMessage::ReceivedAt(7.0), false, 1_000)
        .unwrap();
    for i in 0..(TOMBSTONES_PER_PEER + 100) {
        s.erase_direct_for_peer(PEER, &ChatMessage::ReceivedAt(i as f64 + 100.0), 2_000)
            .unwrap();
    }
    s.tombstones_gc(2_000 + TOMBSTONE_TTL_MS).unwrap();
    assert_eq!(
        rows(&s, "direct_tombstones"),
        1,
        "control: the peer's flood was trimmed and aged out"
    );
    assert!(
        received(&s, PEER, "the user deleted this", 7.0, None).is_none(),
        "a late copy of a message the user deleted came back"
    );
}

/// The user's erasure and a peer's request for one message: the row stays
/// the user's, whichever came first.
#[test]
fn a_peer_request_does_not_take_over_the_users_tombstone() {
    let s = Store::open_in_memory().unwrap();
    s.erase_direct(PEER, &ChatMessage::ReceivedAt(7.0), false, 1_000)
        .unwrap();
    s.erase_direct_for_peer(PEER, &ChatMessage::ReceivedAt(7.0), 2_000)
        .unwrap();
    s.erase_direct_for_peer(PEER, &ChatMessage::ReceivedAt(8.0), 2_000)
        .unwrap();
    s.erase_direct(PEER, &ChatMessage::ReceivedAt(8.0), false, 3_000)
        .unwrap();
    let by_peer: i64 = s
        .conn
        .query_row(
            "SELECT COUNT(*) FROM direct_tombstones WHERE by_peer = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(rows(&s, "direct_tombstones"), 2, "control: two tombstones");
    assert_eq!(
        by_peer, 0,
        "a peer's request took over the user's tombstone"
    );
}

/// TASK-639: many identities over the total give way from the one holding
/// the most; a contact's few tombstones stay.
#[test]
fn the_total_bound_takes_from_the_peer_holding_the_most() {
    let s = Store::open_in_memory().unwrap();
    s.erase_direct_for_peer(OTHER, &ChatMessage::ReceivedAt(1.0), 500)
        .unwrap();
    // The flood written straight in, a full cap per identity: erasing them
    // one by one takes a minute and asks nothing more of the trim.
    let tx = s.conn.unchecked_transaction().unwrap();
    let mut peer = [0u8; ADDRESS_LEN];
    for p in 0..16u8 {
        peer[0] = 0x80 | p;
        for i in 0..TOMBSTONES_PER_PEER {
            tx.execute(
                "INSERT INTO direct_tombstones \
                 (peer, mine, lxmf_ts, erased_at_ms, pending, notify, by_peer) \
                 VALUES (?1, 0, ?2, 1000, 0, 0, 1)",
                params![&peer[..], i as f64],
            )
            .unwrap();
        }
    }
    tx.commit().unwrap();
    assert_eq!(
        rows(&s, "direct_tombstones") as usize,
        TOMBSTONES_TOTAL + 1,
        "control: one over the total"
    );
    assert_eq!(s.tombstones_gc(2_000).unwrap(), 1);
    assert_eq!(rows(&s, "direct_tombstones") as usize, TOMBSTONES_TOTAL);
    let contact: i64 = s
        .conn
        .query_row(
            "SELECT COUNT(*) FROM direct_tombstones WHERE peer = ?1",
            params![&OTHER[..]],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(contact, 1, "the contact's tombstone was pushed out");
}
