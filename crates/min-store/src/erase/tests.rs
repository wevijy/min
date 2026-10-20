// SPDX-License-Identifier: Apache-2.0
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection};

use super::*;
use crate::inbox::InboxInsertFull;
use crate::outbox::{OutboxInsertFull, PayloadKind};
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
        reply_quote: quote.map(str::as_bytes),
        lxmf_timestamp_f64: Some(ts),
        image_bytes: None,
        image_type: None,
        file_name: None,
        file_bytes: None,
        msg_hash: None,
        file_id,
        voice: false,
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

/// The behaviour as it stands, pinned: a reply names no message on the
/// wire (`min:reply` is a snippet of text, by design), so the quote is
/// matched by its text. Two messages of one chat with the same text are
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
    assert_eq!(rows(&s, "inbox"), 1, "control: nothing erased while locked");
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
