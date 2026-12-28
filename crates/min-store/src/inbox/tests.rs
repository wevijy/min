// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::StoreError;

#[test]
fn insert_and_list_newest_first() {
    let store = Store::open_in_memory().unwrap();
    store
        .inbox_insert([1; ADDRESS_LEN], Some(b"t1"), b"old", 1000)
        .unwrap();
    store
        .inbox_insert([2; ADDRESS_LEN], None, b"new", 2000)
        .unwrap();
    let list = store.inbox_list(10).unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].content, b"new");
    assert_eq!(list[0].from_hash, [2; ADDRESS_LEN]);
    assert!(list[0].title.is_none());
    assert_eq!(list[1].content, b"old");
    assert_eq!(list[1].title.as_deref(), Some(&b"t1"[..]));
}

#[test]
fn mark_read_flips_flag() {
    let store = Store::open_in_memory().unwrap();
    let id = store
        .inbox_insert([1; ADDRESS_LEN], None, b"hi", 1000)
        .unwrap();
    assert!(!store.inbox_list(1).unwrap()[0].read);
    store.inbox_mark_read(id).unwrap();
    assert!(store.inbox_list(1).unwrap()[0].read);
}

/// TASK-427: the chat mark covers every row of the peer, only of the peer,
/// and a row stored after it is unread again.
#[test]
fn mark_peer_read_covers_the_peer_only() {
    let store = Store::open_in_memory().unwrap();
    let (anya, misha) = ([1; ADDRESS_LEN], [2; ADDRESS_LEN]);
    for ms in [1000, 1001, 1002] {
        store.inbox_insert(anya, None, b"a", ms).unwrap();
    }
    store.inbox_insert(misha, None, b"m", 1003).unwrap();
    let unread = |s: &Store, peer| {
        s.inbox_list(10)
            .unwrap()
            .iter()
            .filter(|e| e.from_hash == peer && !e.read)
            .count()
    };
    assert_eq!(store.inbox_mark_peer_read(anya).unwrap(), 3);
    assert_eq!(unread(&store, anya), 0);
    assert_eq!(unread(&store, misha), 1, "another peer's row was marked");
    assert_eq!(
        store.inbox_mark_peer_read(anya).unwrap(),
        0,
        "a repeat changes nothing"
    );
    store.inbox_insert(anya, None, b"new", 1004).unwrap();
    assert_eq!(unread(&store, anya), 1, "a new row after the mark");
}

// ── PROD-STORE-TX (atomic insert_full) ─────────────────────────────

/// `inbox_insert_full` writes all derived fields in one INSERT, and they
/// round-trip through `inbox_list` (previously: insert + 4 setters).
#[test]
fn insert_full_roundtrips_all_fields() {
    let store = Store::open_in_memory().unwrap();
    let id = store
        .inbox_insert_full(InboxInsertFull {
            from_hash: [7; ADDRESS_LEN],
            title: Some(b"ttl"),
            content: b"hello",
            received_at_ms: 5000,
            expires_at_ms: Some(9000),
            reply_to: None,
            reply_quote: Some(b"quoted"),
            lxmf_timestamp_f64: Some(1750000000.5),
            image_bytes: Some(b"\x89PNGdata"),
            image_type: Some("png"),
            file_name: Some(b"doc.pdf"),
            file_bytes: Some(b"%PDF-1.4"),
            msg_hash: None,
            file_id: None,
            voice: false,
            attachments_dropped: 0,
        })
        .unwrap()
        .expect("a fresh row is not a duplicate");
    let e = &store.inbox_list(10).unwrap()[0];
    assert_eq!(e.id, id);
    assert_eq!(e.from_hash, [7; ADDRESS_LEN]);
    assert_eq!(e.content, b"hello");
    assert_eq!(e.title.as_deref(), Some(&b"ttl"[..]));
    assert!(!e.read);
    assert_eq!(e.reply_quote.as_deref(), Some(&b"quoted"[..]));
    assert_eq!(e.lxmf_timestamp_f64, Some(1750000000.5));
    assert_eq!(e.image_bytes.as_deref(), Some(&b"\x89PNGdata"[..]));
    assert_eq!(e.image_type.as_deref(), Some("png"));
    assert_eq!(e.file_name.as_deref(), Some(&b"doc.pdf"[..]));
    assert_eq!(e.file_bytes.as_deref(), Some(&b"%PDF-1.4"[..]));
    // expires_at_ms (not in InboxEntry — read the column directly).
    let exp: Option<i64> = store
        .conn
        .query_row(
            "SELECT expires_at_ms FROM inbox WHERE id = ?1",
            params![id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(exp, Some(9000));
}

/// TASK-426: the first start of a voice sets the mark, and only the first:
/// a replay, also after the store is reopened, sets nothing, so no second
/// receipt can go. A plain message and another peer's voice are untouched.
#[test]
fn mark_heard_sets_once_per_voice_in_its_life() {
    let path = tmpdb();
    let anya = [3; ADDRESS_LEN];
    {
        let store = Store::open(&path, None).unwrap();
        let voice = InboxInsertFull {
            voice: true,
            ..dedup_row(b"v", None)
        };
        store.inbox_insert_full(voice).unwrap().unwrap();
        store
            .inbox_insert_full(InboxInsertFull {
                lxmf_timestamp_f64: Some(2.0),
                ..dedup_row(b"text", None)
            })
            .unwrap()
            .unwrap();
        assert!(
            store.inbox_mark_heard(anya, 1.0, 10, true).unwrap(),
            "the first start"
        );
        assert!(
            !store.inbox_mark_heard(anya, 1.0, 11, true).unwrap(),
            "a replay"
        );
        assert!(
            !store.inbox_mark_heard(anya, 2.0, 12, true).unwrap(),
            "not a voice"
        );
        assert!(
            !store
                .inbox_mark_heard([4; ADDRESS_LEN], 1.0, 13, true)
                .unwrap(),
            "another peer"
        );
    }
    let store = Store::open(&path, None).unwrap();
    assert!(
        !store.inbox_mark_heard(anya, 1.0, 20, true).unwrap(),
        "a replay after a restart"
    );
    let _ = std::fs::remove_file(&path);
}

/// TASK-415: a voice heard with read receipts off keeps its mark but no
/// report; heard again with them on, it is reported once, also after the
/// store is reopened.
#[test]
fn a_voice_heard_with_receipts_off_is_reported_when_heard_with_them_on() {
    let path = tmpdb();
    let anya = [3; ADDRESS_LEN];
    {
        let store = Store::open(&path, None).unwrap();
        let voice = InboxInsertFull {
            voice: true,
            ..dedup_row(b"v", None)
        };
        store.inbox_insert_full(voice).unwrap().unwrap();
        assert!(
            !store.inbox_mark_heard(anya, 1.0, 10, false).unwrap(),
            "receipts off: nothing to report"
        );
        let heard: Option<i64> = store
            .conn
            .query_row("SELECT heard_at_ms FROM inbox", [], |r| r.get(0))
            .unwrap();
        assert_eq!(heard, Some(10), "the mark is kept with receipts off");
        assert!(
            !store.inbox_mark_heard(anya, 1.0, 11, false).unwrap(),
            "a replay with receipts off"
        );
    }
    let store = Store::open(&path, None).unwrap();
    assert!(
        store.inbox_mark_heard(anya, 1.0, 20, true).unwrap(),
        "heard with receipts on: reported now"
    );
    assert!(
        !store.inbox_mark_heard(anya, 1.0, 21, true).unwrap(),
        "reported once"
    );
    let heard: Option<i64> = store
        .conn
        .query_row("SELECT heard_at_ms FROM inbox", [], |r| r.get(0))
        .unwrap();
    assert_eq!(heard, Some(10), "the first hearing stays the mark");
    let _ = std::fs::remove_file(&path);
}

// ── PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER: dedup by msg_hash ──────────

fn dedup_row(content: &'static [u8], hash: Option<&'static [u8; 16]>) -> InboxInsertFull<'static> {
    InboxInsertFull {
        from_hash: [3; ADDRESS_LEN],
        title: None,
        content,
        received_at_ms: 1000,
        expires_at_ms: None,
        reply_to: None,
        reply_quote: None,
        lxmf_timestamp_f64: Some(1.0),
        image_bytes: None,
        image_type: None,
        file_name: None,
        file_bytes: None,
        msg_hash: hash,
        file_id: None,
        voice: false,
        attachments_dropped: 0,
    }
}

/// A repeat delivery of the same message (the same `msg_hash`) does not create
/// a second row, and the second call honestly reports this as `Ok(None)`.
#[test]
fn same_msg_hash_inserts_once() {
    let store = Store::open_in_memory().unwrap();
    let h = &[0xAB; 16];
    let first = store
        .inbox_insert_full(dedup_row(b"hello", Some(h)))
        .unwrap();
    assert!(first.is_some(), "the first delivery puts a row in");
    // Byte-identical repeat: the same wire ⇒ the same hash. The content is
    // deliberately DIFFERENT on repeat — the dedup arbiter is one thing: the index.
    let second = store
        .inbox_insert_full(dedup_row(b"hello-again", Some(h)))
        .unwrap();
    assert_eq!(second, None, "the duplicate was collapsed");
    assert_eq!(store.inbox_list(10).unwrap().len(), 1);
    assert_eq!(store.inbox_list(10).unwrap()[0].content, b"hello");
}

/// TASK-490: the receive paths ask `inbox_refuses` before they record the
/// file a row will name, so it must answer exactly as the insert then
/// does: each refusal reason, and a fresh row as the control.
#[test]
fn inbox_refuses_exactly_what_the_insert_refuses() {
    let store = Store::open_in_memory().unwrap();
    let oversized = vec![0u8; crate::MAX_ATTACH_BYTES + 1];
    store
        .erase_direct(
            [3; ADDRESS_LEN],
            &crate::erase::ChatMessage::ReceivedAt(9.0),
            false,
            1000,
        )
        .unwrap();
    let fresh = || dedup_row(b"fresh", Some(&[0xC1; 16]));
    let erased = || InboxInsertFull {
        lxmf_timestamp_f64: Some(9.0),
        ..dedup_row(b"erased", Some(&[0xC2; 16]))
    };
    let big = || InboxInsertFull {
        file_name: Some(b"big.bin"),
        file_bytes: Some(&oversized),
        ..dedup_row(b"big", Some(&[0xC3; 16]))
    };
    type Row<'a> = &'a dyn Fn() -> InboxInsertFull<'a>;
    // The duplicate is the fresh row asked again, after it went in.
    let cases: [(&str, Row, bool); 4] = [
        ("fresh", &fresh, false),
        ("duplicate", &fresh, true),
        ("erased", &erased, true),
        ("oversized", &big, true),
    ];
    for (case, row, refused) in cases {
        assert_eq!(
            store.inbox_refuses(&row()).unwrap(),
            refused,
            "{case}: predicate"
        );
        let inserted = store.inbox_insert_full(row());
        assert_eq!(
            !matches!(inserted, Ok(Some(_))),
            refused,
            "{case}: the insert disagrees with the predicate: {inserted:?}"
        );
    }
}

/// Different messages (different hash) — two rows. A counterfactual to the test above:
/// without it, "dedup" could collapse everything from one peer.
#[test]
fn different_msg_hash_inserts_twice() {
    let store = Store::open_in_memory().unwrap();
    assert!(store
        .inbox_insert_full(dedup_row(b"one", Some(&[1; 16])))
        .unwrap()
        .is_some());
    assert!(store
        .inbox_insert_full(dedup_row(b"two", Some(&[2; 16])))
        .unwrap()
        .is_some());
    assert_eq!(store.inbox_list(10).unwrap().len(), 2);
}

/// `msg_hash = NULL` (rows before migration 0022 and paths without a hash) stay
/// OUTSIDE dedup: a partial index does not group NULLs together. Otherwise the first
/// message without a hash would block all subsequent ones.
#[test]
fn null_msg_hash_rows_are_not_deduped() {
    let store = Store::open_in_memory().unwrap();
    assert!(store
        .inbox_insert_full(dedup_row(b"a", None))
        .unwrap()
        .is_some());
    assert!(store
        .inbox_insert_full(dedup_row(b"b", None))
        .unwrap()
        .is_some());
    assert_eq!(store.inbox_list(10).unwrap().len(), 2);
}

/// SEC-9: a locked Store ⇒ `inbox_insert_full` returns Err(Locked) BEFORE
/// any write (atomicity: neither a partial nor a full row).
#[test]
fn insert_full_locked_writes_nothing() {
    let path = tmpdb();
    {
        let mut store = Store::open(&path, Some(dek())).unwrap();
        store.lock();
        let r = store.inbox_insert_full(InboxInsertFull {
            from_hash: [1; ADDRESS_LEN],
            title: None,
            content: b"x",
            received_at_ms: 1,
            expires_at_ms: None,
            reply_to: None,
            reply_quote: None,
            lxmf_timestamp_f64: None,
            image_bytes: None,
            image_type: None,
            file_name: None,
            file_bytes: None,
            msg_hash: None,
            file_id: None,
            voice: false,
            attachments_dropped: 0,
        });
        assert!(matches!(r, Err(StoreError::Locked)));
        let n: i64 = store
            .conn
            .query_row("SELECT COUNT(*) FROM inbox", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0, "under Locked nothing was written");
    }
    let _ = std::fs::remove_file(&path);
}

// ── SEC-1 Tier-2 S4a (inbox at-rest) ──────────────────────────────────

fn tmpdb() -> std::path::PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-store-sec1-{}-{}.db",
        std::process::id(),
        rand::random::<u64>()
    ));
    p
}
fn dek() -> [u8; 32] {
    [0x7C; 32]
}

/// Raw BLOB of the row's `content` column (bypassing decryption) — to verify
/// that the disk really holds ciphertext, not plaintext.
fn raw_content(store: &Store, id: i64) -> Vec<u8> {
    store
        .conn
        .query_row(
            "SELECT content FROM inbox WHERE id = ?1",
            params![id],
            |r| r.get(0),
        )
        .unwrap()
}

#[test]
fn sealed_roundtrip_and_disk_is_ciphertext() {
    let path = tmpdb();
    {
        let store = Store::open(&path, Some(dek())).unwrap();
        let id = store
            .inbox_insert(
                [9; ADDRESS_LEN],
                Some(b"secret-title"),
                b"secret-body",
                1000,
            )
            .unwrap();
        // On disk — ciphertext (MNK1), NOT plaintext.
        let raw = raw_content(&store, id);
        assert!(
            min_crypto::at_rest::is_sealed(&raw),
            "content sealed on disk"
        );
        assert!(!raw.windows(11).any(|w| w == b"secret-body"));
        // list decrypts back byte-exact.
        let list = store.inbox_list(10).unwrap();
        assert_eq!(list[0].content, b"secret-body");
        assert_eq!(list[0].title.as_deref(), Some(&b"secret-title"[..]));
    }
    let _ = std::fs::remove_file(&path);
}

/// An unsealed `content`/`title` under a DEK is refused, not migrated:
/// nothing writes plaintext under a DEK, so it is a foreign write (TASK-174).
#[test]
fn unsealed_content_under_a_dek_is_refused() {
    let path = tmpdb();
    let store = Store::open(&path, Some(dek())).unwrap();
    let id = store
        .inbox_insert([3; ADDRESS_LEN], Some(b"t"), b"sealed-msg", 500)
        .unwrap();
    assert_eq!(
        store.inbox_list(10).unwrap()[0].content,
        b"sealed-msg",
        "control"
    );
    for col in ["content", "title"] {
        store
            .conn
            .execute(
                &format!("UPDATE inbox SET {col} = ?1 WHERE id = ?2"),
                params![b"planted".to_vec(), id],
            )
            .unwrap();
        assert!(
            matches!(store.inbox_list(10), Err(StoreError::Decrypt)),
            "{col}"
        );
        assert_eq!(
            raw_cell(&store, col, id).1,
            b"planted",
            "{col} left as it was"
        );
        store
            .conn
            .execute(
                &format!("UPDATE inbox SET {col} = ?1 WHERE id = ?2"),
                params![
                    crate::seal_with(
                        Some(&dek()),
                        if col == "content" {
                            cells::INBOX_CONTENT
                        } else {
                            cells::INBOX_TITLE
                        },
                        b"x"
                    ),
                    id
                ],
            )
            .unwrap();
    }
    drop(store);
    let _ = std::fs::remove_file(&path);
}

/// TASK-303 STORE1-5: one row that does not decrypt is skipped, the
/// rest of the history is still listed. It used to fail the listing.
#[test]
fn one_unreadable_row_does_not_hide_the_rest() {
    let path = tmpdb();
    let s = Store::open(&path, Some(dek())).unwrap();
    let bad = s.inbox_insert([1; ADDRESS_LEN], None, b"bad", 1).unwrap();
    s.inbox_insert([2; ADDRESS_LEN], None, b"good", 2).unwrap();
    s.conn
        .execute("UPDATE inbox SET content = x'00' WHERE id = ?1", [bad])
        .unwrap();

    let list = s.inbox_list(10).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].content, b"good");
    assert_eq!(s.inbox_list_lite(10).unwrap().len(), 1);
    assert_eq!(s.unreadable_rows_skipped(), 2, "one skip per listing");
    drop(s);
    let _ = std::fs::remove_file(&path);
}

/// The other half of STORE1-5: when no row opens, that is a key
/// problem, not a damaged row, and it stays an error.
#[test]
fn a_listing_where_no_row_opens_is_an_error() {
    let path = tmpdb();
    let s = Store::open(&path, Some(dek())).unwrap();
    let id = s.inbox_insert([1; ADDRESS_LEN], None, b"x", 1).unwrap();
    s.conn
        .execute("UPDATE inbox SET content = x'00' WHERE id = ?1", [id])
        .unwrap();
    assert!(matches!(s.inbox_list(10), Err(StoreError::Decrypt)));
    drop(s);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn wrong_dek_errs_loud() {
    let path = tmpdb();
    {
        let s = Store::open(&path, Some(dek())).unwrap();
        s.inbox_insert([1; ADDRESS_LEN], None, b"x", 1).unwrap();
    }
    // META-1: a foreign DEK no longer opens the SQLCipher file at all;
    // the loud Decrypt now comes from Store::open, before any column.
    assert!(matches!(
        Store::open(&path, Some([0x11; 32])),
        Err(StoreError::Decrypt)
    ));
    let _ = std::fs::remove_file(&path);
}

// ── MSGR-EPHEMERAL E2 primitive: inbox_set_expires ─────────────────────

#[test]
fn set_expires_then_purge_removes_inbox_row() {
    let store = Store::open_in_memory().unwrap();
    let a = store
        .inbox_insert([1; ADDRESS_LEN], None, b"a", 1000)
        .unwrap();
    store
        .inbox_insert([2; ADDRESS_LEN], None, b"b", 1000)
        .unwrap(); // NULL ttl
    store.inbox_set_expires(a, Some(500)).unwrap();
    assert_eq!(store.purge_expired(1000).unwrap(), 1);
    let list = store.inbox_list(10).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].content, b"b", "NULL-TTL row survived");
}

// ── MSGR-REPLY-persist (v7): inbox_set_reply_quote ───────────────────

#[test]
fn set_reply_quote_roundtrip_through_list() {
    let store = Store::open_in_memory().unwrap();
    let id = store
        .inbox_insert([1; ADDRESS_LEN], None, b"answer", 1000)
        .unwrap();
    // Before set: None.
    assert!(store.inbox_list(1).unwrap()[0].reply_quote.is_none());
    store
        .inbox_set_reply_quote(id, Some(b"orig msg snippet"))
        .unwrap();
    assert_eq!(
        store.inbox_list(1).unwrap()[0].reply_quote.as_deref(),
        Some(&b"orig msg snippet"[..])
    );
    // Clear via None.
    store.inbox_set_reply_quote(id, None).unwrap();
    assert!(store.inbox_list(1).unwrap()[0].reply_quote.is_none());
}

#[test]
fn inbox_reply_quote_sealed_at_rest() {
    // SEC-1 Tier-2: a fragment of someone else's message = sensitive content,
    // ciphertext on disk.
    let path = tmpdb();
    {
        let store = Store::open(&path, Some(dek())).unwrap();
        let id = store
            .inbox_insert([1; ADDRESS_LEN], None, b"reply", 1000)
            .unwrap();
        store
            .inbox_set_reply_quote(id, Some(b"sensitive-quote"))
            .unwrap();
        let raw: Vec<u8> = store
            .conn
            .query_row(
                "SELECT reply_quote FROM inbox WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            min_crypto::at_rest::is_sealed(&raw),
            "reply_quote sealed on disk"
        );
        assert!(!raw.windows(15).any(|w| w == b"sensitive-quote"));
        // list decrypts back.
        assert_eq!(
            store.inbox_list(1).unwrap()[0].reply_quote.as_deref(),
            Some(&b"sensitive-quote"[..])
        );
    }
    let _ = std::fs::remove_file(&path);
}

// ── MSGR-ATTACH/FILE persist (v17, bug-2): inbox_set_attachment ──────

#[test]
fn inbox_set_attachment_roundtrip_through_list() {
    let store = Store::open_in_memory().unwrap();
    let id = store
        .inbox_insert([1; ADDRESS_LEN], None, b"caption", 1000)
        .unwrap();
    // Before set: everything None.
    let row = &store.inbox_list(1).unwrap()[0];
    assert!(row.image_bytes.is_none());
    assert!(row.file_bytes.is_none());

    store
        .inbox_set_attachment(id, Some(b"\x89PNG-bytes"), Some("png"), None, None)
        .unwrap();
    let row = &store.inbox_list(1).unwrap()[0];
    assert_eq!(row.image_bytes.as_deref(), Some(&b"\x89PNG-bytes"[..]));
    assert_eq!(row.image_type.as_deref(), Some("png"));
    assert!(row.file_name.is_none());

    // File (name + bytes), clear the picture (None).
    store
        .inbox_set_attachment(id, None, None, Some(b"doc.pdf"), Some(b"%PDF-data"))
        .unwrap();
    let row = &store.inbox_list(1).unwrap()[0];
    assert!(row.image_bytes.is_none());
    assert_eq!(row.file_name.as_deref(), Some(&b"doc.pdf"[..]));
    assert_eq!(row.file_bytes.as_deref(), Some(&b"%PDF-data"[..]));
}

// ── PROD-ANDROID-ATTACH-RAM: lite-list + lazy get_attachment ─────────

/// `inbox_list_lite` does NOT carry attachment bytes (image_bytes/file_bytes=None),
/// but gives `image_size`/`file_size` (length) + image_type/file_name.
/// `inbox_list` (full) still carries both the bytes AND the sizes.
#[test]
fn inbox_list_lite_omits_bytes_keeps_size() {
    let store = Store::open_in_memory().unwrap();
    store
        .inbox_insert_full(InboxInsertFull {
            from_hash: [5; ADDRESS_LEN],
            title: None,
            content: b"caption",
            received_at_ms: 1000,
            expires_at_ms: None,
            reply_to: None,
            reply_quote: None,
            lxmf_timestamp_f64: Some(42.0),
            image_bytes: Some(b"\x89PNG-12byte"), // 11 bytes
            image_type: Some("png"),
            file_name: Some(b"doc.pdf"),
            file_bytes: Some(b"%PDF-data!"), // 10 bytes
            msg_hash: None,
            file_id: None,
            voice: false,
            attachments_dropped: 0,
        })
        .unwrap();

    // lite: no bytes, but sizes and metadata are present.
    let lite = &store.inbox_list_lite(10).unwrap()[0];
    assert!(lite.image_bytes.is_none(), "lite does not load image_bytes");
    assert!(lite.file_bytes.is_none(), "lite does not load file_bytes");
    assert_eq!(lite.image_size, Some(11));
    assert_eq!(lite.file_size, Some(10));
    assert_eq!(lite.image_type.as_deref(), Some("png"));
    assert_eq!(lite.file_name.as_deref(), Some(&b"doc.pdf"[..]));
    assert_eq!(lite.content, b"caption");

    // full: both bytes AND sizes.
    let full = &store.inbox_list(10).unwrap()[0];
    assert_eq!(full.image_bytes.as_deref(), Some(&b"\x89PNG-12byte"[..]));
    assert_eq!(full.file_bytes.as_deref(), Some(&b"%PDF-data!"[..]));
    assert_eq!(full.image_size, Some(11));
    assert_eq!(full.file_size, Some(10));
}

/// `inbox_get_attachment` loads the bytes by (peer, lxmf_ts); None for a
/// nonexistent row (wrong ts / peer).
#[test]
fn inbox_get_attachment_roundtrip_and_missing() {
    let store = Store::open_in_memory().unwrap();
    let peer = [0xAB; ADDRESS_LEN];
    store
        .inbox_insert_full(InboxInsertFull {
            from_hash: peer,
            title: None,
            content: b"c",
            received_at_ms: 1000,
            expires_at_ms: None,
            reply_to: None,
            reply_quote: None,
            lxmf_timestamp_f64: Some(7.5),
            image_bytes: Some(b"img-bytes"),
            image_type: Some("jpg"),
            file_name: Some(b"a.bin"),
            file_bytes: Some(b"file-bytes"),
            msg_hash: None,
            file_id: None,
            voice: false,
            attachments_dropped: 0,
        })
        .unwrap();

    let got = store.inbox_get_attachment(peer, 7.5).unwrap().unwrap();
    assert_eq!(got.image_bytes.as_deref(), Some(&b"img-bytes"[..]));
    assert_eq!(got.image_type.as_deref(), Some("jpg"));
    assert_eq!(got.file_name.as_deref(), Some(&b"a.bin"[..]));
    assert_eq!(got.file_bytes.as_deref(), Some(&b"file-bytes"[..]));

    // Wrong ts → None; wrong peer → None.
    assert!(store.inbox_get_attachment(peer, 9.9).unwrap().is_none());
    assert!(store
        .inbox_get_attachment([0xCC; ADDRESS_LEN], 7.5)
        .unwrap()
        .is_none());
}

#[test]
fn inbox_attachment_sealed_at_rest() {
    // SEC-1 Tier-2: the bytes of the picture/file + name = ciphertext on disk;
    // image_type sealed too since META-1 (checked in
    // `inbox_reactions_and_image_type_sealed_at_rest`).
    let path = tmpdb();
    {
        let store = Store::open(&path, Some(dek())).unwrap();
        let id = store
            .inbox_insert([1; ADDRESS_LEN], None, b"c", 1000)
            .unwrap();
        store
            .inbox_set_attachment(
                id,
                Some(b"secret-image"),
                Some("png"),
                Some(b"secret.pdf"),
                Some(b"secret-file"),
            )
            .unwrap();
        let raw_img: Vec<u8> = store
            .conn
            .query_row(
                "SELECT image_bytes FROM inbox WHERE id=?1",
                params![id],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            min_crypto::at_rest::is_sealed(&raw_img),
            "image_bytes sealed"
        );
        assert!(!raw_img.windows(12).any(|w| w == b"secret-image"));
        // list decrypts byte-exact.
        let row = &store.inbox_list(1).unwrap()[0];
        assert_eq!(row.image_bytes.as_deref(), Some(&b"secret-image"[..]));
        assert_eq!(row.file_name.as_deref(), Some(&b"secret.pdf"[..]));
        assert_eq!(row.file_bytes.as_deref(), Some(&b"secret-file"[..]));
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn inbox_set_expires_none_clears() {
    let store = Store::open_in_memory().unwrap();
    let id = store
        .inbox_insert([1; ADDRESS_LEN], None, b"x", 1000)
        .unwrap();
    store.inbox_set_expires(id, Some(100)).unwrap();
    store.inbox_set_expires(id, None).unwrap(); // clear
    assert_eq!(store.purge_expired(9_999).unwrap(), 0);
    assert_eq!(store.inbox_list(10).unwrap().len(), 1);
}

// ── MSGR-REACT (v9): inbox_set_reaction ──────────────────────────────

#[test]
fn inbox_set_reaction_mine_then_theirs_independent_slots() {
    // Two slots in one row are independent: mine vs theirs are written into
    // different columns, LWW per slot.
    let store = Store::open_in_memory().unwrap();
    let alice = [0xAA; ADDRESS_LEN];
    let id = store.inbox_insert(alice, None, b"hi", 1_000).unwrap();
    store.inbox_set_lxmf_timestamp(id, 1.5).unwrap();

    // mine = 👍
    let n = store
        .inbox_set_reaction(alice, 1.5, ReactionSide::Mine, "👍", 2_000)
        .unwrap();
    assert_eq!(n, 1);
    let row = &store.inbox_list(1).unwrap()[0];
    assert_eq!(row.reaction_mine_emoji.as_deref(), Some("👍"));
    assert_eq!(row.reaction_mine_at_ms, Some(2_000));
    assert!(row.reaction_theirs_emoji.is_none());

    // theirs = ❤️
    let n = store
        .inbox_set_reaction(alice, 1.5, ReactionSide::Theirs, "❤️", 3_000)
        .unwrap();
    assert_eq!(n, 1);
    let row = &store.inbox_list(1).unwrap()[0];
    assert_eq!(
        row.reaction_mine_emoji.as_deref(),
        Some("👍"),
        "mine is not affected"
    );
    assert_eq!(row.reaction_theirs_emoji.as_deref(), Some("❤️"));
    assert_eq!(row.reaction_theirs_at_ms, Some(3_000));
}

#[test]
fn inbox_set_reaction_empty_emoji_clears_slot() {
    // Empty emoji (wire unreact) ⇒ NULL both columns of the slot.
    let store = Store::open_in_memory().unwrap();
    let alice = [0xAA; ADDRESS_LEN];
    let id = store.inbox_insert(alice, None, b"hi", 1_000).unwrap();
    store.inbox_set_lxmf_timestamp(id, 1.5).unwrap();
    store
        .inbox_set_reaction(alice, 1.5, ReactionSide::Mine, "👍", 2_000)
        .unwrap();
    // clear:
    let n = store
        .inbox_set_reaction(alice, 1.5, ReactionSide::Mine, "", 4_000)
        .unwrap();
    assert_eq!(n, 1);
    let row = &store.inbox_list(1).unwrap()[0];
    assert!(row.reaction_mine_emoji.is_none(), "emoji NULL");
    assert!(row.reaction_mine_at_ms.is_none(), "at_ms NULL (paired)");
}

#[test]
fn inbox_set_reaction_no_match_returns_zero() {
    // Target_ts/peer not found ⇒ 0 affected, not an error. For example,
    // a legacy row without lxmf_timestamp_f64 (NULL) or a wrong peer.
    let store = Store::open_in_memory().unwrap();
    let alice = [0xAA; ADDRESS_LEN];
    let id = store.inbox_insert(alice, None, b"hi", 1_000).unwrap();
    let _ = id; // namespace_kl
                // ts not set ⇒ NULL ≠ 1.5
    assert_eq!(
        store
            .inbox_set_reaction(alice, 1.5, ReactionSide::Mine, "👍", 2_000)
            .unwrap(),
        0
    );
    // correct ts, but another peer:
    store.inbox_set_lxmf_timestamp(id, 1.5).unwrap();
    let other = [0xBB; ADDRESS_LEN];
    assert_eq!(
        store
            .inbox_set_reaction(other, 1.5, ReactionSide::Mine, "👍", 2_000)
            .unwrap(),
        0
    );
    // target OK:
    assert_eq!(
        store
            .inbox_set_reaction(alice, 1.5, ReactionSide::Mine, "👍", 2_000)
            .unwrap(),
        1
    );
}

// ── PROD-STORE-RETENTION: inbox_gc + attachment size cap ─────────────

#[test]
fn inbox_gc_keeps_newest_n() {
    let store = Store::open_in_memory().unwrap();
    // 5 rows, received_at_ms = 100..500.
    for i in 1..=5 {
        store
            .inbox_insert(
                [i as u8; ADDRESS_LEN],
                None,
                format!("m{i}").as_bytes(),
                (i as i64) * 100,
            )
            .unwrap();
    }
    // Keep the 2 newest → delete 3.
    let removed = store.inbox_gc(2).unwrap();
    assert_eq!(removed, 3);
    let list = store.inbox_list(10).unwrap();
    assert_eq!(list.len(), 2);
    // The newest are m5 (500) and m4 (400), DESC.
    assert_eq!(list[0].content, b"m5");
    assert_eq!(list[1].content, b"m4");
    // Repeat GC with the same N — no-op.
    assert_eq!(store.inbox_gc(2).unwrap(), 0);
    // keep_last_n=0 → everything.
    assert_eq!(store.inbox_gc(0).unwrap(), 2);
    assert!(store.inbox_list(10).unwrap().is_empty());
}

#[test]
fn inbox_set_attachment_rejects_oversized_blob() {
    use crate::{StoreError, MAX_ATTACH_BYTES};
    let store = Store::open_in_memory().unwrap();
    let id = store
        .inbox_insert([1; ADDRESS_LEN], None, b"caption", 1000)
        .unwrap();
    let big = vec![0u8; MAX_ATTACH_BYTES + 1];
    // image_bytes oversized → rejected, nothing written.
    let err = store
        .inbox_set_attachment(id, Some(&big), Some("png"), None, None)
        .unwrap_err();
    assert!(matches!(
        err,
        StoreError::AttachmentTooLarge { size, max }
            if size == MAX_ATTACH_BYTES + 1 && max == MAX_ATTACH_BYTES
    ));
    // No attachment on disk (the message text is intact).
    let row = &store.inbox_list(1).unwrap()[0];
    assert!(row.image_bytes.is_none());
    assert_eq!(row.content, b"caption");
    // file_bytes is checked too.
    let err2 = store
        .inbox_set_attachment(id, None, None, Some(b"f.bin"), Some(&big))
        .unwrap_err();
    assert!(matches!(err2, StoreError::AttachmentTooLarge { .. }));
    assert!(store.inbox_list(1).unwrap()[0].file_bytes.is_none());
    // Exactly at the limit — OK.
    let ok = vec![0u8; MAX_ATTACH_BYTES];
    store
        .inbox_set_attachment(id, Some(&ok), Some("png"), None, None)
        .unwrap();
    assert_eq!(
        store.inbox_list(1).unwrap()[0]
            .image_bytes
            .as_deref()
            .map(|b| b.len()),
        Some(MAX_ATTACH_BYTES)
    );
}

#[test]
fn inbox_max_lxmf_timestamp_returns_max_per_peer() {
    // MSGR-READ S2: helper for the receiver cursor — MAX(lxmf_ts) by
    // peer; NULL/other-peer rows are not counted.
    let store = Store::open_in_memory().unwrap();
    let alice = [0xAA; ADDRESS_LEN];
    let bob = [0xBB; ADDRESS_LEN];
    let id1 = store.inbox_insert(alice, None, b"hi", 1000).unwrap();
    let id2 = store.inbox_insert(alice, None, b"hi2", 2000).unwrap();
    let id3 = store.inbox_insert(alice, None, b"hi3", 3000).unwrap();
    let id_bob = store.inbox_insert(bob, None, b"bob", 4000).unwrap();
    store.inbox_set_lxmf_timestamp(id1, 1.5).unwrap();
    store.inbox_set_lxmf_timestamp(id2, 2.5).unwrap();
    // id3 without a timestamp — must not affect it.
    store.inbox_set_lxmf_timestamp(id_bob, 9.9).unwrap();
    let _ = id3;

    assert_eq!(store.inbox_max_lxmf_timestamp(alice).unwrap(), Some(2.5));
    assert_eq!(store.inbox_max_lxmf_timestamp(bob).unwrap(), Some(9.9));
    let other = [0xCC; ADDRESS_LEN];
    assert_eq!(store.inbox_max_lxmf_timestamp(other).unwrap(), None);
}

// ── STORE-ACCEPTS-UNSEALED-BLOBS ──────────────────────────────────────

/// Columns added AFTER SEC-1 (`edit_content` v12,
/// `image_bytes`/`file_name`/`file_bytes` v17) cannot contain legacy plaintext
/// **by construction**: pre-SEC-1 DBs do not have them at all — this is recorded
/// in the code above itself ("edit_content is absent in pre-v12 DBs"). So an
/// unsealed blob there is not legacy data but a foreign write to the DB file, and
/// it must not be accepted.
///
/// BEFORE the fix, `inbox_list` handed the planted plaintext up as genuine content,
/// and so did `inbox_get_attachment`.
///
/// A control arm is required on both sides: (a) an untouched row must read
/// correctly, or the refusal would fail everything; (b) legacy mode without a DEK
/// still passes through, otherwise the change would break pre-SEC-1 DBs.
#[test]
fn post_sec1_columns_refuse_unsealed_blobs() {
    let path = tmpdb();
    let peer = [9u8; ADDRESS_LEN];
    {
        let store = Store::open(&path, Some(dek())).unwrap();
        let id = store.inbox_insert(peer, Some(b"t"), b"body", 700).unwrap();
        store
            .conn
            .execute(
                "UPDATE inbox SET lxmf_timestamp_f64 = ?1 WHERE id = ?2",
                params![7.0f64, id],
            )
            .unwrap();
        store
            .inbox_set_attachment(id, Some(b"PNGDATA"), Some("png"), Some(b"f.pdf"), None)
            .unwrap();
        store
            .conn
            .execute(
                "UPDATE inbox SET edit_content = ?1 WHERE id = ?2",
                params![
                    store
                        .seal_col(cells::INBOX_EDIT_CONTENT, b"edited")
                        .unwrap(),
                    id
                ],
            )
            .unwrap();

        // (a) scene control: everything is sealed — the row reads back.
        let list = store.inbox_list(10).unwrap();
        assert_eq!(list.len(), 1, "note: scene assembled");
        assert_eq!(list[0].edit_content.as_deref(), Some(&b"edited"[..]));
        assert_eq!(list[0].file_name.as_deref(), Some(&b"f.pdf"[..]));

        // Tampering: a foreign write plants PLAINTEXT into each of the three
        // post-SEC-1 columns. Counting the tampered ones: zero without a counter
        // would mean "not visible", not "none".
        let mut planted = 0usize;
        for col in ["edit_content", "image_bytes", "file_name"] {
            planted += store
                .conn
                .execute(
                    &format!("UPDATE inbox SET {col} = ?1 WHERE id = ?2"),
                    params![&b"forged-plaintext"[..], id],
                )
                .unwrap();
        }
        assert_eq!(planted, 3, "columns planted: {planted}");

        assert!(
            matches!(store.inbox_list(10).unwrap_err(), StoreError::Decrypt),
            "an unsealed blob in a post-SEC-1 column must be rejected"
        );
        assert!(
            matches!(
                store.inbox_get_attachment(peer, 7.0).unwrap_err(),
                StoreError::Decrypt
            ),
            "the same refusal on lazy loading of an attachment"
        );
    }
    let _ = std::fs::remove_file(&path);
    // (b) control: without a DEK (pre-SEC-1 mode) passthrough is preserved.
    // META-1: the keyed file above is SQLCipher-encrypted and does not
    // open without its key, so the control runs on a plain database.
    {
        let store = Store::open(&path, None).unwrap();
        let id = store.inbox_insert(peer, Some(b"t"), b"body", 700).unwrap();
        store
            .conn
            .execute(
                "UPDATE inbox SET edit_content = ?1 WHERE id = ?2",
                params![&b"forged-plaintext"[..], id],
            )
            .unwrap();
        let list = store.inbox_list(10).unwrap();
        assert_eq!(
            list[0].edit_content.as_deref(),
            Some(&b"forged-plaintext"[..]),
            "legacy mode without DEK reads the columns as is"
        );
    }
    let _ = std::fs::remove_file(&path);
}

/// META-1 item 2: reactions and the image MIME tag are content, not
/// query keys, so they are sealed at rest like the text they annotate.
fn raw_cell(store: &Store, col: &str, id: i64) -> (String, Vec<u8>) {
    store
        .conn
        .query_row(
            &format!("SELECT typeof({col}), CAST({col} AS BLOB) FROM inbox WHERE id=?1"),
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}

#[test]
fn inbox_reactions_and_image_type_sealed_at_rest() {
    let path = tmpdb();
    {
        let store = Store::open(&path, Some(dek())).unwrap();
        let alice = [0xAA; ADDRESS_LEN];
        let id = store.inbox_insert(alice, None, b"hi", 1_000).unwrap();
        store.inbox_set_lxmf_timestamp(id, 1.5).unwrap();
        store
            .inbox_set_reaction(alice, 1.5, ReactionSide::Mine, "👍", 2_000)
            .unwrap();
        store
            .inbox_set_reaction(alice, 1.5, ReactionSide::Theirs, "❤️", 3_000)
            .unwrap();
        store
            .inbox_set_attachment(id, Some(b"img"), Some("png"), None, None)
            .unwrap();
        for col in ["reaction_mine_emoji", "reaction_theirs_emoji", "image_type"] {
            let (kind, bytes) = raw_cell(&store, col, id);
            assert_eq!(kind, "blob", "{col} stored as a sealed blob");
            assert!(min_crypto::at_rest::is_sealed(&bytes), "{col} sealed");
        }
        let row = &store.inbox_list(1).unwrap()[0];
        assert_eq!(row.reaction_mine_emoji.as_deref(), Some("👍"));
        assert_eq!(row.reaction_theirs_emoji.as_deref(), Some("❤️"));
        assert_eq!(row.image_type.as_deref(), Some("png"));
        let lite = &store.inbox_list_lite(1).unwrap()[0];
        assert_eq!(lite.image_type.as_deref(), Some("png"));
        let att = store.inbox_get_attachment(alice, 1.5).unwrap().unwrap();
        assert_eq!(att.image_type.as_deref(), Some("png"));
    }
    let _ = std::fs::remove_file(&path);
}

/// META-1 TEXT columns: plain text under a DEK is refused on read, not
/// resealed on open (TASK-174).
#[test]
fn plain_reactions_and_image_type_under_a_dek_are_refused() {
    let path = tmpdb();
    let alice = [0xAA; ADDRESS_LEN];
    let store = Store::open(&path, Some(dek())).unwrap();
    let id = store.inbox_insert(alice, None, b"hi", 1_000).unwrap();
    assert!(store.inbox_list(1).is_ok(), "control");
    for col in ["reaction_mine_emoji", "reaction_theirs_emoji", "image_type"] {
        let (_, planted) = {
            store
                .conn
                .execute(
                    &format!("UPDATE inbox SET {col} = 'png' WHERE id = ?1"),
                    params![id],
                )
                .unwrap();
            raw_cell(&store, col, id)
        };
        assert!(
            matches!(store.inbox_list(1), Err(StoreError::Decrypt)),
            "{col}"
        );
        // Reopening does not reseal it either.
        drop(Store::open(&path, Some(dek())).unwrap());
        assert_eq!(raw_cell(&store, col, id).1, planted, "{col} left as it was");
        store
            .conn
            .execute(
                &format!("UPDATE inbox SET {col} = NULL WHERE id = ?1"),
                params![id],
            )
            .unwrap();
    }
    drop(store);
    let _ = std::fs::remove_file(&path);
}

/// TASK-331 (plan `large-files.md` §8): an attachment over the cap at insert
/// is an error and no row appears. It used to drop the attachment silently
/// and keep the text, so the user saw a message whose file had vanished.
#[test]
fn insert_full_with_oversized_attachment_is_an_error() {
    use crate::MAX_ATTACH_BYTES;
    let store = Store::open_in_memory().unwrap();
    let big = vec![0u8; MAX_ATTACH_BYTES + 1];
    let image = InboxInsertFull {
        image_bytes: Some(&big),
        image_type: Some("png"),
        ..dedup_row(b"caption", Some(&[0x51; 16]))
    };
    let file = InboxInsertFull {
        file_name: Some(b"f.bin"),
        file_bytes: Some(&big),
        ..dedup_row(b"caption", Some(&[0x52; 16]))
    };
    for (what, row) in [("image", image), ("file", file)] {
        let err = store.inbox_insert_full(row).unwrap_err();
        assert!(
            matches!(
                err,
                StoreError::AttachmentTooLarge { size, max }
                    if size == MAX_ATTACH_BYTES + 1 && max == MAX_ATTACH_BYTES
            ),
            "{what}: {err:?}"
        );
    }
    assert!(store.inbox_list(10).unwrap().is_empty());
    let at_cap = vec![0u8; MAX_ATTACH_BYTES];
    store
        .inbox_insert_full(InboxInsertFull {
            file_name: Some(b"f.bin"),
            file_bytes: Some(&at_cap),
            ..dedup_row(b"caption", Some(&[0x53; 16]))
        })
        .unwrap()
        .expect("the control row at the cap is stored");
    assert_eq!(
        store.inbox_list(10).unwrap()[0]
            .file_bytes
            .as_deref()
            .map(<[u8]>::len),
        Some(MAX_ATTACH_BYTES)
    );
}

// ── TASK-751: the count of attachments the parse dropped ──────────────

/// A message whose attachment did not come keeps how many with its row, in
/// both lists, so a reread history tells it the same way the live bubble
/// did. The control is a row with none dropped.
#[test]
fn the_dropped_attachment_count_is_kept_with_the_row() {
    let store = Store::open_in_memory().unwrap();
    store
        .inbox_insert_full(InboxInsertFull {
            attachments_dropped: 2,
            ..dedup_row(b"", Some(&[0x75; 16]))
        })
        .unwrap()
        .expect("stored");
    store
        .inbox_insert_full(InboxInsertFull {
            lxmf_timestamp_f64: Some(2.0),
            received_at_ms: 2000,
            ..dedup_row(b"control", Some(&[0x76; 16]))
        })
        .unwrap()
        .expect("stored");
    for list in [
        store.inbox_list(10).unwrap(),
        store.inbox_list_lite(10).unwrap(),
    ] {
        let counts: Vec<_> = list
            .iter()
            .map(|r| (r.content.clone(), r.attachments_dropped))
            .collect();
        assert_eq!(counts, vec![(b"control".to_vec(), 0), (Vec::new(), 2)]);
    }
}

/// TASK-751 AC2: migration 0077 on a database at schema 76. The rows there
/// are kept and read with nothing dropped; a row written after it keeps
/// its count.
#[test]
fn migration_0077_reads_old_rows_with_no_dropped_attachment() {
    let path = tmpdb();
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        Store::configure(&conn).unwrap();
        conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
            .unwrap();
        let mut applied = 0;
        for &(version, sql) in crate::MIGRATIONS.iter().filter(|(v, _)| *v <= 76) {
            conn.execute_batch(sql).unwrap();
            conn.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                [version],
            )
            .unwrap();
            applied += 1;
        }
        assert_eq!(applied, 76, "the scene: the database is at schema 76");
        conn.execute(
            "INSERT INTO inbox (from_hash, content, received_at_ms, read, lxmf_timestamp_f64) \
             VALUES (?1, ?2, 1000, 0, 1.0)",
            params![&[3u8; ADDRESS_LEN][..], b"old row".as_ref()],
        )
        .unwrap();
    }
    let store = Store::open(&path, None).unwrap();
    store
        .inbox_insert_full(InboxInsertFull {
            lxmf_timestamp_f64: Some(2.0),
            received_at_ms: 2000,
            attachments_dropped: 1,
            ..dedup_row(b"", Some(&[0x77; 16]))
        })
        .unwrap()
        .expect("stored");
    let rows: Vec<_> = store
        .inbox_list(10)
        .unwrap()
        .into_iter()
        .map(|r| (r.content, r.attachments_dropped))
        .collect();
    let _ = std::fs::remove_file(&path);
    assert_eq!(
        rows,
        vec![(Vec::new(), 1), (b"old row".to_vec(), 0)],
        "the old row is kept with nothing dropped, the new one keeps its count"
    );
}

/// TASK-812: the arrival a node records reads back with its row, in both
/// list modes; a row it was not recorded for, and a code no build wrote,
/// read as not known. Under a DEK the column holds no readable arrival, and
/// a locked store writes none.
#[test]
fn an_arrival_reads_back_with_its_row() {
    let mut store = Store::open_in_memory().unwrap();
    store.unlock([7; 32]);
    let relayed = store
        .inbox_insert([1; ADDRESS_LEN], None, b"relayed", 1000)
        .unwrap();
    let unknown = store
        .inbox_insert([2; ADDRESS_LEN], None, b"unknown", 2000)
        .unwrap();
    let forged = store
        .inbox_insert([3; ADDRESS_LEN], None, b"forged", 3000)
        .unwrap();
    let mailed = store
        .inbox_insert([4; ADDRESS_LEN], None, b"mailed", 4000)
        .unwrap();
    let wifi_one_hop = Arrival {
        link: ArrivalLink::Wifi,
        hops: 1,
        mail_node: false,
    };
    let from_mail_node = Arrival {
        link: ArrivalLink::Tcp,
        hops: 0,
        mail_node: false,
    }
    .from_mail_node();
    store.inbox_set_arrival(relayed, wifi_one_hop).unwrap();
    store.inbox_set_arrival(mailed, from_mail_node).unwrap();
    let bad = store.seal_col(cells::INBOX_ARRIVAL, &[99, 0, 0]).unwrap();
    store
        .conn
        .execute(
            "UPDATE inbox SET arrival = ?1 WHERE id = ?2",
            rusqlite::params![bad, forged],
        )
        .unwrap();
    for list in [
        store.inbox_list(10).unwrap(),
        store.inbox_list_lite(10).unwrap(),
    ] {
        let of = |id: i64| list.iter().find(|e| e.id == id).unwrap().arrival;
        assert_eq!(of(relayed), Some(wifi_one_hop));
        assert_eq!(of(mailed), Some(from_mail_node));
        assert!(of(mailed).unwrap().mail_node);
        assert_eq!(of(unknown), None, "not recorded is not known");
        assert_eq!(of(forged), None, "an unknown code is not known");
    }

    // At rest: the column is a sealed value, not the three plain bytes.
    let raw: Vec<u8> = store
        .conn
        .query_row("SELECT arrival FROM inbox WHERE id = ?1", [relayed], |r| {
            r.get(0)
        })
        .unwrap();
    let plain = wifi_one_hop.to_bytes();
    assert_ne!(raw, plain.to_vec(), "sealed, not plain");
    assert!(raw.len() > plain.len(), "the AEAD adds its nonce and tag");
    assert_eq!(
        store.open_col(cells::INBOX_ARRIVAL, &raw).unwrap(),
        plain.to_vec(),
        "the device DEK opens it"
    );
    assert!(
        min_crypto::at_rest::unseal(
            &raw,
            &[8; 32],
            cells::INBOX_ARRIVAL.domain,
            cells::INBOX_ARRIVAL.place()
        )
        .is_err(),
        "another key does not"
    );

    store.lock();
    assert!(
        matches!(
            store.inbox_set_arrival(unknown, wifi_one_hop),
            Err(StoreError::Locked)
        ),
        "a locked store writes no arrival"
    );
}

/// TASK-537: the start numbers every message of every chat to find the last
/// ones. The numbering takes no column from a table row: a row holds the
/// message body, and reading them all took seconds on a phone. The program
/// SQLite runs is checked, not its plan: for a partial index the plan does
/// not say whether the rows are read.
#[test]
fn numbering_the_messages_of_every_chat_reads_no_row() {
    let store = Store::open_in_memory().unwrap();
    let mut stmt = store
        .conn
        .prepare(&format!("EXPLAIN {}", numbered_from_newest()))
        .unwrap();
    let program: Vec<(String, i64, i64)> = stmt
        .query_map([], |row| Ok((row.get(1)?, row.get(2)?, row.get(3)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    let opened = |name: &str| -> i64 {
        let root: i64 = store
            .conn
            .query_row(
                "SELECT rootpage FROM sqlite_master WHERE name = ?1",
                [name],
                |row| row.get(0),
            )
            .unwrap();
        let open = program
            .iter()
            .find(|(op, _, page)| op == "OpenRead" && *page == root);
        open.map_or(-1, |(_, cursor, _)| *cursor)
    };
    let columns_of = |cursor: i64| {
        program
            .iter()
            .filter(|(op, from, _)| op == "Column" && *from == cursor)
            .count()
    };
    for (table, index) in [
        ("inbox", "inbox_chat_order"),
        ("outbox", "outbox_chat_order"),
    ] {
        assert!(columns_of(opened(index)) > 0, "{index} is not read");
        assert_eq!(columns_of(opened(table)), 0, "{table} rows are read");
    }
}
