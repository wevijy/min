// SPDX-License-Identifier: Apache-2.0
use super::*;

fn dek() -> [u8; 32] {
    [0x77; 32]
}

fn tmp_db_path(suffix: &str) -> std::path::PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-store-sec9-{}-{}-{suffix}",
        std::process::id(),
        rand::random::<u64>()
    ));
    p
}

/// Open a Store with a DEK, insert a row, lock it, and check that a new
/// write is rejected (rather than written as plaintext).
#[test]
fn locked_store_refuses_seal_col_writes() {
    let path = tmp_db_path("locked.db");
    let mut store = Store::open(&path, Some(dek())).unwrap();
    // Pre-lock: the write succeeds.
    store
        .inbox_insert([0xAA; ADDRESS_LEN], None, b"before lock", 1_000)
        .unwrap();
    // Lock.
    store.lock();
    assert!(store.is_locked());
    // Post-lock: the write is rejected with Locked, NOTHING goes to disk.
    let err = store
        .inbox_insert([0xAA; ADDRESS_LEN], None, b"during lock", 2_000)
        .unwrap_err();
    assert!(
        matches!(err, StoreError::Locked),
        "expected Locked, got {err:?}"
    );
    // Outbox too:
    let err2 = store
        .outbox_insert_with_send_id("sid", [0xBB; ADDRESS_LEN], b"p", None, b"c", 3_000)
        .unwrap_err();
    assert!(matches!(err2, StoreError::Locked));
}

/// Reads of sealed columns are refused too — otherwise ciphertext-as-plaintext.
#[test]
fn locked_store_refuses_open_col_reads() {
    let path = tmp_db_path("locked_read.db");
    let mut store = Store::open(&path, Some(dek())).unwrap();
    store
        .inbox_insert([0xAA; ADDRESS_LEN], None, b"sealed payload", 1_000)
        .unwrap();
    store.lock();
    // inbox_list → open_col under the hood ⇒ Err(Locked).
    let err = store.inbox_list(10).unwrap_err();
    assert!(matches!(err, StoreError::Locked));
}

/// Unlock returns a functional state. Sealed at-rest data written BEFORE lock
/// is read correctly.
#[test]
fn unlock_restores_full_functionality() {
    let path = tmp_db_path("unlock.db");
    let mut store = Store::open(&path, Some(dek())).unwrap();
    store
        .inbox_insert([0xAA; ADDRESS_LEN], None, b"pre lock", 1_000)
        .unwrap();
    store.lock();
    store.unlock(dek());
    assert!(!store.is_locked());
    let entries = store.inbox_list(10).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].content, b"pre lock");
    // A new write after unlock works.
    store
        .inbox_insert([0xAA; ADDRESS_LEN], None, b"post unlock", 2_000)
        .unwrap();
    let entries2 = store.inbox_list(10).unwrap();
    assert_eq!(entries2.len(), 2);
}

/// Lock/unlock is idempotent: a repeated lock without unlock is a no-op.
#[test]
fn lock_idempotent() {
    let path = tmp_db_path("idem.db");
    let mut store = Store::open(&path, Some(dek())).unwrap();
    store.lock();
    store.lock(); // no panic
    assert!(store.is_locked());
}

/// Legacy mode (opened without a DEK): lock() does not make it stronger: dek=None
/// was already so, and locked=true just cuts off at-rest operations, which in legacy
/// is equivalent to cutting off plaintext writes. For honest boundary
/// behavior: in legacy mode lock() = an explicit "no writes until
/// unlock", even without a DEK.
#[test]
fn locked_in_legacy_mode_still_refuses() {
    let mut store = Store::open_in_memory().unwrap();
    // Pre-lock: legacy passthrough works.
    store
        .inbox_insert([0xAA; ADDRESS_LEN], None, b"legacy", 1_000)
        .unwrap();
    store.lock();
    let err = store
        .inbox_insert([0xAA; ADDRESS_LEN], None, b"after", 2_000)
        .unwrap_err();
    assert!(matches!(err, StoreError::Locked));
}

/// FT-net4 bug-2/7 keystone: the spool is written/read/deleted WHILE the Store is
/// locked (DEK zeroed) — exactly the case where `inbox_insert` returns Locked.
#[test]
fn spool_works_while_locked() {
    let path = tmp_db_path("spool_locked.db");
    let mut store = Store::open(&path, Some(dek())).unwrap();
    store.lock();
    assert!(store.is_locked());
    // inbox_insert would fail with Locked here, while spool_append works.
    let id1 = store.spool_append(b"sealed-blob-1", 1_000).unwrap();
    let id2 = store.spool_append(b"sealed-blob-2", 2_000).unwrap();
    assert_eq!(store.spool_count().unwrap(), 2);
    // FIFO: list in ascending id order.
    let rows = store.spool_list().unwrap();
    assert_eq!(
        rows,
        vec![
            (id1, b"sealed-blob-1".to_vec()),
            (id2, b"sealed-blob-2".to_vec())
        ]
    );
    // Drain: delete by id.
    store.spool_delete(id1).unwrap();
    assert_eq!(store.spool_count().unwrap(), 1);
    assert_eq!(
        store.spool_list().unwrap(),
        vec![(id2, b"sealed-blob-2".to_vec())]
    );
}

/// TASK-770: a node under the lock reads only the spool rows after the
/// last it read.
#[test]
fn spool_lists_the_rows_after_an_id() {
    let path = tmp_db_path("spool_after.db");
    let mut store = Store::open(&path, Some(dek())).unwrap();
    store.lock();
    let id1 = store.spool_append(b"one", 1_000).unwrap();
    let id2 = store.spool_append(b"two", 2_000).unwrap();
    assert_eq!(
        store.spool_list_after(0).unwrap(),
        store.spool_list().unwrap()
    );
    assert_eq!(
        store.spool_list_after(id1).unwrap(),
        vec![(id2, b"two".to_vec())]
    );
    assert!(store.spool_list_after(id2).unwrap().is_empty());
}

/// The spool survives a restart (written while locked, read after reopen+unlock).
#[test]
fn spool_persists_across_reopen() {
    let path = tmp_db_path("spool_persist.db");
    {
        let mut store = Store::open(&path, Some(dek())).unwrap();
        store.lock();
        store.spool_append(b"survives-restart", 1_000).unwrap();
    }
    // Reopen (migration 0016 is idempotent, data is on disk).
    let store = Store::open(&path, Some(dek())).unwrap();
    let rows = store.spool_list().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].1, b"survives-restart");
}

/// TASK-506: a copy of a stored message that arrives on a locked store is
/// answered by the dedup before any seal: `Ok(None)` (acknowledged, not
/// shown), not `Err(Locked)` (which sent it to the spool and raised a
/// notification of a message that is not new).
#[test]
fn a_duplicate_on_a_locked_store_is_refused_not_spooled() {
    const HASH: [u8; 16] = [0x5D; 16];
    let mut store = Store::open_in_memory().unwrap();
    store.unlock(dek());
    let copy = |hash| crate::inbox::InboxInsertFull {
        from_hash: [0xAA; ADDRESS_LEN],
        title: None,
        content: b"once",
        received_at_ms: 1_000,
        expires_at_ms: None,
        reply_to: None,
        reply_quote: None,
        lxmf_timestamp_f64: Some(1_700_000_000.0),
        image_bytes: None,
        image_type: None,
        file_name: None,
        file_bytes: None,
        msg_hash: hash,
        file_id: None,
        voice: false,
        attachments_dropped: 0,
    };
    assert!(store
        .inbox_insert_full(copy(Some(&HASH)))
        .unwrap()
        .is_some());
    store.lock();
    assert!(
        matches!(
            store.inbox_insert_full(copy(Some(&[0x5E; 16]))),
            Err(StoreError::Locked)
        ),
        "control: a new message on a locked store is Locked"
    );
    let dup = store.inbox_insert_full(copy(Some(&HASH)));
    assert!(
        matches!(dup, Ok(None)),
        "a duplicate on a locked store: {dup:?}"
    );
}

/// TASK-756: a sender that saw no proof yet resends; a copy of a message
/// the locked store already spooled went into the spool again and raised
/// "new message" again (emulator: one CLI message counted five times). It
/// is a duplicate until the unlock, and the unlock forgets it: the drain's
/// insert of the spooled row must land, or the message is lost.
#[test]
fn a_copy_of_a_spooled_message_is_refused_until_the_unlock() {
    const HASH: [u8; 16] = [0x6D; 16];
    let mut store = Store::open_in_memory().unwrap();
    store.unlock(dek());
    store.lock();
    let copy = |hash| crate::inbox::InboxInsertFull {
        from_hash: [0xAA; ADDRESS_LEN],
        title: None,
        content: b"once",
        received_at_ms: 1_000,
        expires_at_ms: None,
        reply_to: None,
        reply_quote: None,
        lxmf_timestamp_f64: Some(1_700_000_000.0),
        image_bytes: None,
        image_type: None,
        file_name: None,
        file_bytes: None,
        msg_hash: hash,
        file_id: None,
        voice: false,
        attachments_dropped: 0,
    };
    assert!(
        matches!(
            store.inbox_insert_full(copy(Some(&HASH))),
            Err(StoreError::Locked)
        ),
        "control: the first copy on a locked store goes to the spool"
    );
    store.spool_note_copy(&HASH);
    let dup = store.inbox_insert_full(copy(Some(&HASH)));
    assert!(
        matches!(dup, Ok(None)),
        "a copy of a spooled message: {dup:?}"
    );
    assert!(
        matches!(
            store.inbox_insert_full(copy(Some(&[0x6E; 16]))),
            Err(StoreError::Locked)
        ),
        "control: another message is still Locked, not a copy"
    );
    store.unlock(dek());
    assert!(
        store
            .inbox_insert_full(copy(Some(&HASH)))
            .unwrap()
            .is_some(),
        "the drain's insert after the unlock was read as a copy: the message is lost"
    );
}
