// SPDX-License-Identifier: Apache-2.0
use super::*;

#[test]
fn insert_and_read_back_in_order() {
    let store = Store::open_in_memory().unwrap();
    let gid = vec![0xAB; 32];
    store
        .group_inbox_insert(
            &gid,
            [1u8; ADDRESS_LEN],
            &[1u8; ADDRESS_LEN],
            false,
            b"hello",
            1_000,
            1_000,
        )
        .unwrap();
    store
        .group_inbox_insert(
            &gid,
            [2u8; ADDRESS_LEN],
            &[2u8; ADDRESS_LEN],
            true,
            b"hi back",
            2_000,
            2_000,
        )
        .unwrap();
    let items = store.group_history(&gid, 100).unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].plaintext, b"hello");
    assert!(!items[0].mine);
    assert_eq!(items[0].sender, [1u8; ADDRESS_LEN]);
    assert_eq!(items[1].plaintext, b"hi back");
    assert!(items[1].mine);
    assert_eq!(items[1].sender, [2u8; ADDRESS_LEN]);
}

#[test]
fn per_group_isolation() {
    let store = Store::open_in_memory().unwrap();
    let g1 = vec![1u8; 32];
    let g2 = vec![2u8; 32];
    store
        .group_inbox_insert(
            &g1,
            [9u8; ADDRESS_LEN],
            &[9u8; ADDRESS_LEN],
            false,
            b"in-g1",
            1,
            1,
        )
        .unwrap();
    store
        .group_inbox_insert(
            &g2,
            [9u8; ADDRESS_LEN],
            &[9u8; ADDRESS_LEN],
            false,
            b"in-g2",
            1,
            1,
        )
        .unwrap();
    let h1 = store.group_history(&g1, 100).unwrap();
    let h2 = store.group_history(&g2, 100).unwrap();
    assert_eq!(h1.len(), 1);
    assert_eq!(h1[0].plaintext, b"in-g1");
    assert_eq!(h2.len(), 1);
    assert_eq!(h2[0].plaintext, b"in-g2");
}

#[test]
fn empty_group_history_returns_empty() {
    let store = Store::open_in_memory().unwrap();
    let items = store.group_history(&[0xCC; 32], 100).unwrap();
    assert!(items.is_empty());
}

#[test]
fn group_inbox_gc_keeps_newest_n_per_group() {
    // TASK-200: the cap is per group. A flood in g1, newer than anything
    // in g2, trims g1 only.
    let store = Store::open_in_memory().unwrap();
    let g1 = vec![1u8; 32];
    let g2 = vec![2u8; 32];
    for (text, ts) in [(&b"b"[..], 100), (b"d", 200)] {
        store
            .group_inbox_insert(
                &g2,
                [9u8; ADDRESS_LEN],
                &[9u8; ADDRESS_LEN],
                false,
                text,
                ts,
                ts,
            )
            .unwrap();
    }
    for ts in 1_000..1_005 {
        store
            .group_inbox_insert(
                &g1,
                [8u8; ADDRESS_LEN],
                &[8u8; ADDRESS_LEN],
                false,
                b"flood",
                ts,
                ts,
            )
            .unwrap();
    }
    assert_eq!(store.group_inbox_gc(2).unwrap(), 3, "g1 loses its 3 oldest");
    let h1 = store.group_history(&g1, 100).unwrap();
    assert_eq!(
        h1.iter().map(|e| e.ts_ms).collect::<Vec<_>>(),
        vec![1_003, 1_004]
    );
    let h2 = store.group_history(&g2, 100).unwrap();
    assert_eq!(h2.len(), 2, "g2 keeps its history");
    assert_eq!(store.group_inbox_gc(2).unwrap(), 0, "repeated GC — no-op");
    assert_eq!(store.group_inbox_gc(0).unwrap(), 4);
}

/// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: a waiting row is visible in
/// its OWN group's history at once: the bubble stays where it was written.
#[test]
fn pending_row_shows_up_in_its_own_group_history() {
    let store = Store::open_in_memory().unwrap();
    let gid = vec![0xEE; 32];
    store
        .group_inbox_insert_pending(
            &gid,
            [4u8; ADDRESS_LEN],
            "без сети".as_bytes(),
            500,
            "sid-1",
        )
        .unwrap();
    let items = store.group_history(&gid, 100).unwrap();
    assert_eq!(items.len(), 1);
    assert!(items[0].mine, "only one's own may wait for transport");
    assert_eq!(items[0].plaintext, "без сети".as_bytes());
    assert_eq!(items[0].pending_send_id.as_deref(), Some("sid-1"));
    // Another group does not see it: the column does not break isolation.
    assert!(store.group_history(&[0x11; 32], 100).unwrap().is_empty());
}

#[test]
fn pending_list_sees_only_pending_rows_and_drop_removes_exactly_one() {
    let store = Store::open_in_memory().unwrap();
    let g1 = vec![1u8; 32];
    let g2 = vec![2u8; 32];
    // Ordinary rows (already sent and already received) must not get into the
    // selection, otherwise the drain would send them again.
    store
        .group_inbox_insert(
            &g1,
            [9u8; ADDRESS_LEN],
            &[9u8; ADDRESS_LEN],
            true,
            "уже ушло".as_bytes(),
            100,
            100,
        )
        .unwrap();
    store
        .group_inbox_insert(
            &g1,
            [8u8; ADDRESS_LEN],
            &[8u8; ADDRESS_LEN],
            false,
            "пришло".as_bytes(),
            200,
            200,
        )
        .unwrap();
    store
        .group_inbox_insert_pending(&g1, [7u8; ADDRESS_LEN], "ждёт-1".as_bytes(), 300, "sid-a")
        .unwrap();
    store
        .group_inbox_insert_pending(&g2, [7u8; ADDRESS_LEN], "ждёт-2".as_bytes(), 400, "sid-b")
        .unwrap();

    let pending = store.group_inbox_list_pending(100).unwrap();
    assert_eq!(pending.len(), 2, "exactly two waiting rows out of four");
    assert_eq!(pending[0].plaintext, "ждёт-1".as_bytes());
    assert_eq!(
        pending[0].group_id, g1,
        "the waiting row's group is not lost"
    );
    assert_eq!(pending[1].plaintext, "ждёт-2".as_bytes());
    assert_eq!(pending[1].group_id, g2);

    assert!(
        !store.group_inbox_clear_pending(&g2, "sid-a").unwrap(),
        "a marker is cleared only inside its own group"
    );
    assert!(store.group_inbox_clear_pending(&g1, "sid-a").unwrap());
    assert!(
        !store.group_inbox_clear_pending(&g1, "sid-a").unwrap(),
        "repeated clearing — no-op, not an edit of someone else's row"
    );
    assert_eq!(store.group_inbox_list_pending(100).unwrap().len(), 1);
    // Clearing the mark does NOT delete what was written: the row stayed in the history.
    let h1 = store.group_history(&g1, 100).unwrap();
    assert_eq!(h1.len(), 3, "there were three rows in g1 — three remained");
    assert!(h1.iter().all(|e| e.pending_send_id.is_none()));
    assert_eq!(h1[2].plaintext, "ждёт-1".as_bytes());
}

#[test]
fn group_history_keeps_the_newest() {
    let store = Store::open_in_memory().unwrap();
    let gid = vec![0xDD; 32];
    for i in 0..10 {
        store
            .group_inbox_insert(
                &gid,
                [3u8; ADDRESS_LEN],
                &[3u8; ADDRESS_LEN],
                false,
                format!("msg{i}").as_bytes(),
                i,
                i,
            )
            .unwrap();
    }
    let items = store.group_history(&gid, 3).unwrap();
    assert_eq!(items.len(), 3);
    assert_eq!(items[0].plaintext, b"msg7");
    assert_eq!(items[1].plaintext, b"msg8");
    assert_eq!(items[2].plaintext, b"msg9");
}

const G: [u8; 32] = [0xE1; 32];
const ALICE: [u8; ADDRESS_LEN] = [0xA1; ADDRESS_LEN];

fn rows(store: &Store) -> usize {
    store.group_history(&G, 100).unwrap().len()
}

fn tmpdb() -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "min-store-group-dedup-{}-{}.db",
        std::process::id(),
        rand::random::<u64>()
    ))
}

fn raw_mac(store: &Store, id: i64) -> Vec<u8> {
    store
        .conn
        .query_row(
            "SELECT body_mac FROM group_inbox WHERE id = ?1",
            params![id],
            |r| r.get(0),
        )
        .unwrap()
}

/// TASK-170 §5: one row per message — group, sender, stamp and body.
#[test]
fn a_repeat_of_a_message_is_not_stored_again() {
    let store = Store::open_in_memory().unwrap();
    let first = store
        .group_inbox_insert(&G, ALICE, &ALICE, false, b"hi", 5_000, 5_000)
        .unwrap();
    assert!(first.is_some());
    let repeat = store
        .group_inbox_insert(&G, ALICE, &ALICE, false, b"hi", 5_000, 4_000)
        .unwrap();
    assert_eq!(repeat, None, "the row time is not part of the message");
    assert_eq!(rows(&store), 1);

    for (sender, body, stamp) in [
        (ALICE, &b"hi!"[..], 5_000),
        (ALICE, b"hi", 5_001),
        ([0xB0; ADDRESS_LEN], b"hi", 5_000),
    ] {
        let other = store
            .group_inbox_insert(&G, sender, &sender, false, body, stamp, stamp)
            .unwrap();
        assert!(
            other.is_some(),
            "another message: {sender:?} {body:?} {stamp}"
        );
    }
    assert_eq!(rows(&store), 4);
}

/// §5 step 4: the key names the sender, not the author dest shown. Two
/// copies whose authors differ (each named after its carrier) are one
/// message.
#[test]
fn copies_under_two_author_dests_are_one_message() {
    let store = Store::open_in_memory().unwrap();
    let key = [0x5C; 32];
    let first = store
        .group_inbox_insert(&G, ALICE, &key, false, b"hi", 5_000, 5_000)
        .unwrap();
    assert!(first.is_some());
    let other_carrier = store
        .group_inbox_insert(&G, [0xB0; ADDRESS_LEN], &key, false, b"hi", 5_000, 5_000)
        .unwrap();
    assert_eq!(other_carrier, None);
    assert_eq!(rows(&store), 1);
}

/// TASK-317: an unknown author is named on that sender's unknown rows
/// only; a row with an author keeps it.
#[test]
fn a_resolved_author_names_only_its_senders_unknown_rows() {
    let store = Store::open_in_memory().unwrap();
    let carol_key = [0xC0; 32];
    let dave_key = [0xD0; 32];
    let carol = [0xC1; ADDRESS_LEN];
    for (ts, key, body) in [
        (1, &carol_key, &b"one"[..]),
        (2, &carol_key, b"two"),
        (3, &dave_key, b"dave"),
    ] {
        store
            .group_inbox_insert(&G, GROUP_AUTHOR_UNKNOWN, key, false, body, ts, ts)
            .unwrap();
    }
    store
        .group_inbox_insert(&G, ALICE, &carol_key, false, b"named", 4, 4)
        .unwrap();

    let named = store
        .group_inbox_resolve_author(&G, &carol_key, carol)
        .unwrap();

    assert_eq!(named, 2);
    let senders: Vec<_> = store
        .group_history(&G, 10)
        .unwrap()
        .into_iter()
        .map(|r| (r.plaintext, r.sender, r.sender_key))
        .collect();
    assert_eq!(
        senders,
        vec![
            (b"one".to_vec(), carol, Some(carol_key.to_vec())),
            (b"two".to_vec(), carol, Some(carol_key.to_vec())),
            (
                b"dave".to_vec(),
                GROUP_AUTHOR_UNKNOWN,
                Some(dave_key.to_vec())
            ),
            (b"named".to_vec(), ALICE, Some(carol_key.to_vec())),
        ]
    );
}

/// The mac is keyed by the DEK: not the plain hash of the body, and not
/// the same under another DEK.
#[test]
fn the_body_mac_is_keyed_by_the_dek() {
    let (path_a, path_b) = (tmpdb(), tmpdb());
    let store_a = Store::open(&path_a, Some([0x11; 32])).unwrap();
    let store_b = Store::open(&path_b, Some([0x22; 32])).unwrap();
    let id_a = store_a
        .group_inbox_insert(&G, ALICE, &ALICE, false, b"guess me", 1, 1)
        .unwrap()
        .unwrap();
    let id_b = store_b
        .group_inbox_insert(&G, ALICE, &ALICE, false, b"guess me", 1, 1)
        .unwrap()
        .unwrap();
    let (mac_a, mac_b) = (raw_mac(&store_a, id_a), raw_mac(&store_b, id_b));
    let plain: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(b"guess me").into();
    assert_eq!(mac_a.len(), 32);
    assert_ne!(mac_a, plain.to_vec());
    assert_ne!(mac_a, mac_b);
    drop((store_a, store_b));
    let _ = std::fs::remove_file(&path_a);
    let _ = std::fs::remove_file(&path_b);
}

/// TASK-303 STORE1-5: one group message that does not decrypt is
/// skipped; the rest of the group history is still listed.
#[test]
fn one_unreadable_group_message_does_not_hide_the_rest() {
    let path = tmpdb();
    let store = Store::open(&path, Some([0x45; 32])).unwrap();
    let bad = store
        .group_inbox_insert(&G, ALICE, &ALICE, false, b"bad", 1, 1)
        .unwrap()
        .unwrap();
    store
        .group_inbox_insert(&G, ALICE, &ALICE, false, b"good", 2, 2)
        .unwrap();
    store
        .conn
        .execute(
            "UPDATE group_inbox SET plaintext = x'00' WHERE id = ?1",
            [bad],
        )
        .unwrap();
    let history = store.group_history(&G, 10).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].plaintext, b"good");
    drop(store);
    let _ = std::fs::remove_file(&path);
}

/// TASK-303 STORE2-10: a sender of the wrong width is a damaged row, and
/// it is skipped and counted. It used to be listed from the zero address.
#[test]
fn a_sender_of_the_wrong_width_is_skipped_not_zeroed() {
    let store = Store::open_in_memory().unwrap();
    let bad = store
        .group_inbox_insert(&G, ALICE, &ALICE, false, b"bad", 1, 1)
        .unwrap()
        .unwrap();
    store
        .group_inbox_insert(&G, ALICE, &ALICE, false, b"good", 2, 2)
        .unwrap();
    store
        .conn
        .execute("UPDATE group_inbox SET sender = x'00' WHERE id = ?1", [bad])
        .unwrap();
    let history = store.group_history(&G, 10).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].sender, ALICE);
    assert_eq!(store.unreadable_rows_skipped(), 1);
}

/// A locked store refuses the insert as before; the node's in-memory
/// filter is the only layer then.
#[test]
fn a_locked_store_refuses_the_insert() {
    let path = tmpdb();
    let mut store = Store::open(&path, Some([0x44; 32])).unwrap();
    store.lock();
    assert!(matches!(
        store.group_inbox_insert(&G, ALICE, &ALICE, false, b"x", 1, 1),
        Err(crate::StoreError::Locked)
    ));
    drop(store);
    let _ = std::fs::remove_file(&path);
}
