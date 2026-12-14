// SPDX-License-Identifier: Apache-2.0
//! TASK-417: deleting a message through the FFI with the node not running.
//!
//! The app deletes whether or not a transport is up, so both exports must
//! work store-direct: `delete_message` erases at once and leaves the request
//! for the node's next start, `delete_group_message_for_me` needs no node.
//! The erasure is checked in the database file itself, not only through the
//! history: the text must be gone from the bytes on disk.

use min_ffi::{ChatMessageRef, NodeApi};
use min_identity::ADDRESS_LEN;
use min_store::inbox::InboxInsertFull;
use std::path::{Path, PathBuf};

const PEER: [u8; ADDRESS_LEN] = [0x42; ADDRESS_LEN];
const TS: f64 = 1_700_000_123.5;

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-delete-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn api_with_identity(tag: &str) -> (std::sync::Arc<NodeApi>, PathBuf) {
    let dir = temp_dir(tag);
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false).unwrap();
    // The FFI makes this directory at its first store open; the test
    // writes the store before that.
    std::fs::create_dir_all(dir.join("alice")).unwrap();
    (api, dir)
}

fn db_path(dir: &Path) -> PathBuf {
    dir.join("alice").join("messages.db")
}

fn store(dir: &Path) -> min_store::Store {
    min_store::Store::open(db_path(dir), None).unwrap()
}

fn occurrences(dir: &Path, marker: &[u8]) -> usize {
    let bytes = std::fs::read(db_path(dir)).unwrap();
    bytes.windows(marker.len()).filter(|w| *w == marker).count()
}

fn receive(dir: &Path, text: &[u8]) -> Option<i64> {
    store(dir)
        .inbox_insert_full(InboxInsertFull {
            from_hash: PEER,
            title: None,
            content: text,
            received_at_ms: 1_000,
            expires_at_ms: None,
            reply_to: None,
            reply_quote: None,
            lxmf_timestamp_f64: Some(TS),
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
}

fn delete(api: &NodeApi, for_everyone: bool) {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(api.delete_message(
            "alice".to_string(),
            hex::encode(PEER),
            ChatMessageRef::Received {
                lxmf_timestamp_f64: TS,
            },
            for_everyone,
        ))
        .unwrap();
}

/// For everyone, node not running: the text leaves the file, the request
/// waits for the node, and the same message delivered again stays out.
#[test]
fn a_delete_for_everyone_without_the_node_erases_and_leaves_the_request() {
    let (api, dir) = api_with_identity("everyone");
    let marker = b"ffi-erase-marker-7f3a";
    assert!(receive(&dir, marker).is_some());
    assert_eq!(api.history("alice".to_string(), 50).unwrap().len(), 1);
    assert!(
        occurrences(&dir, marker) > 0,
        "control: the marker is in the file before the delete"
    );

    delete(&api, true);

    assert!(api.history("alice".to_string(), 50).unwrap().is_empty());
    assert_eq!(
        occurrences(&dir, marker),
        0,
        "the text is gone from the file"
    );
    let due = store(&dir).delete_requests_due(10).unwrap();
    assert_eq!(due.len(), 1, "the request waits for the node's start");
    assert_eq!(
        (due[0].peer, due[0].mine, due[0].lxmf_ts),
        (PEER, false, TS)
    );
    assert_eq!(
        receive(&dir, marker),
        None,
        "a copy arriving later stays out"
    );
}

/// For me only: erased the same, and nothing is left to send.
#[test]
fn a_delete_for_me_without_the_node_leaves_no_request() {
    let (api, dir) = api_with_identity("me");
    assert!(receive(&dir, b"just for me").is_some());

    delete(&api, false);

    assert!(api.history("alice".to_string(), 50).unwrap().is_empty());
    assert!(store(&dir).delete_requests_due(10).unwrap().is_empty());
}

/// A group message, by the row id the history hands out: erased once, and
/// a catch-up copy is not stored again.
#[test]
fn a_group_message_is_deleted_for_me_by_its_row_id() {
    let (api, dir) = api_with_identity("group");
    let group_id = [0x07_u8; 16];
    let marker = b"group-erase-marker-c41d";
    let insert = || {
        store(&dir)
            .group_inbox_insert(&group_id, PEER, b"sender-key", false, marker, 5_000, 6_000)
            .unwrap()
    };
    assert!(insert().is_some());
    let history = api
        .group_history("alice".to_string(), hex::encode(group_id), 50)
        .unwrap();
    assert_eq!(history.len(), 1);
    assert!(
        occurrences(&dir, marker) > 0,
        "control: the marker is there"
    );

    let row_id = history[0].row_id;
    let erase =
        || api.delete_group_message_for_me("alice".to_string(), hex::encode(group_id), row_id);
    assert!(erase().unwrap());
    assert!(!erase().unwrap(), "a second delete finds no row");

    assert!(api
        .group_history("alice".to_string(), hex::encode(group_id), 50)
        .unwrap()
        .is_empty());
    assert_eq!(occurrences(&dir, marker), 0);
    assert_eq!(insert(), None, "a catch-up copy stays out");
}

/// TASK-508 (1): a delete that comes while the store is locked leaves a
/// pending tombstone and keeps the row until `erase_pending` runs after the
/// spool drains. Between the unlock and that run the history must not show
/// the message again, on either side of the chat.
#[test]
fn history_hides_a_pending_erase() {
    let (api, dir) = api_with_identity("pending");
    assert!(receive(&dir, b"theirs, erased while locked").is_some());
    let sent_ts = TS + 1.0;
    store(&dir)
        .outbox_insert_full(min_store::outbox::OutboxInsertFull {
            send_id: "s-pending",
            dest_hash: PEER,
            payload: b"wire",
            payload_kind: min_store::outbox::PayloadKind::SignedLxmf,
            title: None,
            content: b"ours, erased while locked",
            now_ms: 2_000,
            expires_at_ms: None,
            reply_quote: None,
            reply_to: None,
            lxmf_timestamp_f64: Some(sent_ts),
            image_bytes: None,
            image_type: None,
            file_name: None,
            file_bytes: None,
            file_id: None,
            voice: false,
        })
        .unwrap();
    assert_eq!(
        api.history("alice".to_string(), 50).unwrap().len(),
        2,
        "control: both rows are shown before the delete"
    );

    let mut locked = store(&dir);
    locked.lock();
    for target in [
        min_store::erase::ChatMessage::ReceivedAt(TS),
        min_store::erase::ChatMessage::SentAt(sent_ts),
    ] {
        let out = locked.erase_direct(PEER, &target, false, 3_000).unwrap();
        assert!(out.pending, "control: a locked store only tombstones");
    }
    drop(locked);
    let unlocked = store(&dir);
    assert!(
        unlocked.inbox_get_attachment(PEER, TS).unwrap().is_some()
            && unlocked
                .outbox_get_by_send_id("s-pending")
                .unwrap()
                .is_some(),
        "control: both rows wait for erase_pending"
    );

    let shown = api.history("alice".to_string(), 50).unwrap();
    assert!(
        shown.is_empty(),
        "a message erased under the lock came back: {:?}",
        shown.iter().map(|i| (&i.text, i.mine)).collect::<Vec<_>>()
    );
}
