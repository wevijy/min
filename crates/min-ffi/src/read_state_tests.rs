// SPDX-License-Identifier: Apache-2.0
use super::*;

const PEER: [u8; min_identity::ADDRESS_LEN] = [0x5Au8; min_identity::ADDRESS_LEN];
const OTHER: [u8; min_identity::ADDRESS_LEN] = [0x6Bu8; min_identity::ADDRESS_LEN];

fn scene_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "min-ffi-read-{tag}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).expect("scene dir");
    dir
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

fn receive(api: &NodeApi, from: [u8; min_identity::ADDRESS_LEN], n: usize, ts0: f64) {
    let store = api.open_store("alice").expect("store");
    for i in 0..n {
        store
            .inbox_insert_full(min_store::inbox::InboxInsertFull {
                from_hash: from,
                title: None,
                content: b"hi",
                received_at_ms: 1_000 + i as i64,
                expires_at_ms: None,
                reply_to: None,
                reply_quote: None,
                lxmf_timestamp_f64: Some(ts0 + i as f64),
                image_bytes: None,
                image_type: None,
                file_name: None,
                file_bytes: None,
                msg_hash: None,
                file_id: None,
                voice: false,
                attachments_dropped: 0,
            })
            .expect("inbox")
            .expect("not a duplicate");
    }
}

/// Unread incoming rows of `peer` in the history a fresh process rebuilds.
fn unread_after_restart(dir: &std::path::Path, peer: [u8; min_identity::ADDRESS_LEN]) -> usize {
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).expect("NodeApi");
    let history = api.history("alice".into(), 500).expect("history");
    let peer_hex = hex::encode(peer);
    let incoming = history
        .iter()
        .filter(|h| !h.mine && h.peer_hash_hex == peer_hex)
        .count();
    assert!(incoming > 0, "the scene: the history holds the peer's rows");
    history
        .iter()
        .filter(|h| !h.mine && !h.read && h.peer_hash_hex == peer_hex)
        .count()
}

/// TASK-427: opening a chat marked it read only in memory, so a restart
/// brought every incoming of the loaded window back as unread. The mark is
/// written to the store, and with receipts off as well.
#[test]
fn a_read_chat_stays_read_after_a_restart() {
    let dir = scene_dir("restart");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).expect("NodeApi");
    receive(&api, PEER, 30, 100.0);
    let marked = runtime().block_on(api.mark_chat_read("alice".into(), hex::encode(PEER), false));
    drop(api);
    let unread = unread_after_restart(&dir, PEER);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(unread, 0, "read rows came back unread after a restart");
    assert!(marked.is_ok(), "the mark: {marked:?}");
}

/// TASK-427 AC#3: a message after the read ones is unread again, alone; a
/// chat that was not opened keeps its unread rows.
#[test]
fn a_message_after_the_mark_is_the_only_unread() {
    let dir = scene_dir("after");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).expect("NodeApi");
    receive(&api, PEER, 30, 100.0);
    receive(&api, OTHER, 2, 100.0);
    let marked = runtime().block_on(api.mark_chat_read("alice".into(), hex::encode(PEER), false));
    receive(&api, PEER, 1, 200.0);
    drop(api);
    let unread = unread_after_restart(&dir, PEER);
    let other = unread_after_restart(&dir, OTHER);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(marked.is_ok(), "the mark: {marked:?}");
    assert_eq!(unread, 1, "the new message after the read ones");
    assert_eq!(other, 2, "a chat that was not opened was marked");
}

/// TASK-427: the mark is written before the receipt goes, so a receipt that
/// cannot go (the node is not running here) does not lose it.
#[test]
fn the_mark_is_written_before_the_receipt() {
    let dir = scene_dir("receipt");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).expect("NodeApi");
    receive(&api, PEER, 3, 100.0);
    let marked = runtime().block_on(api.mark_chat_read("alice".into(), hex::encode(PEER), true));
    drop(api);
    let unread = unread_after_restart(&dir, PEER);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        matches!(marked, Err(FfiError::NotRunning)),
        "the scene: the receipt was attempted: {marked:?}"
    );
    assert_eq!(unread, 0, "a failed receipt lost the mark");
}
