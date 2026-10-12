// SPDX-License-Identifier: Apache-2.0
//! Unit 12 ("Favorites"): a note to oneself via FFI, **without a running node**.
//!
//! This is the subject of the test, not a detail of presentation: without a single enabled
//! transport `node_loop` does not start, `dispatch_command` returns `NotRunning`,
//! and the write never reaches the DB (`SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`).
//! A note must survive this state, therefore its path is store-direct,
//! as for `history`, not command-based.

use min_ffi::{MsgStatus, NodeApi};
use std::path::PathBuf;

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-saved-{}-{}-{}",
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
    api.identity_create("alice".to_string(), false, false)
        .unwrap();
    (api, dir)
}

/// The address of the "Favorites" chat must match what the UI calls "my address".
/// Non-circular: one side is the new `saved_chat_hash`, the other the long-existing
/// `identity_load`, and the two paths are independent in the code.
#[test]
fn saved_chat_hash_is_my_own_delivery_address() {
    let (api, _dir) = api_with_identity("addr");
    let info = api.identity_load("alice".to_string()).unwrap();
    let saved = api.saved_chat_hash("alice".to_string()).unwrap();
    assert_eq!(saved, info.destination_hash_hex);
    assert_ne!(
        saved, info.identity_hash_hex,
        "exactly the delivery dest, not the identity hash — otherwise notes would land in a chat that is not on screen"
    );
}

/// Main path: a note is saved and read WITHOUT a running node.
#[test]
fn note_survives_with_the_node_never_started() {
    let (api, _dir) = api_with_identity("add");
    let me = api.saved_chat_hash("alice".to_string()).unwrap();

    let send_id = api
        .saved_add("alice".to_string(), "купить хлеб".to_string())
        .unwrap();
    assert!(send_id.starts_with("note-"));

    let hist = api.history("alice".to_string(), 50).unwrap();
    assert_eq!(hist.len(), 1);
    let item = &hist[0];
    assert_eq!(item.peer_hash_hex, me, "chat = my own address");
    assert!(item.mine, "note is drawn as my own, not as incoming");
    assert_eq!(item.text, "купить хлеб");
    assert_eq!(
        item.status,
        MsgStatus::Local,
        "not Delivered: the note went nowhere"
    );
    assert_eq!(item.send_id.as_deref(), Some(send_id.as_str()));
}

/// A note is found by the ordinary message search, the same as everything
/// else. That is why "Favorites" lives in `outbox` and not in its own table.
#[test]
fn note_is_found_by_the_ordinary_search() {
    let (api, _dir) = api_with_identity("search");
    api.saved_add("alice".to_string(), "пароль от роутера".to_string())
        .unwrap();
    let hits = api
        .search_messages("alice".to_string(), "роутер".to_string(), 10, None)
        .unwrap()
        .hits;
    assert_eq!(hits.len(), 1);
    assert!(hits[0].text.contains("роутера"));
}

/// Deletion: one's own note is removed, a foreign `send_id` touches nothing.
#[test]
fn delete_removes_the_note_and_refuses_a_foreign_id() {
    let (api, _dir) = api_with_identity("del");
    let send_id = api
        .saved_add("alice".to_string(), "первая".to_string())
        .unwrap();
    api.saved_add("alice".to_string(), "вторая".to_string())
        .unwrap();

    assert!(
        !api.saved_delete("alice".to_string(), "snd-не-заметка".to_string())
            .unwrap(),
        "a foreign send_id deletes nothing"
    );
    assert_eq!(api.history("alice".to_string(), 50).unwrap().len(), 2);

    assert!(api.saved_delete("alice".to_string(), send_id).unwrap());
    let left = api.history("alice".to_string(), 50).unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].text, "вторая");
}

/// An empty note is rejected on input, otherwise a tap beside the button creates an
/// empty string in the feed that cannot be told apart from a broken one.
#[test]
fn blank_note_is_refused() {
    let (api, _dir) = api_with_identity("blank");
    assert!(api
        .saved_add("alice".to_string(), "   ".to_string())
        .is_err());
    assert!(api.history("alice".to_string(), 50).unwrap().is_empty());
}
