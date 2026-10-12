// SPDX-License-Identifier: Apache-2.0
//! Unit 13 (search within a chat): we check exactly the FFI-layer wiring:
//! that `peer_hash_hex` reaches the Store and that the path is read-only, as for
//! `history`/`search_messages` (no node is running in any test).
//!
//! The narrowing mechanism itself (and why it must live in the Store, not in the
//! caller) was measured by hand in `min-store/src/search.rs`.

use min_ffi::NodeApi;
use std::path::PathBuf;

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-inchat-{}-{}-{}",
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

/// A match is visible in its own chat and not visible in a foreign one, with the same
/// query and the same DB. Discriminator: the global search finds it.
#[test]
fn hit_is_visible_in_its_own_chat_and_only_there() {
    let (api, _dir) = api_with_identity("scope");
    api.saved_add("alice".to_string(), "код от домофона 42".to_string())
        .unwrap();
    let me = api.saved_chat_hash("alice".to_string()).unwrap();
    // Foreign chat: ADDRESS_LEN = 24 bytes ⇒ 48 hex characters.
    let stranger = "00112233445566778899aabbccddeeff00112233445566ff".to_string();

    assert_eq!(
        api.search_messages("alice".to_string(), "домофон".to_string(), 10, None)
            .unwrap()
            .hits
            .len(),
        1,
        "a global match exists — otherwise the test below distinguishes nothing"
    );
    let mine = api
        .search_messages_in_chat(
            "alice".to_string(),
            me.clone(),
            "домофон".to_string(),
            10,
            None,
        )
        .unwrap()
        .hits;
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].peer_hash_hex, me);
    assert!(api
        .search_messages_in_chat(
            "alice".to_string(),
            stranger,
            "домофон".to_string(),
            10,
            None
        )
        .unwrap()
        .hits
        .is_empty());
}

/// An empty query gives an empty result (as the global search does), while a malformed
/// hex chat address is an honest error, not "nothing was found".
#[test]
fn blank_query_is_empty_and_bad_peer_is_an_error() {
    let (api, _dir) = api_with_identity("args");
    api.saved_add("alice".to_string(), "заметка".to_string())
        .unwrap();
    let me = api.saved_chat_hash("alice".to_string()).unwrap();

    assert!(api
        .search_messages_in_chat("alice".to_string(), me, "   ".to_string(), 10, None)
        .unwrap()
        .hits
        .is_empty());
    assert!(api
        .search_messages_in_chat(
            "alice".to_string(),
            "не-hex".to_string(),
            "заметка".to_string(),
            10,
            None
        )
        .is_err());
}
