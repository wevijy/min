// SPDX-License-Identifier: Apache-2.0
//! TASK-492 (1): "forget contact" with the node not running.
//!
//! The app drops the chat from the screen at once and asks the core to
//! erase it. Before the fix the core answered `NotRunning`, the app logged
//! it, and inbox and outbox stayed on disk: the chat came back on the next
//! history load. Store-direct, as `delete_message` is: the rows go whether
//! or not a transport is up.

use min_ffi::NodeApi;
use min_identity::ADDRESS_LEN;
use std::path::{Path, PathBuf};

const PEER: [u8; ADDRESS_LEN] = [0x5A; ADDRESS_LEN];
const OTHER: [u8; ADDRESS_LEN] = [0x6B; ADDRESS_LEN];

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-forget-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn store(dir: &Path) -> min_store::Store {
    min_store::Store::open(dir.join("alice").join("messages.db"), None).unwrap()
}

/// Messages of the chat with [peer] the history shows: (received, sent).
fn rows_with(api: &NodeApi, peer: [u8; ADDRESS_LEN]) -> (usize, usize) {
    let peer = hex::encode(peer);
    let items = api.history("alice".to_string(), 100).unwrap();
    let of = |mine: bool| {
        items
            .iter()
            .filter(|h| h.peer_hash_hex == peer && h.mine == mine)
            .count()
    };
    (of(false), of(true))
}

#[test]
fn forget_contact_with_no_node_erases_or_refuses() {
    let dir = temp_dir("offline");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false).unwrap();
    std::fs::create_dir_all(dir.join("alice")).unwrap();
    for peer in [PEER, OTHER] {
        store(&dir)
            .inbox_insert(peer, None, b"hello", 1_000)
            .unwrap();
        api.queue_lxmf_offline(
            "alice".to_string(),
            None,
            hex::encode(peer),
            String::new(),
            "hi".to_string(),
            None,
            None,
            None,
            None,
            Vec::new(),
        )
        .unwrap();
    }
    assert_eq!(
        rows_with(&api, PEER),
        (1, 1),
        "control: the chat is on disk"
    );

    let forgot = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(api.forget_contact("alice".to_string(), hex::encode(PEER)));

    assert!(
        forgot.is_ok(),
        "no node: erased store-direct, got {forgot:?}"
    );
    assert_eq!(rows_with(&api, PEER), (0, 0), "the forgotten chat is gone");
    assert_eq!(rows_with(&api, OTHER), (1, 1), "another chat stays");
    let _ = std::fs::remove_dir_all(&dir);
}
