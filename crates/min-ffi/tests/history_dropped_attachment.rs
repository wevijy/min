// SPDX-License-Identifier: Apache-2.0
//! TASK-751: a history row tells how many attachments of an incoming
//! message the parse dropped, as `LxmfReceived` tells it live. Without the
//! count a reread message with no text and a dropped attachment came with 0
//! and the bubble said "needs a newer version of Min". Both readers of the
//! history: the last messages of each chat, and the stretch a search hit
//! reads (`history_chat_between`).

use min_ffi::NodeApi;
use min_identity::ADDRESS_LEN;
use min_store::inbox::InboxInsertFull;
use std::path::PathBuf;

const PEER: [u8; ADDRESS_LEN] = [0x43; ADDRESS_LEN];

fn temp_dir() -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-dropped-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn row(content: &'static [u8], at: i64, dropped: u32) -> InboxInsertFull<'static> {
    InboxInsertFull {
        from_hash: PEER,
        title: None,
        content,
        received_at_ms: at,
        expires_at_ms: None,
        reply_to: None,
        reply_quote: None,
        lxmf_timestamp_f64: Some(at as f64 / 1000.0),
        image_bytes: None,
        image_type: None,
        file_name: None,
        file_bytes: None,
        msg_hash: None,
        file_id: None,
        voice: false,
        attachments_dropped: dropped,
    }
}

#[test]
fn history_tells_a_dropped_attachment() {
    let dir = temp_dir();
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false).unwrap();
    std::fs::create_dir_all(dir.join("alice")).unwrap();
    {
        let store = min_store::Store::open(dir.join("alice").join("messages.db"), None).unwrap();
        store.inbox_insert_full(row(b"", 1_000, 1)).unwrap();
        store.inbox_insert_full(row(b"control", 2_000, 0)).unwrap();
    }
    let told = |items: Vec<min_ffi::HistoryItem>| -> Vec<(String, u32)> {
        items
            .into_iter()
            .map(|i| (i.text, i.attachments_dropped))
            .collect()
    };
    let last = told(api.history("alice".into(), 50).unwrap());
    let stretch = told(
        api.history_chat_between("alice".into(), hex::encode(PEER), 0, 5_000)
            .unwrap(),
    );
    let _ = std::fs::remove_dir_all(&dir);
    let expect = vec![(String::new(), 1), ("control".to_string(), 0)];
    assert_eq!(last, expect, "history()");
    assert_eq!(stretch, expect, "history_chat_between()");
}
