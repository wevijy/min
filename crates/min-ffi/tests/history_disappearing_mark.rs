// SPDX-License-Identifier: Apache-2.0
//! TASK-892: a history row tells whether this very message has a time it is
//! erased at. The bubble took the mark from the chat's timer, so switching
//! the timer marked messages that stay and unmarked ones that go. Both
//! readers of the history, both directions.

use min_ffi::NodeApi;
use min_identity::ADDRESS_LEN;
use min_store::inbox::InboxInsertFull;
use min_store::outbox::{OutboxInsertFull, PayloadKind};

const PEER: [u8; ADDRESS_LEN] = [0x44; ADDRESS_LEN];
/// Far ahead, so that no sweep takes the rows.
const EXPIRES: Option<i64> = Some(i64::MAX / 2);

fn theirs(content: &'static [u8], at: i64, expires_at_ms: Option<i64>) -> InboxInsertFull<'static> {
    InboxInsertFull {
        from_hash: PEER,
        title: None,
        content,
        received_at_ms: at,
        expires_at_ms,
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
        attachments_dropped: 0,
    }
}

fn ours(content: &'static str, at: i64, expires_at_ms: Option<i64>) -> OutboxInsertFull<'static> {
    OutboxInsertFull {
        send_id: content,
        dest_hash: PEER,
        payload: b"wire",
        payload_kind: PayloadKind::SignedLxmf,
        title: None,
        content: content.as_bytes(),
        now_ms: at,
        expires_at_ms,
        reply_quote: None,
        reply_to: None,
        lxmf_timestamp_f64: Some(at as f64 / 1000.0),
        image_bytes: None,
        image_type: None,
        file_name: None,
        file_bytes: None,
        file_id: None,
        voice: false,
    }
}

#[test]
fn history_tells_which_messages_disappear() {
    let dir = std::env::temp_dir().join(format!(
        "min-ffi-disappears-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false).unwrap();
    {
        let db = min_ffi::account_store_path(&dir, "alice", None).unwrap();
        let store = min_store::Store::open(db, None).unwrap();
        store
            .inbox_insert_full(theirs(b"theirs goes", 1_000, EXPIRES))
            .unwrap();
        store
            .inbox_insert_full(theirs(b"theirs stays", 2_000, None))
            .unwrap();
        store
            .outbox_insert_full(ours("ours goes", 3_000, EXPIRES))
            .unwrap();
        store
            .outbox_insert_full(ours("ours stays", 4_000, None))
            .unwrap();
    }
    let told = |items: Vec<min_ffi::HistoryItem>| -> Vec<(String, bool)> {
        items.into_iter().map(|i| (i.text, i.disappears)).collect()
    };
    let last = told(api.history("alice".into(), 50).unwrap());
    let stretch = told(
        api.history_chat_between("alice".into(), hex::encode(PEER), 0, 5_000)
            .unwrap(),
    );
    let _ = std::fs::remove_dir_all(&dir);
    let expect = [
        ("theirs goes", true),
        ("theirs stays", false),
        ("ours goes", true),
        ("ours stays", false),
    ]
    .map(|(text, goes)| (text.to_string(), goes));
    assert_eq!(last, expect, "history()");
    assert_eq!(stretch, expect, "history_chat_between()");
}
