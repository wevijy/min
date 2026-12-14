// SPDX-License-Identifier: Apache-2.0
//! TASK-433: a reply names its target, and the history quotes this
//! device's copy of it.
//!
//! The node is not running: the history and the offline queue are
//! store-direct, so the scene writes rows and reads them back through the
//! exports the app calls. The erasure is checked in the database file too:
//! the quoted text must leave the bytes on disk with its target.

use min_ffi::{ChatMessageRef, NodeApi, ReplyRef};
use min_identity::ADDRESS_LEN;
use min_store::inbox::InboxInsertFull;
use std::path::{Path, PathBuf};

const PEER: [u8; ADDRESS_LEN] = [0x42; ADDRESS_LEN];
const TS: f64 = 1_700_000_123.5;
const TEXT: &str = "reply-ref-ffi-marker-5b9e: meet at noon";

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-reply-{}-{}-{}",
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
    std::fs::create_dir_all(dir.join("alice")).unwrap();
    (api, dir)
}

fn db_path(dir: &Path) -> PathBuf {
    dir.join("alice").join("messages.db")
}

fn occurrences(dir: &Path, marker: &[u8]) -> usize {
    let bytes = std::fs::read(db_path(dir)).unwrap();
    bytes.windows(marker.len()).filter(|w| *w == marker).count()
}

fn receive(dir: &Path, text: &str, ts: f64, reply_to: Option<min_store::reply::ReplyTo>) {
    min_store::Store::open(db_path(dir), None)
        .unwrap()
        .inbox_insert_full(InboxInsertFull {
            from_hash: PEER,
            title: None,
            content: text.as_bytes(),
            received_at_ms: 1_000,
            expires_at_ms: None,
            reply_to,
            reply_quote: Some(TEXT.as_bytes()),
            lxmf_timestamp_f64: Some(ts),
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
        .unwrap();
}

fn reply(api: &NodeApi, quote: &str, reply_to: ReplyRef) -> String {
    api.queue_lxmf_offline(
        "alice".to_string(),
        None,
        hex::encode(PEER),
        String::new(),
        "ok".to_string(),
        None,
        Some(quote.to_string()),
        Some(reply_to),
        None,
        Vec::new(),
    )
    .unwrap()
}

const THEIRS: ReplyRef = ReplyRef {
    lxmf_timestamp_f64: TS,
    mine: false,
};

/// Our reply shows this device's copy of the target, not the text it was
/// sent with; once the target is erased it shows nothing, and the quoted
/// text leaves the file with the target.
#[test]
fn our_reply_quotes_the_target_until_it_is_erased() {
    let (api, dir) = api_with_identity("ours");
    receive(&dir, TEXT, TS, None);
    let send_id = reply(&api, TEXT, THEIRS);
    let row = |api: &NodeApi| {
        api.history("alice".to_string(), 50)
            .unwrap()
            .into_iter()
            .find(|h| h.send_id.as_deref() == Some(send_id.as_str()))
            .unwrap()
    };
    let before = row(&api);
    assert_eq!(before.reply_to, Some(THEIRS));
    assert_eq!(before.reply_quote.as_deref(), Some(TEXT));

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
            false,
        ))
        .unwrap();

    let after = row(&api);
    assert_eq!(after.reply_to, Some(THEIRS), "still a reply");
    assert_eq!(after.reply_quote, None, "the erased text is quoted");
    assert_eq!(
        occurrences(&dir, TEXT.as_bytes()),
        0,
        "the quoted text is left in the file"
    );
}

/// A received reply names a message this device does not hold: the
/// history says it is a reply and quotes nothing, whatever the sender put
/// in. A reply in the old format keeps its snippet.
#[test]
fn a_received_reply_to_a_missing_message_quotes_nothing() {
    let (api, dir) = api_with_identity("missing");
    receive(
        &dir,
        "referenced",
        TS + 1.0,
        Some(min_store::reply::ReplyTo {
            lxmf_ts: TS,
            mine: true,
        }),
    );
    receive(&dir, "old format", TS + 2.0, None);
    let history = api.history("alice".to_string(), 50).unwrap();
    let by_text = |t: &str| history.iter().find(|h| h.text == t).unwrap();
    let referenced = by_text("referenced");
    assert_eq!(
        referenced.reply_to,
        Some(ReplyRef {
            lxmf_timestamp_f64: TS,
            mine: true
        })
    );
    assert_eq!(referenced.reply_quote, None);
    let old = by_text("old format");
    assert_eq!(old.reply_to, None);
    assert_eq!(old.reply_quote.as_deref(), Some(TEXT), "control: legacy");
}
