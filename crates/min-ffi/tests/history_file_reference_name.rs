// SPDX-License-Identifier: Apache-2.0
//! TASK-468: a history row of a file sent by reference names the file.
//!
//! The row itself keeps no `file_name` for a reference — the name lives in
//! the files store. Without it the chat list previewed such a chat as «—»
//! after a history re-read, and a reply quoted an empty line. Each kind of
//! row is checked: an ordinary chat's incoming and outgoing message, and a
//! Saved note.

use min_ffi::NodeApi;
use min_identity::ADDRESS_LEN;
use min_store::inbox::InboxInsertFull;
use min_store::outbox::{OutboxInsertFull, PayloadKind};
use std::path::{Path, PathBuf};

const PEER: [u8; ADDRESS_LEN] = [0x42; ADDRESS_LEN];

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-fileref-name-{}-{}-{}",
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

fn store(dir: &Path) -> min_store::Store {
    min_store::Store::open(dir.join("alice").join("messages.db"), None).unwrap()
}

fn import(dir: &Path, name: &str) -> [u8; 32] {
    let db = dir.join("alice").join("messages.db");
    let sealed =
        min_store::files::seal_into_dir(&min_store::files::files_dir_for(&db), &b"large"[..])
            .unwrap();
    store(dir)
        .file_insert(&sealed, name, "application/pdf", min_store::now_ms())
        .unwrap();
    sealed.file_id
}

#[test]
fn incoming_reference_names_its_file() {
    let (api, dir) = api_with_identity("in");
    let id = import(&dir, "report.pdf");
    store(&dir)
        .inbox_insert_full(InboxInsertFull {
            from_hash: PEER,
            title: None,
            content: b"",
            received_at_ms: 1_000,
            expires_at_ms: None,
            reply_to: None,
            reply_quote: None,
            lxmf_timestamp_f64: Some(1_700_000_000.5),
            image_bytes: None,
            image_type: None,
            file_name: None,
            file_bytes: None,
            msg_hash: None,
            file_id: Some(&id),
            voice: false,
            attachments_dropped: 0,
        })
        .unwrap();
    let hist = api.history("alice".into(), 50).unwrap();
    assert_eq!(hist.len(), 1);
    assert_eq!(
        hist[0].file_id_hex.as_deref(),
        Some(hex::encode(id).as_str())
    );
    assert_eq!(hist[0].file_name.as_deref(), Some("report.pdf"));
}

#[test]
fn outgoing_reference_names_its_file() {
    let (api, dir) = api_with_identity("out");
    let id = import(&dir, "slides.pdf");
    store(&dir)
        .outbox_insert_full(OutboxInsertFull {
            send_id: "snd-1",
            dest_hash: PEER,
            payload: b"",
            payload_kind: PayloadKind::Empty,
            title: None,
            content: b"",
            now_ms: 1_000,
            expires_at_ms: None,
            reply_quote: None,
            reply_to: None,
            lxmf_timestamp_f64: Some(1_700_000_000.5),
            image_bytes: None,
            image_type: None,
            file_name: None,
            file_bytes: None,
            file_id: Some(&id),
            voice: false,
        })
        .unwrap();
    let hist = api.history("alice".into(), 50).unwrap();
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0].file_name.as_deref(), Some("slides.pdf"));
}

#[test]
fn saved_note_reference_names_its_file() {
    let (api, dir) = api_with_identity("note");
    let id = import(&dir, "clip.mp4");
    api.saved_add_file("alice".into(), String::new(), hex::encode(id))
        .unwrap();
    let hist = api.history("alice".into(), 50).unwrap();
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0].file_name.as_deref(), Some("clip.mp4"));
}

/// A row whose file row is gone keeps no name rather than failing the
/// whole history.
#[test]
fn reference_without_its_file_row_keeps_no_name() {
    let (api, dir) = api_with_identity("gone");
    store(&dir)
        .inbox_insert_full(InboxInsertFull {
            from_hash: PEER,
            title: None,
            content: b"hi",
            received_at_ms: 1_000,
            expires_at_ms: None,
            reply_to: None,
            reply_quote: None,
            lxmf_timestamp_f64: Some(1_700_000_000.5),
            image_bytes: None,
            image_type: None,
            file_name: None,
            file_bytes: None,
            msg_hash: None,
            file_id: Some(&[0xEE; 32]),
            voice: false,
            attachments_dropped: 0,
        })
        .unwrap();
    let hist = api.history("alice".into(), 50).unwrap();
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0].file_name, None);
}
