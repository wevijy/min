// SPDX-License-Identifier: Apache-2.0
//! TASK-501: editing our message with no node running.
//!
//! The app offers "Edit" whether or not a transport is up. Before the fix
//! `send_edit` went only through the command path, which refuses with
//! `NotRunning` before any write: the bubble showed "(edited)", the store
//! kept the old text, and the peer never got the edit. Now it works
//! store-direct, as `delete_message` does (TASK-417): our row takes the new
//! text at once and the signed edit waits in the outbox for the node's next
//! start (TASK-432 sends such a row like any signed one).

use min_ffi::NodeApi;
use min_identity::ADDRESS_LEN;
use min_store::outbox::{OutboxInsertFull, PayloadKind, Status};
use std::path::{Path, PathBuf};

const PEER: [u8; ADDRESS_LEN] = [0x42; ADDRESS_LEN];
const TS: f64 = 1_700_000_321.25;

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-edit-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// Removes its directory on drop, so a red arm cleans up as well.
struct ScratchDir(PathBuf);

impl Drop for ScratchDir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

fn api_with_identity(tag: &str) -> (ScratchDir, std::sync::Arc<NodeApi>) {
    let dir = temp_dir(tag);
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false).unwrap();
    std::fs::create_dir_all(dir.join("alice")).unwrap();
    (ScratchDir(dir), api)
}

fn store(dir: &Path) -> min_store::Store {
    min_store::Store::open(dir.join("alice").join("messages.db"), None).unwrap()
}

/// Our message to [`PEER`] stamped [`TS`], as the send path leaves it.
fn sent(dir: &Path, text: &[u8]) -> i64 {
    store(dir)
        .outbox_insert_full(OutboxInsertFull {
            send_id: "snd-edit-target",
            dest_hash: PEER,
            payload: b"",
            payload_kind: PayloadKind::DataPacket,
            title: None,
            content: text,
            now_ms: 1_000,
            expires_at_ms: None,
            reply_quote: None,
            reply_to: None,
            lxmf_timestamp_f64: Some(TS),
            image_bytes: None,
            image_type: None,
            file_name: None,
            file_bytes: None,
            file_id: None,
            voice: false,
        })
        .unwrap()
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// No `start`: the edit is kept on our row and queued for the peer.
#[test]
fn send_edit_with_no_node_is_queued_or_refused() {
    let (dir, api) = api_with_identity("queued");
    let own = sent(&dir.0, b"old text");
    let edit_id = min_store::edit_request_send_id(PEER, TS);
    assert!(
        store(&dir.0)
            .outbox_get_by_send_id(&edit_id)
            .unwrap()
            .is_none(),
        "control: no edit is queued before the call"
    );

    let result =
        rt().block_on(api.send_edit("alice".to_string(), hex::encode(PEER), TS, "x".to_string()));

    assert!(result.is_ok(), "send_edit without a node: {result:?}");
    let s = store(&dir.0);
    let row = s
        .outbox_get_by_send_id(&edit_id)
        .unwrap()
        .expect("the edit waits in the outbox for the node's start");
    assert_eq!(row.dest_hash, PEER);
    assert_eq!(row.payload_kind, PayloadKind::SignedLxmf);
    assert_eq!(row.status, Status::Pending);
    assert!(!row.payload.is_empty(), "the queued edit carries its wire");
    let mine = s.outbox_get(own).unwrap().unwrap();
    assert_eq!(
        mine.edit_content.as_deref(),
        Some(&b"x"[..]),
        "our own row shows the new text after a restart"
    );
}
