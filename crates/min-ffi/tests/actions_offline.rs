// SPDX-License-Identifier: Apache-2.0
//! TASK-502: bubble actions taken with no node running.
//!
//! The app shows "Send again" on a failed bubble and the cross on a file
//! transfer whether or not a transport is up. Both went only through the
//! command path, which refuses with `NotRunning`: a retry stayed "not
//! sent" while a fresh send of the same text waited for the network, and a
//! paused or cancelled transfer was resumed at the node's next start
//! (`start_pulls` reads `file_transfers_pending`, `start_uploads` reads
//! `file_uploads_pending`). Both now write the store directly.

use min_ffi::{FfiError, NodeApi};
use min_identity::ADDRESS_LEN;
use min_store::outbox::{OutboxInsertFull, PayloadKind, Status};
use std::path::{Path, PathBuf};

const PEER: [u8; ADDRESS_LEN] = [0x42; ADDRESS_LEN];
const NODE: [u8; ADDRESS_LEN] = [0x24; ADDRESS_LEN];

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-actions-{}-{}-{}",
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
    (ScratchDir(dir), api)
}

fn db(dir: &Path) -> PathBuf {
    min_ffi::account_store_path(dir, "alice", None).unwrap()
}

fn store(dir: &Path) -> min_store::Store {
    min_store::Store::open(db(dir), None).unwrap()
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// A message the node tried and gave up on: the bubble says "not sent".
fn failed_send(dir: &Path, send_id: &str) -> i64 {
    let s = store(dir);
    let id = s
        .outbox_insert_full(OutboxInsertFull {
            send_id,
            dest_hash: PEER,
            payload: b"wire",
            payload_kind: PayloadKind::DataPacket,
            title: None,
            content: b"hello",
            now_ms: 1_000,
            expires_at_ms: None,
            reply_quote: None,
            reply_to: None,
            lxmf_timestamp_f64: Some(1_700_000_000.0),
            image_bytes: None,
            image_type: None,
            file_name: None,
            file_bytes: None,
            file_id: None,
            voice: false,
        })
        .unwrap();
    s.outbox_set_msg_hash(id, &[7u8; 16]).unwrap();
    assert!(s.outbox_promote_to_in_flight(id).unwrap());
    s.outbox_mark_failed(id, None, "gave up").unwrap();
    assert_eq!(
        s.outbox_get(id).unwrap().unwrap().status,
        Status::Dead,
        "control: the row starts as given up"
    );
    id
}

/// П.1: "Send again" with no node revives the row, as a fresh send queues
/// one: the next start sends it, and the bubble can say "waiting for a
/// network" instead of "not sent".
#[test]
fn retry_with_no_node_waits_for_the_network() {
    let (dir, api) = api_with_identity("retry");
    let id = failed_send(&dir.0, "snd-retry");
    let rt = rt();
    assert!(
        matches!(
            rt.block_on(api.outbox_resend("snd-retry".to_string())),
            Err(FfiError::NotRunning)
        ),
        "premise: the command path refuses without a node"
    );

    let revived = rt
        .block_on(api.outbox_resend_offline("alice".to_string(), "snd-retry".to_string()))
        .expect("the retry is kept for the node's start");

    assert!(revived, "a row was revived");
    let row = store(&dir.0).outbox_get(id).unwrap().unwrap();
    assert_ne!(row.status, Status::Dead, "the next start sends it again");
    assert!(
        !rt.block_on(api.outbox_resend_offline("alice".to_string(), "snd-none".to_string()))
            .unwrap(),
        "an unknown send id revives nothing"
    );
}

/// A file sealed into alice's files store: its id.
fn sealed_file(dir: &Path) -> [u8; 32] {
    let files = min_store::files::files_dir_for(&db(dir));
    let sealed = min_store::files::seal_into_dir(&files, &b"file body"[..]).unwrap();
    store(dir)
        .file_insert(&sealed, "a.bin", "application/octet-stream", 1_000)
        .unwrap();
    sealed.file_id
}

/// П.3: the cross pressed with no node holds after the next start: neither
/// the download nor the upload is in the list the start resumes.
#[test]
fn a_cancel_with_no_node_survives_the_next_start() {
    let (dir, api) = api_with_identity("cancel");
    let rt = rt();

    // A download that runs: a peer offered a file this device does not hold.
    // Sealed elsewhere (the peer's side); alice holds only the reference.
    let theirs = dir.0.join("peer-files");
    let reference = min_store::files::seal_into_dir(&theirs, &b"their body"[..]).unwrap();
    let pulled = reference.file_id;
    {
        let s = store(&dir.0);
        assert!(s
            .file_record_reference(&reference, "b.bin", "application/octet-stream", 1_000)
            .unwrap());
        assert!(s.file_transfer_offer(&pulled, &PEER, None, 1_000).unwrap());
        assert!(s.file_transfer_accept(&pulled, false, 1_001).unwrap());
        assert_eq!(s.file_transfers_pending().unwrap().len(), 1, "control");
    }
    // An upload that waits for its turn: our file names a node as holder.
    let sent = sealed_file(&dir.0);
    {
        let s = store(&dir.0);
        let claim = min_store::files::UploadClaim {
            put_key: [1; 32],
            pull_commit: [2; 32],
        };
        assert!(s
            .file_upload_add(&sent, &PEER, &NODE, &claim, 1_000)
            .unwrap());
        assert!(s.file_upload_start(&sent, 1_001).unwrap());
        assert_eq!(s.file_uploads_pending().unwrap().len(), 1, "control");
    }

    rt.block_on(api.file_pause("alice".to_string(), hex::encode(pulled)))
        .expect("pause without a node");
    rt.block_on(api.file_upload_cancel("alice".to_string(), hex::encode(sent)))
        .expect("cancel without a node");

    let s = store(&dir.0);
    assert!(
        s.file_transfers_pending().unwrap().is_empty(),
        "the next start does not resume the paused download"
    );
    assert!(
        s.file_uploads_pending().unwrap().is_empty(),
        "the next start does not resume the cancelled upload"
    );
}
