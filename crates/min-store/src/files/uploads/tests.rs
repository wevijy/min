// SPDX-License-Identifier: Apache-2.0
use std::path::PathBuf;

use min_crypto::file_seal::{FILE_CHUNK_LEN, FILE_KEY_LEN};
use zeroize::Zeroizing;

use super::*;
use crate::files::SealedFile;

const DEK: [u8; 32] = [0x44; 32];
const NOW: i64 = 1_800_000_000_000;
const BOB: [u8; ADDRESS_LEN] = [0xB0; ADDRESS_LEN];
const NODE: [u8; ADDRESS_LEN] = [0x9A; ADDRESS_LEN];

/// Removes the database when the test ends.
struct Scene {
    db: PathBuf,
    store: Store,
}

impl Scene {
    fn new(tag: &str) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let db = std::env::temp_dir().join(format!(
            "min-store-file-uploads-{tag}-{}-{n}.db",
            std::process::id()
        ));
        let store = Store::open(&db, Some(DEK)).unwrap();
        Self { db, store }
    }

    /// A file row to upload; the content is not needed here.
    fn file(&self, id: u8) -> [u8; FILE_ID_LEN] {
        let file = SealedFile {
            file_id: [id; FILE_ID_LEN],
            file_key: Zeroizing::new([id; FILE_KEY_LEN]),
            size: 3_000_000,
            chunk_len: FILE_CHUNK_LEN,
            content_hash: [0xC0; 32],
        };
        self.store
            .file_record_reference(&file, "f.bin", "application/octet-stream", NOW)
            .unwrap();
        file.file_id
    }
}

impl Drop for Scene {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let mut name = self.db.as_os_str().to_os_string();
            name.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(name));
        }
    }
}

/// An upload is recorded once, to one node, and reads back with its file's
/// size and chunk length.
#[test]
fn an_upload_is_recorded_once_with_its_file() {
    let scene = Scene::new("add");
    let store = &scene.store;
    let id = scene.file(0x01);
    assert!(store.file_upload_add(&id, &BOB, &NODE, NOW).unwrap());
    assert!(
        !store
            .file_upload_add(&id, &BOB, &[0x9B; ADDRESS_LEN], NOW + 1)
            .unwrap(),
        "one node per file"
    );
    assert_eq!(
        store.file_upload(&id).unwrap().unwrap(),
        FileUpload {
            file_id: id,
            recipient: BOB,
            node: NODE,
            state: UploadState::Pending,
            size: 3_000_000,
            chunk_len: FILE_CHUNK_LEN,
        }
    );
    assert!(store.file_upload(&[0xEE; FILE_ID_LEN]).unwrap().is_none());
    assert!(
        store
            .file_upload_add(&[0xEE; FILE_ID_LEN], &BOB, &NODE, NOW)
            .is_err(),
        "an upload needs the file's row"
    );
}

/// Only pending uploads are listed, oldest first, and an ended one does not
/// move again.
#[test]
fn only_a_pending_upload_has_work_and_an_ended_one_stays_ended() {
    let scene = Scene::new("pending");
    let store = &scene.store;
    let (a, b, c) = (scene.file(0x0A), scene.file(0x0B), scene.file(0x0C));
    store.file_upload_add(&b, &BOB, &NODE, NOW + 2).unwrap();
    store.file_upload_add(&a, &BOB, &NODE, NOW + 1).unwrap();
    store.file_upload_add(&c, &BOB, &NODE, NOW + 3).unwrap();
    assert!(store
        .file_upload_set(&c, UploadState::OnNode, NOW + 4)
        .unwrap());
    let ids: Vec<_> = store
        .file_uploads_pending()
        .unwrap()
        .into_iter()
        .map(|u| u.file_id)
        .collect();
    assert_eq!(ids, vec![a, b]);
    assert!(!store
        .file_upload_set(&c, UploadState::Cancelled, NOW + 5)
        .unwrap());
    assert_eq!(
        store.file_upload(&c).unwrap().unwrap().state,
        UploadState::OnNode
    );
    assert!(!store
        .file_upload_set(&[0xEE; FILE_ID_LEN], UploadState::Refused, NOW)
        .unwrap());
}
