// SPDX-License-Identifier: Apache-2.0
//! TASK-338 AC #3: a backup with the files, through descriptors. Export →
//! head → parse → apply puts every held file back byte for byte, readable
//! under the restored key; what the stream does not deliver is marked
//! dropped.

use std::os::fd::IntoRawFd;
use std::path::{Path, PathBuf};

use min_ffi::{
    backup_export, backup_export_fd, backup_import_apply_fd, backup_import_parse, backup_read_head,
    BackupRestored, NodeApi,
};
use min_store::files::{files_dir_for, seal_into_dir, sealed_file_path, SealedFile};

const PASS: &str = "S3cure-Backup-Pass!2026";
const DEK: [u8; 32] = [0x5A; 32];
const NAME: &str = "alice";
const CAP: u64 = 64 * 1024 * 1024;

fn temp_dir(tag: &str) -> PathBuf {
    let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "bk-stream-{tag}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// An identity with two files held: `kept` stays on disk, `lost`'s sealed
/// file is gone before the export.
struct Source {
    dir: PathBuf,
    phrase: String,
    kept: SealedFile,
    kept_plain: Vec<u8>,
    lost: SealedFile,
}

impl Source {
    fn new() -> Self {
        let dir = temp_dir("src");
        let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(DEK.to_vec())).unwrap();
        let phrase = api
            .identity_create(NAME.into(), false)
            .unwrap()
            .mnemonic
            .unwrap();
        let db = min_ffi::account_store_path(&dir, NAME, Some(DEK)).unwrap();
        let store = min_store::Store::open(&db, Some(DEK)).unwrap();
        let kept_plain: Vec<u8> = (0..300_000u32).map(|i| (i * 7) as u8).collect();
        let files = files_dir_for(&db);
        let kept = seal_into_dir(&files, kept_plain.as_slice()).unwrap();
        let lost = seal_into_dir(&files, &b"gone before the export"[..]).unwrap();
        for sealed in [&kept, &lost] {
            store
                .file_insert(sealed, "f.bin", "application/octet-stream", 1)
                .unwrap();
        }
        std::fs::remove_file(sealed_file_path(&files, &lost.file_id)).unwrap();
        Self {
            dir,
            phrase,
            kept,
            kept_plain,
            lost,
        }
    }

    fn export(&self, with_files: bool) -> PathBuf {
        let out = self.dir.join("backup.mnbf");
        let fd = std::fs::File::create(&out).unwrap().into_raw_fd();
        let written = backup_export_fd(
            self.dir.to_string_lossy().into_owned(),
            NAME.into(),
            DEK.to_vec(),
            PASS.into(),
            fd,
            with_files,
        )
        .unwrap();
        assert_eq!(written.bytes, std::fs::metadata(&out).unwrap().len());
        assert_eq!(written.files, u64::from(with_files));
        out
    }

    /// Head, parse and apply into a fresh directory, as Android runs them.
    fn restore(&self, backup: &Path) -> (PathBuf, BackupRestored) {
        let fd = std::fs::File::open(backup).unwrap().into_raw_fd();
        let head = backup_read_head(fd, CAP).unwrap().expect("under the cap");
        let content = backup_import_parse(head, PASS.into(), self.phrase.clone()).unwrap();
        let dst = temp_dir("dst");
        let fd = std::fs::File::open(backup).unwrap().into_raw_fd();
        let restored =
            backup_import_apply_fd(dst.to_string_lossy().into_owned(), content, false, fd).unwrap();
        (dst, restored)
    }
}

fn restored_store(dst: &Path) -> min_store::Store {
    min_store::Store::open(
        min_ffi::account_store_path(dst, NAME, Some(DEK)).unwrap(),
        Some(DEK),
    )
    .unwrap()
}

fn dropped(store: &min_store::Store, file: &SealedFile) -> bool {
    store.file_info(&file.file_id).unwrap().unwrap().dropped
}

#[test]
fn files_go_round_and_open_under_the_restored_key() {
    let src = Source::new();
    let backup = src.export(true);
    let (dst, restored) = src.restore(&backup);
    assert_eq!(
        restored,
        BackupRestored {
            files: 1,
            missing: 1
        }
    );

    let store = restored_store(&dst);
    let read = store
        .file_read(&src.kept.file_id, 0, src.kept_plain.len() as u64)
        .unwrap();
    assert_eq!(read, src.kept_plain, "the file reads back whole");
    assert!(!dropped(&store, &src.kept));
    assert!(dropped(&store, &src.lost), "not delivered, marked dropped");
}

/// TASK-457: Saved's attachments go round a backup. A note cannot pull its
/// file again, so the backup is its only second copy: the note names the
/// held file and its picture lives in its row; both come back.
/// COUNTERFACTUAL: the same backup without the files keeps the note and its
/// picture but not the file, which the restore marks dropped: the arm shows
/// the test can see the file go missing.
struct RestoredNotes {
    store: min_store::Store,
    /// The file the source's note named, by id.
    file_id: [u8; 32],
    /// Its plaintext at the source.
    plain: Vec<u8>,
}

fn notes_after_a_restore(with_files: bool) -> RestoredNotes {
    let src = Source::new();
    let api = NodeApi::new(src.dir.to_string_lossy().into_owned(), Some(DEK.to_vec())).unwrap();
    api.saved_add_file(NAME.into(), "видео".into(), hex::encode(src.kept.file_id))
        .unwrap();
    let photo = min_ffi::Attachment {
        name: "webp".into(),
        bytes: vec![0xC3; 2048],
    };
    let pid = api
        .saved_add_inline(NAME.into(), String::new(), Some(photo.clone()), None, false)
        .unwrap();
    drop(api);
    let backup = src.export(with_files);
    let (dst, _) = src.restore(&backup);
    let restored = NodeApi::new(dst.to_string_lossy().into_owned(), Some(DEK.to_vec())).unwrap();
    let hist = restored.history(NAME.into(), 50).unwrap();
    assert_eq!(hist.len(), 2, "both notes come back");
    let got = restored
        .saved_attachment(NAME.into(), pid)
        .unwrap()
        .expect("the picture's note");
    assert_eq!(
        got.image_bytes,
        Some(photo.bytes),
        "the picture rides in the database"
    );
    let named = hist
        .iter()
        .find_map(|i| i.file_id_hex.clone())
        .expect("the file note comes back");
    assert_eq!(named, hex::encode(src.kept.file_id));
    RestoredNotes {
        store: restored_store(&dst),
        file_id: src.kept.file_id,
        plain: src.kept_plain.clone(),
    }
}

#[test]
fn a_notes_file_survives_a_backup_with_the_files() {
    let r = notes_after_a_restore(true);
    assert!(r.store.file_held(&r.file_id).unwrap());
    let read = r
        .store
        .file_read(&r.file_id, 0, r.plain.len() as u64)
        .unwrap();
    assert_eq!(read, r.plain, "the note's file reads back whole");
}

#[test]
fn counterfactual_a_backup_without_the_files_loses_the_notes_file() {
    let r = notes_after_a_restore(false);
    assert!(!r.store.file_held(&r.file_id).unwrap(), "marked dropped");
}

#[test]
fn without_the_files_every_file_is_marked_dropped() {
    let src = Source::new();
    let backup = src.export(false);
    let (dst, restored) = src.restore(&backup);
    assert_eq!(
        restored,
        BackupRestored {
            files: 0,
            missing: 2
        }
    );
    let store = restored_store(&dst);
    assert!(dropped(&store, &src.kept));
    let dir = files_dir_for(&min_ffi::account_store_path(&dst, NAME, Some(DEK)).unwrap());
    assert!(!sealed_file_path(&dir, &src.kept.file_id).exists());
}

#[test]
fn a_bare_mnb1_backup_still_restores_without_files() {
    let src = Source::new();
    let blob = backup_export(
        src.dir.to_string_lossy().into_owned(),
        NAME.into(),
        DEK.to_vec(),
        PASS.into(),
    )
    .unwrap();
    let backup = src.dir.join("bare.mnb1");
    std::fs::write(&backup, &blob).unwrap();
    let (dst, restored) = src.restore(&backup);
    assert_eq!(
        restored,
        BackupRestored {
            files: 0,
            missing: 2
        }
    );
    assert!(dropped(&restored_store(&dst), &src.kept));
}

#[test]
fn a_head_over_the_cap_is_refused_before_it_is_read() {
    let src = Source::new();
    let backup = src.export(true);
    let fd = std::fs::File::open(&backup).unwrap().into_raw_fd();
    assert_eq!(backup_read_head(fd, 64).unwrap(), None);
    let bare = src.dir.join("bare.mnb1");
    std::fs::write(&bare, vec![b'M', b'N', b'B', b'1', 0, 0]).unwrap();
    let fd = std::fs::File::open(&bare).unwrap().into_raw_fd();
    assert_eq!(backup_read_head(fd, 5).unwrap(), None, "a bare blob too");
    let fd = std::fs::File::open(&bare).unwrap().into_raw_fd();
    assert_eq!(backup_read_head(fd, 6).unwrap().map(|b| b.len()), Some(6));
}

#[test]
fn a_stream_cut_inside_a_file_restores_the_rest_and_drops_that_file() {
    let src = Source::new();
    let backup = src.export(true);
    let len = std::fs::metadata(&backup).unwrap().len();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&backup)
        .unwrap()
        .set_len(len - 1_000)
        .unwrap();
    let (dst, restored) = src.restore(&backup);
    assert_eq!(
        restored,
        BackupRestored {
            files: 0,
            missing: 2
        }
    );
    let dir = files_dir_for(&min_ffi::account_store_path(&dst, NAME, Some(DEK)).unwrap());
    let left: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert!(left.is_empty(), "no partial file left: {left:?}");
}
