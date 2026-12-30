// SPDX-License-Identifier: Apache-2.0
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use min_identity::ADDRESS_LEN;
use sha2::{Digest, Sha256};

use super::*;
use crate::erase::ChatMessage;
use crate::inbox::InboxInsertFull;
use crate::outbox::{OutboxInsertFull, PayloadKind};

const DEK: [u8; 32] = [0x44; 32];
const NOW: i64 = 1_800_000_000_000;
const CLAIM: UploadClaim = UploadClaim {
    put_key: [0x50; 32],
    pull_commit: [0x60; 32],
};

fn db_path(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "min-store-files-{tag}-{}-{n}.db",
        std::process::id()
    ))
}

/// Removes the database and its files directory when the test ends.
struct Scene {
    db: PathBuf,
    store: Store,
}

impl Scene {
    fn new(tag: &str) -> Self {
        let db = db_path(tag);
        let store = Store::open(&db, Some(DEK)).unwrap();
        Self { db, store }
    }

    fn dir(&self) -> PathBuf {
        files_dir_for(&self.db)
    }

    fn import(&self, plain: &[u8], name: &str) -> SealedFile {
        let sealed = seal_into_dir(&self.dir(), plain).unwrap();
        self.store
            .file_insert(&sealed, name, "application/octet-stream", NOW)
            .unwrap();
        sealed
    }
}

impl Drop for Scene {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.dir());
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let mut name = self.db.as_os_str().to_os_string();
            name.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(name));
        }
    }
}

fn plaintext(len: usize) -> Vec<u8> {
    let mut state = 0x2545_f491_4f6c_dd1du64;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

fn inbox_row<'a>(id: &'a [u8; 32], ts: f64) -> InboxInsertFull<'a> {
    InboxInsertFull {
        from_hash: [7; ADDRESS_LEN],
        title: None,
        content: b"see file",
        received_at_ms: NOW,
        expires_at_ms: None,
        reply_to: None,
        reply_quote: None,
        lxmf_timestamp_f64: Some(ts),
        image_bytes: None,
        image_type: None,
        file_name: None,
        file_bytes: None,
        msg_hash: None,
        file_id: Some(id),
        voice: false,
        attachments_dropped: 0,
    }
}

fn outbox_row<'a>(id: &'a [u8; 32], send_id: &'a str, ts: f64) -> OutboxInsertFull<'a> {
    OutboxInsertFull {
        send_id,
        dest_hash: [8; ADDRESS_LEN],
        payload: b"wire",
        payload_kind: PayloadKind::RawLxmf,
        title: None,
        content: b"see file",
        now_ms: NOW,
        expires_at_ms: None,
        reply_to: None,
        reply_quote: None,
        lxmf_timestamp_f64: Some(ts),
        image_bytes: None,
        image_type: None,
        file_name: None,
        file_bytes: None,
        file_id: Some(id),
        voice: false,
    }
}

fn sealed_on_disk(dir: &Path, id: &[u8; 32]) -> bool {
    sealed_path(dir, id).exists()
}

#[test]
fn files_dir_is_named_after_the_database_and_absent_in_memory() {
    assert_eq!(
        files_dir_for(Path::new("/x/messages.db")),
        PathBuf::from("/x/messages.db-files")
    );
    let store = Store::open_in_memory().unwrap();
    assert!(matches!(store.files_dir(), Err(StoreError::NoFilesDir)));
    assert_eq!(store.files_gc(NOW).unwrap(), 0);
}

#[test]
fn import_then_read_every_window_across_chunk_edges() {
    let scene = Scene::new("read");
    let chunk = FILE_CHUNK_LEN as usize;
    let plain = plaintext(3 * chunk + 123);
    let sealed = scene.import(&plain, "report.pdf");
    assert_eq!(sealed.size, plain.len() as u64);
    assert_eq!(
        sealed.content_hash,
        <[u8; 32]>::from(Sha256::digest(&plain))
    );

    let info = scene.store.file_info(&sealed.file_id).unwrap().unwrap();
    assert_eq!(info.name, "report.pdf");
    assert_eq!(info.mime, "application/octet-stream");
    assert_eq!(info.size, plain.len() as u64);
    assert_eq!(info.chunk_len, FILE_CHUNK_LEN);
    assert_eq!(info.content_hash, sealed.content_hash);

    for (offset, len) in [
        (0, plain.len()),
        (0, 1),
        (chunk - 1, 2),
        (chunk, chunk),
        (2 * chunk - 5, chunk + 10),
        (plain.len() - 1, 1),
        (plain.len(), 0),
    ] {
        let got = scene
            .store
            .file_read(&sealed.file_id, offset as u64, len as u64)
            .unwrap();
        assert_eq!(got, &plain[offset..offset + len], "{offset}+{len}");
    }
}

/// D5: what sits on disk opens only with the DEK: the sealed file holds no
/// run of the plaintext, and the row holds neither the key nor the name.
#[test]
fn nothing_on_disk_reads_without_the_dek() {
    let scene = Scene::new("at-rest");
    let plain = plaintext(100_000);
    let sealed = scene.import(&plain, "secret-name.txt");
    let disk = std::fs::read(sealed_path(&scene.dir(), &sealed.file_id)).unwrap();
    assert_eq!(
        disk.len() as u64,
        file_seal::sealed_len(plain.len() as u64, FILE_CHUNK_LEN)
    );
    assert!(!disk.windows(32).any(|w| w == &plain[1000..1032]));

    let (key, name): (Vec<u8>, Vec<u8>) = scene
        .store
        .conn
        .query_row(
            "SELECT file_key, name FROM files WHERE file_id = ?1",
            params![&sealed.file_id[..]],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!(min_crypto::at_rest::is_sealed(&key));
    assert!(!key.windows(32).any(|w| w == &sealed.file_key[..]));
    assert!(min_crypto::at_rest::is_sealed(&name));
    assert!(!name.windows(6).any(|w| w == b"secret"));
}

#[test]
fn reads_refuse_unknown_files_and_oversized_windows() {
    let scene = Scene::new("refuse");
    let sealed = scene.import(&plaintext(10), "a");
    assert!(matches!(
        scene.store.file_read(&[0; 32], 0, 1),
        Err(StoreError::FileNotFound)
    ));
    assert!(matches!(
        scene.store.file_read(&sealed.file_id, 0, FILE_READ_MAX + 1),
        Err(StoreError::FileReadTooLarge { .. })
    ));
    assert!(matches!(
        scene.store.file_read(&sealed.file_id, 5, 6),
        Err(StoreError::FileSeal(_))
    ));
    assert!(scene.store.file_info(&[0; 32]).unwrap().is_none());
}

/// A byte changed on disk is caught by the chunk's tag, not returned.
#[test]
fn a_tampered_file_fails_to_read() {
    let scene = Scene::new("tamper");
    let sealed = scene.import(&plaintext(1000), "a");
    let path = sealed_path(&scene.dir(), &sealed.file_id);
    let mut disk = std::fs::read(&path).unwrap();
    disk[10] ^= 1;
    std::fs::write(&path, disk).unwrap();
    assert!(matches!(
        scene.store.file_read(&sealed.file_id, 0, 10),
        Err(StoreError::FileSeal(_))
    ));
}

/// The file lives while a message that is not deleted names it: an inbox
/// copy and an outbox copy each hold it, and it goes with the last one.
#[test]
fn the_file_goes_with_its_last_live_message() {
    let scene = Scene::new("refs");
    let sealed = scene.import(&plaintext(5000), "a");
    let id = sealed.file_id;
    let later = NOW + UNREFERENCED_GRACE_MS + 1;
    scene
        .store
        .inbox_insert_full(inbox_row(&id, 1.0))
        .unwrap()
        .unwrap();
    scene
        .store
        .outbox_insert_full(outbox_row(&id, "sid-1", 2.0))
        .unwrap();

    assert_eq!(scene.store.files_gc(later).unwrap(), 0);
    // TASK-417: erasing a message drops its file at once, not at the sweep.
    scene
        .store
        .erase_direct([7; ADDRESS_LEN], &ChatMessage::ReceivedAt(1.0), false, NOW)
        .unwrap();
    assert!(
        scene.store.file_info(&id).unwrap().is_some(),
        "the outbox copy holds it"
    );
    assert_eq!(scene.store.files_gc(later).unwrap(), 0);
    assert!(sealed_on_disk(&scene.dir(), &id));

    scene
        .store
        .erase_direct([8; ADDRESS_LEN], &ChatMessage::SentAt(2.0), false, NOW)
        .unwrap();
    assert!(scene.store.file_info(&id).unwrap().is_none());
    assert!(!sealed_on_disk(&scene.dir(), &id));
}

/// A file sealed for a compose not yet sent is kept for the grace, then swept.
#[test]
fn an_unattached_file_is_kept_for_the_grace_then_swept() {
    let scene = Scene::new("grace");
    let sealed = scene.import(&plaintext(10), "a");
    assert_eq!(
        scene
            .store
            .files_gc(NOW + UNREFERENCED_GRACE_MS - 1)
            .unwrap(),
        0
    );
    assert!(sealed_on_disk(&scene.dir(), &sealed.file_id));
    assert_eq!(
        scene.store.files_gc(NOW + UNREFERENCED_GRACE_MS).unwrap(),
        1
    );
    assert!(!sealed_on_disk(&scene.dir(), &sealed.file_id));
}

#[test]
fn delete_if_unreferenced_spares_a_referenced_file() {
    let scene = Scene::new("delete");
    let held = scene.import(&plaintext(10), "held");
    let loose = scene.import(&plaintext(10), "loose");
    scene
        .store
        .outbox_insert_full(outbox_row(&held.file_id, "sid-h", 1.0))
        .unwrap();
    assert!(!scene
        .store
        .file_delete_if_unreferenced(&held.file_id)
        .unwrap());
    assert!(sealed_on_disk(&scene.dir(), &held.file_id));
    assert!(scene
        .store
        .file_delete_if_unreferenced(&loose.file_id)
        .unwrap());
    assert!(!sealed_on_disk(&scene.dir(), &loose.file_id));
    assert!(scene.store.file_info(&loose.file_id).unwrap().is_none());
    assert!(!scene
        .store
        .file_delete_if_unreferenced(&loose.file_id)
        .unwrap());
}

fn age(path: &Path, by: Duration) {
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(SystemTime::now() - by)
        .unwrap();
}

/// Files with no row (a crash between unlink and row, or mid-seal) are swept
/// once old; young ones may belong to a seal still running and stay, as do
/// files of another kind and files a row names.
#[test]
fn the_sweep_takes_old_rowless_files_only() {
    let scene = Scene::new("sweep");
    let kept = scene.import(&plaintext(10), "kept");
    scene
        .store
        .outbox_insert_full(outbox_row(&kept.file_id, "sid-k", 1.0))
        .unwrap();
    let dir = scene.dir();
    let old = Duration::from_millis(UNREFERENCED_GRACE_MS as u64 + 60_000);
    let orphan = dir.join(format!("{}.mnf", "ab".repeat(32)));
    let part = dir.join(format!("{}.part", "cd".repeat(32)));
    let young = dir.join(format!("{}.part", "ef".repeat(32)));
    let other = dir.join("notes.txt");
    for path in [&orphan, &part, &young, &other] {
        std::fs::write(path, b"x").unwrap();
    }
    for path in [&orphan, &part, &other, &sealed_path(&dir, &kept.file_id)] {
        age(path, old);
    }
    scene.store.files_gc(NOW).unwrap();
    assert!(!orphan.exists() && !part.exists(), "old rowless files go");
    assert!(young.exists(), "a young .part may be a seal in progress");
    assert!(other.exists(), "not ours to sweep");
    assert!(sealed_on_disk(&dir, &kept.file_id), "a row names it");
}

#[test]
fn a_locked_store_records_nothing() {
    let mut scene = Scene::new("locked");
    let sealed = seal_into_dir(&scene.dir(), &plaintext(10)[..]).unwrap();
    scene.store.lock();
    assert!(matches!(
        scene.store.file_insert(&sealed, "a", "b", NOW),
        Err(StoreError::Locked)
    ));
    let rows: i64 = scene
        .store
        .conn
        .query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows, 0);
}

/// A source that fails mid-file leaves no file behind, partial or whole.
#[test]
fn a_failed_seal_leaves_nothing() {
    struct Breaks(usize);
    impl Read for Breaks {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0 == 0 {
                return Err(std::io::Error::other("source broke"));
            }
            let n = buf.len().min(self.0);
            buf[..n].fill(1);
            self.0 -= n;
            Ok(n)
        }
    }
    let scene = Scene::new("broken");
    assert!(matches!(
        seal_into_dir(&scene.dir(), Breaks(200_000)),
        Err(StoreError::FileSeal(_))
    ));
    let left = std::fs::read_dir(scene.dir()).unwrap().count();
    assert_eq!(left, 0);
}

fn reference(id: u8, key: u8) -> SealedFile {
    SealedFile {
        file_id: [id; FILE_ID_LEN],
        file_key: Zeroizing::new([key; FILE_KEY_LEN]),
        size: 5_000_000,
        chunk_len: FILE_CHUNK_LEN,
        content_hash: [0xC0; 32],
    }
}

/// A peer's reference becomes a row with no content; the same reference
/// again (a message delivered twice) is accepted, a different file under the
/// same id is not, and the held row is left as it was.
#[test]
fn a_received_reference_is_recorded_once_and_never_replaced() {
    let scene = Scene::new("ref");
    let store = &scene.store;
    let first = reference(0xA1, 0x01);
    assert!(store
        .file_record_reference(&first, "doc.pdf", "application/pdf", NOW)
        .unwrap());
    let info = store.file_info(&first.file_id).unwrap().unwrap();
    assert_eq!(
        (info.name.as_str(), info.mime.as_str(), info.size),
        ("doc.pdf", "application/pdf", 5_000_000)
    );
    assert!(
        !sealed_path(&scene.dir(), &first.file_id).exists(),
        "no content yet"
    );

    assert!(
        store
            .file_record_reference(&first, "doc.pdf", "application/pdf", NOW + 1)
            .unwrap(),
        "the same file again is a duplicate delivery"
    );

    let mut refused = 0;
    let mut other_key = reference(0xA1, 0x02);
    let mut other_size = reference(0xA1, 0x01);
    other_size.size += 1;
    let mut other_hash = reference(0xA1, 0x01);
    other_hash.content_hash[0] ^= 1;
    for (what, other) in [
        ("key", &mut other_key),
        ("size", &mut other_size),
        ("hash", &mut other_hash),
    ] {
        assert!(
            !store
                .file_record_reference(other, "evil.pdf", "application/pdf", NOW)
                .unwrap(),
            "another {what} under a held id"
        );
        refused += 1;
    }
    assert_eq!(refused, 3, "execution note: every conflict ran");
    assert_eq!(
        *store.file_key(&first.file_id).unwrap().unwrap(),
        [0x01; FILE_KEY_LEN],
        "the held key stays"
    );
    assert_eq!(
        store.file_info(&first.file_id).unwrap().unwrap().name,
        "doc.pdf"
    );
}

#[test]
fn file_key_is_the_one_sealed_and_none_for_an_unknown_id() {
    let scene = Scene::new("key");
    let sealed = scene.import(b"hello", "h.txt");
    assert_eq!(
        *scene.store.file_key(&sealed.file_id).unwrap().unwrap(),
        *sealed.file_key
    );
    assert!(scene
        .store
        .file_key(&[0xEE; FILE_ID_LEN])
        .unwrap()
        .is_none());
}

/// TASK-332: every read path returns the reference and the voice mark the
/// row was written with, and a row without them reads none.
#[test]
fn message_rows_read_back_their_file_id_and_voice_mark() {
    let mut scene = Scene::new("rowmark");
    let id = [0x5A; 32];
    let mut voice_in = inbox_row(&id, 1.0);
    voice_in.voice = true;
    scene.store.inbox_insert_full(voice_in).unwrap();
    let mut plain_in = inbox_row(&id, 2.0);
    plain_in.file_id = None;
    scene.store.inbox_insert_full(plain_in).unwrap();
    let mut voice_out = outbox_row(&id, "s-voice", 1.0);
    voice_out.voice = true;
    scene.store.outbox_insert_full(voice_out).unwrap();
    let mut plain_out = outbox_row(&id, "s-plain", 2.0);
    plain_out.file_id = None;
    scene.store.outbox_insert_full(plain_out).unwrap();

    let mark = |ts: Option<f64>, file_id, voice| (ts, file_id, voice);
    let want_in = vec![
        mark(Some(2.0), None, false),
        mark(Some(1.0), Some(id), true),
    ];
    let inbox: Vec<_> = scene.store.inbox_list(10).unwrap();
    let inbox_lite: Vec<_> = scene.store.inbox_list_lite(10).unwrap();
    for (path, rows) in [("inbox_list", inbox), ("inbox_list_lite", inbox_lite)] {
        let got: Vec<_> = rows
            .iter()
            .map(|r| mark(r.lxmf_timestamp_f64, r.file_id, r.voice))
            .collect();
        assert_eq!(got, want_in, "{path}");
    }

    let by_send = |rows: Vec<crate::outbox::OutboxEntry>| {
        let mut got: Vec<_> = rows
            .into_iter()
            .map(|r| (r.send_id, r.file_id, r.voice))
            .collect();
        got.sort();
        got
    };
    let want_out = vec![
        (Some("s-plain".to_string()), None, false),
        (Some("s-voice".to_string()), Some(id), true),
    ];
    let one = |send_id| scene.store.outbox_get_by_send_id(send_id).unwrap().unwrap();
    let gets = vec![one("s-plain"), one("s-voice")];
    let paths = [
        ("outbox_get_by_send_id", by_send(gets)),
        ("outbox_list", by_send(scene.store.outbox_list(10).unwrap())),
        (
            "outbox_list_lite",
            by_send(scene.store.outbox_list_lite(10).unwrap()),
        ),
        (
            "outbox_claim_due",
            by_send(scene.store.outbox_claim_due(NOW + 1, 10).unwrap()),
        ),
    ];
    for (path, got) in &paths {
        assert_eq!(got, &want_out, "{path}");
    }
    assert_eq!(paths.len(), 4, "execution note: every outbox path ran");
}

/// A `file_id` of another width is an error, never a different id.
#[test]
fn a_stored_file_id_of_another_width_is_refused() {
    let scene = Scene::new("rowwidth");
    let id = [0x5A; 32];
    scene.store.inbox_insert_full(inbox_row(&id, 1.0)).unwrap();
    scene
        .store
        .conn
        .execute("UPDATE inbox SET file_id = x'5A5A'", [])
        .unwrap();
    assert!(scene.store.inbox_list_lite(10).is_err());
}

const PEER: [u8; ADDRESS_LEN] = [0x5E; ADDRESS_LEN];

/// TASK-333: a pull is recorded once per file, whoever offers it again, and
/// carries the size and chunk length of its file.
#[test]
fn a_pull_is_offered_once_and_reads_back_with_its_file() {
    let scene = Scene::new("pull-offer");
    let store = &scene.store;
    let held = reference(0xB1, 0x01);
    store
        .file_record_reference(&held, "big.bin", "application/octet-stream", NOW)
        .unwrap();
    assert!(store
        .file_transfer_offer(&held.file_id, &PEER, None, NOW)
        .unwrap());
    assert!(!store
        .file_transfer_offer(&held.file_id, &[0x11; ADDRESS_LEN], None, NOW + 1)
        .unwrap());
    let pull = store.file_transfer(&held.file_id).unwrap().unwrap();
    assert_eq!(
        pull,
        FileTransfer {
            file_id: held.file_id,
            peer: PEER,
            state: TransferState::Offered,
            next_segment: 0,
            slow_accepted: false,
            size: held.size,
            chunk_len: held.chunk_len,
            holder: None,
        }
    );
    assert!(store.file_transfer(&[0xEE; FILE_ID_LEN]).unwrap().is_none());
    // TASK-336: the holder named in the reference rides with the pull.
    let kept = reference(0xB2, 0x02);
    store
        .file_record_reference(&kept, "kept.bin", "application/octet-stream", NOW)
        .unwrap();
    let holder = TransferHolder {
        node: [0x9A; ADDRESS_LEN],
        pull_key: [0x9C; min_crypto::file_hold::HOLD_KEY_LEN],
    };
    assert!(store
        .file_transfer_offer(&kept.file_id, &PEER, Some(&holder), NOW)
        .unwrap());
    assert_eq!(
        store.file_transfer(&kept.file_id).unwrap().unwrap().holder,
        Some(holder)
    );
    let own = scene.import(&plaintext(10), "own");
    assert!(
        !store
            .file_transfer_offer(&own.file_id, &PEER, None, NOW)
            .unwrap(),
        "a file held whole is not pulled"
    );
    assert!(store.file_transfer(&own.file_id).unwrap().is_none());
    assert!(
        store
            .file_transfer_offer(&[0xEE; FILE_ID_LEN], &PEER, None, NOW)
            .is_err(),
        "a pull needs the file's row"
    );
}

/// Every transition the node makes, and the two it must not: progress
/// never moves back, and a finished pull stays finished.
#[test]
fn a_pull_moves_forward_only_and_stays_done() {
    let scene = Scene::new("pull-state");
    let store = &scene.store;
    let held = reference(0xB2, 0x01);
    store
        .file_record_reference(&held, "big.bin", "application/octet-stream", NOW)
        .unwrap();
    store
        .file_transfer_offer(&held.file_id, &PEER, None, NOW)
        .unwrap();
    let id = &held.file_id;
    let pending = |store: &Store| -> Vec<TransferState> {
        store
            .file_transfers_pending()
            .unwrap()
            .into_iter()
            .map(|t| t.state)
            .collect()
    };
    assert_eq!(pending(store), [TransferState::Offered]);

    assert!(store
        .file_transfer_set(id, TransferState::AskToDownload, NOW)
        .unwrap());
    assert!(pending(store).is_empty(), "waits for the tap");
    assert!(store.file_transfer_accept(id, false, NOW).unwrap());
    assert_eq!(pending(store), [TransferState::Downloading]);

    assert!(store.file_transfer_advance(id, 3, NOW).unwrap());
    assert!(
        !store.file_transfer_advance(id, 2, NOW).unwrap(),
        "no step back"
    );
    assert!(
        !store.file_transfer_advance(id, 3, NOW).unwrap(),
        "nor in place"
    );
    assert_eq!(store.file_transfer(id).unwrap().unwrap().next_segment, 3);
    assert!(store.file_transfer_restart(id, NOW).unwrap());
    assert_eq!(
        store.file_transfer(id).unwrap().unwrap().next_segment,
        0,
        "a lost partial file starts over"
    );
    assert!(store.file_transfer_advance(id, 3, NOW).unwrap());

    assert!(store
        .file_transfer_set(id, TransferState::AskSlow, NOW)
        .unwrap());
    assert!(pending(store).is_empty(), "waits for continue");
    assert!(store.file_transfer_accept(id, true, NOW).unwrap());
    assert!(store.file_transfer_accept(id, false, NOW).unwrap());
    let pull = store.file_transfer(id).unwrap().unwrap();
    assert_eq!(
        (pull.state, pull.slow_accepted),
        (TransferState::Downloading, true),
        "a later tap does not take the continue back"
    );

    assert!(store
        .file_transfer_set(id, TransferState::Done, NOW)
        .unwrap());
    assert!(!store
        .file_transfer_set(id, TransferState::Downloading, NOW)
        .unwrap());
    assert!(!store.file_transfer_accept(id, false, NOW).unwrap());
    assert_eq!(
        store.file_transfer(id).unwrap().unwrap().state,
        TransferState::Done
    );
    assert!(pending(store).is_empty());
}

/// TASK-334: the user's pause puts a running or waiting pull back to the
/// tap, keeps its progress, and leaves a finished or refused one alone.
#[test]
fn a_pull_pauses_back_to_the_tap_and_keeps_its_progress() {
    let scene = Scene::new("pull-pause");
    let store = &scene.store;
    let held = reference(0xB4, 0x01);
    store
        .file_record_reference(&held, "big.bin", "application/octet-stream", NOW)
        .unwrap();
    let id = &held.file_id;
    assert!(!store.file_transfer_pause(id, NOW).unwrap(), "no pull yet");
    store.file_transfer_offer(id, &PEER, None, NOW).unwrap();
    for running in [
        TransferState::Offered,
        TransferState::Downloading,
        TransferState::AskSlow,
    ] {
        assert!(store.file_transfer_set(id, running, NOW).unwrap());
        assert!(store.file_transfer_advance(id, 2, NOW).is_ok());
        assert!(store.file_transfer_pause(id, NOW).unwrap(), "{running:?}");
        let pull = store.file_transfer(id).unwrap().unwrap();
        assert_eq!(
            (pull.state, pull.next_segment),
            (TransferState::AskToDownload, 2),
            "paused from {running:?}"
        );
        assert!(store.file_transfers_pending().unwrap().is_empty());
    }
    assert!(
        !store.file_transfer_pause(id, NOW).unwrap(),
        "already waits for the tap"
    );
    assert!(store.file_transfer_accept(id, false, NOW).unwrap());
    assert_eq!(
        store.file_transfer(id).unwrap().unwrap().next_segment,
        2,
        "the tap resumes where the pause stopped"
    );
    for finished in [TransferState::Refused, TransferState::Done] {
        assert!(store.file_transfer_set(id, finished, NOW).unwrap());
        assert!(!store.file_transfer_pause(id, NOW).unwrap(), "{finished:?}");
        assert_eq!(store.file_transfer(id).unwrap().unwrap().state, finished);
    }
}

/// The pull and its partial file go with the file's row; until then the
/// sweep keeps an old `.pull` its row names and takes a rowless one.
#[test]
fn a_pull_and_its_partial_file_go_with_the_file() {
    let scene = Scene::new("pull-gc");
    let store = &scene.store;
    let held = reference(0xB3, 0x01);
    store
        .file_record_reference(&held, "big.bin", "application/octet-stream", NOW)
        .unwrap();
    store
        .file_transfer_offer(&held.file_id, &PEER, None, NOW)
        .unwrap();
    let dir = scene.dir();
    std::fs::create_dir_all(&dir).unwrap();
    let partial = pulling_file_path(&dir, &held.file_id);
    let rowless = pulling_file_path(&dir, &[0xCD; FILE_ID_LEN]);
    let old = Duration::from_millis(UNREFERENCED_GRACE_MS as u64 + 60_000);
    for path in [&partial, &rowless] {
        std::fs::write(path, b"segment").unwrap();
        age(path, old);
    }
    assert_eq!(partial.extension().and_then(|e| e.to_str()), Some("pull"));
    assert_eq!(
        sealed_file_path(&dir, &held.file_id),
        sealed_path(&dir, &held.file_id)
    );

    assert_eq!(store.files_gc(NOW).unwrap(), 0, "within the grace");
    assert!(partial.exists(), "its row names it");
    assert!(!rowless.exists(), "no row names it");

    assert_eq!(store.files_gc(NOW + UNREFERENCED_GRACE_MS).unwrap(), 1);
    assert!(!partial.exists(), "gone with its row");
    assert!(
        store.file_transfer(&held.file_id).unwrap().is_none(),
        "the pull row cascades"
    );
}

/// The right to pull: this device sent the file to that address in a
/// message not deleted.
#[test]
fn a_file_is_served_only_to_whom_it_was_sent() {
    let scene = Scene::new("pull-right");
    let store = &scene.store;
    let sent = scene.import(&plaintext(10), "a");
    let unsent = scene.import(&plaintext(11), "b");
    store
        .outbox_insert_full(outbox_row(&sent.file_id, "sid-s", 1.0))
        .unwrap();
    let to = [8; ADDRESS_LEN];
    let cases = [
        ("sent to them", &sent.file_id, to, true),
        ("another address", &sent.file_id, [9; ADDRESS_LEN], false),
        ("a file never sent", &unsent.file_id, to, false),
        ("an unknown id", &[0xEE; FILE_ID_LEN], to, false),
    ];
    for (what, id, dest, want) in cases {
        assert_eq!(store.file_sent_to(id, &dest).unwrap(), want, "{what}");
    }
    store
        .erase_direct(to, &ChatMessage::SentAt(1.0), false, NOW)
        .unwrap();
    assert!(
        !store.file_sent_to(&sent.file_id, &to).unwrap(),
        "a deleted message gives no right"
    );
}

// TASK-338: storage management.

const HOLD_CUTOFF: i64 = NOW - 1;
const LATER: i64 = NOW + 10_000;
const SENT_TO: [u8; ADDRESS_LEN] = [8; ADDRESS_LEN];
const SENT_BY: [u8; ADDRESS_LEN] = [7; ADDRESS_LEN];

/// A file `SENT_BY` sent and this device pulled whole, its content on disk.
fn pulled(scene: &Scene, id: u8, ts: f64) -> SealedFile {
    let store = &scene.store;
    let held = reference(id, 0x01);
    store
        .file_record_reference(&held, "got.bin", "application/octet-stream", NOW)
        .unwrap();
    store
        .file_transfer_offer(&held.file_id, &SENT_BY, None, NOW)
        .unwrap();
    store.file_transfer_advance(&held.file_id, 3, NOW).unwrap();
    store
        .file_transfer_set(&held.file_id, TransferState::Done, NOW)
        .unwrap();
    std::fs::create_dir_all(scene.dir()).unwrap();
    std::fs::write(sealed_path(&scene.dir(), &held.file_id), b"sealed").unwrap();
    store
        .inbox_insert_full(inbox_row(&held.file_id, ts))
        .unwrap()
        .unwrap();
    held
}

/// A file this device sealed and sent to `SENT_TO`.
fn sent(scene: &Scene, len: usize, send_id: &str, ts: f64) -> SealedFile {
    let sealed = scene.import(&plaintext(len), "sent.bin");
    scene
        .store
        .outbox_insert_full(outbox_row(&sealed.file_id, send_id, ts))
        .unwrap();
    sealed
}

fn tally(bytes: u64, files: u64) -> FilesTally {
    FilesTally { bytes, files }
}

/// TASK-813 step 2: kinds where only `received` files of an untyped
/// (`application/octet-stream`) kind are counted.
fn other_only(received: FilesTally) -> [KindTally; FILE_KINDS] {
    let mut kinds = [KindTally::default(); FILE_KINDS];
    kinds[FileKind::Other.index()].received = received;
    kinds
}

/// AC #2, the store's half: "downloaded" counts only from the peer the file
/// went to. Anyone else's claim, or a claim about a file never sent, is
/// refused, so it cannot unpin anything.
#[test]
fn an_ack_counts_only_from_whom_the_file_went() {
    let scene = Scene::new("ack");
    let store = &scene.store;
    let out = sent(&scene, 10, "sid-a", 1.0);
    let kept = scene.import(&plaintext(11), "never sent");
    assert!(!store
        .file_ack_record(&out.file_id, &[9; ADDRESS_LEN], NOW)
        .unwrap());
    assert!(!store.file_ack_record(&kept.file_id, &SENT_TO, NOW).unwrap());
    assert!(!store
        .file_ack_record(&[0xEE; FILE_ID_LEN], &SENT_TO, NOW)
        .unwrap());
    assert!(!store.file_acked(&out.file_id).unwrap());
    assert!(store.file_ack_record(&out.file_id, &SENT_TO, NOW).unwrap());
    assert!(
        !store
            .file_ack_record(&out.file_id, &SENT_TO, NOW + 1)
            .unwrap(),
        "once"
    );
    assert!(store.file_acked(&out.file_id).unwrap());
    assert!(!store.file_acked(&kept.file_id).unwrap());
}

/// Held files count per chat; a sent file is pinned until its recipient
/// acknowledges it or the hold passes; a pull not done holds nothing.
#[test]
fn usage_counts_held_files_and_pins_unacknowledged_sends() {
    let scene = Scene::new("usage");
    let store = &scene.store;
    let out = sent(&scene, 1000, "sid-u", 1.0);
    let got = pulled(&scene, 0xD1, 2.0);
    let waiting = reference(0xD2, 0x01);
    store
        .file_record_reference(&waiting, "later.bin", "application/octet-stream", NOW)
        .unwrap();
    store
        .file_transfer_offer(&waiting.file_id, &SENT_BY, None, NOW)
        .unwrap();
    store
        .inbox_insert_full(inbox_row(&waiting.file_id, 3.0))
        .unwrap()
        .unwrap();

    let usage = store.files_usage(HOLD_CUTOFF).unwrap();
    assert_eq!(usage.held, tally(1000 + got.size, 2));
    assert_eq!(usage.pinned, tally(1000, 1));
    assert_eq!(
        usage.chats,
        vec![
            ChatFilesUsage {
                peer: SENT_BY,
                held: tally(got.size, 1),
                pinned: tally(0, 0),
                received: tally(got.size, 1),
                sent: tally(0, 0),
                kinds: other_only(tally(got.size, 1)),
            },
            ChatFilesUsage {
                peer: SENT_TO,
                held: tally(1000, 1),
                pinned: tally(1000, 1),
                received: tally(0, 0),
                sent: tally(0, 0),
                kinds: Default::default(),
            },
        ]
    );

    let past_hold = store.files_usage(NOW).unwrap();
    assert_eq!(past_hold.pinned, tally(0, 0), "the hold has passed");
    store.file_ack_record(&out.file_id, &SENT_TO, NOW).unwrap();
    let acked = store.files_usage(HOLD_CUTOFF).unwrap();
    assert_eq!(acked.pinned, tally(0, 0), "the recipient has it");
    assert_eq!(acked.held, usage.held);
}

/// TASK-336: a file a propagation node holds for its recipient is not
/// pinned for that recipient; one only named, uploading, or refused still is.
#[test]
fn a_file_the_node_holds_is_not_pinned_for_its_recipient() {
    let scene = Scene::new("held-on-node");
    let store = &scene.store;
    let out = sent(&scene, 1000, "sid-n", 1.0);
    let node = [0x9A; ADDRESS_LEN];
    let pinned = || store.files_usage(HOLD_CUTOFF).unwrap().pinned;
    assert!(store
        .file_upload_add(&out.file_id, &SENT_TO, &node, &CLAIM, NOW)
        .unwrap());
    assert_eq!(pinned(), tally(1000, 1), "named only");
    assert!(store.file_upload_start(&out.file_id, NOW).unwrap());
    assert_eq!(pinned(), tally(1000, 1), "uploading");
    assert!(store
        .file_upload_set(&out.file_id, UploadState::OnNode, NOW)
        .unwrap());
    assert_eq!(pinned(), tally(0, 0), "the node holds it");
    let freed = store
        .files_drop(DropScope::Unpinned, None, HOLD_CUTOFF, NOW)
        .unwrap();
    assert_eq!(freed, tally(1000, 1), "clearing takes it");
}

/// The same file sent to another recipient stays pinned for that one: the
/// node holds it only for the recipient the upload named.
#[test]
fn a_file_the_node_holds_for_another_recipient_stays_pinned() {
    let scene = Scene::new("held-for-other");
    let store = &scene.store;
    let out = sent(&scene, 1000, "sid-o", 1.0);
    store
        .file_upload_add(
            &out.file_id,
            &[0x0E; ADDRESS_LEN],
            &[0x9A; ADDRESS_LEN],
            &CLAIM,
            NOW,
        )
        .unwrap();
    store.file_upload_start(&out.file_id, NOW).unwrap();
    store
        .file_upload_set(&out.file_id, UploadState::OnNode, NOW)
        .unwrap();
    assert_eq!(
        store.files_usage(HOLD_CUTOFF).unwrap().pinned,
        tally(1000, 1)
    );
}

/// "Clear cache" spares a pinned file; "free anyway" takes it. A dropped
/// file keeps its row, reads as not found, and a peer's file goes back to
/// the tap with its pull from the start; pulling it again makes it held.
#[test]
fn clearing_spares_pinned_files_and_free_anyway_takes_them() {
    let scene = Scene::new("drop");
    let store = &scene.store;
    let out = sent(&scene, 1000, "sid-d", 1.0);
    let got = pulled(&scene, 0xD3, 2.0);
    let dir = scene.dir();

    let freed = store
        .files_drop(DropScope::Unpinned, None, HOLD_CUTOFF, NOW)
        .unwrap();
    assert_eq!(freed, tally(got.size, 1));
    assert!(sealed_on_disk(&dir, &out.file_id), "pinned: kept");
    assert!(!sealed_on_disk(&dir, &got.file_id));
    let info = store.file_info(&got.file_id).unwrap().unwrap();
    assert!(info.dropped);
    assert!(matches!(
        store.file_read(&got.file_id, 0, 1),
        Err(StoreError::FileNotFound)
    ));
    let pull = store.file_transfer(&got.file_id).unwrap().unwrap();
    assert_eq!(pull.state, TransferState::AskToDownload);
    assert_eq!(pull.next_segment, 0);
    assert_eq!(
        store
            .files_drop(DropScope::Unpinned, None, HOLD_CUTOFF, NOW)
            .unwrap(),
        tally(0, 0),
        "nothing held is left to clear"
    );

    let freed = store
        .files_drop(DropScope::All, None, HOLD_CUTOFF, NOW)
        .unwrap();
    assert_eq!(freed, tally(1000, 1));
    assert!(!sealed_on_disk(&dir, &out.file_id));
    assert!(store.file_info(&out.file_id).unwrap().unwrap().dropped);
    assert!(store.file_transfer(&out.file_id).unwrap().is_none());
    assert_eq!(
        store.files_usage(HOLD_CUTOFF).unwrap(),
        FilesUsage::default()
    );

    store
        .file_transfer_accept(&got.file_id, false, LATER)
        .unwrap();
    store
        .file_transfer_set(&got.file_id, TransferState::Done, LATER)
        .unwrap();
    assert!(!store.file_info(&got.file_id).unwrap().unwrap().dropped);
    assert_eq!(
        store.files_usage(HOLD_CUTOFF).unwrap().held,
        tally(got.size, 1)
    );
    assert_eq!(
        store
            .files_drop(DropScope::HeldSince(LATER - 1), None, HOLD_CUTOFF, LATER)
            .unwrap(),
        tally(0, 0),
        "pulled again: its keep period starts over"
    );
}

/// The keep-files period takes unpinned received files held since its
/// cutoff, and TASK-813 no sent one; a chat's clear takes that chat's
/// files only.
#[test]
fn the_keep_period_and_a_chat_clear_take_only_their_files() {
    let scene = Scene::new("keep");
    let store = &scene.store;
    let got = pulled(&scene, 0xD4, 1.0);
    let out = sent(&scene, 1000, "sid-k", 2.0);
    store.file_ack_record(&out.file_id, &SENT_TO, NOW).unwrap();

    assert_eq!(
        store
            .files_drop(DropScope::HeldSince(NOW - 1), None, HOLD_CUTOFF, NOW)
            .unwrap(),
        tally(0, 0),
        "recorded after the cutoff"
    );
    assert_eq!(
        store
            .files_drop(DropScope::Unpinned, Some(&SENT_BY), HOLD_CUTOFF, NOW)
            .unwrap(),
        tally(got.size, 1)
    );
    assert!(sealed_on_disk(&scene.dir(), &out.file_id), "another chat");
    assert_eq!(
        store
            .files_drop(DropScope::HeldSince(NOW), None, HOLD_CUTOFF, NOW)
            .unwrap(),
        tally(0, 0),
        "TASK-813: sent, so kept though acknowledged"
    );
}

/// A crash between the row marked dropped and the unlink leaves a file no
/// read opens; the sweep removes it once old.
#[test]
fn the_sweep_takes_a_dropped_files_leftover() {
    let scene = Scene::new("drop-sweep");
    let store = &scene.store;
    let got = pulled(&scene, 0xD5, 1.0);
    store
        .conn
        .execute(
            "UPDATE files SET dropped_at_ms = ?2 WHERE file_id = ?1",
            params![&got.file_id[..], NOW],
        )
        .unwrap();
    let path = sealed_path(&scene.dir(), &got.file_id);
    age(
        &path,
        Duration::from_millis(UNREFERENCED_GRACE_MS as u64 + 60_000),
    );
    store.files_gc(NOW).unwrap();
    assert!(!path.exists());
    assert!(
        store.file_info(&got.file_id).unwrap().is_some(),
        "the row stays"
    );
}

/// AC #3, the store's half: a backup carries the files whose content is
/// here, each with the length its sealed file must have. A dropped file and
/// a pull not yet done are not carried.
#[test]
fn held_files_list_the_content_here_with_its_sealed_length() {
    let scene = Scene::new("held-list");
    let store = &scene.store;
    let mine = sent(&scene, 70_000, "s1", 1.0);
    let got = pulled(&scene, 0xA1, 2.0);
    let gone = pulled(&scene, 0xA2, 3.0);
    store
        .files_drop(DropScope::All, Some(&SENT_BY), HOLD_CUTOFF, NOW)
        .unwrap();
    let got_again = pulled(&scene, 0xA3, 4.0);
    let pulling = reference(0xA4, 0x01);
    store
        .file_record_reference(&pulling, "half.bin", "application/octet-stream", NOW)
        .unwrap();
    store
        .file_transfer_offer(&pulling.file_id, &SENT_BY, None, NOW)
        .unwrap();

    let mut held = store.files_held().unwrap();
    held.sort_by_key(|h| h.file_id);
    let mut want = vec![
        HeldFile {
            file_id: mine.file_id,
            sealed_len: file_seal::sealed_len(70_000, FILE_CHUNK_LEN),
        },
        HeldFile {
            file_id: got_again.file_id,
            sealed_len: file_seal::sealed_len(5_000_000, FILE_CHUNK_LEN),
        },
    ];
    want.sort_by_key(|h| h.file_id);
    assert_eq!(held, want);
    assert!(!held
        .iter()
        .any(|h| h.file_id == got.file_id || h.file_id == gone.file_id));
}

/// A restore without the files, or with some lost: the rows say the content
/// is here and the disk does not have it. Marking them dropped turns a
/// peer's file back into a tap to download it, and leaves the rest alone.
#[test]
fn a_held_file_missing_from_disk_is_marked_dropped() {
    let scene = Scene::new("mark-missing");
    let store = &scene.store;
    let mine = sent(&scene, 1_000, "s1", 1.0);
    let got = pulled(&scene, 0xB1, 2.0);
    let kept = pulled(&scene, 0xB2, 3.0);
    std::fs::remove_file(sealed_path(&scene.dir(), &mine.file_id)).unwrap();
    std::fs::remove_file(sealed_path(&scene.dir(), &got.file_id)).unwrap();

    assert_eq!(store.files_mark_missing(LATER).unwrap(), 2);
    assert!(store.file_info(&mine.file_id).unwrap().unwrap().dropped);
    assert!(store.file_info(&got.file_id).unwrap().unwrap().dropped);
    assert!(!store.file_info(&kept.file_id).unwrap().unwrap().dropped);
    let t = store.file_transfer(&got.file_id).unwrap().unwrap();
    assert_eq!((t.state, t.next_segment), (TransferState::AskToDownload, 0));
    assert_eq!(store.files_mark_missing(LATER).unwrap(), 0, "once");
}

#[test]
fn a_preview_reads_back_sealed_and_only_for_a_known_file() {
    let scene = Scene::new("preview");
    let sealed = scene.import(&plaintext(10), "clip.mp4");
    assert_eq!(
        scene
            .store
            .file_info(&sealed.file_id)
            .unwrap()
            .unwrap()
            .preview,
        None
    );

    let preview = StoredPreview {
        duration_ms: 61_500,
        image: vec![0x5A; 900],
    };
    assert!(scene
        .store
        .file_set_preview(&sealed.file_id, &preview)
        .unwrap());
    let info = scene.store.file_info(&sealed.file_id).unwrap().unwrap();
    assert_eq!(info.preview, Some(preview.clone()));

    let stored: Vec<u8> = scene
        .store
        .conn
        .query_row(
            "SELECT preview FROM files WHERE file_id = ?1",
            params![&sealed.file_id[..]],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        !stored.windows(16).any(|w| w == [0x5A; 16]),
        "the image is sealed at rest"
    );
    assert!(!scene.store.file_set_preview(&[9; 32], &preview).unwrap());
}

// ── TASK-457: a file a note or a forward names ─────────────────────

/// This device's own delivery address: the Saved chat.
const SAVED: [u8; ADDRESS_LEN] = [0x5E; ADDRESS_LEN];
/// A second chat the file was forwarded to.
const FORWARDED_TO: [u8; ADDRESS_LEN] = [0x0F; ADDRESS_LEN];

/// A note in Saved that names `id`, as forwarding to Saved writes it.
fn note(scene: &Scene, id: &[u8; FILE_ID_LEN], send_id: &str) {
    scene
        .store
        .outbox_insert_note(crate::outbox::NoteInsert {
            send_id,
            dest_hash: SAVED,
            now_ms: NOW,
            file_id: Some(id),
            ..Default::default()
        })
        .unwrap();
}

/// What names a pulled file besides the message of the chat it came in.
#[derive(Clone, Copy)]
enum AlsoNamedBy {
    Nothing,
    Note,
    ForwardToAnotherChat,
}

/// The chat the file came in is deleted, then the sweep runs well past the
/// grace. `true` when the file outlives it.
fn outlives_its_chat(also: AlsoNamedBy) -> bool {
    let mut scene = Scene::new("fwd-del");
    let got = pulled(&scene, 0xE1, 1.0);
    match also {
        AlsoNamedBy::Nothing => {}
        AlsoNamedBy::Note => note(&scene, &got.file_id, "note-1"),
        AlsoNamedBy::ForwardToAnotherChat => {
            let mut row = outbox_row(&got.file_id, "sid-fwd", 2.0);
            row.dest_hash = FORWARDED_TO;
            scene.store.outbox_insert_full(row).unwrap();
        }
    }
    scene.store.forget_contact(&SENT_BY).unwrap();
    scene
        .store
        .files_gc(NOW + UNREFERENCED_GRACE_MS + 1)
        .unwrap();
    let on_disk = sealed_on_disk(&scene.dir(), &got.file_id);
    assert_eq!(
        on_disk,
        scene.store.file_info(&got.file_id).unwrap().is_some(),
        "the row and the content go together"
    );
    on_disk
}

/// ARM "NOTHING ELSE": deleting the chat takes its file. Without it the two
/// arms below could not tell a kept file from a sweep that never ran.
#[test]
fn arm_a_file_only_its_chat_names_goes_with_the_chat() {
    assert!(!outlives_its_chat(AlsoNamedBy::Nothing));
}

/// ARM "NOTE": a note naming the file keeps it after the chat is deleted.
#[test]
fn arm_a_file_a_note_names_outlives_the_chat_it_came_in() {
    assert!(outlives_its_chat(AlsoNamedBy::Note));
}

/// ARM "FORWARD": a forward to another chat keeps it as well.
#[test]
fn arm_a_file_forwarded_to_another_chat_outlives_the_first() {
    assert!(outlives_its_chat(AlsoNamedBy::ForwardToAnotherChat));
}

/// Deleting the one message the file came in, rather than the chat, spares
/// it too: the erase drops a file at once only when nothing else names it.
#[test]
fn erasing_the_message_spares_a_file_a_note_names() {
    let scene = Scene::new("fwd-erase");
    let got = pulled(&scene, 0xE2, 1.0);
    note(&scene, &got.file_id, "note-1");
    scene
        .store
        .erase_direct(SENT_BY, &ChatMessage::ReceivedAt(1.0), false, NOW)
        .unwrap();
    assert!(sealed_on_disk(&scene.dir(), &got.file_id));
    assert!(scene.store.outbox_delete_local("note-1").unwrap());
    scene
        .store
        .files_gc(NOW + UNREFERENCED_GRACE_MS + 1)
        .unwrap();
    assert!(
        !sealed_on_disk(&scene.dir(), &got.file_id),
        "the note was the last reference"
    );
}

/// Who names a file this device sealed, once the hold has passed.
#[derive(Clone, Copy)]
enum NamedBy {
    /// A note in Saved.
    Note,
    /// A message to `SENT_TO`, who said it has the file.
    AcknowledgedSend,
}

/// A drop under `scope` and `peer` with the hold over. `true` when the
/// file's content is still on disk.
fn kept_by_a_drop(named_by: NamedBy, scope: DropScope, peer: Option<&[u8; ADDRESS_LEN]>) -> bool {
    let scene = Scene::new("note-keep");
    let file = scene.import(&plaintext(1000), "photo.jpg");
    match named_by {
        NamedBy::Note => note(&scene, &file.file_id, "note-k"),
        NamedBy::AcknowledgedSend => {
            scene
                .store
                .outbox_insert_full(outbox_row(&file.file_id, "sid-k", 1.0))
                .unwrap();
            assert!(scene
                .store
                .file_ack_record(&file.file_id, &SENT_TO, NOW)
                .unwrap());
        }
    }
    scene.store.files_drop(scope, peer, NOW, NOW).unwrap();
    sealed_on_disk(&scene.dir(), &file.file_id)
}

/// Deleting the files of chats spares a note's file: a note cannot pull
/// its file again. COUNTERFACTUAL: the same file, named by a send its
/// recipient acknowledged, is dropped by the same calls.
#[test]
fn deleting_chat_files_spares_a_notes_file() {
    for scope in [DropScope::Unpinned, DropScope::Sent] {
        assert!(kept_by_a_drop(NamedBy::Note, scope, None), "{scope:?}");
        assert!(
            !kept_by_a_drop(NamedBy::AcknowledgedSend, scope, None),
            "counterfactual {scope:?}"
        );
    }
    assert!(
        kept_by_a_drop(NamedBy::Note, DropScope::Unpinned, Some(&SAVED)),
        "deleting the Saved chat's files"
    );
}

/// The keep-files period spares a received file a note names.
/// COUNTERFACTUAL: the same file with no note goes.
#[test]
fn the_keep_period_spares_a_received_file_a_note_names() {
    let kept = |with_note: bool| {
        let scene = Scene::new("note-keep-rx");
        let got = pulled(&scene, 0xE6, 1.0);
        if with_note {
            note(&scene, &got.file_id, "note-rx");
        }
        scene
            .store
            .files_drop(DropScope::HeldSince(NOW), None, NOW, NOW)
            .unwrap();
        sealed_on_disk(&scene.dir(), &got.file_id)
    };
    assert!(kept(true));
    assert!(!kept(false), "counterfactual");
}

/// "Free anyway" takes a note's file too: the user asked for everything.
#[test]
fn free_anyway_takes_a_notes_file() {
    assert!(!kept_by_a_drop(NamedBy::Note, DropScope::All, None));
}

/// Clearing the cache of the chat a file came in spares it while a note
/// names it.
#[test]
fn clearing_the_source_chat_spares_a_file_a_note_names() {
    let scene = Scene::new("note-chat-clear");
    let got = pulled(&scene, 0xE3, 1.0);
    note(&scene, &got.file_id, "note-c");
    let freed = scene
        .store
        .files_drop(DropScope::Unpinned, Some(&SENT_BY), HOLD_CUTOFF, NOW)
        .unwrap();
    assert_eq!(freed, tally(0, 0));
    assert!(sealed_on_disk(&scene.dir(), &got.file_id));
}

/// A note's file does not count as pinned, even while the note is younger
/// than the hold: pinned is what waits for a peer, and a note waits for none.
#[test]
fn a_notes_file_is_held_but_not_pinned() {
    let scene = Scene::new("note-usage");
    let file = scene.import(&plaintext(700), "n.bin");
    note(&scene, &file.file_id, "note-u");
    let usage = scene.store.files_usage(HOLD_CUTOFF).unwrap();
    assert_eq!(usage.held, tally(700, 1));
    assert_eq!(usage.pinned, tally(0, 0));
}

/// `file_held`: the content is here; a dropped file, a pull not done or an
/// unknown id are not.
#[test]
fn file_held_answers_for_the_content_here() {
    let scene = Scene::new("held-one");
    let store = &scene.store;
    let own = scene.import(&plaintext(10), "own");
    let got = pulled(&scene, 0xE4, 1.0);
    let waiting = reference(0xE5, 0x01);
    store
        .file_record_reference(&waiting, "later.bin", "application/octet-stream", NOW)
        .unwrap();
    store
        .file_transfer_offer(&waiting.file_id, &SENT_BY, None, NOW)
        .unwrap();
    assert!(store.file_held(&own.file_id).unwrap());
    assert!(store.file_held(&got.file_id).unwrap());
    assert!(!store.file_held(&waiting.file_id).unwrap(), "pull not done");
    assert!(!store.file_held(&[0xEE; FILE_ID_LEN]).unwrap(), "unknown");
    store
        .files_drop(DropScope::All, None, HOLD_CUTOFF, NOW)
        .unwrap();
    assert!(!store.file_held(&own.file_id).unwrap(), "dropped");
}

/// TASK-484: a locked store opens no file key, but keeps the copy sealed
/// to the identity and lets the pull advance; the copy goes when its pull
/// is done or refused, and every copy goes at the unlock.
#[test]
fn a_file_key_copy_opens_under_lock_until_the_pull_ends() {
    let mut scene = Scene::new("key-copy");
    let pulls = [0xC1, 0xC2, 0xC3].map(|id| {
        let held = reference(id, id);
        scene
            .store
            .file_record_reference(&held, "big.bin", "application/octet-stream", NOW)
            .unwrap();
        scene
            .store
            .file_transfer_offer(&held.file_id, &PEER, None, NOW)
            .unwrap();
        held.file_id
    });
    let [done, refused, kept] = pulls;
    for id in &pulls {
        let copy = [id[0]; 48];
        assert!(scene.store.file_transfer_key_copy_set(id, &copy).unwrap());
    }
    assert!(
        !scene
            .store
            .file_transfer_key_copy_set(&[0xEE; FILE_ID_LEN], &[1; 48])
            .unwrap(),
        "no pull, no copy"
    );
    scene.store.lock();
    let store = &scene.store;
    assert!(matches!(store.file_key(&done), Err(StoreError::Locked)));
    assert_eq!(
        store.file_transfer_key_copy(&done).unwrap(),
        Some(vec![0xC1; 48]),
        "the copy opens without the DEK"
    );
    assert!(store
        .file_transfer_set(&done, TransferState::Downloading, NOW)
        .unwrap());
    assert!(store.file_transfer_advance(&done, 3, NOW).unwrap());
    assert_eq!(store.file_transfer(&done).unwrap().unwrap().next_segment, 3);
    assert!(store
        .file_transfer_set(&done, TransferState::Done, NOW)
        .unwrap());
    assert!(store
        .file_transfer_set(&refused, TransferState::Refused, NOW)
        .unwrap());
    assert_eq!(store.file_transfer_key_copy(&done).unwrap(), None, "done");
    assert_eq!(
        store.file_transfer_key_copy(&refused).unwrap(),
        None,
        "refused"
    );
    assert_eq!(
        store.file_transfer_key_copy(&kept).unwrap(),
        Some(vec![0xC3; 48]),
        "a pull that goes on keeps its copy"
    );
    assert!(
        !store.file_transfer_key_copy_set(&done, &[1; 48]).unwrap(),
        "an ended pull takes no copy"
    );
    scene.store.unlock(DEK);
    assert!(scene.store.file_transfer_key_copies_held().unwrap());
    assert_eq!(scene.store.file_transfer_key_copies_clear().unwrap(), 1);
    assert_eq!(scene.store.file_transfer_key_copy(&kept).unwrap(), None);
    assert!(!scene.store.file_transfer_key_copies_held().unwrap());
}

/// TASK-484 review: a copy is for a pull that runs on its own. A pull
/// paused, or waiting for the user's word, drops it; one that starts over
/// from segment 0 keeps it, since a locked download still needs it.
#[test]
fn a_waiting_pull_drops_its_key_copy() {
    let mut scene = Scene::new("key-copy-wait");
    let pulls = [0xD1, 0xD2, 0xD3, 0xD4].map(|id| {
        let held = reference(id, id);
        scene
            .store
            .file_record_reference(&held, "big.bin", "application/octet-stream", NOW)
            .unwrap();
        scene
            .store
            .file_transfer_offer(&held.file_id, &PEER, None, NOW)
            .unwrap();
        assert!(scene
            .store
            .file_transfer_key_copy_set(&held.file_id, &[id; 48])
            .unwrap());
        held.file_id
    });
    let [paused, slow, tap, restarted] = pulls;
    scene.store.lock();
    let store = &scene.store;
    assert!(store.file_transfer_pause(&paused, NOW).unwrap());
    assert!(store
        .file_transfer_set(&slow, TransferState::AskSlow, NOW)
        .unwrap());
    assert!(store
        .file_transfer_set(&tap, TransferState::AskToDownload, NOW)
        .unwrap());
    assert!(store
        .file_transfer_set(&restarted, TransferState::Downloading, NOW)
        .unwrap());
    assert!(store.file_transfer_restart(&restarted, NOW).unwrap());
    for (id, what) in [(paused, "paused"), (slow, "asks slow"), (tap, "asks tap")] {
        assert_eq!(store.file_transfer_key_copy(&id).unwrap(), None, "{what}");
    }
    assert_eq!(
        store.file_transfer_key_copy(&restarted).unwrap(),
        Some(vec![0xD4; 48]),
        "a restart goes on downloading"
    );
}

/// TASK-770: under the lock a file whose reference waits in the spool is
/// pulled with no row; the sweep leaves its partial and sealed files until
/// the unlock, when the drain writes the row. The control is the same store
/// unlocked: the sweep takes both.
#[test]
fn a_locked_store_sweeps_no_rowless_file() {
    let mut scene = Scene::new("sweep-locked");
    let dir = scene.dir();
    std::fs::create_dir_all(&dir).unwrap();
    let old = Duration::from_millis(UNREFERENCED_GRACE_MS as u64 + 60_000);
    let pulling = pulling_file_path(&dir, &[0x77; FILE_ID_LEN]);
    let sealed = sealed_path(&dir, &[0x78; FILE_ID_LEN]);
    for path in [&pulling, &sealed] {
        std::fs::write(path, b"x").unwrap();
        age(path, old);
    }
    scene.store.lock();
    scene.store.files_gc(NOW).unwrap();
    assert!(
        pulling.exists() && sealed.exists(),
        "locked, a rowless pull stays"
    );
    scene.store.unlock(DEK);
    scene.store.files_gc(NOW).unwrap();
    assert!(
        !pulling.exists() && !sealed.exists(),
        "control: unlocked, the sweep takes them"
    );
}

/// TASK-770: a pull that ended under the lock is recorded done with its
/// segments, once; the file reads as held.
#[test]
fn a_pull_done_under_the_lock_is_recorded_done_once() {
    let scene = Scene::new("pull-done-locked");
    let store = &scene.store;
    let held = reference(0xB7, 0x07);
    store
        .file_record_reference(&held, "big.bin", "application/octet-stream", NOW)
        .unwrap();
    assert!(store
        .file_transfer_record_done(&held.file_id, &PEER, None, 6, NOW)
        .unwrap());
    assert!(!store
        .file_transfer_record_done(&held.file_id, &[0x11; ADDRESS_LEN], None, 1, NOW + 1)
        .unwrap());
    let pull = store.file_transfer(&held.file_id).unwrap().unwrap();
    assert_eq!(
        (pull.state, pull.next_segment, pull.peer),
        (TransferState::Done, 6, PEER)
    );
    assert!(store.file_held(&held.file_id).unwrap());
}

// TASK-813: the files of chats are data; "Clear cache" is downloads stopped
// half-way.

/// A download from `SENT_BY` stopped at `next_segment` in `state`, with
/// `on_disk` bytes in its partial file (none when 0).
fn half_pulled(scene: &Scene, id: u8, state: TransferState, on_disk: usize) -> [u8; FILE_ID_LEN] {
    let store = &scene.store;
    let file = reference(id, 0x02);
    store
        .file_record_reference(&file, "half.bin", "application/octet-stream", NOW)
        .unwrap();
    store
        .file_transfer_offer(&file.file_id, &SENT_BY, None, NOW)
        .unwrap();
    store.file_transfer_advance(&file.file_id, 2, NOW).unwrap();
    store.file_transfer_set(&file.file_id, state, NOW).unwrap();
    store
        .inbox_insert_full(inbox_row(&file.file_id, f64::from(id)))
        .unwrap()
        .unwrap();
    std::fs::create_dir_all(scene.dir()).unwrap();
    std::fs::write(
        pulling_file_path(&scene.dir(), &file.file_id),
        vec![0x5A; on_disk],
    )
    .unwrap();
    file.file_id
}

/// A store with a file of each kind the storage screen names: received,
/// sent and acknowledged, sent and waiting, in a note, and two downloads
/// stopped half-way (one running, one paused) beside an empty partial file.
struct EveryKind {
    scene: Scene,
    got: SealedFile,
    out: SealedFile,
    waiting: SealedFile,
    noted: SealedFile,
    running: [u8; FILE_ID_LEN],
    paused: [u8; FILE_ID_LEN],
}

fn every_kind(tag: &str) -> EveryKind {
    let scene = Scene::new(tag);
    let got = pulled(&scene, 0xB1, 1.0);
    let out = sent(&scene, 1000, "sid-ek-1", 2.0);
    assert!(scene
        .store
        .file_ack_record(&out.file_id, &SENT_TO, NOW)
        .unwrap());
    let waiting = sent(&scene, 3000, "sid-ek-2", 3.0);
    let noted = scene.import(&plaintext(700), "n.bin");
    note(&scene, &noted.file_id, "note-ek");
    let running = half_pulled(&scene, 0xB2, TransferState::Downloading, 4321);
    let paused = half_pulled(&scene, 0xB3, TransferState::AskToDownload, 1234);
    half_pulled(&scene, 0xB4, TransferState::AskToDownload, 0);
    EveryKind {
        scene,
        got,
        out,
        waiting,
        noted,
        running,
        paused,
    }
}

/// AC #3, the store's half: "Clear cache" takes the partial files of the
/// downloads stopped half-way and nothing of the chats. Each download keeps
/// its state and starts over.
#[test]
fn dropping_partials_keeps_chat_files() {
    let ek = every_kind("cache-keeps");
    let store = &ek.scene.store;
    let dir = ek.scene.dir();
    let before = store.files_usage(HOLD_CUTOFF).unwrap();

    store.files_drop_partial(None, LATER).unwrap();

    for (what, id) in [
        ("received", &ek.got.file_id),
        ("sent", &ek.out.file_id),
        ("waiting", &ek.waiting.file_id),
        ("noted", &ek.noted.file_id),
    ] {
        assert!(sealed_on_disk(&dir, id), "{what} stays");
    }
    let after = store.files_usage(HOLD_CUTOFF).unwrap();
    assert_eq!(
        (after.held, after.received, after.sent, after.chats),
        (before.held, before.received, before.sent, before.chats),
        "the files of chats are as they were"
    );
    for (id, state) in [
        (ek.running, TransferState::Downloading),
        (ek.paused, TransferState::AskToDownload),
    ] {
        assert!(!pulling_file_path(&dir, &id).exists());
        let pull = store.file_transfer(&id).unwrap().unwrap();
        assert_eq!((pull.state, pull.next_segment), (state, 0));
    }
}

/// AC #4, the store's half: what usage counts as downloads stopped
/// half-way is what clearing them frees, file for file and byte for byte;
/// afterwards nothing is counted. An empty partial file counts for
/// nothing, and a clear of one chat takes only that chat's.
#[test]
fn partial_usage_matches_what_its_drop_frees() {
    let ek = every_kind("cache-size");
    let store = &ek.scene.store;
    let shown = store.files_usage(HOLD_CUTOFF).unwrap().partial;
    assert_eq!(shown, tally(4321 + 1234, 2), "scene");

    assert_eq!(
        store.files_drop_partial(Some(&SENT_TO), LATER).unwrap(),
        tally(0, 0),
        "no download from that chat"
    );
    let freed = store.files_drop_partial(None, LATER).unwrap();

    assert_eq!(freed, shown);
    assert_eq!(store.files_usage(HOLD_CUTOFF).unwrap().partial, tally(0, 0));
}

/// AC #5: the keep-files period takes a received file and keeps a sent
/// one, acknowledged and past every hold: nothing serves it back.
#[test]
fn retention_keeps_sent_files() {
    let scene = Scene::new("keep-sent");
    let store = &scene.store;
    let got = pulled(&scene, 0xB5, 1.0);
    let out = sent(&scene, 1000, "sid-ks", 2.0);
    assert!(store.file_ack_record(&out.file_id, &SENT_TO, NOW).unwrap());

    let freed = store
        .files_drop(DropScope::HeldSince(NOW), None, NOW, NOW)
        .unwrap();

    assert_eq!(freed, tally(got.size, 1));
    assert!(!sealed_on_disk(&scene.dir(), &got.file_id), "received goes");
    assert!(sealed_on_disk(&scene.dir(), &out.file_id), "sent stays");
}

/// AC #6, the store's half: the files of chats count and go by origin,
/// in total and per chat. Waiting and noted files are in neither.
#[test]
fn delete_chat_files_by_direction() {
    let ek = every_kind("by-direction");
    let store = &ek.scene.store;
    let dir = ek.scene.dir();
    let usage = store.files_usage(HOLD_CUTOFF).unwrap();
    assert_eq!(usage.received, tally(ek.got.size, 1));
    assert_eq!(usage.sent, tally(1000, 1));
    assert_eq!(usage.pinned, tally(3000, 1));
    assert_eq!(usage.noted, tally(700, 1));
    let chat = |peer: [u8; ADDRESS_LEN]| {
        let c = usage.chats.iter().find(|c| c.peer == peer).unwrap();
        (c.received, c.sent)
    };
    assert_eq!(chat(SENT_BY), (tally(ek.got.size, 1), tally(0, 0)));
    assert_eq!(chat(SENT_TO), (tally(0, 0), tally(1000, 1)));
    assert_eq!(chat(SAVED), (tally(0, 0), tally(0, 0)));

    assert_eq!(
        store
            .files_drop(DropScope::Sent, Some(&SENT_BY), HOLD_CUTOFF, NOW)
            .unwrap(),
        tally(0, 0),
        "nothing sent in that chat"
    );
    assert_eq!(
        store
            .files_drop(DropScope::Received, None, HOLD_CUTOFF, NOW)
            .unwrap(),
        tally(ek.got.size, 1)
    );
    assert!(!sealed_on_disk(&dir, &ek.got.file_id));
    assert!(sealed_on_disk(&dir, &ek.out.file_id), "sent: not received");
    assert_eq!(
        store
            .files_drop(DropScope::Sent, Some(&SENT_TO), HOLD_CUTOFF, NOW)
            .unwrap(),
        tally(1000, 1)
    );
    assert!(!sealed_on_disk(&dir, &ek.out.file_id));
    assert!(sealed_on_disk(&dir, &ek.waiting.file_id), "waiting stays");
    assert!(sealed_on_disk(&dir, &ek.noted.file_id), "noted stays");
    let after = store.files_usage(HOLD_CUTOFF).unwrap();
    assert_eq!((after.received, after.sent), (tally(0, 0), tally(0, 0)));
}

// TASK-813 step 2: the files of chats by kind. The kind comes from the
// sealed MIME column, opened in memory, and from the voice mark.

/// A file of type `mime` that `SENT_BY` sent, `size` bytes, pulled whole;
/// a voice note when `voice`.
fn pulled_as(scene: &Scene, id: u8, size: u64, mime: &str, voice: bool) -> SealedFile {
    let store = &scene.store;
    let mut held = reference(id, 0x03);
    held.size = size;
    store
        .file_record_reference(&held, "got", mime, NOW)
        .unwrap();
    store
        .file_transfer_offer(&held.file_id, &SENT_BY, None, NOW)
        .unwrap();
    store
        .file_transfer_set(&held.file_id, TransferState::Done, NOW)
        .unwrap();
    std::fs::create_dir_all(scene.dir()).unwrap();
    std::fs::write(sealed_path(&scene.dir(), &held.file_id), b"sealed").unwrap();
    let mut row = inbox_row(&held.file_id, f64::from(id));
    row.voice = voice;
    store.inbox_insert_full(row).unwrap().unwrap();
    held
}

/// A file of type `mime` this device sealed and sent to `SENT_TO`, who
/// downloaded it (so it waits for no one); a voice note when `voice`.
fn sent_as(scene: &Scene, len: usize, send_id: &str, mime: &str, voice: bool) -> SealedFile {
    let sealed = seal_into_dir(&scene.dir(), &plaintext(len)[..]).unwrap();
    let store = &scene.store;
    store.file_insert(&sealed, "sent", mime, NOW).unwrap();
    let mut row = outbox_row(&sealed.file_id, send_id, 9.0);
    row.voice = voice;
    store.outbox_insert_full(row).unwrap();
    assert!(store
        .file_ack_record(&sealed.file_id, &SENT_TO, NOW)
        .unwrap());
    sealed
}

/// Per kind in [`FileKind::ALL`] order, the received and the sent files.
type ByKind = Vec<(Vec<SealedFile>, Vec<SealedFile>)>;

/// One file of every kind each way, every size distinct, beside a waiting
/// photo and a noted one that no delete of chats takes. Returns the scene
/// and, per kind in [`FileKind::ALL`] order, the received and sent files.
fn of_every_kind(tag: &str) -> (Scene, ByKind) {
    let scene = Scene::new(tag);
    let photo_in = pulled_as(&scene, 0xC1, 1_100, "image/jpeg", false);
    let video_in = pulled_as(&scene, 0xC2, 2_200, "video/mp4", false);
    let voice_in = pulled_as(&scene, 0xC3, 330, "audio/ogg", true);
    let doc_in = pulled_as(&scene, 0xC4, 4_400, "application/pdf", false);
    let other_in = pulled_as(&scene, 0xC5, 550, "application/zip", false);
    let photo_out = sent_as(&scene, 160, "sid-k1", "IMAGE/PNG; q=1", false);
    let voice_out = sent_as(&scene, 170, "sid-k2", "audio/mp4", true);
    let doc_out = sent_as(
        &scene,
        180,
        "sid-k3",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        false,
    );
    let other_out = sent_as(&scene, 190, "sid-k4", "audio/mpeg", false);
    // Not in any kind's count: waiting for its recipient, and a note's.
    let waiting = scene.import(&plaintext(3_000), "w.jpg");
    scene
        .store
        .outbox_insert_full(outbox_row(&waiting.file_id, "sid-k5", 10.0))
        .unwrap();
    let noted = scene.import(&plaintext(700), "n.jpg");
    note(&scene, &noted.file_id, "note-k");
    let kinds = vec![
        (vec![photo_in], vec![photo_out]),
        (vec![video_in], vec![]),
        (vec![voice_in], vec![voice_out]),
        (vec![doc_in], vec![doc_out]),
        (vec![other_in], vec![other_out]),
    ];
    (scene, kinds)
}

fn sum<'a>(files: impl IntoIterator<Item = &'a SealedFile>) -> FilesTally {
    files
        .into_iter()
        .fold(tally(0, 0), |a, f| tally(a.bytes + f.size, a.files + 1))
}

/// The kind of a file by its type and voice mark: the type's case and
/// parameters do not matter, and a voice note is a voice whatever its type.
#[test]
fn a_files_kind_follows_its_type_and_voice_mark() {
    for (mime, voice, kind) in [
        ("image/webp", false, FileKind::Photo),
        ("Video/MP4", false, FileKind::Video),
        ("audio/ogg", true, FileKind::Voice),
        ("image/jpeg", true, FileKind::Voice),
        ("audio/mpeg", false, FileKind::Other),
        ("text/plain; charset=utf-8", false, FileKind::Document),
        ("application/pdf", false, FileKind::Document),
        ("application/vnd.ms-excel", false, FileKind::Document),
        (
            "application/vnd.oasis.opendocument.text",
            false,
            FileKind::Document,
        ),
        ("application/zip", false, FileKind::Other),
        (
            "application/vnd.android.package-archive",
            false,
            FileKind::Other,
        ),
        ("", false, FileKind::Other),
    ] {
        assert_eq!(FileKind::of(mime, voice), kind, "{mime} voice={voice}");
    }
}

/// AC #2: deleting the files of one kind takes those, received and sent,
/// and leaves every other kind, the waiting file and the note's file where
/// they were.
#[test]
fn delete_by_type_keeps_other_types() {
    let (scene, kinds) = of_every_kind("by-type");
    let store = &scene.store;
    let dir = scene.dir();
    let photo = FileKind::Photo.index();
    let (photos_in, photos_out) = &kinds[photo];

    let freed = store
        .files_drop_kinds(
            DropScope::Unpinned,
            &[FileKind::Photo],
            None,
            HOLD_CUTOFF,
            NOW,
        )
        .unwrap();

    let photos: Vec<&SealedFile> = photos_in.iter().chain(photos_out).collect();
    assert_eq!(freed, sum(photos.iter().copied()), "the photos, both ways");
    for f in &photos {
        assert!(!store.file_held(&f.file_id).unwrap(), "a photo goes");
    }
    let mut kept = 0;
    for (i, (ins, outs)) in kinds.iter().enumerate() {
        if i == photo {
            continue;
        }
        for f in ins.iter().chain(outs) {
            assert!(
                store.file_held(&f.file_id).unwrap(),
                "{:?} stays",
                FileKind::ALL[i]
            );
            kept += 1;
        }
    }
    assert_eq!(kept, 7, "execution proof: every other file was looked at");
    let usage = store.files_usage(HOLD_CUTOFF).unwrap();
    assert_eq!(usage.pinned, tally(3_000, 1), "waiting stays");
    assert_eq!(usage.noted, tally(700, 1), "noted stays");
    assert!(sealed_on_disk(
        &dir,
        &kinds[FileKind::Document.index()].0[0].file_id
    ));
}

/// AC #2, the sizes: what the screen shows of a kind, each way, in total
/// and per chat, is what deleting that kind frees, kind by kind; and the
/// kinds add up to the received and sent totals.
#[test]
fn kind_sizes_shown_equal_sizes_freed() {
    let mut checked = 0;
    for kind in FileKind::ALL {
        let (scene, kinds) = of_every_kind("kind-size");
        let store = &scene.store;
        let usage = store.files_usage(HOLD_CUTOFF).unwrap();
        let fold = |pick: fn(&KindTally) -> FilesTally| {
            usage.kinds.iter().fold(tally(0, 0), |a, k| {
                tally(a.bytes + pick(k).bytes, a.files + pick(k).files)
            })
        };
        assert_eq!(
            fold(|k| k.received),
            usage.received,
            "kinds add up, received"
        );
        assert_eq!(fold(|k| k.sent), usage.sent, "kinds add up, sent");
        let shown = usage.kinds[kind.index()];
        let (ins, outs) = &kinds[kind.index()];
        assert_eq!(
            (shown.received, shown.sent),
            (sum(ins.iter()), sum(outs.iter())),
            "{kind:?} as seeded"
        );
        let chat = |peer| usage.chats.iter().find(|c| c.peer == peer).unwrap().kinds[kind.index()];
        assert_eq!(
            chat(SENT_BY).received,
            shown.received,
            "{kind:?} in the sender's chat"
        );
        assert_eq!(
            chat(SENT_TO).sent,
            shown.sent,
            "{kind:?} in the recipient's chat"
        );

        let freed_in = store
            .files_drop_kinds(
                DropScope::Received,
                &[kind],
                Some(&SENT_BY),
                HOLD_CUTOFF,
                NOW,
            )
            .unwrap();
        let freed_out = store
            .files_drop_kinds(DropScope::Sent, &[kind], None, HOLD_CUTOFF, NOW)
            .unwrap();
        assert_eq!(
            (freed_in, freed_out),
            (shown.received, shown.sent),
            "{kind:?} freed as shown"
        );
        let after = store.files_usage(HOLD_CUTOFF).unwrap().kinds[kind.index()];
        assert_eq!(after, KindTally::default(), "{kind:?} gone");
        checked += 1;
    }
    assert_eq!(checked, FileKind::ALL.len());
}

// TASK-855: a voice note and a picture travel inside their message (the
// `inbox`/`outbox` columns), not in the files store.

/// Which side of a chat an inline attachment is on, as a delete of chats
/// sees it.
#[derive(Clone, Copy)]
enum Inline {
    /// Received in a message from `SENT_BY`.
    Received,
    /// Sent to `SENT_TO` and delivered.
    Delivered,
    /// Sent to `SENT_TO`, not delivered yet: its resend needs the bytes.
    Waiting,
}

/// A message with an inline picture (`image`) or voice note (`voice`) of
/// `len` bytes; returns its table and row id.
fn inline(scene: &Scene, side: Inline, ts: f64, image: bool, len: usize) -> (&'static str, i64) {
    let store = &scene.store;
    let bytes = plaintext(len);
    let (image_bytes, image_type, file_name, file_bytes) = if image {
        (Some(&bytes[..]), Some("webp"), None, None)
    } else {
        (None, None, Some(&b"voice_1.ogg"[..]), Some(&bytes[..]))
    };
    match side {
        Inline::Received => {
            let mut row = inbox_row(&[0; 32], ts);
            row.file_id = None;
            row.content = b"";
            row.image_bytes = image_bytes;
            row.image_type = image_type;
            row.file_name = file_name;
            row.file_bytes = file_bytes;
            row.voice = !image;
            ("inbox", store.inbox_insert_full(row).unwrap().unwrap())
        }
        Inline::Delivered | Inline::Waiting => {
            let send_id = format!("sid-inline-{ts}");
            let mut row = outbox_row(&[0; 32], &send_id, ts);
            row.file_id = None;
            row.content = b"";
            row.image_bytes = image_bytes;
            row.image_type = image_type;
            row.file_name = file_name;
            row.file_bytes = file_bytes;
            row.voice = !image;
            let id = store.outbox_insert_full(row).unwrap();
            if matches!(side, Inline::Delivered) {
                let set = format!(
                    "UPDATE outbox SET status = '{}' WHERE id = ?1",
                    crate::outbox::Status::DeliveredLxmf.as_str()
                );
                assert_eq!(store.conn.execute(&set, [id]).unwrap(), 1);
            }
            ("outbox", id)
        }
    }
}

/// The bytes the inline attachment of row `id` takes on the phone: its
/// sealed column's length.
fn stored_len(store: &Store, (table, id): (&str, i64), image: bool) -> u64 {
    let col = if image { "image_bytes" } else { "file_bytes" };
    store
        .conn
        .query_row(
            &format!("SELECT COALESCE(length({col}), 0) FROM {table} WHERE id = ?1"),
            [id],
            |r| r.get::<_, i64>(0),
        )
        .unwrap() as u64
}

/// AC #1: a voice note and a photo, each received and sent inline, beside
/// a video and a document by reference: every kind shows with its size, in
/// total and in its chat, and the kinds add up to the received and sent
/// totals. A picture not delivered yet waits for its recipient.
#[test]
fn storage_by_type_counts_voice_and_photos() {
    let scene = Scene::new("inline-kinds");
    let store = &scene.store;
    let video = pulled_as(&scene, 0xD1, 2_200, "video/mp4", false);
    let doc = pulled_as(&scene, 0xD2, 4_400, "application/pdf", false);
    let voice_in = inline(&scene, Inline::Received, 21.0, false, 330);
    let photo_in = inline(&scene, Inline::Received, 22.0, true, 1_100);
    let voice_out = inline(&scene, Inline::Delivered, 23.0, false, 170);
    let photo_out = inline(&scene, Inline::Delivered, 24.0, true, 160);
    let waiting = inline(&scene, Inline::Waiting, 25.0, true, 3_000);

    let usage = store.files_usage(HOLD_CUTOFF).unwrap();
    let one = |at, image| tally(stored_len(store, at, image), 1);
    let want = [
        (FileKind::Photo, one(photo_in, true), one(photo_out, true)),
        (FileKind::Video, sum([&video]), tally(0, 0)),
        (FileKind::Voice, one(voice_in, false), one(voice_out, false)),
        (FileKind::Document, sum([&doc]), tally(0, 0)),
        (FileKind::Other, tally(0, 0), tally(0, 0)),
    ];
    let mut checked = 0;
    for (kind, received, sent) in want {
        let shown = usage.kinds[kind.index()];
        assert_eq!((shown.received, shown.sent), (received, sent), "{kind:?}");
        let chat = |peer| {
            usage
                .chats
                .iter()
                .find(|c| c.peer == peer)
                .map(|c| c.kinds[kind.index()])
                .unwrap_or_default()
        };
        assert_eq!(chat(SENT_BY).received, received, "{kind:?} in its chat");
        assert_eq!(chat(SENT_TO).sent, sent, "{kind:?} in its chat");
        checked += 1;
    }
    assert_eq!(checked, FILE_KINDS, "execution proof: every kind looked at");
    let fold = |pick: fn(&KindTally) -> FilesTally| {
        usage.kinds.iter().fold(tally(0, 0), |a, k| {
            tally(a.bytes + pick(k).bytes, a.files + pick(k).files)
        })
    };
    assert_eq!(
        fold(|k| k.received),
        usage.received,
        "kinds add up, received"
    );
    assert_eq!(fold(|k| k.sent), usage.sent, "kinds add up, sent");
    assert_eq!(
        usage.pinned,
        one(waiting, true),
        "the waiting picture is kept"
    );
}

/// AC #1, the delete: deleting voice notes takes the inline voice notes,
/// received and sent, frees what the screen showed for them, and leaves
/// the photos, the waiting picture and the files by reference; the bubble
/// keeps its picture type and file name, so it can say what was there.
#[test]
fn deleting_inline_voice_keeps_photos_and_frees_what_was_shown() {
    let scene = Scene::new("inline-drop");
    let store = &scene.store;
    let video = pulled_as(&scene, 0xD3, 2_200, "video/mp4", false);
    let voice_in = inline(&scene, Inline::Received, 31.0, false, 330);
    let photo_in = inline(&scene, Inline::Received, 32.0, true, 1_100);
    let voice_out = inline(&scene, Inline::Delivered, 33.0, false, 170);
    let photo_out = inline(&scene, Inline::Delivered, 34.0, true, 160);
    let waiting = inline(&scene, Inline::Waiting, 35.0, true, 3_000);
    let before = store.files_usage(HOLD_CUTOFF).unwrap();
    let shown = before.kinds[FileKind::Voice.index()];

    let freed = store
        .files_drop_kinds(
            DropScope::Unpinned,
            &[FileKind::Voice],
            None,
            HOLD_CUTOFF,
            NOW,
        )
        .unwrap();

    let both = tally(
        shown.received.bytes + shown.sent.bytes,
        shown.received.files + shown.sent.files,
    );
    assert_eq!(both.files, 2, "both voice notes were shown");
    assert_eq!(freed, both, "freed what was shown");
    assert_eq!(stored_len(store, voice_in, false), 0, "received voice gone");
    assert_eq!(stored_len(store, voice_out, false), 0, "sent voice gone");
    for (at, image) in [(photo_in, true), (photo_out, true), (waiting, true)] {
        assert!(stored_len(store, at, image) > 0, "{at:?} stays");
    }
    assert!(store.file_held(&video.file_id).unwrap(), "the video stays");
    let after = store.files_usage(HOLD_CUTOFF).unwrap();
    assert_eq!(
        after.kinds[FileKind::Voice.index()],
        KindTally::default(),
        "no voice left"
    );
    assert_eq!(
        after.kinds[FileKind::Photo.index()],
        before.kinds[FileKind::Photo.index()],
        "photos as they were"
    );
    let (name, size): (Option<Vec<u8>>, Option<i64>) = store
        .conn
        .query_row(
            "SELECT file_name, length(file_bytes) FROM inbox WHERE id = ?1",
            [voice_in.1],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!(
        name.is_some() && size.is_none(),
        "the name stays, the bytes go"
    );
}

/// Sum of the lengths of every column of outbox row `id`, `PRAGMA
/// table_info` listing them, so a column added later is counted too. Only
/// blobs and texts count: `length()` of an integer is its decimal text,
/// not what it takes in the row.
fn outbox_row_len(store: &Store, id: i64) -> (u64, usize) {
    let cols: Vec<String> = {
        let mut stmt = store.conn.prepare("PRAGMA table_info(outbox)").unwrap();
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        rows
    };
    let sum = cols
        .iter()
        .map(|c| {
            format!("CASE WHEN typeof(\"{c}\") IN ('blob', 'text') THEN length(\"{c}\") ELSE 0 END")
        })
        .collect::<Vec<_>>()
        .join(" + ");
    let len: i64 = store
        .conn
        .query_row(
            &format!("SELECT {sum} FROM outbox WHERE id = ?1"),
            [id],
            |r| r.get(0),
        )
        .unwrap();
    (len as u64, cols.len())
}

/// TASK-858, the measurement: a photo sent over the secure 1-1 path and
/// delivered, as `secure_send` writes the row — `payload` empty
/// (`PayloadKind::Empty`), the encrypted frame in `retry_frame` with its
/// flags and `msg_hash` — deleted through "Data and storage". The bytes
/// the row loses, every column counted, equal what the screen showed:
/// the delete frees no less than shown. The row keeps its frame here (its
/// status is set directly, as a row delivered before TASK-858 is): the
/// screen counts it and the delete takes it with the photo (the numbers of
/// the first run, before the frame was counted, are in the TASK-858 file).
#[test]
fn deleting_a_sent_photo_frees_what_the_screen_showed_every_column_counted() {
    let scene = Scene::new("inline-frame");
    let store = &scene.store;
    let photo = plaintext(1_500);
    let mut row = outbox_row(&[0; 32], "sid-frame", 41.0);
    row.payload = b"";
    row.payload_kind = PayloadKind::Empty;
    row.file_id = None;
    row.content = b"";
    row.image_bytes = Some(&photo);
    row.image_type = Some("webp");
    let id = store.outbox_insert_full(row).unwrap();
    // The MLS `PrivateMessage` of the signed wire: the photo and some overhead.
    let frame = plaintext(1_700);
    store
        .outbox_set_retry_frame(id, &frame, 0x01, &[0x77; 16])
        .unwrap();
    let set = format!(
        "UPDATE outbox SET status = '{}' WHERE id = ?1",
        crate::outbox::Status::DeliveredLxmf.as_str()
    );
    assert_eq!(store.conn.execute(&set, [id]).unwrap(), 1);

    let shown = store.files_usage(HOLD_CUTOFF).unwrap().kinds[FileKind::Photo.index()].sent;
    assert_eq!(shown.files, 1, "the sent photo is shown");
    assert_eq!(
        frame_len(store, id),
        Some(frame.len() as i64),
        "the scene has its frame"
    );
    let (before, cols) = outbox_row_len(store, id);
    let freed = store
        .files_drop_kinds(
            DropScope::Sent,
            &[FileKind::Photo],
            Some(&SENT_TO),
            HOLD_CUTOFF,
            NOW,
        )
        .unwrap();
    let (after, _) = outbox_row_len(store, id);
    let frame_left: Option<i64> = store
        .conn
        .query_row(
            "SELECT length(retry_frame) FROM outbox WHERE id = ?1",
            [id],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        cols > 20,
        "execution proof: the whole row was summed ({cols})"
    );
    assert_eq!(freed, shown, "the delete reports what was shown");
    assert_eq!(before - after, shown.bytes, "the row lost what was shown");
    assert_eq!(frame_left, None, "the frame went with the photo");
}

/// A photo sent over the secure 1-1 path, as `secure_send` writes it: the
/// row `in_flight` with its encrypted frame in `retry_frame`.
fn sent_photo_with_frame(store: &Store, send_id: &str, ts: f64, photo: &[u8], frame: &[u8]) -> i64 {
    let mut row = outbox_row(&[0; 32], send_id, ts);
    row.payload = b"";
    row.payload_kind = PayloadKind::Empty;
    row.file_id = None;
    row.content = b"";
    row.image_bytes = Some(photo);
    row.image_type = Some("webp");
    let id = store.outbox_insert_full(row).unwrap();
    assert!(store.outbox_promote_to_in_flight(id).unwrap());
    store
        .outbox_set_retry_frame(id, frame, 0x01, &[ts as u8; 16])
        .unwrap();
    id
}

/// The length of row `id`'s `retry_frame`; `None` when there is none.
fn frame_len(store: &Store, id: i64) -> Option<i64> {
    store
        .conn
        .query_row(
            "SELECT length(retry_frame) FROM outbox WHERE id = ?1",
            [id],
            |r| r.get(0),
        )
        .unwrap()
}

/// TASK-858 AC #1: the built frame of a sent photo (`retry_frame`, about
/// the photo's size) goes when nothing can need it any more.
/// (a) A row that turns `delivered_*` loses it: only a retry of an
/// `in_flight` row reads it. (b) The control: a row stored on a node keeps
/// it, its resend with the key locked goes out of it. (c) Deleting the
/// photo through "Data and storage" takes the frame of a row that still
/// has one, and the screen counted it, so what is freed is what was shown.
#[test]
fn deleting_a_sent_photo_frees_its_built_frame_too() {
    let scene = Scene::new("inline-frame-gone");
    let store = &scene.store;
    let photo = plaintext(1_500);
    let frame = plaintext(1_700);
    let by_packet = sent_photo_with_frame(store, "sid-pkt", 51.0, &photo, &frame);
    let by_lxmf = sent_photo_with_frame(store, "sid-lxmf", 52.0, &photo, &frame);
    let on_node = sent_photo_with_frame(store, "sid-node", 53.0, &photo, &frame);
    assert_eq!(
        frame_len(store, by_packet),
        Some(frame.len() as i64),
        "the scene has its frames"
    );

    store
        .outbox_mark_delivered(by_packet, crate::outbox::ProofKind::Packet)
        .unwrap();
    store
        .outbox_mark_delivered(by_lxmf, crate::outbox::ProofKind::Lxmf)
        .unwrap();
    assert!(store.outbox_mark_stored_on_node(on_node).unwrap());
    let delivered_without_frame =
        frame_len(store, by_packet).is_none() && frame_len(store, by_lxmf).is_none();
    let node_keeps_frame = frame_len(store, on_node) == Some(frame.len() as i64);

    let shown = store.files_usage(HOLD_CUTOFF).unwrap().kinds[FileKind::Photo.index()].sent;
    let (before, _) = outbox_row_len(store, on_node);
    let freed = store
        .files_drop_kinds(
            DropScope::Sent,
            &[FileKind::Photo],
            Some(&SENT_TO),
            HOLD_CUTOFF,
            NOW,
        )
        .unwrap();
    let delete_takes_frame = frame_len(store, on_node).is_none();
    let (after, _) = outbox_row_len(store, on_node);

    assert_eq!(
        (
            delivered_without_frame,
            node_keeps_frame,
            delete_takes_frame
        ),
        (true, true, true),
        "(a) delivered rows lose the frame, (b) a row on a node keeps it, \
         (c) deleting the photo takes it"
    );
    assert_eq!(shown.files, 3, "three sent photos shown");
    assert_eq!(freed, shown, "the delete frees what the screen showed");
    assert!(
        before - after >= (photo.len() + frame.len()) as u64,
        "the row on the node lost its photo and its frame: {before} → {after}"
    );
}
