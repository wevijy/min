// SPDX-License-Identifier: Apache-2.0
//! TASK-338 AC #3: a file of 100 MiB goes round export → import without the
//! heap growing with it. A counting allocator takes the heap's peak over
//! each step; the same steps with a 1 MiB file are the baseline, so the
//! Argon2id memory and the database snapshot, which every backup holds,
//! cancel out. One test: the allocator counts every thread of the binary.

use std::alloc::{GlobalAlloc, Layout, System};
use std::os::fd::IntoRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use min_crypto::file_seal::{sealed_len, FILE_CHUNK_LEN};
use min_ffi::{
    backup_export_fd, backup_import_apply_fd, backup_import_parse, backup_read_head,
    BackupRestored, NodeApi,
};
use min_store::files::{files_dir_for, sealed_file_path, SealedFile};
use zeroize::Zeroizing;

struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn grew(by: usize) {
    let now = CURRENT.fetch_add(by, Ordering::SeqCst) + by;
    PEAK.fetch_max(now, Ordering::SeqCst);
}

// SAFETY: every call goes to `System` unchanged; only sizes are counted.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            grew(layout.size());
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        CURRENT.fetch_sub(layout.size(), Ordering::SeqCst);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            CURRENT.fetch_sub(layout.size(), Ordering::SeqCst);
            grew(new_size);
        }
        p
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

/// Bytes the heap rose above its level at the start of `step`, at its peak.
fn peak_over<T>(step: impl FnOnce() -> T) -> (T, usize) {
    let base = CURRENT.load(Ordering::SeqCst);
    PEAK.store(base, Ordering::SeqCst);
    let out = step();
    (out, PEAK.load(Ordering::SeqCst) - base)
}

const PASS: &str = "S3cure-Backup-Pass!2026";
const DEK: [u8; 32] = [0x6B; 32];
const NAME: &str = "alice";
const MIB: u64 = 1024 * 1024;

fn temp_dir(tag: &str) -> PathBuf {
    let p = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "bk-heap-{tag}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// Export and restore an identity holding one file of `size` plaintext
/// bytes; the heap's peak over the export and over the restore. The sealed
/// file is sparse: export and restore copy it as bytes and open nothing.
fn round(size: u64) -> (usize, usize, PathBuf) {
    let src = temp_dir("src");
    let api = NodeApi::new(src.to_string_lossy().into_owned(), Some(DEK.to_vec())).unwrap();
    let phrase = api
        .identity_create(NAME.into(), false)
        .unwrap()
        .mnemonic
        .unwrap();
    let db = min_ffi::account_store_path(&src, NAME, Some(DEK)).unwrap();
    let file = SealedFile {
        file_id: rand::random(),
        file_key: Zeroizing::new([0x11; 32]),
        size,
        chunk_len: FILE_CHUNK_LEN,
        content_hash: [0; 32],
    };
    {
        let store = min_store::Store::open(&db, Some(DEK)).unwrap();
        store
            .file_insert(&file, "big.bin", "application/octet-stream", 1)
            .unwrap();
    }
    let files = files_dir_for(&db);
    std::fs::create_dir_all(&files).unwrap();
    std::fs::File::create(sealed_file_path(&files, &file.file_id))
        .unwrap()
        .set_len(sealed_len(size, FILE_CHUNK_LEN))
        .unwrap();

    let backup = src.join("backup.mnbf");
    let fd = std::fs::File::create(&backup).unwrap().into_raw_fd();
    let (written, export_peak) = peak_over(|| {
        backup_export_fd(
            src.to_string_lossy().into_owned(),
            NAME.into(),
            DEK.to_vec(),
            PASS.into(),
            fd,
            true,
        )
        .unwrap()
    });
    assert_eq!(written.files, 1);
    assert!(written.bytes > size, "the file is in the backup");

    let dst = temp_dir("dst");
    let (restored, import_peak) = peak_over(|| {
        let fd = std::fs::File::open(&backup).unwrap().into_raw_fd();
        let head = backup_read_head(fd, 64 * MIB).unwrap().unwrap();
        let content = backup_import_parse(head, PASS.into(), phrase).unwrap();
        let fd = std::fs::File::open(&backup).unwrap().into_raw_fd();
        backup_import_apply_fd(dst.to_string_lossy().into_owned(), content, false, fd).unwrap()
    });
    assert_eq!(
        restored,
        BackupRestored {
            files: 1,
            missing: 0
        }
    );
    let back = sealed_file_path(
        &files_dir_for(&min_ffi::account_store_path(&dst, NAME, Some(DEK)).unwrap()),
        &file.file_id,
    );
    assert_eq!(
        std::fs::metadata(&back).unwrap().len(),
        sealed_len(size, FILE_CHUNK_LEN),
        "the file is restored whole"
    );
    std::fs::remove_dir_all(&src).ok();
    (export_peak, import_peak, dst)
}

#[test]
#[allow(clippy::print_stderr)] // the four peaks are the reading, printed on green too
fn a_100_mib_file_goes_round_without_the_heap_growing_with_it() {
    let (small_export, small_import, small_dst) = round(MIB);
    let (big_export, big_import, big_dst) = round(100 * MIB);
    eprintln!(
        "heap peak, 1 MiB file: export {small_export} B, import {small_import} B; \
         100 MiB file: export {big_export} B, import {big_import} B"
    );
    // A file 99 MiB larger moves the peak by less than one buffer's worth.
    let slack = 512 * 1024;
    // Live control: the instrument sees a file read whole, to within the
    // same slack. The counter is shared by every thread of the binary, so
    // what another one frees during the read comes off the peak: a bar at
    // the file's exact size failed by 753 B once (TASK-621).
    let (read, whole) = peak_over(|| {
        std::fs::read(
            std::fs::read_dir(files_dir_for(
                &min_ffi::account_store_path(&big_dst, NAME, Some(DEK)).unwrap(),
            ))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path(),
        )
        .unwrap()
        .len()
    });
    assert!(
        read as u64 > 100 * MIB,
        "control: the file read is the big one, {read} B"
    );
    assert!(
        whole + slack >= read,
        "control: a whole read of {read} B shows only {whole} B"
    );
    assert!(
        big_export < small_export + slack,
        "export peak grew with the file: {small_export} → {big_export}"
    );
    assert!(
        big_import < small_import + slack,
        "import peak grew with the file: {small_import} → {big_import}"
    );
    std::fs::remove_dir_all(&small_dst).ok();
    std::fs::remove_dir_all(&big_dst).ok();
}
