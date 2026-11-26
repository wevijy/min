// SPDX-License-Identifier: Apache-2.0
use std::path::PathBuf;

use super::*;

const DEK: [u8; 32] = [0x44; 32];
const NOW: i64 = 1_800_000_000_000;
const HOUR: i64 = 60 * 60 * 1000;
const WEEK: i64 = 7 * 24 * HOUR;
const BOB: [u8; ADDRESS_LEN] = [0xB0; ADDRESS_LEN];
const ALICE: [u8; ADDRESS_LEN] = [0xA1; ADDRESS_LEN];
const MALLORY: [u8; ADDRESS_LEN] = [0x66; ADDRESS_LEN];

fn db_path(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "min-store-pn-files-{tag}-{}-{n}.db",
        std::process::id()
    ))
}

/// Removes the database and its directory of held files when the test ends.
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
        pn_files_dir_for(&self.db)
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

fn req(id: u8, sealed_len: u64) -> PnFileRequest {
    PnFileRequest {
        file_id: [id; FILE_ID_LEN],
        recipient: BOB,
        uploader: ALICE,
        size: sealed_len - 16,
        chunk_len: 64 * 1024,
        sealed_len,
    }
}

#[test]
fn a_file_over_the_quota_is_refused_and_nothing_is_evicted() {
    let s = Scene::new("quota");
    let quota = 1_000;
    assert_eq!(
        s.store
            .pn_file_reserve(&req(1, 600), quota, u64::MAX, NOW)
            .unwrap(),
        PnReservation::Upload { next_segment: 0 }
    );
    assert_eq!(
        s.store
            .pn_file_reserve(&req(2, 401), quota, u64::MAX, NOW)
            .unwrap(),
        PnReservation::Full,
        "600 + 401 is over 1000"
    );
    assert!(s.store.pn_file(&[2; FILE_ID_LEN]).unwrap().is_none());
    assert!(
        s.store.pn_file(&[1; FILE_ID_LEN]).unwrap().is_some(),
        "the held file stays"
    );
    assert_eq!(
        s.store
            .pn_file_reserve(&req(3, 400), quota, u64::MAX, NOW)
            .unwrap(),
        PnReservation::Upload { next_segment: 0 },
        "live control: exactly the room left fits"
    );
    assert_eq!(s.store.pn_files_bytes().unwrap(), 1_000);
}

#[test]
fn an_upload_resumes_only_for_its_own_uploader_and_sizes() {
    let s = Scene::new("resume");
    let first = req(1, 500);
    s.store
        .pn_file_reserve(&first, 10_000, u64::MAX, NOW)
        .unwrap();
    s.store.pn_file_advance(&first.file_id, 3, NOW).unwrap();
    assert_eq!(
        s.store
            .pn_file_reserve(&first, 10_000, u64::MAX, NOW)
            .unwrap(),
        PnReservation::Upload { next_segment: 3 }
    );
    let mut stranger = first.clone();
    stranger.uploader = MALLORY;
    let mut resized = first.clone();
    resized.sealed_len += 1;
    let mut readdressed = first.clone();
    readdressed.recipient = MALLORY;
    for (what, other) in [
        ("uploader", stranger),
        ("size", resized),
        ("recipient", readdressed),
    ] {
        assert_eq!(
            s.store
                .pn_file_reserve(&other, 10_000, u64::MAX, NOW)
                .unwrap(),
            PnReservation::Taken,
            "{what}"
        );
    }
    s.store.pn_file_complete(&first.file_id, NOW).unwrap();
    assert_eq!(
        s.store
            .pn_file_reserve(&first, 10_000, u64::MAX, NOW)
            .unwrap(),
        PnReservation::Complete
    );
    let held = s.store.pn_file(&first.file_id).unwrap().unwrap();
    assert!(held.complete);
    assert_eq!((held.recipient, held.uploader), (BOB, ALICE));
}

#[test]
fn gc_takes_a_file_after_its_ttl_or_an_hour_after_it_was_served() {
    let s = Scene::new("gc");
    let dir = s.dir();
    std::fs::create_dir_all(&dir).unwrap();
    for id in [1, 2, 3] {
        s.store
            .pn_file_reserve(&req(id, 100), 10_000, u64::MAX, NOW)
            .unwrap();
        s.store.pn_file_complete(&[id; FILE_ID_LEN], NOW).unwrap();
        std::fs::write(pn_file_path(&dir, &[id; FILE_ID_LEN]), b"x").unwrap();
    }
    s.store
        .pn_file_mark_served(&[2; FILE_ID_LEN], NOW + HOUR)
        .unwrap();
    s.store
        .pn_file_mark_served(&[2; FILE_ID_LEN], NOW + 2 * HOUR)
        .unwrap();
    std::fs::write(uploading_file_path(&dir, &[9; FILE_ID_LEN]), b"orphan").unwrap();

    assert_eq!(
        s.store
            .pn_files_gc(NOW + 2 * HOUR - 1, WEEK, HOUR, WEEK)
            .unwrap(),
        0,
        "served an hour less a millisecond ago: kept, the first serve counts"
    );
    assert!(
        !uploading_file_path(&dir, &[9; FILE_ID_LEN]).exists(),
        "a file no row names is swept"
    );
    assert_eq!(
        s.store
            .pn_files_gc(NOW + 2 * HOUR, WEEK, HOUR, WEEK)
            .unwrap(),
        1
    );
    assert!(!pn_file_path(&dir, &[2; FILE_ID_LEN]).exists());
    assert!(pn_file_path(&dir, &[1; FILE_ID_LEN]).exists());

    assert_eq!(
        s.store
            .pn_files_gc(NOW + WEEK - 1, WEEK, HOUR, WEEK)
            .unwrap(),
        0
    );
    assert_eq!(
        s.store.pn_files_gc(NOW + WEEK, WEEK, HOUR, WEEK).unwrap(),
        2
    );
    assert_eq!(s.store.pn_files_bytes().unwrap(), 0);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
}

#[test]
fn an_in_memory_store_reserves_but_has_no_directory() {
    let store = Store::open_in_memory().unwrap();
    assert!(store.pn_files_dir().is_err());
    store
        .pn_file_reserve(&req(1, 100), 1_000, u64::MAX, NOW)
        .unwrap();
    assert_eq!(store.pn_files_gc(NOW + WEEK, WEEK, HOUR, WEEK).unwrap(), 1);
}

/// TASK-583 AC#1: claims with no byte behind them cost their claimant
/// nothing. One uploader's unfinished claims stop at its share of the quota
/// past its first one, so a second uploader still puts a file; a finished
/// upload no longer counts as a claim.
#[test]
fn pn_file_quota_survives_empty_claims() {
    let s = Scene::new("claims");
    let quota = 1_000;
    let share = quota / 4;
    let mallory = |id: u8, len: u64| PnFileRequest {
        uploader: MALLORY,
        ..req(id, len)
    };
    assert_eq!(
        s.store
            .pn_file_reserve(&mallory(1, 300), quota, share, NOW)
            .unwrap(),
        PnReservation::Upload { next_segment: 0 },
        "the first upload goes, larger than the share"
    );
    for id in 2..=4 {
        assert_eq!(
            s.store
                .pn_file_reserve(&mallory(id, 200), quota, share, NOW)
                .unwrap(),
            PnReservation::Full,
            "a second unfinished claim past the share"
        );
    }
    assert_eq!(
        s.store
            .pn_file_reserve(&req(9, 600), quota, share, NOW)
            .unwrap(),
        PnReservation::Upload { next_segment: 0 },
        "another uploader still puts a file"
    );
    s.store.pn_file_complete(&[1; FILE_ID_LEN], NOW).unwrap();
    assert_eq!(
        s.store
            .pn_file_reserve(&mallory(5, 100), quota, share, NOW)
            .unwrap(),
        PnReservation::Upload { next_segment: 0 },
        "a finished upload is no claim"
    );
}

/// TASK-583 AC#2: an unfinished upload with no segment written for the
/// stall window goes early; one that writes keeps its place from its last
/// segment; a whole file keeps the full term.
#[test]
fn pn_file_stalled_upload_expires_early() {
    let s = Scene::new("stalled");
    for id in 1..=3 {
        s.store
            .pn_file_reserve(&req(id, 100), 10_000, u64::MAX, NOW)
            .unwrap();
    }
    s.store
        .pn_file_advance(&[2; FILE_ID_LEN], 1, NOW + HOUR / 2)
        .unwrap();
    s.store.pn_file_complete(&[3; FILE_ID_LEN], NOW).unwrap();
    assert_eq!(
        s.store
            .pn_files_gc(NOW + HOUR - 1, WEEK, HOUR, HOUR)
            .unwrap(),
        0
    );
    assert_eq!(
        s.store.pn_files_gc(NOW + HOUR, WEEK, HOUR, HOUR).unwrap(),
        1
    );
    assert!(
        s.store.pn_file(&[1; FILE_ID_LEN]).unwrap().is_none(),
        "stalled"
    );
    assert_eq!(
        s.store
            .pn_files_gc(NOW + HOUR + HOUR / 2, WEEK, HOUR, HOUR)
            .unwrap(),
        1,
        "the one that wrote goes an hour after its segment"
    );
    assert!(
        s.store.pn_file(&[3; FILE_ID_LEN]).unwrap().is_some(),
        "whole"
    );
}
