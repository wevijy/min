// SPDX-License-Identifier: Apache-2.0
use super::*;

/// A full photo under its own ceiling, so only the large one is judged.
const FULL: usize = 1_000;

/// What `set_profile_photo` answers for a large photo of `len` bytes, with
/// no node running: a refusal at the door, or `NotRunning` past it.
async fn set_large(len: usize) -> FfiError {
    let dir = std::env::temp_dir().join(format!(
        "min-ffi-large-photo-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).expect("config dir");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(vec![0x5Au8; 32]))
        .expect("NodeApi::new");
    let got = api
        .set_profile_photo(vec![7; FULL], Some(vec![7; len]))
        .await
        .expect_err("no node runs");
    let _ = std::fs::remove_dir_all(&dir);
    got
}

/// Decision 2026-12-20: a large photo of 1 MB passes the door; one
/// byte more is refused. The node keeps the photo it was given and the
/// contact refuses an answer over the same ceiling (`min-node` `photo.rs`,
/// `on_large`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_large_photo_of_1_mb_passes_and_one_byte_more_is_refused() {
    assert_eq!(min_node::MAX_LARGE_PHOTO_BYTES, 1_000_000);
    let at = set_large(min_node::MAX_LARGE_PHOTO_BYTES).await;
    assert!(matches!(at, FfiError::NotRunning), "at the ceiling: {at:?}");
    let over = set_large(min_node::MAX_LARGE_PHOTO_BYTES + 1).await;
    assert!(
        matches!(over, FfiError::InvalidArgument(_)),
        "over the ceiling: {over:?}"
    );
}
