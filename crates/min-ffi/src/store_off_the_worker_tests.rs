// SPDX-License-Identifier: Apache-2.0
use super::*;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

fn scene_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "min-ffi-offworker-{tag}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).expect("scene dir");
    dir
}

/// Steps a neighbour task took while `call` ran.
fn neighbour_steps<F: std::future::Future>(call: impl FnOnce() -> F) -> u64 {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let steps = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (steps_bg, stop_bg) = (Arc::clone(&steps), Arc::clone(&stop));
        let neighbour = tokio::spawn(async move {
            while !stop_bg.load(Ordering::Relaxed) {
                steps_bg.fetch_add(1, Ordering::Relaxed);
                tokio::task::yield_now().await;
            }
        });
        let _ = call().await;
        let during = steps.load(Ordering::Relaxed);
        stop.store(true, Ordering::Relaxed);
        neighbour.await.expect("neighbour");
        during
    })
}

#[test]
fn mark_chat_read_opens_the_store_off_the_worker() {
    let dir = scene_dir("read");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).expect("NodeApi");
    let steps = neighbour_steps(|| api.mark_chat_read("alice".into(), "ab".repeat(24), true));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        steps > 0,
        "the neighbour stood still: the store was opened on the worker"
    );
}

#[test]
fn channel_introduce_writes_the_store_off_the_worker() {
    let dir = scene_dir("introduce");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).expect("NodeApi");
    let steps =
        neighbour_steps(|| api.channel_introduce("alice".into(), "ab".repeat(24), "cd".repeat(32)));
    let store = api.open_store("alice").expect("store");
    let introduced = store.channel_discovered_list().expect("list").len();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(introduced, 1, "the scene: the introduction was written");
    assert!(
        steps > 0,
        "the neighbour stood still: the store was written on the worker"
    );
}

/// TASK-331: sealing a picked file runs on the blocking pool.
#[test]
fn file_import_fd_seals_off_the_worker() {
    use std::os::fd::IntoRawFd;
    let dir = scene_dir("file-import");
    let source = dir.join("picked.bin");
    std::fs::write(&source, vec![7u8; 4 * 1024 * 1024]).expect("source");
    let fd = std::fs::File::open(&source).expect("open").into_raw_fd();
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).expect("NodeApi");
    let steps = neighbour_steps(|| {
        api.file_import_fd("alice".into(), fd, "a".into(), "b".into(), None, u64::MAX)
    });
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        steps > 0,
        "the neighbour stood still: the file was sealed on the worker"
    );
}
