// SPDX-License-Identifier: Apache-2.0
use std::os::fd::IntoRawFd;

use super::*;

fn scene(tag: &str) -> (std::path::PathBuf, Arc<NodeApi>) {
    let dir = std::env::temp_dir().join(format!(
        "min-ffi-files-{tag}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).expect("scene dir");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).expect("NodeApi");
    (dir, api)
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

fn plaintext(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + 7) as u8).collect()
}

/// Where descriptor `fd` of this process points, if it is open.
fn fd_target(fd: i32) -> Option<std::path::PathBuf> {
    std::fs::read_link(format!("/proc/self/fd/{fd}")).ok()
}

/// A file picked by fd is sealed, read back by range, and deleted; the fd
/// handed over is closed by the call.
#[test]
fn import_by_fd_then_read_then_delete() {
    let (dir, api) = scene("roundtrip");
    let plain = plaintext(200_000);
    let source = dir.join("picked.bin");
    std::fs::write(&source, &plain).expect("source");
    let fd = std::fs::File::open(&source).expect("open").into_raw_fd();
    let before = fd_target(fd);
    assert_eq!(before.as_deref(), Some(source.as_path()), "scene: fd open");
    let rt = runtime();

    let imported = rt
        .block_on(api.file_import_fd(
            "alice".into(),
            fd,
            "picked.bin".into(),
            "application/pdf".into(),
        ))
        .expect("import");
    assert_eq!(imported.size, plain.len() as u64);
    assert_ne!(fd_target(fd), before, "the call closed the fd it took");

    let window = rt
        .block_on(api.file_read("alice".into(), imported.file_id_hex.clone(), 65_530, 20))
        .expect("read");
    assert_eq!(window, &plain[65_530..65_550]);
    let store = api.open_store("alice").expect("store");
    let id: [u8; 32] = hex::decode(&imported.file_id_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let info = store.file_info(&id).expect("info").expect("row");
    assert_eq!(
        (info.name.as_str(), info.mime.as_str()),
        ("picked.bin", "application/pdf")
    );
    drop(store);

    assert!(rt
        .block_on(api.file_delete("alice".into(), imported.file_id_hex.clone()))
        .expect("delete"));
    let gone = rt.block_on(api.file_read("alice".into(), imported.file_id_hex, 0, 1));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(matches!(gone, Err(FfiError::NotFound(_))), "{gone:?}");
}

#[test]
fn bad_arguments_are_refused() {
    let (dir, api) = scene("args");
    let rt = runtime();
    let negative = rt.block_on(api.file_import_fd("alice".into(), -1, "a".into(), "b".into()));
    let short = rt.block_on(api.file_read("alice".into(), "ab".repeat(16), 0, 1));
    let not_hex = rt.block_on(api.file_delete("alice".into(), "zz".repeat(32)));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        matches!(negative, Err(FfiError::InvalidArgument(_))),
        "{negative:?}"
    );
    assert!(
        matches!(short, Err(FfiError::InvalidArgument(_))),
        "{short:?}"
    );
    assert!(
        matches!(not_hex, Err(FfiError::InvalidArgument(_))),
        "{not_hex:?}"
    );
}

/// The fd is taken before anything can fail: a call refused for its
/// identity name still closes the descriptor it was handed.
#[test]
fn a_refused_import_still_closes_the_fd() {
    let (dir, api) = scene("refused");
    let source = dir.join("picked.bin");
    std::fs::write(&source, b"x").expect("source");
    let fd = std::fs::File::open(&source).expect("open").into_raw_fd();
    let before = fd_target(fd);
    assert!(before.is_some(), "scene: fd open");
    let refused =
        runtime().block_on(api.file_import_fd("../evil".into(), fd, "a".into(), "b".into()));
    let after = fd_target(fd);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(refused.is_err(), "scene: the name is refused");
    assert_ne!(after, before, "the refused call closed the fd");
}

/// The defaults Kotlin reads are the node's, and a value survives the trip
/// across the boundary field by field.
#[test]
fn file_limits_cross_the_boundary_unchanged() {
    let node_default = min_node::file_policy::FileLimits::default();
    let ffi_default = file_limits_default();
    assert_eq!(
        min_node::file_policy::FileLimits::from(ffi_default),
        node_default
    );
    let set = FileLimits {
        max_send_bytes: 1,
        max_download_bytes: 2,
        auto_download_bytes: 3,
        slow_eta_secs: 4,
    };
    assert_eq!(
        FileLimits::from(min_node::file_policy::FileLimits::from(set)),
        set
    );
}

/// Pushing limits before the node starts is not an error: Android pushes
/// again on start.
#[test]
fn set_file_limits_without_a_node_is_ok() {
    let (dir, api) = scene("limits");
    runtime()
        .block_on(api.set_file_limits(file_limits_default()))
        .expect("not running is fine");
    std::fs::remove_dir_all(&dir).ok();
}
