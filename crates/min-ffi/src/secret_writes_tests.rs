// SPDX-License-Identifier: Apache-2.0
//! TASK-704: the secret files the FFI writes (sealed identity, name salt,
//! restored seed) are never seen half-written, and a create does not
//! replace a file that appeared meanwhile.
use super::*;

fn config_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "min-ffi-secret-writes-{tag}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).expect("config dir");
    dir
}

/// `write_identity(force = false)` under a DEK: an identity created at the
/// same path after the existence check must survive, and this write must
/// report `AlreadyExists` instead of renaming over it.
#[test]
fn a_create_does_not_replace_an_identity_that_appeared_meanwhile() {
    let dir = config_dir("create");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(vec![0x5Au8; 32]))
        .expect("NodeApi::new");
    let path = api.identity_path("alice").expect("path");
    let theirs = PrivateIdentity::generate();
    let mine = PrivateIdentity::generate();
    let result = api.write_identity_with(&path, &mine, false, &mut || {
        api.write_identity(&path, &theirs, false)
            .map_err(|e| std::io::Error::other(e.to_string()))
    });
    let on_disk = api.read_identity(&path).map(|id| id.hash());
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        matches!(result, Err(FfiError::AlreadyExists(_))),
        "expected AlreadyExists, got {result:?}"
    );
    assert_eq!(on_disk.expect("their identity loads"), theirs.hash());
}

/// `write_sealed_entropy(force = false)`: a seed written for the same name
/// after the existence check must survive, and this write must report
/// `AlreadyExists` instead of renaming over it.
#[test]
fn a_seed_create_does_not_replace_a_seed_that_appeared_meanwhile() {
    let dir = config_dir("seed");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(vec![0x5Au8; 32]))
        .expect("NodeApi::new");
    let (_, theirs) = PrivateIdentity::generate_with_mnemonic();
    let (_, mine) = PrivateIdentity::generate_with_mnemonic();
    let result = api.write_sealed_entropy_with("alice", &mine, false, &mut || {
        api.write_sealed_entropy("alice", &theirs, false)
            .map_err(|e| std::io::Error::other(e.to_string()))
    });
    let on_disk = api.identity_mnemonic("alice".into());
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        matches!(result, Err(FfiError::AlreadyExists(_))),
        "expected AlreadyExists, got {result:?}"
    );
    assert_eq!(on_disk.expect("their seed reads back"), theirs);
}

/// Two writes of one path that overlap: the file ends up holding the whole
/// bytes of one of them, and a write that reports an error has not written
/// the file. One shared `<path>.tmp` let the second writer's rename publish
/// the first writer's open staging file, which the first then overwrote in
/// place: a file neither of them wrote.
#[test]
fn overlapping_writes_of_one_path_never_mix() {
    let dir = config_dir("overlap");
    let path = dir.join("secret");
    let first = [0xAAu8; 32];
    let second = [0xBBu8; 64];
    let result = NodeApi::atomic_write_0600_with(&path, &first, &mut || {
        NodeApi::atomic_write_0600(&path, &second).map_err(|e| std::io::Error::other(e.to_string()))
    });
    let on_disk = std::fs::read(&path).expect("file");
    let entries = std::fs::read_dir(&dir).expect("dir").count();
    let _ = std::fs::remove_dir_all(&dir);
    match result {
        Ok(()) => assert_eq!(on_disk, first, "the last completed write wins whole"),
        Err(e) => assert_eq!(on_disk, second, "a failed write changed the file ({e})"),
    }
    assert_eq!(entries, 1, "no staging file left beside the secret");
}
