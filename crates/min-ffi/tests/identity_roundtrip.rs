//! Integration-тесты identity surface FFI на нативном таргете.
//! Kotlin-сторона тестируется отдельно (Phase 4).

use min_ffi::{FfiError, NodeApi};
use std::path::PathBuf;

/// Уникальный temp-каталог per-test (избегаем коллизий при параллельном `cargo test`).
fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-test-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn identity_create_then_load_roundtrips_hash() {
    let dir = temp_dir("roundtrip");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None);

    let created = api.identity_create("alice".to_string(), false).unwrap();
    assert_eq!(created.name, "alice");
    assert_eq!(created.identity_hash_hex.len(), 32, "16 байт hex = 32 char");
    assert_eq!(created.destination_hash_hex.len(), 32);
    assert_eq!(created.public_key_hex.len(), 128, "64 байта hex = 128 char");

    let loaded = api.identity_load("alice".to_string()).unwrap();
    assert_eq!(loaded.identity_hash_hex, created.identity_hash_hex);
    assert_eq!(loaded.destination_hash_hex, created.destination_hash_hex);
    assert_eq!(loaded.public_key_hex, created.public_key_hex);

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn identity_create_refuses_overwrite_without_force() {
    let dir = temp_dir("overwrite");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None);

    api.identity_create("alice".to_string(), false).unwrap();
    let err = api.identity_create("alice".to_string(), false).unwrap_err();
    assert!(
        matches!(err, FfiError::AlreadyExists(_)),
        "ожидался AlreadyExists, получено: {err:?}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn identity_create_with_force_overwrites() {
    let dir = temp_dir("force");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None);

    let first = api.identity_create("alice".to_string(), false).unwrap();
    let second = api.identity_create("alice".to_string(), true).unwrap();
    assert_ne!(
        first.identity_hash_hex, second.identity_hash_hex,
        "force-overwrite должен сгенерировать новый identity"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn identity_load_missing_returns_not_found() {
    let dir = temp_dir("missing");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None);

    let err = api.identity_load("ghost".to_string()).unwrap_err();
    assert!(
        matches!(err, FfiError::NotFound(_)),
        "ожидался NotFound, получено: {err:?}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn identity_list_returns_sorted_names() {
    let dir = temp_dir("list");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None);

    api.identity_create("charlie".to_string(), false).unwrap();
    api.identity_create("alice".to_string(), false).unwrap();
    api.identity_create("bob".to_string(), false).unwrap();
    std::fs::write(dir.join("not-an-identity.txt"), b"noise").unwrap();

    let names = api.identity_list().unwrap();
    assert_eq!(names, vec!["alice", "bob", "charlie"]);

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn identity_list_on_missing_dir_is_empty() {
    let dir = temp_dir("nodir");
    std::fs::remove_dir_all(&dir).ok();
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None);

    let names = api.identity_list().unwrap();
    assert!(names.is_empty());
}

#[test]
fn identity_create_rejects_path_separator_in_name() {
    let dir = temp_dir("badname");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None);

    let err = api
        .identity_create("../escape".to_string(), false)
        .unwrap_err();
    assert!(
        matches!(err, FfiError::InvalidArgument(_)),
        "ожидался InvalidArgument, получено: {err:?}"
    );

    let err = api.identity_create("".to_string(), false).unwrap_err();
    assert!(matches!(err, FfiError::InvalidArgument(_)));

    std::fs::remove_dir_all(&dir).ok();
}
