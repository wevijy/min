// SPDX-License-Identifier: Apache-2.0
//! TASK-683 (plan `user-data-migration.md` §5 M1): every place where this
//! build meets data a newer Min wrote refuses it with one error kind,
//! [`FfiError::NeedsNewerApp`], so the UI can say "update Min" instead of
//! "the file is broken". The controls keep an older or broken format apart.
use super::*;
use std::os::fd::IntoRawFd;

const PASS: &str = "correct horse battery 1";

fn scene_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "min-ffi-newer-{tag}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).expect("scene dir");
    dir
}

fn entropy() -> [u8; mnemonic::PHRASE_ENTROPY_LEN] {
    [0x37; mnemonic::PHRASE_ENTROPY_LEN]
}

fn phrase() -> String {
    mnemonic::entropy_to_phrase(&entropy())
}

/// A V2 bundle, its version byte replaced by `version`.
fn bundle(version: u8) -> Vec<u8> {
    let mut b = backup_bundle_encode(&entropy(), &[0x42; 32], "alice", b"").expect("bundle");
    b[0] = version;
    b
}

/// An `MNB1` blob around `content`; `edit` changes its header.
fn mnb1(content: &[u8], edit: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut blob = backup::wrap(content, PASS, &entropy()).expect("wrap");
    edit(&mut blob);
    blob
}

fn parse(blob: Vec<u8>) -> Result<(), FfiError> {
    backup_import_parse(blob, PASS.into(), phrase()).map(drop)
}

/// [`backup_read_head`] over a file holding `bytes`.
fn read_head(dir: &std::path::Path, bytes: &[u8]) -> Result<(), FfiError> {
    let path = dir.join("backup.bin");
    std::fs::write(&path, bytes).expect("write backup file");
    let fd = std::fs::File::open(&path).expect("open").into_raw_fd();
    backup_read_head(fd, 1 << 20).map(drop)
}

/// An `MNBF` stream of `version` around a valid head.
fn mnbf(version: u8) -> Vec<u8> {
    let head = mnb1(&bundle(BACKUP_BUNDLE_VER_V2), |_| {});
    let mut s = b"MNBF".to_vec();
    s.push(version);
    s.extend_from_slice(&(head.len() as u64).to_be_bytes());
    s.extend_from_slice(&head);
    s.push(0);
    s
}

/// A store of `alice` under `dir` whose `schema_version` says `version`.
fn open_store_at_schema(dir: &std::path::Path, version: i64) -> Result<(), FfiError> {
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).expect("NodeApi");
    let path = api.store_path("alice").expect("path");
    let store = min_store::Store::open(&path, None).expect("create");
    store
        .test_execute_batch(&format!(
            "INSERT OR IGNORE INTO schema_version (version) VALUES ({version});\
             PRAGMA user_version = {version};"
        ))
        .expect("stage the schema");
    drop(store);
    api.open_store("alice").map(drop)
}

/// An identity file sealed under `dek`, its `MNK1` version byte set to `version`.
fn read_identity_at(dir: &std::path::Path, version: u8) -> Result<(), FfiError> {
    let dek = [0x5A; 32];
    let id = PrivateIdentity::generate();
    let mut blob = at_rest::seal(
        &id.private_bytes()[..],
        &dek,
        ID_AT_REST_DOMAIN,
        ID_AT_REST_PLACE,
    );
    blob[4] = version;
    let path = dir.join("alice.identity");
    std::fs::write(&path, &blob).expect("write identity");
    NodeApi::read_identity_with_dek(&path, Some(dek)).map(drop)
}

fn is_needs_newer_app(e: &FfiError) -> bool {
    matches!(e, FfiError::NeedsNewerApp(_))
}

/// Every source with its newer form; each must say "needs a newer Min".
#[test]
fn a_newer_format_is_refused_as_needs_newer_app() {
    let dir = scene_dir("newer");
    let newer_schema = min_store::LATEST_SCHEMA_VERSION + 1;
    let outcomes: Vec<(&str, Result<(), FfiError>)> = vec![
        (
            "schema version +1",
            open_store_at_schema(&dir.join("schema"), newer_schema),
        ),
        (
            "MNB1 version +1",
            parse(mnb1(&bundle(BACKUP_BUNDLE_VER_V2), |b| b[4] += 1)),
        ),
        (
            "MNB1 magic MNB2 (parse)",
            parse(mnb1(&bundle(BACKUP_BUNDLE_VER_V2), |b| b[3] = b'2')),
        ),
        (
            "MNB1 magic MNB2 (read head)",
            read_head(&dir, &mnb1(&bundle(BACKUP_BUNDLE_VER_V2), |b| b[3] = b'2')),
        ),
        (
            "bundle version +1",
            parse(mnb1(&bundle(BACKUP_BUNDLE_VER_V2 + 1), |_| {})),
        ),
        ("MNBF version +1", read_head(&dir, &mnbf(2))),
        ("MNK1 version +1", read_identity_at(&dir, 3)),
    ];
    let _ = std::fs::remove_dir_all(&dir);
    let wrong: Vec<String> = outcomes
        .iter()
        .filter(|(_, r)| !r.as_ref().is_err_and(is_needs_newer_app))
        .map(|(source, r)| format!("{source}: {r:?}"))
        .collect();
    assert!(
        wrong.is_empty(),
        "{} of {} sources not NeedsNewerApp:\n{}",
        wrong.len(),
        outcomes.len(),
        wrong.join("\n")
    );
}

/// Controls: a version this build retired or never wrote, a foreign
/// magic and the current schema are not "newer".
#[test]
fn an_older_or_foreign_format_is_not_called_newer() {
    let dir = scene_dir("older");
    assert!(
        open_store_at_schema(&dir.join("schema"), min_store::LATEST_SCHEMA_VERSION).is_ok(),
        "the current schema opens"
    );
    let outcomes: Vec<(&str, Result<(), FfiError>)> = vec![
        ("MNB1 version 1", parse(mnb1(&bundle(2), |b| b[4] = 1))),
        (
            "foreign magic (parse)",
            parse(mnb1(&bundle(2), |b| b[3] = b'X')),
        ),
        (
            "foreign magic (read head)",
            read_head(&dir, b"XXXX-not-a-backup"),
        ),
        ("bundle version 1", parse(mnb1(&bundle(1), |_| {}))),
        ("MNBF version 0", read_head(&dir, &mnbf(0))),
        ("MNK1 version 1", read_identity_at(&dir, 1)),
    ];
    let _ = std::fs::remove_dir_all(&dir);
    for (source, r) in &outcomes {
        let e = r.as_ref().expect_err(source);
        assert!(!is_needs_newer_app(e), "{source}: {e:?}");
    }
}
