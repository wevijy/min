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

/// TASK-697: an `MNBF` stream of the current version around `head`.
fn mnbf_around(head: &[u8]) -> Vec<u8> {
    let mut s = b"MNBF".to_vec();
    s.push(1);
    s.extend_from_slice(&(head.len() as u64).to_be_bytes());
    s.extend_from_slice(head);
    s.push(0);
    s
}

/// TASK-697: the head of a backup names its version before the KDF, so the
/// app can refuse a newer one before it asks for the password and words.
#[test]
fn a_newer_backup_is_refused_before_the_password() {
    let dir = scene_dir("head");
    let newer = mnb1(&bundle(BACKUP_BUNDLE_VER_V2), |b| b[4] += 1);
    let current = mnb1(&bundle(BACKUP_BUNDLE_VER_V2), |_| {});
    let outcomes: Vec<(&str, Result<(), FfiError>)> = vec![
        ("bare MNB1 version +1", read_head(&dir, &newer)),
        (
            "MNBF around MNB1 version +1",
            read_head(&dir, &mnbf_around(&newer)),
        ),
    ];
    let controls = [
        ("bare MNB1 current", read_head(&dir, &current)),
        (
            "MNBF around MNB1 current",
            read_head(&dir, &mnbf_around(&current)),
        ),
    ];
    let _ = std::fs::remove_dir_all(&dir);
    for (source, r) in &controls {
        assert!(r.is_ok(), "{source}: {r:?}");
    }
    let wrong: Vec<String> = outcomes
        .iter()
        .filter(|(_, r)| !r.as_ref().is_err_and(is_needs_newer_app))
        .map(|(source, r)| format!("{source}: {r:?}"))
        .collect();
    assert!(
        wrong.is_empty(),
        "{} of {} heads not NeedsNewerApp:\n{}",
        wrong.len(),
        outcomes.len(),
        wrong.join("\n")
    );
}

/// `MNR1` header: MAGIC(4) + VERSION(1) + salt(16); the sealed DEK follows.
const RECOVERY_HEADER_LEN: usize = 4 + 1 + 16;
/// Offset of the version byte in an `MNK1` envelope and an `MNR1` blob.
const VERSION_AT: usize = 4;
/// A recovery password that passes the policy.
const RECOVERY_PASS: &str = "Recovery-pass 7";

/// A recovery blob whose header `edit` changes.
fn recovery_blob(edit: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut blob = recovery_wrap_dek(vec![0x11; 32], RECOVERY_PASS.into()).expect("wrap");
    edit(&mut blob);
    blob
}

fn recovery_unwrap(blob: Vec<u8>) -> Result<(), FfiError> {
    recovery_unwrap_dek(blob, RECOVERY_PASS.into()).map(drop)
}

/// Rewrites the hex of a sealed cell.
type CellEdit = fn(&str) -> String;

/// A node API under a DEK with one direct draft per entry of `peers`; the
/// draft text cell of each peer is rewritten by `edit` (the hex of the
/// sealed cell in, the new hex out).
fn drafts_scene(
    tag: &str,
    peers: &[(&str, CellEdit)],
) -> (Arc<NodeApi>, tokio::runtime::Runtime, std::path::PathBuf) {
    let dir = scene_dir(tag);
    let dek = [0x5A; 32];
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(dek.to_vec())).expect("api");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    for (peer, _) in peers {
        rt.block_on(api.draft_set(
            "alice".into(),
            DraftChatKind::Direct,
            (*peer).into(),
            format!("draft for {peer}"),
            None,
        ))
        .expect("draft_set");
    }
    let store =
        min_store::Store::open(api.store_path("alice").expect("path"), Some(dek)).expect("store");
    for (peer, edit) in peers {
        let rows = store
            .test_query_rows(&format!("SELECT text FROM drafts WHERE chat = X'{peer}'"))
            .expect("read the cell");
        let hex = edit(&rows[0][0]);
        store
            .test_execute_batch(&format!(
                "UPDATE drafts SET text = X'{hex}' WHERE chat = X'{peer}'"
            ))
            .expect("rewrite the cell");
    }
    drop(store);
    (api, rt, dir)
}

/// Hex of a sealed cell with its `MNK1` version byte raised by one.
fn newer_cell(hex: &str) -> String {
    let at = VERSION_AT * 2;
    let version = u8::from_str_radix(&hex[at..at + 2], 16).expect("version byte");
    format!("{}{:02x}{}", &hex[..at], version + 1, &hex[at + 2..])
}

/// Hex of a sealed cell with its last byte flipped: damage, not a version.
fn damaged_cell(hex: &str) -> String {
    let at = hex.len() - 2;
    let last = u8::from_str_radix(&hex[at..], 16).expect("last byte");
    format!("{}{:02x}", &hex[..at], last ^ 0xFF)
}

fn unchanged(hex: &str) -> String {
    hex.to_string()
}

/// TASK-697: a database cell or a recovery blob a newer Min sealed says
/// "needs a newer Min", not "wrong key" or "unsupported". Damage and a
/// wrong password keep their own kinds (the controls).
#[test]
fn a_newer_sealed_cell_is_refused_as_needs_newer_app() {
    let newer_peer = "ab".repeat(ADDRESS_LEN);
    let damaged_peer = "cd".repeat(ADDRESS_LEN);
    let fine_peer = "ef".repeat(ADDRESS_LEN);
    let draft = |api: &NodeApi, rt: &tokio::runtime::Runtime, peer: &str| {
        rt.block_on(api.draft_get("alice".into(), DraftChatKind::Direct, peer.into()))
            .map(drop)
    };
    let texts = |api: &NodeApi, rt: &tokio::runtime::Runtime| {
        rt.block_on(api.draft_texts("alice".into(), DraftChatKind::Direct))
    };

    let (api, rt, dir) = drafts_scene("cell", &[(&newer_peer, newer_cell)]);
    let only_newer_list = texts(&api, &rt).map(drop);
    let outcomes: Vec<(&str, Result<(), FfiError>)> = vec![
        (
            "draft cell MNK1 +1 (single read)",
            draft(&api, &rt, &newer_peer),
        ),
        (
            "draft cell MNK1 +1 (the only row of a list)",
            only_newer_list,
        ),
        (
            "recovery MNR1 version +1",
            recovery_unwrap(recovery_blob(|b| b[VERSION_AT] += 1)),
        ),
        (
            "recovery marker MNR2",
            recovery_unwrap(recovery_blob(|b| b[VERSION_AT - 1] = b'2')),
        ),
        (
            "recovery inner MNK1 +1",
            recovery_unwrap(recovery_blob(|b| b[RECOVERY_HEADER_LEN + VERSION_AT] += 1)),
        ),
    ];
    drop(api);
    let _ = std::fs::remove_dir_all(&dir);

    // Controls: damage, a wrong password, an older version stay what they were.
    let (api, rt, dir) = drafts_scene(
        "cell-ctl",
        &[
            (&newer_peer, newer_cell),
            (&damaged_peer, damaged_cell),
            (&fine_peer, unchanged),
        ],
    );
    let listed = texts(&api, &rt).expect("a list keeps the rows it can read");
    assert_eq!(listed.len(), 1, "only the readable draft is listed");
    let controls: Vec<(&str, Result<(), FfiError>)> = vec![
        ("damaged draft cell", draft(&api, &rt, &damaged_peer)),
        (
            "recovery wrong password",
            recovery_unwrap_dek(recovery_blob(|_| {}), "Another-pass 8".into()).map(drop),
        ),
        (
            "recovery MNR1 version 0",
            recovery_unwrap(recovery_blob(|b| b[VERSION_AT] = 0)),
        ),
        (
            "recovery foreign marker",
            recovery_unwrap(recovery_blob(|b| b[VERSION_AT - 1] = b'X')),
        ),
    ];
    drop(api);
    let _ = std::fs::remove_dir_all(&dir);
    for (source, r) in &controls {
        let e = r.as_ref().expect_err(source);
        assert!(!is_needs_newer_app(e), "{source}: {e:?}");
    }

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
