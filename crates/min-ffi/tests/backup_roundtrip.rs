// SPDX-License-Identifier: Apache-2.0
//! IDEXPORT #3-S2 — integration: export → parse → apply on the native
//! target. Proves the **AND-gate** (only the pair "passphrase +
//! mnemonic" opens it; no single factor opens it alone), the invariant
//! dest_hash after restore and the readability of the sealed messages.db under the
//! backup DEK. The Kotlin side (UI/Keystore handoff) is S3.

use min_ffi::{
    backup_export, backup_import_apply, backup_import_parse, FfiError, NodeApi,
    MAX_IDENTITY_NAME_BYTES,
};
use min_identity::ADDRESS_LEN;
use std::path::PathBuf;

/// ≥14 characters, 4 classes: comfortably passes the policy (floor ≥12/≥2).
const PASS: &str = "S3cure-Backup-Pass!2026";

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-bk-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn and_gate_opens_by_both_factors_and_by_neither_alone() {
    let src = temp_dir("src");
    let dek = vec![0x33u8; 32];
    let api = NodeApi::new(src.to_string_lossy().into_owned(), Some(dek.clone())).unwrap();
    let created = api.identity_create("alice".into(), false).unwrap();
    let phrase = created.mnemonic.clone().expect("create returns mnemonic");

    // A real Tier-2 row under the device DEK: proves that the backup DEK
    // decrypts the sealed messages.db AFTER restore (the core value of #3).
    {
        let db_path = min_ffi::account_store_path(&src, "alice", Some([0x33u8; 32])).unwrap();
        let store = min_store::Store::open(&db_path, Some([0x33u8; 32])).unwrap();
        store
            .inbox_insert(
                [7u8; ADDRESS_LEN],
                Some(b"hi".as_ref()),
                b"secret-body",
                1000,
            )
            .unwrap();
    }

    let blob = backup_export(
        src.to_string_lossy().into_owned(),
        "alice".into(),
        dek.clone(),
        PASS.into(),
    )
    .unwrap();
    assert!(blob.starts_with(b"MNB1"), "backup envelope marker");
    assert_eq!(blob[4], 2, "export ships only the AND-gate layout");

    // ── arm 1: both factors — the only pair that restores ──
    let dst = temp_dir("dst-both");
    let parsed = backup_import_parse(blob.clone(), PASS.into(), phrase.clone()).unwrap();
    assert_eq!(parsed.name, "alice");
    assert_eq!(parsed.identity.identity_hash_hex, created.identity_hash_hex);
    assert_eq!(
        parsed.dek, dek,
        "DEK handoff: byte-identical to the original"
    );
    backup_import_apply(dst.to_string_lossy().into_owned(), parsed, false).unwrap();

    // The identity opens under the backup DEK; the dest_hash invariant holds.
    let rapi = NodeApi::new(dst.to_string_lossy().into_owned(), Some(dek.clone())).unwrap();
    let loaded = rapi.identity_load("alice".into()).unwrap();
    assert_eq!(loaded.identity_hash_hex, created.identity_hash_hex);
    assert_eq!(loaded.destination_hash_hex, created.destination_hash_hex);
    // The mnemonic is shown again byte-identically (restored .seed).
    assert_eq!(rapi.identity_mnemonic("alice".into()).unwrap(), phrase);
    // The Tier-2 messages.db reads under the backup DEK.
    {
        let db_path = min_ffi::account_store_path(&dst, "alice", Some([0x33u8; 32])).unwrap();
        let store = min_store::Store::open(db_path, Some([0x33u8; 32])).unwrap();
        let rows = store.inbox_list(10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].content, b"secret-body".to_vec());
    }

    // ── arm 2: the correct mnemonic + NOT the right password (a leaked file) ──
    // Exactly the scenario the AND-gate was built for.
    let leaked =
        backup_import_parse(blob.clone(), "Wrong-Pass-9999!".into(), phrase.clone()).unwrap_err();
    assert!(
        matches!(&leaked, FfiError::InvalidArgument(m) if m.contains("passphrase or mnemonic")),
        "file + mnemonic without password cannot be read: {leaked:?}"
    );

    // ── arm 3: the correct password + empty words ──
    let no_words = backup_import_parse(blob.clone(), PASS.into(), String::new()).unwrap_err();
    assert!(
        matches!(&no_words, FfiError::InvalidArgument(_)),
        "cannot be opened without words: {no_words:?}"
    );

    // ── arm 4: an empty password + the correct words ──
    let no_pass = backup_import_parse(blob, String::new(), phrase).unwrap_err();
    assert!(
        matches!(&no_pass, FfiError::InvalidArgument(m) if m.contains("passphrase or mnemonic")),
        "cannot be opened without password: {no_pass:?}"
    );

    drop(dek);
    std::fs::remove_dir_all(&src).ok();
    std::fs::remove_dir_all(&dst).ok();
}

#[test]
fn created_identity_backup_roundtrips_with_24_words() {
    // SEC-17 / TASK-390: end-to-end 24-word identity via FFI, the only
    // length. identity_hash is invariant after restore; the sealed entropy
    // is kept as 32 bytes under the backup DEK.
    let src = temp_dir("hs-src");
    let dek = vec![0xAAu8; 32];
    let api = NodeApi::new(src.to_string_lossy().into_owned(), Some(dek.clone())).unwrap();
    let created = api.identity_create("hs_user".into(), false).unwrap();
    let phrase = created.mnemonic.clone().expect("create returns mnemonic");
    assert_eq!(
        phrase.split_whitespace().count(),
        24,
        "identity_create → 24-word mnemonic"
    );

    let blob = backup_export(
        src.to_string_lossy().into_owned(),
        "hs_user".into(),
        dek.clone(),
        PASS.into(),
    )
    .unwrap();
    assert!(blob.starts_with(b"MNB1"), "backup envelope marker");

    let dst = temp_dir("hs-dst");
    let parsed = backup_import_parse(blob.clone(), PASS.into(), phrase.clone()).unwrap();
    assert_eq!(
        parsed.entropy.len(),
        32,
        "V2 bundle carries 32-byte entropy"
    );
    assert_eq!(parsed.identity.identity_hash_hex, created.identity_hash_hex);
    backup_import_apply(dst.to_string_lossy().into_owned(), parsed, false).unwrap();

    let rapi = NodeApi::new(dst.to_string_lossy().into_owned(), Some(dek)).unwrap();
    let loaded = rapi.identity_load("hs_user".into()).unwrap();
    assert_eq!(loaded.identity_hash_hex, created.identity_hash_hex);
    // 24-word phrase repeatable via stored .seed (32-byte entropy).
    assert_eq!(rapi.identity_mnemonic("hs_user".into()).unwrap(), phrase);

    std::fs::remove_dir_all(&src).ok();
    std::fs::remove_dir_all(&dst).ok();
}

#[test]
fn wrong_secret_rejected_as_invalid_argument() {
    let src = temp_dir("wrong");
    let dek = vec![5u8; 32];
    let api = NodeApi::new(src.to_string_lossy().into_owned(), Some(dek.clone())).unwrap();
    api.identity_create("z".into(), false).unwrap();
    let blob = backup_export(
        src.to_string_lossy().into_owned(),
        "z".into(),
        dek,
        PASS.into(),
    )
    .unwrap();

    let phrase = api.identity_mnemonic("z".into()).unwrap();

    // Correct mnemonic, broken password.
    let e1 =
        backup_import_parse(blob.clone(), "Wrong-Pass-9999!".into(), phrase.clone()).unwrap_err();
    assert!(matches!(e1, FfiError::InvalidArgument(_)), "got {e1:?}");

    // Correct password, valid by checksum, but a FOREIGN mnemonic.
    let e2 = backup_import_parse(
        blob.clone(),
        PASS.into(),
        "legal winner thank year wave sausage worth useful \
         legal winner thank yellow"
            .into(),
    )
    .unwrap_err();
    assert!(matches!(e2, FfiError::InvalidArgument(_)), "got {e2:?}");

    // Control: the same scene with BOTH correct factors opens —
    // so the refusals above are about the secret, not about a broken blob.
    backup_import_parse(blob, PASS.into(), phrase).unwrap();

    std::fs::remove_dir_all(&src).ok();
}

#[test]
fn passphrase_policy_floor_is_twelve_chars_two_classes() {
    // The user set the threshold on 2026-08-18 ("12 or 14 is fine"); the smaller was taken.
    // The floor measurement is in the docblock of `ensure_strong_backup_passphrase`.
    let src = temp_dir("weak");
    let dek = vec![2u8; 32];
    let api = NodeApi::new(src.to_string_lossy().into_owned(), Some(dek.clone())).unwrap();
    api.identity_create("w".into(), false).unwrap();

    let export = |pw: &str| {
        backup_export(
            src.to_string_lossy().into_owned(),
            "w".into(),
            dek.clone(),
            pw.into(),
        )
    };

    // arm: password → accepted?
    for (pw, want_ok, why) in [
        ("short1!", false, "7 chars — below the floor"),
        ("abcdefghij1", false, "11 chars — one step below the floor"),
        ("abcdefghijkl", false, "12 chars, but ONE class"),
        (
            "abcdefghijk1",
            true,
            "exactly the floor: 12 chars, 2 classes",
        ),
        ("Passw0rd-2026", true, "with margin"),
        ("S3cure-Backup-Pass!2026", true, "the former force-strong"),
    ] {
        assert_eq!(export(pw).is_ok(), want_ok, "{pw:?}: {why}");
    }

    // The previous policy (≥14/≥3) would reject these two: the loosening
    // is deliberate and verifiable, not a side effect.
    assert!(export("abcdefghijk1").is_ok());
    assert!(export("Passw0rd-2026").is_ok());

    std::fs::remove_dir_all(&src).ok();
}

#[test]
fn apply_refuses_existing_then_force_overwrites() {
    let src = temp_dir("ov-src");
    let dek = vec![8u8; 32];
    let api = NodeApi::new(src.to_string_lossy().into_owned(), Some(dek.clone())).unwrap();
    let created = api.identity_create("dup".into(), false).unwrap();
    let blob = backup_export(
        src.to_string_lossy().into_owned(),
        "dup".into(),
        dek.clone(),
        PASS.into(),
    )
    .unwrap();

    let dst = temp_dir("ov-dst");
    let phrase = created.mnemonic.clone().expect("create returns mnemonic");
    let p1 = backup_import_parse(blob.clone(), PASS.into(), phrase.clone()).unwrap();
    backup_import_apply(dst.to_string_lossy().into_owned(), p1, false).unwrap();

    let p2 = backup_import_parse(blob.clone(), PASS.into(), phrase.clone()).unwrap();
    let err = backup_import_apply(dst.to_string_lossy().into_owned(), p2, false).unwrap_err();
    assert!(matches!(err, FfiError::AlreadyExists(_)), "got {err:?}");

    // force=true overwrites cleanly; the identity is the same (deterministic in
    // entropy) — the dest_hash invariant holds.
    let p3 = backup_import_parse(blob, PASS.into(), phrase).unwrap();
    backup_import_apply(dst.to_string_lossy().into_owned(), p3, true).unwrap();
    let rapi = NodeApi::new(dst.to_string_lossy().into_owned(), Some(dek)).unwrap();
    assert_eq!(
        rapi.identity_load("dup".into()).unwrap().identity_hash_hex,
        created.identity_hash_hex
    );

    std::fs::remove_dir_all(&src).ok();
    std::fs::remove_dir_all(&dst).ok();
}

/// Export `name` from a fresh source; `with_db` gives the source a
/// `messages.db` first. Returns the parsed backup and the identity hash.
fn exported(name: &str, dek: &[u8], with_db: bool) -> (min_ffi::BackupContent, String) {
    let src = temp_dir("exp-src");
    let api = NodeApi::new(src.to_string_lossy().into_owned(), Some(dek.to_vec())).unwrap();
    let created = api.identity_create(name.into(), false).unwrap();
    if with_db {
        let dek: [u8; 32] = dek.try_into().unwrap();
        let db_path = min_ffi::account_store_path(&src, name, Some(dek)).unwrap();
        min_store::Store::open(&db_path, Some(dek)).unwrap();
    }
    let blob = backup_export(
        src.to_string_lossy().into_owned(),
        name.into(),
        dek.to_vec(),
        PASS.into(),
    )
    .unwrap();
    let phrase = created.mnemonic.expect("create returns mnemonic");
    let parsed = backup_import_parse(blob, PASS.into(), phrase).unwrap();
    std::fs::remove_dir_all(&src).ok();
    (parsed, created.identity_hash_hex)
}

/// A destination holding `<name>/messages.db` and its WAL from elsewhere,
/// and no identity: a restore of a build before TASK-755 (the account
/// directory named by the name) that died before its commit marker.
fn dst_with_stale_store(name: &str) -> (PathBuf, PathBuf) {
    let dst = temp_dir("stale-dst");
    let stale_db = dst.join(name).join("messages.db");
    std::fs::create_dir_all(stale_db.parent().unwrap()).unwrap();
    std::fs::write(&stale_db, b"half a restore").unwrap();
    std::fs::write(dst.join(name).join("messages.db-wal"), b"stale wal").unwrap();
    (dst, stale_db)
}

/// TASK-303 FFI3-2: `force=false` guards the identity file only, and that
/// is the contract, not a gap. A restore that died after writing
/// `messages.db` and before the identity (the commit marker) must retry
/// with `force=false`; refusing on the database would strand it.
#[test]
fn a_restore_that_died_before_the_identity_retries_without_force() {
    let dek = [9u8; 32];
    let (parsed, identity_hash) = exported("carol", &dek, true);
    let (dst, stale_db) = dst_with_stale_store("carol");

    backup_import_apply(dst.to_string_lossy().into_owned(), parsed, false).unwrap();

    let rapi = NodeApi::new(dst.to_string_lossy().into_owned(), Some(dek.to_vec())).unwrap();
    assert_eq!(
        rapi.identity_load("carol".into())
            .unwrap()
            .identity_hash_hex,
        identity_hash
    );
    let _ = stale_db;
    let db = min_ffi::account_store_path(&dst, "carol", Some(dek)).unwrap();
    min_store::Store::open(&db, Some(dek)).expect("the backup's database opens");
    std::fs::remove_dir_all(&dst).ok();
}

/// TASK-303 FFI3-2: a backup without a database leaves none behind. The
/// old file, under a key that is no longer on the device, used to survive
/// next to the restored identity and fail its first `Store::open`.
#[test]
fn a_backup_without_a_database_clears_the_stale_one() {
    let dek = [10u8; 32];
    let (parsed, _) = exported("dave", &dek, false);
    assert!(parsed.db.is_empty(), "the scene: a backup with no database");
    let (dst, stale_db) = dst_with_stale_store("dave");

    backup_import_apply(dst.to_string_lossy().into_owned(), parsed, false).unwrap();

    let db = min_ffi::account_store_path(&dst, "dave", Some(dek)).unwrap();
    assert!(
        !stale_db.exists() && !db.exists(),
        "the stale database is gone"
    );
    let mut wal = db.clone().into_os_string();
    wal.push("-wal");
    assert!(
        !PathBuf::from(wal).exists() && !dst.join("dave").join("messages.db-wal").exists(),
        "and its WAL"
    );
    min_store::Store::open(&db, Some(dek)).expect("a fresh store opens");
    std::fs::remove_dir_all(&dst).ok();
}

/// `BACKUP-NAME-LEN-ASYMMETRIC-EXPORT`: the ceiling `BACKUP_NAME_MAX = 256`
/// was checked only when PARSING a bundle. Export accepted a name of any length
/// ⇒ it issued a copy its own import rejected (257…65535), and
/// at 65536, `as u16` truncated the name length and the name/DB boundary shifted.
///
/// TASK-270 NEW-8: an identity name is now bounded at
/// `MAX_IDENTITY_NAME_BYTES`, below the bundle's ceiling, so the longest name
/// an identity can carry is the scene control, and export refuses a longer
/// one before it reads anything.
#[test]
fn export_refuses_name_that_import_would_reject() {
    let dir = temp_dir("namelen");
    let dek = vec![0x5Au8; 32];
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(dek.clone())).unwrap();

    // Exactly at the ceiling — a scene control: the export→parse path IS executed.
    let at_cap = "n".repeat(MAX_IDENTITY_NAME_BYTES);
    let phrase = api
        .identity_create(at_cap.clone(), false)
        .unwrap()
        .mnemonic
        .expect("create returns mnemonic");
    let blob = backup_export(
        dir.to_string_lossy().into_owned(),
        at_cap.clone(),
        dek.clone(),
        PASS.into(),
    )
    .unwrap();
    let parsed = backup_import_parse(blob, PASS.into(), phrase).unwrap();
    assert_eq!(
        parsed.name, at_cap,
        "the longest name — a legitimate boundary"
    );

    // Above the bundle's ceiling the export must refuse here, not hand out
    // a bundle that will not open later.
    let over_cap = "n".repeat(257);
    let err = backup_export(
        dir.to_string_lossy().into_owned(),
        over_cap,
        dek,
        PASS.into(),
    )
    .unwrap_err();
    assert!(
        matches!(err, FfiError::InvalidArgument(_)),
        "export must refuse a long name, got {err:?}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

/// TASK-409: a restored file is a copy of the moment the backup was taken.
/// Its 1:1 MLS states may have spent sender generations behind them, so the
/// restore drops them, as for a rolled-back file; its groups are kept and
/// owe a self-update onto a fresh epoch, which the node makes at start.
#[test]
fn a_restore_drops_pair_sessions_and_owes_the_groups_a_rotation() {
    let src = temp_dir("rot-src");
    let dek = vec![0x44u8; 32];
    let api = NodeApi::new(src.to_string_lossy().into_owned(), Some(dek.clone())).unwrap();
    let phrase = api
        .identity_create("alice".into(), false)
        .unwrap()
        .mnemonic
        .expect("create returns mnemonic");
    {
        let db_path = min_ffi::account_store_path(&src, "alice", Some([0x44u8; 32])).unwrap();
        let mut store = min_store::Store::open(&db_path, Some([0x44u8; 32])).unwrap();
        store.mls_state_save(b"bob", b"spent state", None).unwrap();
        store
            .mls_group_save(b"group", b"me", b"group state", 1, false)
            .unwrap();
        assert!(
            !store.group_rotation_pending().unwrap(),
            "the scene: nothing owed before"
        );
    }
    let blob = backup_export(
        src.to_string_lossy().into_owned(),
        "alice".into(),
        dek,
        PASS.into(),
    )
    .unwrap();

    let dst = temp_dir("rot-dst");
    let parsed = backup_import_parse(blob, PASS.into(), phrase).unwrap();
    backup_import_apply(dst.to_string_lossy().into_owned(), parsed, false).unwrap();

    let db_path = min_ffi::account_store_path(&dst, "alice", Some([0x44u8; 32])).unwrap();
    let store = min_store::Store::open(db_path, Some([0x44u8; 32])).unwrap();
    assert!(
        store.mls_state_load(b"bob").unwrap().is_none(),
        "the restored 1:1 state is dropped"
    );
    assert!(
        store.mls_group_load(b"group").unwrap().is_some(),
        "the group is kept"
    );
    assert!(
        store.group_rotation_pending().unwrap(),
        "the group owes a rotation"
    );

    std::fs::remove_dir_all(&src).ok();
    std::fs::remove_dir_all(&dst).ok();
}
