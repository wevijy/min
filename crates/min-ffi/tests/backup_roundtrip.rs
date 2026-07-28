//! IDEXPORT #3-S2 — integration: export → parse → apply на нативном
//! таргете. Доказывает OR-gate (passphrase И мнемоника независимо),
//! инвариант dest_hash после restore и читаемость sealed messages.db
//! под backup-DEK. Kotlin-сторона (UI/Keystore-handoff) — S3.

use min_ffi::{
    backup_export, backup_import_apply, backup_import_parse, BackupSecret, FfiError, NodeApi,
};
use min_identity::ADDRESS_LEN;
use std::path::PathBuf;

/// ≥14 символов, 4 класса — проходит force-strong #3.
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
fn export_import_roundtrip_via_passphrase_and_mnemonic() {
    let src = temp_dir("src");
    let dek = vec![0x33u8; 32];
    let api = NodeApi::new(src.to_string_lossy().into_owned(), Some(dek.clone())).unwrap();
    let created = api.identity_create("alice".into(), false, false).unwrap();
    let phrase = created.mnemonic.clone().expect("create returns mnemonic");

    // Реальный Tier-2 row под device-DEK — доказывает, что backup-DEK
    // расшифровывает sealed messages.db ПОСЛЕ restore (ядро ценности #3).
    {
        let db_path = src.join("alice").join("messages.db");
        std::fs::create_dir_all(db_path.parent().unwrap()).unwrap();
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
    assert!(blob.starts_with(b"MNB1"), "OR-gate envelope marker");

    // ── restore через passphrase в ЧИСТЫЙ каталог ──
    let dst = temp_dir("dst-p");
    let parsed = backup_import_parse(
        blob.clone(),
        BackupSecret::Passphrase {
            passphrase: PASS.into(),
        },
    )
    .unwrap();
    assert_eq!(parsed.name, "alice");
    assert_eq!(parsed.identity.identity_hash_hex, created.identity_hash_hex);
    assert_eq!(parsed.dek, dek, "DEK-handoff: байт-идентичен исходному");
    backup_import_apply(dst.to_string_lossy().into_owned(), parsed, false).unwrap();

    // identity открывается под backup-DEK; инвариант dest_hash держится.
    let rapi = NodeApi::new(dst.to_string_lossy().into_owned(), Some(dek.clone())).unwrap();
    let loaded = rapi.identity_load("alice".into()).unwrap();
    assert_eq!(loaded.identity_hash_hex, created.identity_hash_hex);
    assert_eq!(loaded.destination_hash_hex, created.destination_hash_hex);
    // Мнемоника повторно показывается байт-идентично (restored .seed).
    assert_eq!(rapi.identity_mnemonic("alice".into()).unwrap(), phrase);
    // Tier-2 messages.db читается под backup-DEK.
    {
        let store =
            min_store::Store::open(dst.join("alice").join("messages.db"), Some([0x33u8; 32]))
                .unwrap();
        let rows = store.inbox_list(10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].content, b"secret-body".to_vec());
    }

    // ── restore ТОЛЬКО мнемоникой (OR-gate, без пароля) ──
    let dst2 = temp_dir("dst-m");
    let p2 = backup_import_parse(
        blob,
        BackupSecret::Mnemonic {
            phrase: phrase.clone(),
        },
    )
    .unwrap();
    assert_eq!(p2.identity.identity_hash_hex, created.identity_hash_hex);
    backup_import_apply(dst2.to_string_lossy().into_owned(), p2, false).unwrap();
    let rapi2 = NodeApi::new(dst2.to_string_lossy().into_owned(), Some(dek)).unwrap();
    assert_eq!(
        rapi2
            .identity_load("alice".into())
            .unwrap()
            .identity_hash_hex,
        created.identity_hash_hex
    );

    std::fs::remove_dir_all(&src).ok();
    std::fs::remove_dir_all(&dst).ok();
    std::fs::remove_dir_all(&dst2).ok();
}

#[test]
fn sec17_high_security_24word_backup_roundtrips() {
    // SEC-17: end-to-end 24-слов identity через FFI. Bundle = V2 (по
    // entropy.len()==32). identity_hash инвариантен после restore;
    // sealed entropy сохраняется как 32-байт под backup-DEK.
    let src = temp_dir("hs-src");
    let dek = vec![0xAAu8; 32];
    let api = NodeApi::new(src.to_string_lossy().into_owned(), Some(dek.clone())).unwrap();
    let created = api.identity_create("hs_user".into(), false, true).unwrap();
    let phrase = created.mnemonic.clone().expect("create returns mnemonic");
    assert_eq!(
        phrase.split_whitespace().count(),
        24,
        "high_security=true → 24-слов мнемоника"
    );

    let blob = backup_export(
        src.to_string_lossy().into_owned(),
        "hs_user".into(),
        dek.clone(),
        PASS.into(),
    )
    .unwrap();
    assert!(
        blob.starts_with(b"MNB1"),
        "OR-gate envelope marker (V1 outer)"
    );

    let dst = temp_dir("hs-dst");
    let parsed = backup_import_parse(
        blob.clone(),
        BackupSecret::Passphrase {
            passphrase: PASS.into(),
        },
    )
    .unwrap();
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
    // 24-слов phrase repeatable via stored .seed (32-byte entropy).
    assert_eq!(rapi.identity_mnemonic("hs_user".into()).unwrap(), phrase);

    std::fs::remove_dir_all(&src).ok();
    std::fs::remove_dir_all(&dst).ok();
}

#[test]
fn wrong_secret_rejected_as_invalid_argument() {
    let src = temp_dir("wrong");
    let dek = vec![5u8; 32];
    let api = NodeApi::new(src.to_string_lossy().into_owned(), Some(dek.clone())).unwrap();
    api.identity_create("z".into(), false, false).unwrap();
    let blob = backup_export(
        src.to_string_lossy().into_owned(),
        "z".into(),
        dek,
        PASS.into(),
    )
    .unwrap();

    let e1 = backup_import_parse(
        blob.clone(),
        BackupSecret::Passphrase {
            passphrase: "Wrong-Pass-9999!".into(),
        },
    )
    .unwrap_err();
    assert!(matches!(e1, FfiError::InvalidArgument(_)), "got {e1:?}");

    // Валидная по checksum, но ЧУЖАЯ мнемоника → WrongMnemonic.
    let e2 = backup_import_parse(
        blob,
        BackupSecret::Mnemonic {
            phrase: "legal winner thank year wave sausage worth useful \
                     legal winner thank yellow"
                .into(),
        },
    )
    .unwrap_err();
    assert!(matches!(e2, FfiError::InvalidArgument(_)), "got {e2:?}");

    std::fs::remove_dir_all(&src).ok();
}

#[test]
fn weak_export_passphrase_rejected() {
    let src = temp_dir("weak");
    let dek = vec![2u8; 32];
    let api = NodeApi::new(src.to_string_lossy().into_owned(), Some(dek.clone())).unwrap();
    api.identity_create("w".into(), false, false).unwrap();
    let err = backup_export(
        src.to_string_lossy().into_owned(),
        "w".into(),
        dek,
        "short1!".into(),
    )
    .unwrap_err();
    assert!(matches!(err, FfiError::InvalidArgument(_)), "got {err:?}");
    std::fs::remove_dir_all(&src).ok();
}

#[test]
fn apply_refuses_existing_then_force_overwrites() {
    let src = temp_dir("ov-src");
    let dek = vec![8u8; 32];
    let api = NodeApi::new(src.to_string_lossy().into_owned(), Some(dek.clone())).unwrap();
    let created = api.identity_create("dup".into(), false, false).unwrap();
    let blob = backup_export(
        src.to_string_lossy().into_owned(),
        "dup".into(),
        dek.clone(),
        PASS.into(),
    )
    .unwrap();

    let dst = temp_dir("ov-dst");
    let secret = || BackupSecret::Passphrase {
        passphrase: PASS.into(),
    };
    let p1 = backup_import_parse(blob.clone(), secret()).unwrap();
    backup_import_apply(dst.to_string_lossy().into_owned(), p1, false).unwrap();

    let p2 = backup_import_parse(blob.clone(), secret()).unwrap();
    let err = backup_import_apply(dst.to_string_lossy().into_owned(), p2, false).unwrap_err();
    assert!(matches!(err, FfiError::AlreadyExists(_)), "got {err:?}");

    // force=true перезаписывает чисто; identity тот же (детерминирован
    // entropy) — dest_hash инвариант держится.
    let p3 = backup_import_parse(blob, secret()).unwrap();
    backup_import_apply(dst.to_string_lossy().into_owned(), p3, true).unwrap();
    let rapi = NodeApi::new(dst.to_string_lossy().into_owned(), Some(dek)).unwrap();
    assert_eq!(
        rapi.identity_load("dup".into()).unwrap().identity_hash_hex,
        created.identity_hash_hex
    );

    std::fs::remove_dir_all(&src).ok();
    std::fs::remove_dir_all(&dst).ok();
}
