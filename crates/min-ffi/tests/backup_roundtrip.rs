// SPDX-License-Identifier: Apache-2.0
//! IDEXPORT #3-S2 — integration: export → parse → apply на нативном
//! таргете. Доказывает **AND-gate** (открывает только пара «пароль +
//! мнемоника»; ни один фактор в одиночку не открывает), инвариант
//! dest_hash после restore и читаемость sealed messages.db под
//! backup-DEK. Kotlin-сторона (UI/Keystore-handoff) — S3.

use min_ffi::{backup_export, backup_import_apply, backup_import_parse, FfiError, NodeApi};
use min_identity::ADDRESS_LEN;
use std::path::PathBuf;

/// ≥14 символов, 4 класса — с запасом проходит политику (пол ≥12/≥2).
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
    assert!(blob.starts_with(b"MNB1"), "backup envelope marker");
    assert_eq!(blob[4], 2, "экспорт выпускает только AND-gate раскладку");

    // ── рука 1: оба фактора — единственная, что восстанавливает ──
    let dst = temp_dir("dst-both");
    let parsed = backup_import_parse(blob.clone(), PASS.into(), phrase.clone()).unwrap();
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

    // ── рука 2: верная мнемоника + НЕ тот пароль (утёкший файл) ──
    // Ровно сценарий, ради которого построен AND-gate.
    let leaked =
        backup_import_parse(blob.clone(), "Wrong-Pass-9999!".into(), phrase.clone()).unwrap_err();
    assert!(
        matches!(&leaked, FfiError::InvalidArgument(m) if m.contains("passphrase or mnemonic")),
        "файл + мнемоника без пароля не читаются: {leaked:?}"
    );

    // ── рука 3: верный пароль + пустые слова ──
    let no_words = backup_import_parse(blob.clone(), PASS.into(), String::new()).unwrap_err();
    assert!(
        matches!(&no_words, FfiError::InvalidArgument(_)),
        "без слов не открывается: {no_words:?}"
    );

    // ── рука 4: пустой пароль + верные слова ──
    let no_pass = backup_import_parse(blob, String::new(), phrase).unwrap_err();
    assert!(
        matches!(&no_pass, FfiError::InvalidArgument(m) if m.contains("passphrase or mnemonic")),
        "без пароля не открывается: {no_pass:?}"
    );

    drop(dek);
    std::fs::remove_dir_all(&src).ok();
    std::fs::remove_dir_all(&dst).ok();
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

    let phrase = api.identity_mnemonic("z".into()).unwrap();

    // Верная мнемоника, битый пароль.
    let e1 =
        backup_import_parse(blob.clone(), "Wrong-Pass-9999!".into(), phrase.clone()).unwrap_err();
    assert!(matches!(e1, FfiError::InvalidArgument(_)), "got {e1:?}");

    // Верный пароль, валидная по checksum, но ЧУЖАЯ мнемоника.
    let e2 = backup_import_parse(
        blob.clone(),
        PASS.into(),
        "legal winner thank year wave sausage worth useful \
         legal winner thank yellow"
            .into(),
    )
    .unwrap_err();
    assert!(matches!(e2, FfiError::InvalidArgument(_)), "got {e2:?}");

    // Контроль: та же сцена с ОБОИМИ верными факторами открывается —
    // значит отказы выше про секрет, а не про сломанный blob.
    backup_import_parse(blob, PASS.into(), phrase).unwrap();

    std::fs::remove_dir_all(&src).ok();
}

#[test]
fn passphrase_policy_floor_is_twelve_chars_two_classes() {
    // Порог назван автором 2026-08-18 («можно 12 или 14»), взят меньший.
    // Замер пола — в docblock `ensure_strong_backup_passphrase`.
    let src = temp_dir("weak");
    let dek = vec![2u8; 32];
    let api = NodeApi::new(src.to_string_lossy().into_owned(), Some(dek.clone())).unwrap();
    api.identity_create("w".into(), false, false).unwrap();

    let export = |pw: &str| {
        backup_export(
            src.to_string_lossy().into_owned(),
            "w".into(),
            dek.clone(),
            pw.into(),
        )
    };

    // рука: пароль → принят?
    for (pw, want_ok, why) in [
        ("short1!", false, "7 символов — короче пола"),
        ("abcdefghij1", false, "11 символов — ступенью ниже пола"),
        ("abcdefghijkl", false, "12 символов, но ОДИН класс"),
        ("abcdefghijk1", true, "ровно пол: 12 символов, 2 класса"),
        ("Passw0rd-2026", true, "с запасом"),
        ("S3cure-Backup-Pass!2026", true, "прежний force-strong"),
    ] {
        assert_eq!(export(pw).is_ok(), want_ok, "{pw:?}: {why}");
    }

    // Прежняя политика (≥14/≥3) отвергала бы эти два — ослабление
    // осознанное и проверяемое, а не побочный эффект.
    assert!(export("abcdefghijk1").is_ok());
    assert!(export("Passw0rd-2026").is_ok());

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
    let phrase = created.mnemonic.clone().expect("create returns mnemonic");
    let p1 = backup_import_parse(blob.clone(), PASS.into(), phrase.clone()).unwrap();
    backup_import_apply(dst.to_string_lossy().into_owned(), p1, false).unwrap();

    let p2 = backup_import_parse(blob.clone(), PASS.into(), phrase.clone()).unwrap();
    let err = backup_import_apply(dst.to_string_lossy().into_owned(), p2, false).unwrap_err();
    assert!(matches!(err, FfiError::AlreadyExists(_)), "got {err:?}");

    // force=true перезаписывает чисто; identity тот же (детерминирован
    // entropy) — dest_hash инвариант держится.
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

/// `BACKUP-NAME-LEN-ASYMMETRIC-EXPORT` — потолок `BACKUP_NAME_MAX = 256`
/// проверялся только при РАЗБОРЕ бандла. Экспорт принимал имя любой длины
/// ⇒ выпускал копию, которую отвергал собственный импорт (257…65535), а
/// с 65536 `as u16` усекал длину имени и граница «имя/БД» уезжала.
#[test]
fn export_refuses_name_that_import_would_reject() {
    let dir = temp_dir("namelen");
    let dek = vec![0x5Au8; 32];
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(dek.clone())).unwrap();

    // Ровно на потолке — контроль сцены: путь export→parse ИСПОЛНЯЕТСЯ.
    let at_cap = "n".repeat(256);
    let phrase = api
        .identity_create(at_cap.clone(), false, false)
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
    assert_eq!(parsed.name, at_cap, "256 символов — законная граница");

    // На символ выше потолка экспорт обязан отказать здесь, а не отдать
    // бандл, который потом не откроется.
    let over_cap = "n".repeat(257);
    api.identity_create(over_cap.clone(), false, false).unwrap();
    let err = backup_export(
        dir.to_string_lossy().into_owned(),
        over_cap,
        dek,
        PASS.into(),
    )
    .unwrap_err();
    assert!(
        matches!(err, FfiError::InvalidArgument(ref m) if m.contains("name too long")),
        "экспорт обязан отказать на длинном имени, got {err:?}"
    );

    std::fs::remove_dir_all(&dir).ok();
}
