// SPDX-License-Identifier: Apache-2.0
//! IDEXPORT #3 — private helpers (codec + force-strong). Public
//! The FFI flow (export→parse→apply) is covered by `tests/backup_roundtrip.rs`.
use super::*;

fn ent() -> [u8; mnemonic::PHRASE_ENTROPY_LEN] {
    let mut e = [0u8; mnemonic::PHRASE_ENTROPY_LEN];
    for (i, b) in e.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(7).wrapping_add(3);
    }
    e
}

#[test]
fn backup_passphrase_policy_floor() {
    // Policy floor: exactly 12 characters, exactly 2 classes.
    assert!(ensure_strong_backup_passphrase("abcdefghijk1").is_ok());
    // 11 characters — one step below the floor.
    assert!(ensure_strong_backup_passphrase("abcdefghij1").is_err());
    // 12+ characters, but ONE class.
    assert!(ensure_strong_backup_passphrase("abcdefghijkl").is_err());
    // ...and the same, grown to 20 — a phrase of words, the requirement lifted.
    assert!(ensure_strong_backup_passphrase("horsebatterystapleclip").is_ok());
    // 19 characters of one class — one character below the lifting threshold.
    assert!(ensure_strong_backup_passphrase("abcdefghijklmnopqrs").is_err());
    // The relaxation compared with the former >=14/>=3 — deliberate and verifiable:
    // the former policy rejected these two, the current one accepts them.
    assert!(ensure_strong_backup_passphrase("Abc1!Abc1!Abc").is_ok());
    assert!(ensure_strong_backup_passphrase("Abcdefghijklmn").is_ok());
    // Length is counted in characters (Unicode), not in bytes.
    assert!(ensure_strong_backup_passphrase("Пароль1!Пароль").is_ok());
    assert!(ensure_strong_backup_passphrase("Пароль12").is_err());
    // Classes are Unicode-aware and a space is a symbol, as in Kotlin:
    // Cyrillic lowercase is still lowercase, not a second class.
    assert!(ensure_strong_backup_passphrase("abcdefпароль").is_err());
    assert!(ensure_strong_backup_passphrase("Парольпароль").is_ok());
    assert!(ensure_strong_backup_passphrase("horse battery clip").is_ok());
}

/// `BACKUP-PASS-NO-DICTIONARY-CHECK`: a common word padded with digits
/// and symbols up to the floor is refused. The arms mirror Kotlin's
/// `BackupPasswordPolicyTest::decorated_common_word_is_rejected`.
#[test]
fn backup_passphrase_rejects_decorated_common_word() {
    for weak in [
        "Password1234",
        "Parol12345!!",
        "qwerty123456",
        "!!Iloveyou2026",
        "gfhjkm123456",
    ] {
        assert!(ensure_strong_backup_passphrase(weak).is_err(), "{weak}");
    }
    // The root must be the whole word, not a part of a longer phrase.
    for fine in [
        "password manager 2026",
        "S3cure-Backup-Pass!2026",
        "Пароль1!Пароль",
        "horse battery clip",
    ] {
        assert!(ensure_strong_backup_passphrase(fine).is_ok(), "{fine}");
    }
}

#[test]
fn bundle_roundtrips_with_and_without_db() {
    let e = ent();
    let dek = [0x42u8; 32];
    for db in [&b""[..], &b"sqlite-bytes-here"[..]] {
        let blob = backup_bundle_encode(&e, &dek, "alice", db).unwrap();
        let p = backup_bundle_decode(&blob).unwrap();
        assert_eq!(&p.entropy[..], &e[..]);
        assert_eq!(p.dek, dek);
        assert_eq!(p.name, "alice");
        assert_eq!(p.db, db);
    }
}

/// The bundle is V2 with a 32-byte entropy; a 16-byte one (a 12-word
/// phrase) is refused both ways since TASK-390, and a V1 bundle (the
/// pre-SEC-17 layout, no `entropy_len`) is refused (TASK-174).
#[test]
fn a_24_word_bundle_is_v2_and_12_word_and_v1_are_refused() {
    let e = ent();
    let dek = [0x42u8; 32];
    let blob = backup_bundle_encode(&e, &dek, "alice", b"x").unwrap();
    assert_eq!(blob[0], super::BACKUP_BUNDLE_VER_V2);
    assert_eq!(blob[1] as usize, mnemonic::PHRASE_ENTROPY_LEN);
    assert_eq!(backup_bundle_decode(&blob).unwrap().entropy, e, "control");

    let e16 = [0x5Au8; 16];
    assert!(matches!(
        backup_bundle_encode(&e16, &dek, "alice", b"x").unwrap_err(),
        FfiError::InvalidArgument(_)
    ));
    let name = b"alice";
    let v2_16 = [
        &[super::BACKUP_BUNDLE_VER_V2, 16][..],
        &e16,
        &dek,
        &(name.len() as u16).to_be_bytes(),
        name,
        b"x",
    ]
    .concat();
    assert!(matches!(
        backup_bundle_decode(&v2_16).unwrap_err(),
        FfiError::InvalidArgument(m) if m.contains("unsupported entropy_len 16")
    ));

    const RETIRED_V1: u8 = 1;
    let v1 = [
        &[RETIRED_V1][..],
        &e16,
        &dek,
        &(name.len() as u16).to_be_bytes(),
        name,
        b"x",
    ]
    .concat();
    assert!(matches!(
        backup_bundle_decode(&v1).unwrap_err(),
        FfiError::InvalidArgument(m) if m.contains("unsupported backup bundle version 1")
    ));
}

/// TASK-390: a valid 12-word phrase is refused with an error naming the
/// length, before any decryption is attempted.
#[test]
fn phrase_entropy_refuses_a_12_word_phrase_by_length() {
    let twelve = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let err = phrase_entropy(twelve).unwrap_err();
    assert!(
        matches!(&err, FfiError::InvalidArgument(m) if m.contains("must be 24 words, got 12")),
        "{err:?}"
    );
    let phrase = mnemonic::entropy_to_phrase(&ent());
    assert_eq!(phrase_entropy(&phrase).unwrap(), ent().to_vec(), "control");
}

#[test]
fn bundle_encode_rejects_bad_entropy_len() {
    // PROD-FFI-PANIC: an unsupported entropy length → `Err`, not `panic!`
    // (a panic at the boundary is caught, but arrives as an `InternalException`).
    let dek = [0x42u8; 32];
    let bad = [0u8; 24]; // not 32
    assert!(matches!(
        backup_bundle_encode(&bad, &dek, "alice", b"x").unwrap_err(),
        FfiError::InvalidArgument(_)
    ));
}

#[test]
fn bundle_decode_rejects_bad_inputs() {
    let e = ent();
    let dek = [1u8; 32];
    let good = backup_bundle_encode(&e, &dek, "bob", b"x").unwrap();

    // truncated header
    assert!(matches!(
        backup_bundle_decode(&good[..BACKUP_BUNDLE_HEAD_V2_MIN - 1]).unwrap_err(),
        FfiError::InvalidArgument(_)
    ));
    // unsupported version (one past ours is a newer Min's, TASK-683)
    let mut bad_ver = good.clone();
    bad_ver[0] = 0;
    assert!(matches!(
        backup_bundle_decode(&bad_ver).unwrap_err(),
        FfiError::InvalidArgument(_)
    ));
    // name_len > BACKUP_NAME_MAX (anti-DoS)
    let mut huge = good.clone();
    let nl_off = 2 + mnemonic::PHRASE_ENTROPY_LEN + 32;
    huge[nl_off..nl_off + 2].copy_from_slice(&((BACKUP_NAME_MAX as u16) + 1).to_be_bytes());
    assert!(matches!(
        backup_bundle_decode(&huge).unwrap_err(),
        FfiError::InvalidArgument(_)
    ));
    // a name with a path separator is rejected (path traversal)
    let evil = backup_bundle_encode(&e, &dek, "../escape", b"").unwrap();
    assert!(matches!(
        backup_bundle_decode(&evil).unwrap_err(),
        FfiError::InvalidArgument(_)
    ));
}
