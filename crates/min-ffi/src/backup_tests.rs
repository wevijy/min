// SPDX-License-Identifier: Apache-2.0
//! IDEXPORT #3 — private helpers (codec + force-strong). Public
//! The FFI flow (export→parse→apply) is covered by `tests/backup_roundtrip.rs`.
use super::*;

fn ent() -> [u8; mnemonic::ENTROPY_LEN] {
    let mut e = [0u8; mnemonic::ENTROPY_LEN];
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

#[test]
fn bundle_v2_roundtrips_with_32byte_entropy() {
    // SEC-17: V2 layout — `ver(2) || entropy_len(1) || entropy(N)
    // || dek(32) || name_len(u16) || name || db`. Decode is invariant
    // to length; encode is determined by entropy.len().
    let mut e32 = [0u8; mnemonic::ENTROPY_LEN_HS];
    for (i, b) in e32.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(11).wrapping_add(5);
    }
    let dek = [0x77u8; 32];
    let blob = backup_bundle_encode(&e32, &dek, "carol", b"db-bytes").unwrap();
    assert_eq!(blob[0], super::BACKUP_BUNDLE_VER_V2);
    assert_eq!(blob[1] as usize, mnemonic::ENTROPY_LEN_HS);
    let p = backup_bundle_decode(&blob).unwrap();
    assert_eq!(&p.entropy[..], &e32[..]);
    assert_eq!(p.dek, dek);
    assert_eq!(p.name, "carol");
    assert_eq!(p.db, b"db-bytes");
}

/// A 12-word identity is written as V2 too, and a V1 bundle (the
/// pre-SEC-17 layout, no `entropy_len`) is refused (TASK-174).
#[test]
fn a_12_word_bundle_is_v2_and_v1_is_refused() {
    let e = ent();
    let dek = [0x42u8; 32];
    let blob = backup_bundle_encode(&e, &dek, "alice", b"x").unwrap();
    assert_eq!(blob[0], super::BACKUP_BUNDLE_VER_V2);
    assert_eq!(blob[1] as usize, mnemonic::ENTROPY_LEN);
    assert_eq!(backup_bundle_decode(&blob).unwrap().entropy, e, "control");

    const RETIRED_V1: u8 = 1;
    let name = b"alice";
    let v1 = [
        &[RETIRED_V1][..],
        &e,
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

#[test]
fn bundle_encode_rejects_bad_entropy_len() {
    // PROD-FFI-PANIC: an unsupported entropy length → `Err`, not `panic!`
    // (a panic at the boundary is caught, but arrives as an `InternalException`).
    let dek = [0x42u8; 32];
    let bad = [0u8; 24]; // neither 16 nor 32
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
    // unsupported version
    let mut bad_ver = good.clone();
    bad_ver[0] = 0xFF;
    assert!(matches!(
        backup_bundle_decode(&bad_ver).unwrap_err(),
        FfiError::InvalidArgument(_)
    ));
    // name_len > BACKUP_NAME_MAX (anti-DoS)
    let mut huge = good.clone();
    let nl_off = 2 + mnemonic::ENTROPY_LEN + 32;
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
