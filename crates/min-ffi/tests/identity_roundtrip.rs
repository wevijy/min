// SPDX-License-Identifier: Apache-2.0
//! Integration tests of the FFI identity surface on the native target.
//! The Kotlin side is tested separately (Phase 4).

use min_ffi::{recovery_unwrap_dek, recovery_wrap_dek, FfiError, NodeApi};
use min_identity::ADDRESS_LEN;
use std::path::PathBuf;

/// A unique temp directory per test (avoids collisions under a parallel `cargo test`).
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
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();

    let created = api.identity_create("alice".to_string(), false).unwrap();
    assert_eq!(created.name, "alice");
    assert_eq!(
        created.identity_hash_hex.len(),
        ADDRESS_LEN * 2,
        "address in hex = 2 characters per byte"
    );
    assert_eq!(created.destination_hash_hex.len(), ADDRESS_LEN * 2);
    assert_eq!(
        created.public_key_hex.len(),
        128,
        "64 bytes hex = 128 chars"
    );

    let loaded = api.identity_load("alice".to_string()).unwrap();
    assert_eq!(loaded.identity_hash_hex, created.identity_hash_hex);
    assert_eq!(loaded.destination_hash_hex, created.destination_hash_hex);
    assert_eq!(loaded.public_key_hex, created.public_key_hex);

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn identity_create_refuses_overwrite_without_force() {
    let dir = temp_dir("overwrite");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();

    api.identity_create("alice".to_string(), false).unwrap();
    let err = api.identity_create("alice".to_string(), false).unwrap_err();
    assert!(
        matches!(err, FfiError::AlreadyExists(_)),
        "expected AlreadyExists, got: {err:?}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn identity_create_with_force_overwrites() {
    let dir = temp_dir("force");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();

    let first = api.identity_create("alice".to_string(), false).unwrap();
    let second = api.identity_create("alice".to_string(), true).unwrap();
    assert_ne!(
        first.identity_hash_hex, second.identity_hash_hex,
        "force-overwrite must generate a new identity"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn identity_load_missing_returns_not_found() {
    let dir = temp_dir("missing");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();

    let err = api.identity_load("ghost".to_string()).unwrap_err();
    assert!(
        matches!(err, FfiError::NotFound(_)),
        "expected NotFound, got: {err:?}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn legacy_named_identity_is_not_read() {
    // TASK-174: a `{name}.identity` under the pre-SEC-13 human-readable
    // filename is not migrated: the load does not find it and leaves it alone.
    use min_identity::storage::save_identity;
    use min_identity::PrivateIdentity;

    let dir = temp_dir("legacy-not-read");
    std::fs::create_dir_all(&dir).unwrap();
    let name = "alice".to_string();
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create(name.clone(), false).unwrap();
    assert!(
        api.identity_load(name.clone()).is_ok(),
        "control: an identity under the hashed stem loads"
    );

    let other = "bob".to_string();
    let legacy_path = dir.join(format!("{other}.identity"));
    save_identity(&legacy_path, &PrivateIdentity::generate(), false).unwrap();
    let err = api.identity_load(other).unwrap_err();
    assert!(
        matches!(err, FfiError::NotFound(_)),
        "expected NotFound, got: {err:?}"
    );
    assert!(legacy_path.exists(), "the legacy file is left in place");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn plaintext_identity_is_refused_under_a_dek() {
    // TASK-174: a plaintext identity is no longer resealed when a device
    // DEK appears; under a DEK it is refused and left as it was.
    let dir = temp_dir("plaintext-under-dek");
    std::fs::create_dir_all(&dir).unwrap();
    let name = "alice".to_string();
    let plain = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    plain.identity_create(name.clone(), false).unwrap();
    assert!(
        plain.identity_load(name.clone()).is_ok(),
        "control: without a DEK the plaintext identity loads"
    );
    drop(plain);

    let sealed = NodeApi::new(dir.to_string_lossy().into_owned(), Some(vec![0x5A; 32])).unwrap();
    let err = sealed.identity_load(name.clone()).unwrap_err();
    assert!(
        matches!(err, FfiError::Identity(_)),
        "expected Identity, got: {err:?}"
    );
    let again = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    assert!(
        again.identity_load(name).is_ok(),
        "the refused file is not rewritten"
    );

    std::fs::remove_dir_all(&dir).ok();
}

/// SEC-13, TASK-755: no file is named by the salt any more, so a new
/// install makes none; the salt an earlier build made is read to move its
/// accounts, and never rewritten.
#[test]
fn install_salt_file_is_not_created_and_an_old_one_stays() {
    let dir = temp_dir("salt-stable");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("a".to_string(), false).unwrap();
    assert!(
        !dir.join(".identity_salt").exists(),
        "a new install made a salt"
    );
    std::fs::write(dir.join(".identity_salt"), [7u8; 16]).unwrap();
    api.identity_create("b".to_string(), false).unwrap();
    api.identity_load("a".to_string()).unwrap();
    assert_eq!(
        std::fs::read(dir.join(".identity_salt")).unwrap(),
        vec![7u8; 16],
        "the salt of an earlier build changed"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// TASK-284: a salt that cannot be read is an error, not a reason to
/// write a new one. Every identity file is named from the salt, so a fresh
/// salt over the old one strands the account with no error.
#[test]
fn an_unreadable_salt_is_an_error_and_stays() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("salt-unreadable");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("a".to_string(), false).unwrap();
    let salt_path = dir.join(".identity_salt");
    // TASK-755: the salt an earlier build made.
    std::fs::write(&salt_path, [7u8; 16]).unwrap();
    let before = std::fs::read(&salt_path).unwrap();

    std::fs::set_permissions(&salt_path, std::fs::Permissions::from_mode(0o000)).unwrap();
    assert!(
        std::fs::read(&salt_path).is_err(),
        "the scene did not assemble: the salt is still readable"
    );
    let res = api.identity_create("b".to_string(), false);
    std::fs::set_permissions(&salt_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    assert!(res.is_err(), "an unreadable salt was replaced: {res:?}");
    assert_eq!(
        std::fs::read(&salt_path).unwrap(),
        before,
        "the salt changed"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// TASK-284: a salt of the wrong length is an error and is left as it is.
#[test]
fn a_salt_of_the_wrong_length_is_an_error_and_stays() {
    let dir = temp_dir("salt-short");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    let salt_path = dir.join(".identity_salt");
    std::fs::write(&salt_path, [1u8, 2, 3]).unwrap();

    let res = api.identity_create("a".to_string(), false);
    assert!(res.is_err(), "a short salt was replaced: {res:?}");
    assert_eq!(std::fs::read(&salt_path).unwrap(), vec![1u8, 2, 3]);
    std::fs::remove_dir_all(&dir).ok();
}

/// TASK-284, wave 4 (B F2): the first creates on an empty directory raced
/// on one fixed `.identity_salt.tmp`, and a loser's rename failed with
/// `ENOENT` (63 of 128 creates). Every create succeeds, on one salt.
#[test]
fn first_creates_racing_on_an_empty_directory_share_one_salt() {
    const THREADS: usize = 8;
    const ROUNDS: usize = 16;
    let mut failures = Vec::new();
    for round in 0..ROUNDS {
        let dir = temp_dir("salt-race");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|t| {
                let dir = dir.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
                    barrier.wait();
                    api.identity_create(format!("id{t}"), false)
                })
            })
            .collect();
        for (t, h) in handles.into_iter().enumerate() {
            if let Err(e) = h.join().unwrap() {
                failures.push(format!("round {round} thread {t}: {e:?}"));
            }
        }
        let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
        for t in 0..THREADS {
            if failures
                .iter()
                .all(|f| !f.starts_with(&format!("round {round} thread {t}:")))
            {
                assert!(
                    api.identity_load(format!("id{t}")).is_ok(),
                    "round {round}: id{t} was created under a salt that did not stay"
                );
            }
        }
        std::fs::remove_dir_all(&dir).ok();
    }
    assert!(
        failures.is_empty(),
        "{} of {} creates failed:\n{}",
        failures.len(),
        THREADS * ROUNDS,
        failures.join("\n")
    );
}

// ---- FT-4: identity_rename ----

#[test]
fn identity_rename_keeps_identity_seed_and_db() {
    // With a device DEK: create the identity (writes `.identity` + sealed `.seed`),
    // manually put its `messages.db`, rename, and check that all three answer
    // to the new name + preservation of the identity hash (rename, not reseed).
    // TASK-755: the account directory is named by its id, so nothing moves.
    let dir = temp_dir("rename-move");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(vec![3u8; 32])).unwrap();

    let created = api.identity_create("alice".to_string(), false).unwrap();
    let db = min_ffi::account_store_path(&dir, "alice", Some([3u8; 32])).unwrap();
    std::fs::write(&db, b"sqlite-bytes").unwrap();

    let renamed = api
        .identity_rename("alice".to_string(), "alice2".to_string())
        .unwrap();
    assert_eq!(renamed.name, "alice2");
    assert_eq!(
        renamed.identity_hash_hex, created.identity_hash_hex,
        "rename keeps the key (does not generate a new identity)"
    );

    // The new name loads; the old one gives NotFound.
    let loaded = api.identity_load("alice2".to_string()).unwrap();
    assert_eq!(loaded.identity_hash_hex, created.identity_hash_hex);
    let err = api.identity_load("alice".to_string()).unwrap_err();
    assert!(matches!(err, FfiError::NotFound(_)), "got {err:?}");

    // The sealed mnemonic reads back under the new name (`.seed` moved).
    let phrase_after = api.identity_mnemonic("alice2".to_string()).unwrap();
    assert_eq!(
        phrase_after,
        created.mnemonic.unwrap(),
        "the moved `.seed` yields the same phrase"
    );

    // messages.db answers to the new name, where it was.
    let db_after = min_ffi::account_store_path(&dir, "alice2", Some([3u8; 32])).unwrap();
    assert_eq!(db_after, db, "the store did not move");
    assert_eq!(std::fs::read(&db_after).unwrap(), b"sqlite-bytes");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn identity_rename_missing_source_is_not_found() {
    let dir = temp_dir("rename-missing");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    let err = api
        .identity_rename("ghost".to_string(), "whatever".to_string())
        .unwrap_err();
    assert!(matches!(err, FfiError::NotFound(_)), "got {err:?}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn identity_rename_onto_existing_is_already_exists() {
    let dir = temp_dir("rename-collide");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false).unwrap();
    api.identity_create("bob".to_string(), false).unwrap();
    let err = api
        .identity_rename("alice".to_string(), "bob".to_string())
        .unwrap_err();
    assert!(matches!(err, FfiError::AlreadyExists(_)), "got {err:?}");
    // The source is untouched after the refusal.
    assert!(api.identity_load("alice".to_string()).is_ok());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn identity_rename_same_name_is_noop_load() {
    let dir = temp_dir("rename-noop");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    let created = api.identity_create("alice".to_string(), false).unwrap();
    let same = api
        .identity_rename("alice".to_string(), "alice".to_string())
        .unwrap();
    assert_eq!(same.identity_hash_hex, created.identity_hash_hex);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn identity_rename_rejects_bad_target_name() {
    let dir = temp_dir("rename-badname");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false).unwrap();
    let err = api
        .identity_rename("alice".to_string(), "../escape".to_string())
        .unwrap_err();
    assert!(matches!(err, FfiError::InvalidArgument(_)), "got {err:?}");
    std::fs::remove_dir_all(&dir).ok();
}

// ---- IDEXPORT base-2: backup-mnemonic surface ----

#[test]
fn identity_create_returns_mnemonic_load_does_not() {
    let dir = temp_dir("mnem-surface");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();

    let created = api.identity_create("alice".to_string(), false).unwrap();
    let phrase = created
        .mnemonic
        .clone()
        .expect("create must return mnemonic");
    assert_eq!(phrase.split_whitespace().count(), 24, "24-word BIP39");

    let loaded = api.identity_load("alice".to_string()).unwrap();
    assert!(loaded.mnemonic.is_none(), "load must NOT leak mnemonic");
    assert_eq!(loaded.identity_hash_hex, created.identity_hash_hex);

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn no_dek_means_no_recoverable_mnemonic() {
    // Honest boundary: without a device DEK the sealed entropy is not persisted
    // (plaintext entropy at rest is not allowed).
    let dir = temp_dir("mnem-nodek");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("bob".to_string(), false).unwrap();
    let err = api.identity_mnemonic("bob".to_string()).unwrap_err();
    assert!(matches!(err, FfiError::NotFound(_)), "got {err:?}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn sealed_entropy_roundtrips_with_dek() {
    let dir = temp_dir("mnem-dek");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(vec![7u8; 32])).unwrap();

    let created = api.identity_create("carol".to_string(), false).unwrap();
    let phrase = created.mnemonic.clone().expect("mnemonic on create");

    // Re-showing from the sealed `.seed` gives a byte-identical phrase.
    let again = api.identity_mnemonic("carol".to_string()).unwrap();
    assert_eq!(
        again, phrase,
        "identity_mnemonic reproduces create-time phrase"
    );

    let loaded = api.identity_load("carol".to_string()).unwrap();
    assert!(loaded.mnemonic.is_none());
    assert_eq!(loaded.identity_hash_hex, created.identity_hash_hex);

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn identity_mnemonic_missing_identity_not_found() {
    let dir = temp_dir("mnem-ghost");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(vec![1u8; 32])).unwrap();
    let err = api.identity_mnemonic("ghost".to_string()).unwrap_err();
    assert!(matches!(err, FfiError::NotFound(_)), "got {err:?}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn identity_create_rejects_path_separator_in_name() {
    let dir = temp_dir("badname");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();

    let err = api
        .identity_create("../escape".to_string(), false)
        .unwrap_err();
    assert!(
        matches!(err, FfiError::InvalidArgument(_)),
        "expected InvalidArgument, got: {err:?}"
    );

    let err = api.identity_create("".to_string(), false).unwrap_err();
    assert!(matches!(err, FfiError::InvalidArgument(_)));

    std::fs::remove_dir_all(&dir).ok();
}

// ---- IDEXPORT #1 recovery-password FFI (S2) ----

#[test]
fn recovery_wrap_unwrap_roundtrips_via_ffi() {
    // S4 invariant B2: the DEK after re-auth is BYTE-identical (identity/
    // messages.db are read without re-encrypt).
    let dek = (0u8..32).collect::<Vec<u8>>();
    let blob = recovery_wrap_dek(dek.clone(), "re-auth-pass-9chars".to_string()).unwrap();
    assert_ne!(blob, dek, "blob must not be the raw DEK");
    let back = recovery_unwrap_dek(blob, "re-auth-pass-9chars".to_string()).unwrap();
    assert_eq!(back, dek);
}

#[test]
fn recovery_unwrap_wrong_password_is_invalid_argument() {
    let dek = vec![9u8; 32];
    let blob = recovery_wrap_dek(dek, "the-right-one".to_string()).unwrap();
    let err = recovery_unwrap_dek(blob, "the-wrong-one".to_string()).unwrap_err();
    assert!(
        matches!(err, FfiError::InvalidArgument(_)),
        "wrong pass → InvalidArgument (the gate treats it as 'wrong password'), got {err:?}"
    );
}

#[test]
fn recovery_wrap_rejects_non_32b_dek() {
    let err = recovery_wrap_dek(vec![1u8; 16], "pass".to_string()).unwrap_err();
    assert!(matches!(err, FfiError::InvalidArgument(_)), "got {err:?}");
}

/// Every entry of the config directory and of the account directories in
/// it: TASK-699 keeps the identity files in the account directory, the
/// layout before it kept them in the config directory.
fn account_entries(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let top: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    let nested = top
        .iter()
        .filter(|p| p.is_dir())
        .flat_map(|d| std::fs::read_dir(d).unwrap().map(|e| e.unwrap().path()));
    nested.chain(top.clone()).collect()
}

/// Files of one extension in the config directory and its account
/// directories.
fn files_with_ext(dir: &std::path::Path, ext: &str) -> usize {
    account_entries(dir)
        .iter()
        .filter(|p| p.extension().is_some_and(|x| x == ext))
        .count()
}

/// TASK-273: a `.seed` left by an earlier identity refuses `force=false`
/// before the key is written. The key used to be written first and the seed
/// refused after, leaving a key whose mnemonic nobody was shown.
#[test]
fn identity_create_refused_by_a_leftover_seed_leaves_no_key() {
    let dir = temp_dir("leftover-seed");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(vec![0x47u8; 32])).unwrap();
    api.identity_create("alice".to_string(), false).unwrap();
    assert_eq!(
        (
            files_with_ext(&dir, "identity"),
            files_with_ext(&dir, "seed")
        ),
        (1, 1),
        "the scene: one key and its seed"
    );
    for path in account_entries(&dir) {
        if path.extension().is_some_and(|x| x == "identity") {
            std::fs::remove_file(path).unwrap();
        }
    }

    let err = api.identity_create("alice".to_string(), false).unwrap_err();
    assert!(matches!(err, FfiError::AlreadyExists(_)), "got {err:?}");
    assert_eq!(
        files_with_ext(&dir, "identity"),
        0,
        "no key without its mnemonic"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// TASK-273, the other half: the seed write fails past the checks (here a
/// directory stands where the seed goes), and the key just written goes too.
#[test]
fn identity_create_failing_to_write_the_seed_takes_the_key_back() {
    let dir = temp_dir("seed-write-fails");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(vec![0x48u8; 32])).unwrap();
    api.identity_create("alice".to_string(), false).unwrap();
    for path in account_entries(&dir) {
        if path.extension().is_some_and(|x| x == "seed") {
            std::fs::remove_file(&path).unwrap();
            std::fs::create_dir(&path).unwrap();
        }
    }

    let err = api.identity_create("alice".to_string(), true);
    assert!(err.is_err(), "the seed write must fail on the scene");
    assert_eq!(
        files_with_ext(&dir, "identity"),
        0,
        "no key without its mnemonic"
    );
    std::fs::remove_dir_all(&dir).ok();
}
