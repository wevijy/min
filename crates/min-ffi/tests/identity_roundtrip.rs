//! Integration-тесты identity surface FFI на нативном таргете.
//! Kotlin-сторона тестируется отдельно (Phase 4).

use min_ffi::{recovery_unwrap_dek, recovery_wrap_dek, FfiError, NodeApi};
use min_identity::ADDRESS_LEN;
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
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();

    let created = api
        .identity_create("alice".to_string(), false, false)
        .unwrap();
    assert_eq!(created.name, "alice");
    assert_eq!(
        created.identity_hash_hex.len(),
        ADDRESS_LEN * 2,
        "адрес в hex = 2 символа на байт"
    );
    assert_eq!(created.destination_hash_hex.len(), ADDRESS_LEN * 2);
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
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();

    api.identity_create("alice".to_string(), false, false)
        .unwrap();
    let err = api
        .identity_create("alice".to_string(), false, false)
        .unwrap_err();
    assert!(
        matches!(err, FfiError::AlreadyExists(_)),
        "ожидался AlreadyExists, получено: {err:?}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn identity_create_with_force_overwrites() {
    let dir = temp_dir("force");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();

    let first = api
        .identity_create("alice".to_string(), false, false)
        .unwrap();
    let second = api
        .identity_create("alice".to_string(), true, false)
        .unwrap();
    assert_ne!(
        first.identity_hash_hex, second.identity_hash_hex,
        "force-overwrite должен сгенерировать новый identity"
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
        "ожидался NotFound, получено: {err:?}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn identity_list_returns_sorted_hashed_stems() {
    // SEC-13: имена файлов теперь = hex(sha256(salt||name)[..8]). Тест
    // подтверждает что list возвращает sorted hash-стемы (не human-name),
    // и что non-identity файлы не попадают в выборку. Human-name → hash
    // mapping (если/когда понадобится UI) = отдельная задача.
    let dir = temp_dir("list");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();

    api.identity_create("charlie".to_string(), false, false)
        .unwrap();
    api.identity_create("alice".to_string(), false, false)
        .unwrap();
    api.identity_create("bob".to_string(), false, false)
        .unwrap();
    std::fs::write(dir.join("not-an-identity.txt"), b"noise").unwrap();

    let names = api.identity_list().unwrap();
    assert_eq!(names.len(), 3);
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(names, sorted, "identity_list must return sorted stems");
    for n in &names {
        assert_eq!(n.len(), 16, "stem must be 16 hex chars");
        assert!(n.chars().all(|c| c.is_ascii_hexdigit()), "stem must be hex");
    }
    // Все имена различны (collision-resistance в этом каталоге).
    let unique: std::collections::HashSet<_> = names.iter().collect();
    assert_eq!(unique.len(), 3);

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn legacy_named_identity_migrates_on_load() {
    // SEC-13: pre-existing `{name}.identity` (legacy filename) на первом
    // identity_load переименовывается атомарно в hashed-stem. Содержимое
    // и hash идентичны (rename, не reseal).
    use min_identity::storage::save_identity;
    use min_identity::PrivateIdentity;

    let dir = temp_dir("legacy-migrate");
    std::fs::create_dir_all(&dir).unwrap();
    let name = "alice".to_string();
    let legacy_path = dir.join(format!("{name}.identity"));
    let id = PrivateIdentity::generate();
    save_identity(&legacy_path, &id, false).unwrap();
    let want_hash = id.hash();

    // load через FFI триггерит миграцию (identity_path → migrate +
    // hashed_stem).
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    let info = api.identity_load(name.clone()).unwrap();
    assert_eq!(info.identity_hash_hex, hex::encode(want_hash));

    // Legacy путь больше не должен существовать; hashed — должен.
    assert!(!legacy_path.exists(), "legacy filename must be renamed");
    let any_identity: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("identity"))
        .collect();
    assert_eq!(any_identity.len(), 1);
    let stem = any_identity[0]
        .path()
        .file_stem()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert_eq!(stem.len(), 16);
    assert!(stem.chars().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(stem, name, "stem must differ from human name");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn install_salt_file_is_created_and_stable() {
    // SEC-13: `.identity_salt` создаётся при первом identity_create и
    // НЕ перегенерируется при повторных вызовах (иначе пути менялись бы
    // и identity нельзя было бы найти).
    let dir = temp_dir("salt-stable");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("a".to_string(), false, false).unwrap();
    let salt1 = std::fs::read(dir.join(".identity_salt")).unwrap();
    assert_eq!(salt1.len(), 16);

    api.identity_create("b".to_string(), false, false).unwrap();
    let salt2 = std::fs::read(dir.join(".identity_salt")).unwrap();
    assert_eq!(salt1, salt2, "salt must be stable across creates");

    // Permissions: 0600.
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(dir.join(".identity_salt"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn identity_list_on_missing_dir_is_empty() {
    let dir = temp_dir("nodir");
    std::fs::remove_dir_all(&dir).ok();
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();

    let names = api.identity_list().unwrap();
    assert!(names.is_empty());
}

// ---- FT-4: identity_rename ----

#[test]
fn identity_rename_moves_identity_seed_and_db() {
    // С device-DEK: создаём identity (пишет `.identity` + sealed `.seed`),
    // вручную кладём `<old>/messages.db`, переименовываем и проверяем перенос
    // всех трёх артефактов + сохранение identity-hash (rename, не reseed).
    let dir = temp_dir("rename-move");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(vec![3u8; 32])).unwrap();

    let created = api
        .identity_create("alice".to_string(), false, false)
        .unwrap();
    let db_dir = dir.join("alice");
    std::fs::create_dir_all(&db_dir).unwrap();
    std::fs::write(db_dir.join("messages.db"), b"sqlite-bytes").unwrap();

    let renamed = api
        .identity_rename("alice".to_string(), "alice2".to_string())
        .unwrap();
    assert_eq!(renamed.name, "alice2");
    assert_eq!(
        renamed.identity_hash_hex, created.identity_hash_hex,
        "rename сохраняет ключ (не генерирует новый identity)"
    );

    // Новое имя грузится; старое — NotFound.
    let loaded = api.identity_load("alice2".to_string()).unwrap();
    assert_eq!(loaded.identity_hash_hex, created.identity_hash_hex);
    let err = api.identity_load("alice".to_string()).unwrap_err();
    assert!(matches!(err, FfiError::NotFound(_)), "got {err:?}");

    // Sealed-мнемоника читается под новым именем (`.seed` переехал).
    let phrase_after = api.identity_mnemonic("alice2".to_string()).unwrap();
    assert_eq!(
        phrase_after,
        created.mnemonic.unwrap(),
        "перенесённый `.seed` отдаёт ту же фразу"
    );

    // messages.db переехал; старый каталог исчез.
    assert_eq!(
        std::fs::read(dir.join("alice2").join("messages.db")).unwrap(),
        b"sqlite-bytes"
    );
    assert!(!dir.join("alice").exists(), "старый стор-каталог удалён");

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
    api.identity_create("alice".to_string(), false, false)
        .unwrap();
    api.identity_create("bob".to_string(), false, false)
        .unwrap();
    let err = api
        .identity_rename("alice".to_string(), "bob".to_string())
        .unwrap_err();
    assert!(matches!(err, FfiError::AlreadyExists(_)), "got {err:?}");
    // Источник не тронут после отказа.
    assert!(api.identity_load("alice".to_string()).is_ok());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn identity_rename_same_name_is_noop_load() {
    let dir = temp_dir("rename-noop");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    let created = api
        .identity_create("alice".to_string(), false, false)
        .unwrap();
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
    api.identity_create("alice".to_string(), false, false)
        .unwrap();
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

    let created = api
        .identity_create("alice".to_string(), false, false)
        .unwrap();
    let phrase = created
        .mnemonic
        .clone()
        .expect("create must return mnemonic");
    assert_eq!(phrase.split_whitespace().count(), 12, "12-word BIP39");

    let loaded = api.identity_load("alice".to_string()).unwrap();
    assert!(loaded.mnemonic.is_none(), "load must NOT leak mnemonic");
    assert_eq!(loaded.identity_hash_hex, created.identity_hash_hex);

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn no_dek_means_no_recoverable_mnemonic() {
    // Честная граница: без device-DEK sealed-entropy не персистится
    // (plaintext entropy at-rest недопустим).
    let dir = temp_dir("mnem-nodek");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("bob".to_string(), false, false)
        .unwrap();
    let err = api.identity_mnemonic("bob".to_string()).unwrap_err();
    assert!(matches!(err, FfiError::NotFound(_)), "got {err:?}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn sealed_entropy_roundtrips_with_dek() {
    let dir = temp_dir("mnem-dek");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(vec![7u8; 32])).unwrap();

    let created = api
        .identity_create("carol".to_string(), false, false)
        .unwrap();
    let phrase = created.mnemonic.clone().expect("mnemonic on create");

    // Повторный показ из sealed `.seed` — byte-identical фраза.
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
        .identity_create("../escape".to_string(), false, false)
        .unwrap_err();
    assert!(
        matches!(err, FfiError::InvalidArgument(_)),
        "ожидался InvalidArgument, получено: {err:?}"
    );

    let err = api
        .identity_create("".to_string(), false, false)
        .unwrap_err();
    assert!(matches!(err, FfiError::InvalidArgument(_)));

    std::fs::remove_dir_all(&dir).ok();
}

// ---- IDEXPORT #1 recovery-password FFI (S2) ----

#[test]
fn recovery_wrap_unwrap_roundtrips_via_ffi() {
    // S4-инвариант B2: DEK после re-auth БАЙТ-идентичен (identity/
    // messages.db читаются без re-encrypt).
    let dek = (0u8..32).collect::<Vec<u8>>();
    let blob = recovery_wrap_dek(dek.clone(), "re-auth-pass-9chars".to_string()).unwrap();
    assert_ne!(blob, dek, "blob не должен быть сырым DEK");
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
        "wrong pass → InvalidArgument (gate трактует как «неверный пароль»), got {err:?}"
    );
}

#[test]
fn recovery_wrap_rejects_non_32b_dek() {
    let err = recovery_wrap_dek(vec![1u8; 16], "pass".to_string()).unwrap_err();
    assert!(matches!(err, FfiError::InvalidArgument(_)), "got {err:?}");
}
