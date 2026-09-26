// SPDX-License-Identifier: Apache-2.0
//! `FFI-DEK-NONE-CONFLATES-LOCKED-AND-ABSENT` — после `lock_dek()` открытие
//! `messages.db` обязано ОТКАЗАТЬ, а не уйти в passthrough.
//!
//! До фикса `dek_copy()` отдавал `None` и для «DEK не задан» (legacy
//! plaintext), и для «DEK стёрт `lock_dek()`»; `Store::open(path, None)`
//! в обоих случаях открывал БД в passthrough. Два наблюдаемых следствия,
//! оба воспроизводятся здесь:
//!   * запись (`roster_accept` — identity не читает, значит fail-closed
//!     на identity его не прикрывает) кладёт имя в SQLite **открытым
//!     текстом**;
//!   * чтение (`history`) отдаёт `Ok` с ciphertext'ом, пропущенным через
//!     `from_utf8_lossy`, вместо честного отказа.

use min_ffi::{FfiError, FfiRosterPolicy, NodeApi};
use std::path::PathBuf;

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-dek-lock-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// Есть ли `needle` в сыром файле БД (страницы SQLite хранят колонку как
/// есть — незапечатанное имя видно `grep`'ом).
fn db_contains(db_path: &std::path::Path, needle: &[u8]) -> bool {
    let bytes = std::fs::read(db_path).unwrap();
    bytes.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test]
async fn store_write_after_lock_dek_is_refused_not_passthrough() {
    const NAME: &str = "LEAK-PLAINTEXT-ROSTER-NAME";
    let dir = temp_dir("write");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(vec![0x11u8; 32])).unwrap();
    api.identity_create("alice".into(), false, false).unwrap();
    api.identity_create("bob".into(), false, false).unwrap();
    let bob_db = dir.join("bob").join("messages.db");

    let invite = api
        .roster_create("alice".into(), NAME.into(), FfiRosterPolicy::Channel)
        .unwrap()
        .invite_bytes;

    // Положительный контроль: путь ИСПОЛНЯЕТСЯ при живом DEK, имя ложится
    // запечатанным — в сыром файле его нет.
    api.roster_accept("bob".into(), invite.clone())
        .await
        .unwrap();
    assert_eq!(api.roster_list("bob".into()).unwrap().len(), 1);
    assert!(
        !db_contains(&bob_db, NAME.as_bytes()),
        "контроль сцены: при живом DEK имя обязано быть sealed"
    );
    api.roster_delete(
        "bob".into(),
        api.roster_list("bob".into()).unwrap()[0]
            .roster_id_hex
            .clone(),
    )
    .unwrap();

    api.lock_dek().await.unwrap();

    // Тот же путь при залоченном DEK: отказ, а не passthrough-запись.
    let err = api.roster_accept("bob".into(), invite).await.unwrap_err();
    assert!(
        matches!(err, FfiError::DekLocked),
        "locked DEK ⇒ DekLocked, got {err:?}"
    );
    assert!(
        !db_contains(&bob_db, NAME.as_bytes()),
        "залоченный DEK не имеет права писать имя открытым текстом"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn store_read_after_lock_dek_is_refused() {
    let dir = temp_dir("read");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(vec![0x22u8; 32])).unwrap();
    api.identity_create("bob".into(), false, false).unwrap();
    api.saved_add("bob".into(), "заметка".into()).unwrap();
    // Контроль: под живым DEK строка читается и путь исполнен.
    assert_eq!(api.history("bob".into(), 10).unwrap().len(), 1);

    api.lock_dek().await.unwrap();

    // До фикса возвращалось `Ok` с ciphertext'ом через `from_utf8_lossy`.
    let err = api.history("bob".into(), 10).unwrap_err();
    assert!(
        matches!(err, FfiError::DekLocked),
        "чтение под locked DEK ⇒ DekLocked, got {err:?}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn unlock_dek_restores_store_access() {
    let dir = temp_dir("unlock");
    let dek = vec![0x33u8; 32];
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(dek.clone())).unwrap();
    api.identity_create("carol".into(), false, false).unwrap();
    api.roster_create("carol".into(), "ch".into(), FfiRosterPolicy::Channel)
        .unwrap();

    api.lock_dek().await.unwrap();
    assert!(matches!(
        api.roster_list("carol".into()).unwrap_err(),
        FfiError::DekLocked
    ));

    api.unlock_dek(dek).await.unwrap();
    let list = api.roster_list("carol".into()).unwrap();
    assert_eq!(list.len(), 1, "после unlock имя снова читается");
    assert_eq!(list[0].name, "ch");

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn absent_dek_is_not_locked_legacy_plaintext_still_works() {
    // Контрфакт различения: `Absent` (legacy, DEK никогда не задавали)
    // обязан продолжать работать — иначе фикс ломает legacy-режим.
    let dir = temp_dir("absent");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("dave".into(), false, false).unwrap();
    api.roster_create("dave".into(), "legacy".into(), FfiRosterPolicy::Channel)
        .unwrap();
    assert_eq!(api.roster_list("dave".into()).unwrap().len(), 1);
    api.saved_add("dave".into(), "note".into()).unwrap();
    assert_eq!(api.history("dave".into(), 10).unwrap().len(), 1);

    std::fs::remove_dir_all(&dir).ok();
}
