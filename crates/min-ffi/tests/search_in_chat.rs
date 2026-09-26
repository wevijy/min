// SPDX-License-Identifier: Apache-2.0
//! Единица 13 (поиск внутри чата): проверяем ровно провязку FFI-слоя —
//! что `peer_hash_hex` доходит до Store и что путь read-only, как у
//! `history`/`search_messages` (узел не запущен ни в одном тесте).
//!
//! Сам механизм сужения (и почему оно обязано жить в Store, а не у
//! вызывающего) измерен руками в `min-store/src/search.rs`.

use min_ffi::NodeApi;
use std::path::PathBuf;

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-inchat-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn api_with_identity(tag: &str) -> (std::sync::Arc<NodeApi>, PathBuf) {
    let dir = temp_dir(tag);
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), None).unwrap();
    api.identity_create("alice".to_string(), false, false)
        .unwrap();
    (api, dir)
}

/// Совпадение видно в своём чате и не видно в чужом — при одном и том же
/// запросе и одной и той же БД. Различитель: глобальный поиск находит его.
#[test]
fn hit_is_visible_in_its_own_chat_and_only_there() {
    let (api, _dir) = api_with_identity("scope");
    api.saved_add("alice".to_string(), "код от домофона 42".to_string())
        .unwrap();
    let me = api.saved_chat_hash("alice".to_string()).unwrap();
    // Чужой чат: ADDRESS_LEN = 24 байта ⇒ 48 hex-символов.
    let stranger = "00112233445566778899aabbccddeeff00112233445566ff".to_string();

    assert_eq!(
        api.search_messages("alice".to_string(), "домофон".to_string(), 10)
            .unwrap()
            .len(),
        1,
        "глобально совпадение есть — иначе тест ниже ничего не различает"
    );
    let mine = api
        .search_messages_in_chat("alice".to_string(), me.clone(), "домофон".to_string(), 10)
        .unwrap();
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].peer_hash_hex, me);
    assert!(api
        .search_messages_in_chat("alice".to_string(), stranger, "домофон".to_string(), 10)
        .unwrap()
        .is_empty());
}

/// Пустой запрос — пустая выдача (как у глобального), а битый hex чата —
/// честная ошибка, а не «ничего не нашлось».
#[test]
fn blank_query_is_empty_and_bad_peer_is_an_error() {
    let (api, _dir) = api_with_identity("args");
    api.saved_add("alice".to_string(), "заметка".to_string())
        .unwrap();
    let me = api.saved_chat_hash("alice".to_string()).unwrap();

    assert!(api
        .search_messages_in_chat("alice".to_string(), me, "   ".to_string(), 10)
        .unwrap()
        .is_empty());
    assert!(api
        .search_messages_in_chat(
            "alice".to_string(),
            "не-hex".to_string(),
            "заметка".to_string(),
            10
        )
        .is_err());
}
