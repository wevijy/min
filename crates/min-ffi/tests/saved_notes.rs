// SPDX-License-Identifier: Apache-2.0
//! Единица 12 («Избранное»): заметка себе через FFI, **без запущенного узла**.
//!
//! Это и есть предмет теста, а не деталь оформления: без единого включённого
//! транспорта `node_loop` не стартует, `dispatch_command` отдаёт `NotRunning`
//! и запись до БД не доходит (`SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`).
//! Заметка обязана переживать это состояние, поэтому её путь store-direct —
//! как у `history`, а не командный.

use min_ffi::{MsgStatus, NodeApi};
use std::path::PathBuf;

fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-saved-{}-{}-{}",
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

/// Адрес чата «Избранное» обязан совпадать с тем, что UI зовёт «мой адрес».
/// Non-circular: одна сторона — новый `saved_chat_hash`, другая — давно
/// существующий `identity_load`, и оба пути независимы в коде.
#[test]
fn saved_chat_hash_is_my_own_delivery_address() {
    let (api, _dir) = api_with_identity("addr");
    let info = api.identity_load("alice".to_string()).unwrap();
    let saved = api.saved_chat_hash("alice".to_string()).unwrap();
    assert_eq!(saved, info.destination_hash_hex);
    assert_ne!(
        saved, info.identity_hash_hex,
        "именно dest доставки, а не хэш личности — иначе заметки уедут в чат, которого нет на экране"
    );
}

/// Основной путь: заметка сохраняется и читается БЕЗ запущенного узла.
#[test]
fn note_survives_with_the_node_never_started() {
    let (api, _dir) = api_with_identity("add");
    let me = api.saved_chat_hash("alice".to_string()).unwrap();

    let send_id = api
        .saved_add("alice".to_string(), "купить хлеб".to_string())
        .unwrap();
    assert!(send_id.starts_with("note-"));

    let hist = api.history("alice".to_string(), 50).unwrap();
    assert_eq!(hist.len(), 1);
    let item = &hist[0];
    assert_eq!(item.peer_hash_hex, me, "чат = мой собственный адрес");
    assert!(item.mine, "заметка рисуется как своя, а не как входящая");
    assert_eq!(item.text, "купить хлеб");
    assert_eq!(
        item.status,
        MsgStatus::Local,
        "не Delivered: заметка никуда не ехала"
    );
    assert_eq!(item.send_id.as_deref(), Some(send_id.as_str()));
}

/// Заметка находится обычным поиском по сообщениям — тем же, что и всё
/// остальное. Ради этого «Избранное» и живёт в `outbox`, а не в своей таблице.
#[test]
fn note_is_found_by_the_ordinary_search() {
    let (api, _dir) = api_with_identity("search");
    api.saved_add("alice".to_string(), "пароль от роутера".to_string())
        .unwrap();
    let hits = api
        .search_messages("alice".to_string(), "роутер".to_string(), 10)
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert!(hits[0].text.contains("роутера"));
}

/// Удаление: своя заметка уходит, чужой `send_id` не трогает ничего.
#[test]
fn delete_removes_the_note_and_refuses_a_foreign_id() {
    let (api, _dir) = api_with_identity("del");
    let send_id = api
        .saved_add("alice".to_string(), "первая".to_string())
        .unwrap();
    api.saved_add("alice".to_string(), "вторая".to_string())
        .unwrap();

    assert!(
        !api.saved_delete("alice".to_string(), "snd-не-заметка".to_string())
            .unwrap(),
        "чужой send_id не удаляет ничего"
    );
    assert_eq!(api.history("alice".to_string(), 50).unwrap().len(), 2);

    assert!(api.saved_delete("alice".to_string(), send_id).unwrap());
    let left = api.history("alice".to_string(), 50).unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].text, "вторая");
}

/// Пустая заметка отвергается на входе — иначе тап мимо кнопки заводит
/// пустую строку в ленте, которую нечем отличить от битой.
#[test]
fn blank_note_is_refused() {
    let (api, _dir) = api_with_identity("blank");
    assert!(api
        .saved_add("alice".to_string(), "   ".to_string())
        .is_err());
    assert!(api.history("alice".to_string(), 50).unwrap().is_empty());
}
