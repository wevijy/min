//! MSGR-SEARCH — локальный полнотекстовый поиск по расшифрованным телам
//! сообщений (decode-on-query над Tier-2 sealed inbox/outbox).
//!
//! Поиск работает поверх существующих `inbox_list_lite`/`outbox_list_lite`:
//! они расшифровывают content/title (но НЕ грузят blob-вложения в RAM), а мы
//! фильтруем по подстроке. Никаких новых crypto-примитивов и SQL —
//! переиспользуем decrypt-путь. При locked-Store (`SEC-9`) list-функции вернут
//! `Err(Locked)` ⇒ поиск тоже честно отклоняется (без plaintext-результатов).

use crate::{Result, Store};
use min_identity::ADDRESS_LEN;

/// Одно совпадение поиска: достаточно для навигации к чату + превью.
#[derive(Debug, Clone)]
pub struct SearchHit {
    /// `from_hash` (входящее) / `dest_hash` (исходящее) — ключ чата (raw 16 байт;
    /// hex-кодирование делает FFI-слой, как в `history()`).
    pub peer_hash: [u8; ADDRESS_LEN],
    /// `false` = входящее (inbox), `true` = исходящее (outbox).
    pub mine: bool,
    /// Расшифрованный текст совпавшего сообщения (для превью). При
    /// редактировании — актуальная (edit) версия.
    pub text: Vec<u8>,
    /// `received_at_ms` / `created_at_ms` — для сортировки и отображения.
    pub timestamp_ms: i64,
    /// Идентификатор строки в чате (`MSGR-READ/REACT`), для перехода к
    /// конкретному сообщению. `None` для legacy-строк без wire-ts.
    pub lxmf_timestamp_f64: Option<f64>,
}

/// Сколько строк каждой таблицы (inbox/outbox) просматривать. Полный history
/// у пользователя — единицы тысяч; cap защищает от деградации на огромной БД.
/// Если число строк превышает cap — старейшие в выдачу не попадут (история не
/// сканируется бесконечно). Достаточно велик, чтобы покрыть реальный объём.
const SCAN_CAP: usize = 5_000;

impl Store {
    /// MSGR-SEARCH: подстроковый (case-insensitive) поиск по телам входящих и
    /// исходящих сообщений ВСЕХ чатов. Возвращает совпадения, отсортированные по
    /// времени (сначала свежие), не более `limit`. Удалённые сообщения
    /// (`deleted_at_ms`) исключаются — их контент не должен всплывать в поиске.
    ///
    /// `query` нормализуется trim+lowercase; пустой запрос → пустая выдача.
    /// Decode-on-query: тела расшифровываются Tier-2 DEK в момент поиска
    /// (переиспользует `*_list_lite`, blob-вложения в RAM не грузятся). На
    /// locked-Store вернёт `Err(Locked)` (anti-downgrade, SEC-9).
    pub fn search_messages(&self, query: &str, limit: usize) -> Result<Vec<SearchHit>> {
        let needle = query.trim().to_lowercase();
        if needle.is_empty() {
            return Ok(Vec::new());
        }

        let mut hits: Vec<SearchHit> = Vec::new();

        // Входящие. edit перекрывает оригинал (ищем актуальный текст).
        for e in self.inbox_list_lite(SCAN_CAP)? {
            if e.deleted_at_ms.is_some() {
                continue;
            }
            let body = e.edit_content.as_ref().unwrap_or(&e.content);
            if matches(body, e.title.as_deref(), &needle) {
                hits.push(SearchHit {
                    peer_hash: e.from_hash,
                    mine: false,
                    text: body.clone(),
                    timestamp_ms: e.received_at_ms,
                    lxmf_timestamp_f64: e.lxmf_timestamp_f64,
                });
            }
        }

        // Исходящие. content=None ⇒ legacy <v3 (текст не восстановить) — пропуск.
        for e in self.outbox_list_lite(SCAN_CAP)? {
            if e.deleted_at_ms.is_some() {
                continue;
            }
            let body = match e.edit_content.as_ref().or(e.content.as_ref()) {
                Some(b) => b,
                None => continue,
            };
            if matches(body, e.title.as_deref(), &needle) {
                hits.push(SearchHit {
                    peer_hash: e.dest_hash,
                    mine: true,
                    text: body.clone(),
                    timestamp_ms: e.created_at_ms,
                    lxmf_timestamp_f64: e.lxmf_timestamp_f64,
                });
            }
        }

        hits.sort_by_key(|h| std::cmp::Reverse(h.timestamp_ms));
        hits.truncate(limit);
        Ok(hits)
    }
}

/// Подстроковое (case-insensitive) совпадение по телу или заголовку. Тело —
/// произвольные байты (UTF-8 текст сообщения); сверяем lossy-строку, чтобы не
/// падать на невалидном UTF-8.
fn matches(body: &[u8], title: Option<&[u8]>, needle: &str) -> bool {
    if String::from_utf8_lossy(body)
        .to_lowercase()
        .contains(needle)
    {
        return true;
    }
    if let Some(t) = title {
        if String::from_utf8_lossy(t).to_lowercase().contains(needle) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use crate::{Store, StoreError};
    use min_identity::ADDRESS_LEN;

    fn peer(b: u8) -> [u8; ADDRESS_LEN] {
        [b; ADDRESS_LEN]
    }

    /// Входящее сообщение + установка `lxmf_timestamp_f64` (нужен для
    /// delete-теста по ключу `(peer, ts)`).
    fn add_inbox(store: &Store, from: [u8; ADDRESS_LEN], text: &str, ts_ms: i64, lxmf: f64) {
        let id = store
            .inbox_insert(from, None, text.as_bytes(), ts_ms)
            .unwrap();
        store.inbox_set_lxmf_timestamp(id, lxmf).unwrap();
    }

    /// Исходящее сообщение с заполненным `content` (через `_with_send_id` —
    /// обычный `outbox_insert` оставляет content=NULL ⇒ не индексируется).
    fn add_outbox(store: &Store, dest: [u8; ADDRESS_LEN], text: &str, ts_ms: i64) {
        store
            .outbox_insert_with_send_id(
                &format!("sid-{ts_ms}"),
                dest,
                b"payload",
                None,
                text.as_bytes(),
                ts_ms,
            )
            .unwrap();
    }

    #[test]
    fn finds_inbox_and_outbox_case_insensitive() {
        let store = Store::open_in_memory().unwrap();
        add_inbox(&store, peer(1), "Hello World", 1000, 1.0);
        add_inbox(&store, peer(2), "ничего интересного", 2000, 2.0);
        add_outbox(&store, peer(3), "WORLD domination plan", 3000);

        let hits = store.search_messages("world", 50).unwrap();
        assert_eq!(hits.len(), 2, "оба сообщения с 'world' (любой регистр)");
        let mines: Vec<bool> = hits.iter().map(|h| h.mine).collect();
        assert!(
            mines.contains(&false) && mines.contains(&true),
            "и in, и out"
        );
    }

    #[test]
    fn empty_query_returns_empty() {
        let store = Store::open_in_memory().unwrap();
        add_inbox(&store, peer(1), "text", 1000, 1.0);
        assert!(store.search_messages("", 50).unwrap().is_empty());
        assert!(store.search_messages("   ", 50).unwrap().is_empty());
    }

    #[test]
    fn no_match_returns_empty() {
        let store = Store::open_in_memory().unwrap();
        add_inbox(&store, peer(1), "apples and oranges", 1000, 1.0);
        assert!(store.search_messages("banana", 50).unwrap().is_empty());
    }

    #[test]
    fn deleted_message_excluded() {
        let store = Store::open_in_memory().unwrap();
        add_inbox(&store, peer(1), "secret content", 1000, 5.0);
        store.inbox_set_deleted(peer(1), 5.0, 9999).unwrap();
        let hits = store.search_messages("secret", 50).unwrap();
        assert!(hits.is_empty(), "удалённое не всплывает в поиске");
    }

    #[test]
    fn matches_title_too() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .inbox_insert(peer(1), Some(b"Important Subject"), b"body", 1000)
            .unwrap();
        store.inbox_set_lxmf_timestamp(id, 1.0).unwrap();
        assert_eq!(store.search_messages("subject", 50).unwrap().len(), 1);
    }

    #[test]
    fn locked_store_rejects() {
        let mut store = Store::open_in_memory().unwrap();
        add_inbox(&store, peer(1), "findme", 1000, 1.0);
        store.lock();
        assert!(matches!(
            store.search_messages("findme", 50),
            Err(StoreError::Locked)
        ));
    }

    #[test]
    fn limit_truncates_newest_first() {
        let store = Store::open_in_memory().unwrap();
        for i in 0..5 {
            add_inbox(&store, peer(1), "match token", 1000 + i, i as f64);
        }
        let hits = store.search_messages("token", 3).unwrap();
        assert_eq!(hits.len(), 3, "limit обрезает");
        assert!(hits[0].timestamp_ms >= hits[1].timestamp_ms);
        assert!(hits[1].timestamp_ms >= hits[2].timestamp_ms);
    }
}
