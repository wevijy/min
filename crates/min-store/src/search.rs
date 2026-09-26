// SPDX-License-Identifier: Apache-2.0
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
    /// `from_hash` (входящее) / `dest_hash` (исходящее) — ключ чата (raw
    /// `ADDRESS_LEN` байт; hex-кодирование делает FFI-слой, как в `history()`).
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
/// Достаточно велик, чтобы покрыть реальный объём.
///
/// Кап режет таблицы в РАЗНЫЕ стороны, и это измерено (единица 13, зонд с
/// капом 1): `inbox_list_lite` отдаёт новейшие (`ORDER BY received_at_ms
/// DESC`), `outbox_list_lite` — старейшие (`created_at_ms ASC`). То есть за
/// капом невидимы старые входящие, но СВЕЖИЕ исходящие. Кап здесь общий на
/// все чаты, поэтому и поиск по одному чату его наследует. Отдельная строка
/// бэклога `HISTORY-OUTBOX-CAP-KEEPS-OLDEST` — там же живёт та же асимметрия
/// у `history()`, где кап 500 достижим обычным пользователем.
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
        self.search_impl(None, query, limit)
    }

    /// Единица 13: то же самое, но по ОДНОМУ чату. Сужение обязано жить здесь,
    /// а не у вызывающего: `limit` отсекает выдачу ПОСЛЕ сортировки по времени,
    /// поэтому фильтрация снаружи теряет совпадения нужного чата, как только
    /// свежих совпадений в соседних чатах набралось на весь `limit` (замер:
    /// `arm_before_narrowing_outside_loses_the_chat`).
    pub fn search_messages_in_chat(
        &self,
        peer: [u8; ADDRESS_LEN],
        query: &str,
        limit: usize,
    ) -> Result<Vec<SearchHit>> {
        self.search_impl(Some(peer), query, limit)
    }

    /// `peer = None` — все чаты, `Some(p)` — только чат `p`. Единственная
    /// разница между двумя публичными путями; отбор по чату идёт ДО `truncate`.
    fn search_impl(
        &self,
        peer: Option<[u8; ADDRESS_LEN]>,
        query: &str,
        limit: usize,
    ) -> Result<Vec<SearchHit>> {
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
            if peer.is_some_and(|p| p != e.from_hash) {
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
            if peer.is_some_and(|p| p != e.dest_hash) {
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

    /// Сколько совпадений отдаёт приложение за один запрос (`SEARCH_LIMIT`
    /// в `NodeViewModel`). Замер единицы 13 меряет ту же сцену, что видит
    /// пользователь, а не абстрактный лимит.
    const APP_SEARCH_LIMIT: usize = 200;

    /// Сцена замера: в соседнем чате `peer(2)` ровно `APP_SEARCH_LIMIT` свежих
    /// совпадений, в нужном чате `peer(1)` — одно, но старое.
    fn scene_busy_neighbour() -> Store {
        let store = Store::open_in_memory().unwrap();
        add_inbox(&store, peer(1), "встреча в четверг", 1_000, 1.0);
        for i in 0..APP_SEARCH_LIMIT as i64 {
            add_inbox(
                &store,
                peer(2),
                "встреча отменена",
                10_000 + i,
                100.0 + i as f64,
            );
        }
        store
    }

    /// РУКА «ДО»: сузить снаружи — взять глобальную выдачу и отфильтровать по
    /// чату. Ровно то, что предлагала запись очереди («сузить существующий
    /// searchMessages до одного чата») и что доступно UI сегодня.
    #[test]
    fn arm_before_narrowing_outside_loses_the_chat() {
        let store = scene_busy_neighbour();
        let global = store.search_messages("встреча", APP_SEARCH_LIMIT).unwrap();
        let in_chat: Vec<_> = global.iter().filter(|h| h.peer_hash == peer(1)).collect();
        assert_eq!(
            in_chat.len(),
            0,
            "сужение снаружи: совпадение в чате есть, а на экране его нет — \
             limit отсекает выдачу ДО фильтра по чату"
        );
    }

    /// РУКА «ПОСЛЕ»: та же сцена, тот же лимит, сужение внутри.
    #[test]
    fn arm_after_narrowing_inside_finds_it() {
        let store = scene_busy_neighbour();
        let hits = store
            .search_messages_in_chat(peer(1), "встреча", APP_SEARCH_LIMIT)
            .unwrap();
        assert_eq!(hits.len(), 1, "сужение внутри: совпадение найдено");
        assert_eq!(hits[0].text, "встреча в четверг".as_bytes());
        assert!(
            hits.iter().all(|h| h.peer_hash == peer(1)),
            "чужой чат в выдачу не подмешивается"
        );
    }

    /// КОНТРОЛЬ: глобальный поиск на той же сцене не изменился.
    #[test]
    fn control_global_search_unchanged() {
        let store = scene_busy_neighbour();
        let global = store.search_messages("встреча", APP_SEARCH_LIMIT).unwrap();
        assert_eq!(global.len(), APP_SEARCH_LIMIT, "лимит выдачи прежний");
        assert!(
            global.iter().all(|h| h.peer_hash == peer(2)),
            "свежие-первыми, как и было"
        );
    }

    #[test]
    fn in_chat_search_sees_both_directions() {
        let store = Store::open_in_memory().unwrap();
        add_inbox(&store, peer(1), "во сколько выезд", 1_000, 1.0);
        add_outbox(&store, peer(1), "выезд в шесть", 2_000);
        add_outbox(&store, peer(2), "выезд отменён", 3_000);

        let hits = store.search_messages_in_chat(peer(1), "выезд", 50).unwrap();
        assert_eq!(hits.len(), 2, "и входящее, и исходящее своего чата");
        let mines: Vec<bool> = hits.iter().map(|h| h.mine).collect();
        assert!(mines.contains(&false) && mines.contains(&true));
    }

    #[test]
    fn in_chat_search_keeps_the_rest_of_the_rules() {
        let store = Store::open_in_memory().unwrap();
        add_inbox(&store, peer(1), "секрет", 1_000, 5.0);
        store.inbox_set_deleted(peer(1), 5.0, 9_999).unwrap();
        assert!(
            store
                .search_messages_in_chat(peer(1), "секрет", 50)
                .unwrap()
                .is_empty(),
            "удалённое не всплывает и в поиске по чату"
        );
        assert!(
            store
                .search_messages_in_chat(peer(1), "   ", 50)
                .unwrap()
                .is_empty(),
            "пустой запрос — пустая выдача"
        );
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
