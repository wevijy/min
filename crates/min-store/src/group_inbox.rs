// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F5 cross-restart: история application-сообщений группы
//! (incoming + outgoing). Mirror 1:1 [`crate::inbox`]/[`crate::outbox`]
//! sealing-pattern'а (Tier-2 device-DEK sealed `plaintext`-колонка),
//! но индекс — по `group_id`, а не по peer.
//!
//! `mine` discriminator различает incoming (`0`) и outgoing (`1`) — обе
//! ветки в одной таблице, чтобы `group_history` отдала единый отсортированный
//! по `ts_ms` поток (UI рисует `mine`-bubble справа / `!mine` слева). Same
//! pattern в FFI history-loader 1:1 (HistoryItem.mine).
//!
//! Sender (`ADDRESS_LEN` = 24B LXMF dest_hash) хранится **сырым** — это сетевой адрес,
//! не секрет; та же модель что `inbox.from_hash`/`mls_state.credential_pk`.
//! Group_id тоже сырой (32B MLS group_id; внутренний идентификатор).

use min_identity::ADDRESS_LEN;
use rusqlite::params;

use crate::{cells, Result, Store};

/// Распарсенная строка `group_inbox` (с расшифрованным plaintext).
#[derive(Debug, Clone)]
pub struct GroupInboxEntry {
    pub id: i64,
    pub group_id: Vec<u8>,
    pub sender: [u8; ADDRESS_LEN],
    /// `true` ⇒ outgoing (наш собственный send_group_message);
    /// `false` ⇒ incoming (расшифрованный из mls_app_msg).
    pub mine: bool,
    /// UTF-8 plaintext сообщения (тот же, что emit'нут в
    /// `NodeEvent::GroupMessageReceived.plaintext`).
    pub plaintext: Vec<u8>,
    pub ts_ms: i64,
    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: не-`None` ⇒ строка написана
    /// при выключенных транспортах и в сеть ещё не уходила; значение —
    /// `send_id`, под которым её отдадут `node_loop` на ближайшем старте.
    /// `None` ⇒ обычная строка истории.
    pub pending_send_id: Option<String>,
}

/// Внутренний row (sealed-blob ещё не распечатан).
struct RawGroupInbox {
    id: i64,
    group_id: Vec<u8>,
    sender: [u8; ADDRESS_LEN],
    mine: bool,
    plaintext: Vec<u8>,
    ts_ms: i64,
    pending_send_id: Option<String>,
}

impl Store {
    /// Вставить incoming/outgoing application-сообщение группы.
    /// `mine=true` ⇒ outgoing (caller — `SendGroupMessage`-handler после
    /// successful encrypt/transmit); `false` ⇒ incoming (caller — handler,
    /// который эмитит `NodeEvent::GroupMessageReceived`).
    pub fn group_inbox_insert(
        &self,
        group_id: &[u8],
        sender: [u8; ADDRESS_LEN],
        mine: bool,
        plaintext: &[u8],
        ts_ms: i64,
    ) -> Result<i64> {
        // SEC-1 Tier-2: plaintext sealed под device-DEK (mirror inbox.content).
        // SEC-9: locked-Store ⇒ Err(Locked) (caller warn+drop, эпохой ниже
        // mls-state есть persistence-замок).
        let sealed = self.seal_col(cells::GROUP_INBOX_PLAINTEXT, plaintext)?;
        self.conn.execute(
            "INSERT INTO group_inbox (group_id, sender, mine, plaintext, ts_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![group_id, &sender[..], mine as i64, sealed, ts_ms],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Per-group история по возрастанию `ts_ms` (как inbox для 1:1 — caller
    /// сразу UI'ит в порядке прихода). Расшифровывает sealed `plaintext`;
    /// legacy-plaintext строки молча мигрируются на повторном чтении
    /// (mirror `inbox_list` re-seal-on-read pattern).
    pub fn group_history(&self, group_id: &[u8], limit: i64) -> Result<Vec<GroupInboxEntry>> {
        let raws = self.group_inbox_raw(
            "SELECT id, group_id, sender, mine, plaintext, ts_ms, pending_send_id \
             FROM group_inbox WHERE group_id = ?1 \
             ORDER BY ts_ms ASC, id ASC LIMIT ?2",
            params![group_id, limit],
        )?;
        self.group_inbox_open(raws)
    }

    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: строки, написанные при
    /// выключенных транспортах и ещё не ушедшие в сеть — по всем группам
    /// сразу. Разбирает их startup-drain на стороне FFI.
    ///
    /// Порядок — по возрастанию `ts_ms`: пользователь увидит их уехавшими в том
    /// же порядке, в каком писал.
    pub fn group_inbox_list_pending(&self, limit: i64) -> Result<Vec<GroupInboxEntry>> {
        let raws = self.group_inbox_raw(
            "SELECT id, group_id, sender, mine, plaintext, ts_ms, pending_send_id \
             FROM group_inbox WHERE pending_send_id IS NOT NULL \
             ORDER BY ts_ms ASC, id ASC LIMIT ?1",
            params![limit],
        )?;
        self.group_inbox_open(raws)
    }

    /// Общий разбор строк `group_inbox` в сыром виде (sealed-blob не тронут).
    fn group_inbox_raw(
        &self,
        sql: &str,
        args: impl rusqlite::Params,
    ) -> Result<Vec<RawGroupInbox>> {
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map(args, |r| {
            let sender_vec: Vec<u8> = r.get(2)?;
            let mut sender = [0u8; ADDRESS_LEN];
            if sender_vec.len() == ADDRESS_LEN {
                sender.copy_from_slice(&sender_vec);
            }
            Ok(RawGroupInbox {
                id: r.get(0)?,
                group_id: r.get(1)?,
                sender,
                mine: r.get::<_, i64>(3)? != 0,
                plaintext: r.get(4)?,
                ts_ms: r.get(5)?,
                pending_send_id: r.get(6)?,
            })
        })?;
        let mut out: Vec<RawGroupInbox> = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Расшифровка + lazy re-seal (mirror `inbox_list` pattern).
    fn group_inbox_open(&self, raws: Vec<RawGroupInbox>) -> Result<Vec<GroupInboxEntry>> {
        let mut out: Vec<GroupInboxEntry> = Vec::with_capacity(raws.len());
        for raw in raws {
            let (plaintext, was_legacy) =
                self.open_col(cells::GROUP_INBOX_PLAINTEXT, &raw.plaintext)?;
            if was_legacy {
                let sq = self.seal_col(cells::GROUP_INBOX_PLAINTEXT, &plaintext)?;
                self.conn.execute(
                    "UPDATE group_inbox SET plaintext = ?1 WHERE id = ?2",
                    params![sq, raw.id],
                )?;
            }
            out.push(GroupInboxEntry {
                id: raw.id,
                group_id: raw.group_id,
                sender: raw.sender,
                mine: raw.mine,
                plaintext,
                ts_ms: raw.ts_ms,
                pending_send_id: raw.pending_send_id,
            });
        }
        Ok(out)
    }

    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: положить исходящее
    /// сообщение группы, которое ещё не уходило в сеть (транспортов не было).
    ///
    /// Всегда `mine = 1`: ждать транспорта может только своё сообщение.
    /// Строка сразу видна в истории группы — в этом и смысл выбранного дома:
    /// пузырь стоит там, где пользователь его написал, а не в чужой ленте 1-1.
    pub fn group_inbox_insert_pending(
        &self,
        group_id: &[u8],
        sender: [u8; ADDRESS_LEN],
        plaintext: &[u8],
        ts_ms: i64,
        send_id: &str,
    ) -> Result<i64> {
        let sealed = self.seal_col(cells::GROUP_INBOX_PLAINTEXT, plaintext)?;
        self.conn.execute(
            "INSERT INTO group_inbox (group_id, sender, mine, plaintext, ts_ms, pending_send_id) \
             VALUES (?1, ?2, 1, ?3, ?4, ?5)",
            params![group_id, &sender[..], sealed, ts_ms, send_id],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Снять пометку «ждёт транспорта»: сообщение отдано узлу, строка остаётся
    /// историей.
    ///
    /// `UPDATE`, а не `DELETE`, и это выбор по замеру, а не по вкусу. Узел
    /// пишет свою строку истории (`group_inbox_insert`, `mine = 1`) только
    /// после того, как ему было что отправить, и **до неё у него четыре
    /// ранних выхода**: группа неизвестна, MLS-encrypt не вышел, ciphertext за
    /// cap'ом и — измерено 2026-09-03 — `no known members yet (pending
    /// invites)`. Последний это ровно «группа из одного», то есть тот срез,
    /// ради которого строка и заводилась: удаление ждущей строки теряло там
    /// сообщение начисто (`group_history`: 0 строк вместо 1).
    ///
    /// Возвращает `true`, если пометка была и снята.
    ///
    /// Scoped to `group_id`, so the lookup goes through the
    /// `group_inbox_by_group_ts` index instead of a full table scan. Measured
    /// 2026-09-13 with the `sqlite3` CLI on the host, 50 000 rows (the
    /// retention cap): unscoped `SCAN group_inbox` ~3 ms per call, scoped
    /// `SEARCH ... USING INDEX` ~0.01 ms. It matters because the call sits on
    /// every group send, not once per node start.
    pub fn group_inbox_clear_pending(&self, group_id: &[u8], send_id: &str) -> Result<bool> {
        let affected = self.conn.execute(
            "UPDATE group_inbox SET pending_send_id = NULL \
             WHERE group_id = ?1 AND pending_send_id = ?2",
            params![group_id, send_id],
        )?;
        Ok(affected > 0)
    }

    /// PROD-STORE-RETENTION: в каждой группе оставить только `keep_last_n`
    /// самых свежих строк (по `ts_ms` DESC, tie-break по `id`), остальные
    /// удалить. `keep_last_n <= 0` удаляет всё. Возвращает число удалённых
    /// строк. Вызывается с periodic-тика в node.rs
    /// (`MESSAGE_RETENTION_KEEP_LAST`).
    ///
    /// TASK-200: лимит на группу, а не на таблицу. Общий кап по `ts_ms`
    /// отдавал историю всех групп любому участнику любой из них: поток его
    /// сообщений вытеснял чужие группы.
    pub fn group_inbox_gc(&self, keep_last_n: i64) -> Result<usize> {
        let affected = self.conn.execute(
            "DELETE FROM group_inbox WHERE id IN ( \
                 SELECT id FROM ( \
                     SELECT id, ROW_NUMBER() OVER ( \
                         PARTITION BY group_id ORDER BY ts_ms DESC, id DESC \
                     ) AS rank FROM group_inbox \
                 ) WHERE rank > ?1 \
             )",
            params![keep_last_n.max(0)],
        )?;
        Ok(affected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_and_read_back_in_order() {
        let store = Store::open_in_memory().unwrap();
        let gid = vec![0xAB; 32];
        store
            .group_inbox_insert(&gid, [1u8; ADDRESS_LEN], false, b"hello", 1_000)
            .unwrap();
        store
            .group_inbox_insert(&gid, [2u8; ADDRESS_LEN], true, b"hi back", 2_000)
            .unwrap();
        let items = store.group_history(&gid, 100).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].plaintext, b"hello");
        assert!(!items[0].mine);
        assert_eq!(items[0].sender, [1u8; ADDRESS_LEN]);
        assert_eq!(items[1].plaintext, b"hi back");
        assert!(items[1].mine);
        assert_eq!(items[1].sender, [2u8; ADDRESS_LEN]);
    }

    #[test]
    fn per_group_isolation() {
        let store = Store::open_in_memory().unwrap();
        let g1 = vec![1u8; 32];
        let g2 = vec![2u8; 32];
        store
            .group_inbox_insert(&g1, [9u8; ADDRESS_LEN], false, b"in-g1", 1)
            .unwrap();
        store
            .group_inbox_insert(&g2, [9u8; ADDRESS_LEN], false, b"in-g2", 1)
            .unwrap();
        let h1 = store.group_history(&g1, 100).unwrap();
        let h2 = store.group_history(&g2, 100).unwrap();
        assert_eq!(h1.len(), 1);
        assert_eq!(h1[0].plaintext, b"in-g1");
        assert_eq!(h2.len(), 1);
        assert_eq!(h2[0].plaintext, b"in-g2");
    }

    #[test]
    fn empty_group_history_returns_empty() {
        let store = Store::open_in_memory().unwrap();
        let items = store.group_history(&[0xCC; 32], 100).unwrap();
        assert!(items.is_empty());
    }

    #[test]
    fn group_inbox_gc_keeps_newest_n_per_group() {
        // TASK-200: the cap is per group. A flood in g1, newer than anything
        // in g2, trims g1 only.
        let store = Store::open_in_memory().unwrap();
        let g1 = vec![1u8; 32];
        let g2 = vec![2u8; 32];
        for (text, ts) in [(&b"b"[..], 100), (b"d", 200)] {
            store
                .group_inbox_insert(&g2, [9u8; ADDRESS_LEN], false, text, ts)
                .unwrap();
        }
        for ts in 1_000..1_005 {
            store
                .group_inbox_insert(&g1, [8u8; ADDRESS_LEN], false, b"flood", ts)
                .unwrap();
        }
        assert_eq!(store.group_inbox_gc(2).unwrap(), 3, "g1 loses its 3 oldest");
        let h1 = store.group_history(&g1, 100).unwrap();
        assert_eq!(
            h1.iter().map(|e| e.ts_ms).collect::<Vec<_>>(),
            vec![1_003, 1_004]
        );
        let h2 = store.group_history(&g2, 100).unwrap();
        assert_eq!(h2.len(), 2, "g2 keeps its history");
        assert_eq!(store.group_inbox_gc(2).unwrap(), 0, "повторный GC — no-op");
        assert_eq!(store.group_inbox_gc(0).unwrap(), 4);
    }

    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: ждущая строка видна в
    /// истории СВОЕЙ группы сразу — пузырь стоит там, где его написали.
    #[test]
    fn pending_row_shows_up_in_its_own_group_history() {
        let store = Store::open_in_memory().unwrap();
        let gid = vec![0xEE; 32];
        store
            .group_inbox_insert_pending(
                &gid,
                [4u8; ADDRESS_LEN],
                "без сети".as_bytes(),
                500,
                "sid-1",
            )
            .unwrap();
        let items = store.group_history(&gid, 100).unwrap();
        assert_eq!(items.len(), 1);
        assert!(items[0].mine, "ждать транспорта может только своё");
        assert_eq!(items[0].plaintext, "без сети".as_bytes());
        assert_eq!(items[0].pending_send_id.as_deref(), Some("sid-1"));
        // Чужая группа её не видит — колонка не ломает изоляцию.
        assert!(store.group_history(&[0x11; 32], 100).unwrap().is_empty());
    }

    #[test]
    fn pending_list_sees_only_pending_rows_and_drop_removes_exactly_one() {
        let store = Store::open_in_memory().unwrap();
        let g1 = vec![1u8; 32];
        let g2 = vec![2u8; 32];
        // Обычные строки (уже отправленная и принятая) в выборку попасть
        // не должны — иначе дренаж отправил бы их повторно.
        store
            .group_inbox_insert(&g1, [9u8; ADDRESS_LEN], true, "уже ушло".as_bytes(), 100)
            .unwrap();
        store
            .group_inbox_insert(&g1, [8u8; ADDRESS_LEN], false, "пришло".as_bytes(), 200)
            .unwrap();
        store
            .group_inbox_insert_pending(&g1, [7u8; ADDRESS_LEN], "ждёт-1".as_bytes(), 300, "sid-a")
            .unwrap();
        store
            .group_inbox_insert_pending(&g2, [7u8; ADDRESS_LEN], "ждёт-2".as_bytes(), 400, "sid-b")
            .unwrap();

        let pending = store.group_inbox_list_pending(100).unwrap();
        assert_eq!(pending.len(), 2, "ровно две ждущие строки из четырёх");
        assert_eq!(pending[0].plaintext, "ждёт-1".as_bytes());
        assert_eq!(pending[0].group_id, g1, "группа ждущей строки не потеряна");
        assert_eq!(pending[1].plaintext, "ждёт-2".as_bytes());
        assert_eq!(pending[1].group_id, g2);

        assert!(
            !store.group_inbox_clear_pending(&g2, "sid-a").unwrap(),
            "a marker is cleared only inside its own group"
        );
        assert!(store.group_inbox_clear_pending(&g1, "sid-a").unwrap());
        assert!(
            !store.group_inbox_clear_pending(&g1, "sid-a").unwrap(),
            "повторное снятие — no-op, а не правка чужой строки"
        );
        assert_eq!(store.group_inbox_list_pending(100).unwrap().len(), 1);
        // Снятие пометки НЕ удаляет написанное: строка осталась в истории.
        let h1 = store.group_history(&g1, 100).unwrap();
        assert_eq!(h1.len(), 3, "было три строки в g1 — столько и осталось");
        assert!(h1.iter().all(|e| e.pending_send_id.is_none()));
        assert_eq!(h1[2].plaintext, "ждёт-1".as_bytes());
    }

    #[test]
    fn limit_caps_results() {
        let store = Store::open_in_memory().unwrap();
        let gid = vec![0xDD; 32];
        for i in 0..10 {
            store
                .group_inbox_insert(
                    &gid,
                    [3u8; ADDRESS_LEN],
                    false,
                    format!("msg{i}").as_bytes(),
                    i,
                )
                .unwrap();
        }
        let items = store.group_history(&gid, 3).unwrap();
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].plaintext, b"msg0");
        assert_eq!(items[1].plaintext, b"msg1");
        assert_eq!(items[2].plaintext, b"msg2");
    }
}
