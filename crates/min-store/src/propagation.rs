// SPDX-License-Identifier: Apache-2.0
//! Propagation queue — store-and-forward для оффлайн-получателей (Шаг 4.5 MVP).
//!
//! MVP-scope: client→single-node delivery + client-pull. Node-to-node peering
//! (требует RNS Resource, gap-G6) отложено. Дедуп — по `transient_id`
//! (`full_hash(lxmf_bytes)`, естественный PRIMARY KEY → `ON CONFLICT
//! (transient_id) DO NOTHING` идемпотентен). TTL-eviction по `received_at_ms` (LXMF `MESSAGE_EXPIRY` 30д).
//!
//! Жизненный цикл строки:
//!   store (ingestion от клиента) → list_for_dest (pull получателем) →
//!   delete (ack после подтверждённой доставки) | gc (истёк TTL).

use min_identity::ADDRESS_LEN;
use rusqlite::OptionalExtension;

use crate::{Result, Store, StoreError};

/// SEC-14 HKDF domain-separation для propagation_queue.payload — отличается
/// от identity (`min-identity-at-rest-v1`) и inbox/outbox (`min-store-blob-v1`).
/// Тот же device-DEK ключует все три контекста криптографически изолированно
/// (unit-proven `min_crypto::at_rest` `domain_separation_same_dek_isolated`).
const PROP_BLOB_DOMAIN: &[u8] = b"min-store-prop-v1";

/// `PROP-NODE-STATS-ABSENT`: снимок очереди пересылки для оператора.
///
/// «Кто заливает» сюда НЕ входит и входить не может: таблица
/// `propagation_queue` (миграция `0004`) колонки загружающего не имеет, и
/// заводить её значило бы вести на ноде журнал «кто, когда и кому» — ровно
/// те метаданные, ради отсутствия которых нода и не читает конверты.
/// Ответ на третий вопрос оператора — отказ по построению, а не пробел.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropagationStats {
    /// Строк в очереди.
    pub rows: i64,
    /// Сумма `msg_size` (открытая длина конвертов, не размер sealed-блоба).
    pub bytes: i64,
    /// Различных получателей.
    pub dests: i64,
    /// Момент приёма самой старой строки; `None` — очередь пуста.
    pub oldest_received_at_ms: Option<i64>,
}

/// Одна очередённая для пересылки LXMF-запись.
#[derive(Debug, Clone)]
pub struct PropagationEntry {
    /// `RNS.Identity.full_hash(lxmf_bytes)` — дедуп-ключ.
    pub transient_id: Vec<u8>,
    /// Destination получателя (16B).
    pub dest_hash: Vec<u8>,
    /// Сырые байты LXMF-сообщения (как пришли по Link).
    pub payload: Vec<u8>,
    /// Локальное время приёма, epoch ms (база TTL).
    pub received_at_ms: i64,
    /// Размер payload в байтах.
    pub msg_size: i64,
    /// Значение stamp-PoW; `None` если stamp отсутствует (SEC-2: храним всегда).
    pub stamp_value: Option<i64>,
}

/// `PKT-F10d` G1: результат [`Store::propagation_index_for_dest`].
///
/// Пропущенные строки возвращаются числом, а не проглатываются: у `min-store`
/// нет логгера, и молчаливый ноль в списке читался бы как «очередь пуста»
/// вместо «этих строк синк не адресует».
///
/// `PROP-SYNC-LEGACY-TID`: после cutover'а `0026_propagation_transient_id_cutover`
/// строк чужой ширины в БД не остаётся, поэтому счётчик из «сколько мы молча
/// теряем» превратился в **сигнализацию**: ненулевое значение означает, что
/// появился НОВЫЙ продюсер чужой ширины (например ожил мёртвый батч-путь
/// `min_lxmf::transient_id`), и это баг, а не наследство.
#[derive(Debug, Clone, Default)]
pub struct PropagationIndex {
    /// `(transient_id, msg_size)`, мелкое первым.
    pub entries: Vec<(Vec<u8>, i64)>,
    /// Сколько строк отброшено из-за чужой ширины `transient_id`.
    pub skipped_foreign_width: usize,
}

impl Store {
    /// SEC-14: запечатать propagation `payload` под device-DEK с отдельным
    /// HKDF-доменом `min-store-prop-v1`. `dek=None && !locked` →
    /// passthrough (legacy plaintext, backward-compat). `locked=true` →
    /// `Err(Locked)` (зеркало `seal_col`).
    fn seal_propagation_payload(&self, plain: &[u8]) -> Result<Vec<u8>> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        Ok(match self.dek.as_deref() {
            Some(dek) => min_crypto::at_rest::seal(plain, dek, PROP_BLOB_DOMAIN),
            None => plain.to_vec(),
        })
    }

    /// SEC-14: расшифровать propagation `payload`. Возвращает `(plain,
    /// was_legacy)`: `was_legacy=true` — строка хранилась plaintext, а DEK
    /// задан → caller мигрирует (re-seal UPDATE). Битый sealed-blob →
    /// `StoreError::Decrypt` (loud).
    fn open_propagation_payload(&self, stored: &[u8]) -> Result<(Vec<u8>, bool)> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        match self.dek.as_deref() {
            Some(dek) => {
                if min_crypto::at_rest::is_sealed(stored) {
                    let pt = min_crypto::at_rest::unseal(stored, dek, PROP_BLOB_DOMAIN)
                        .map_err(|_| StoreError::Decrypt)?;
                    Ok((pt, false))
                } else {
                    Ok((stored.to_vec(), true)) // legacy plaintext → migrate
                }
            }
            None => Ok((stored.to_vec(), false)), // legacy mode, no DEK
        }
    }

    /// Положить сообщение в очередь пересылки. Идемпотентно по `transient_id`:
    /// повторная доставка того же сообщения — no-op. Возвращает `true`, если
    /// строка реально добавлена (новая), `false` — дубликат (уже была).
    ///
    /// SEC-14: `payload` запечатывается под device-DEK перед INSERT (отдельный
    /// HKDF-домен от inbox/outbox). `msg_size` остаётся РАЗМЕРОМ ОТКРЫТОГО
    /// payload (метаданные для UI/throttle); sealed-blob больше из-за header.
    pub fn propagation_store(
        &self,
        transient_id: &[u8],
        dest_hash: &[u8],
        payload: &[u8],
        received_at_ms: i64,
        stamp_value: Option<i64>,
    ) -> Result<bool> {
        let sealed_payload = self.seal_propagation_payload(payload)?;
        // `PROP-PEER-CURSOR`: a new row takes the next number of the receipt
        // counter, and the counter moves in the same transaction — a crash in
        // between would hand the next row the same number.
        //
        // `ON CONFLICT(transient_id) DO NOTHING` rather than `INSERT OR
        // IGNORE`: the latter also swallows a clash on the unique
        // `ingest_seq`, and a broken counter would read as "duplicate
        // envelope". Only a repeated `transient_id` is a legitimate no-op.
        let tx = self.conn.unchecked_transaction()?;
        let n = tx.execute(
            "INSERT INTO propagation_queue \
             (transient_id, dest_hash, payload, received_at_ms, msg_size, stamp_value, ingest_seq) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, \
                     (SELECT last_seq + 1 FROM propagation_ingest_counter WHERE id = 1)) \
             ON CONFLICT(transient_id) DO NOTHING",
            rusqlite::params![
                transient_id,
                dest_hash,
                sealed_payload,
                received_at_ms,
                payload.len() as i64,
                stamp_value,
            ],
        )?;
        if n > 0 {
            tx.execute(
                "UPDATE propagation_ingest_counter SET last_seq = last_seq + 1 WHERE id = 1",
                [],
            )?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    /// `PROP-PEER-CURSOR`: queued rows received after `after_seq`, in receipt
    /// order, as `(ingest_seq, transient_id)`; `limit = 0` = no limit.
    ///
    /// The sync to a peer reads the page after that peer's cursor
    /// ([`Self::propagation_peer_cursor`]) and advances the cursor to the last
    /// `ingest_seq` it has dealt with. Receipt order is the counter's, not the
    /// wall clock's: a row stamped "in the past" still comes after the rows
    /// received before it.
    pub fn propagation_page_after(
        &self,
        after_seq: i64,
        limit: usize,
    ) -> Result<Vec<(i64, Vec<u8>)>> {
        // `0` ⇒ no limit: `LIMIT -1` is SQLite's form for "all".
        let sql_limit: i64 = if limit == 0 {
            -1
        } else {
            limit.try_into().unwrap_or(i64::MAX)
        };
        let mut stmt = self.conn.prepare(
            "SELECT ingest_seq, transient_id FROM propagation_queue \
             WHERE ingest_seq > ?1 ORDER BY ingest_seq ASC LIMIT ?2",
        )?;
        let rows = stmt.query_map(rusqlite::params![after_seq, sql_limit], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// `PROP-PEER-CURSOR`: the highest `ingest_seq` already dealt with for
    /// `peer_dest`; `0` for a peer never synced, so every row is after it.
    pub fn propagation_peer_cursor(&self, peer_dest: &[u8; ADDRESS_LEN]) -> Result<i64> {
        Ok(self
            .conn
            .query_row(
                "SELECT through_seq FROM propagation_peer_cursor WHERE peer_dest = ?1",
                [&peer_dest[..]],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0))
    }

    /// `PROP-PEER-CURSOR`: move the cursor of `peer_dest` to `through_seq`.
    /// The cursor is a high-water mark and never moves backwards: a caller
    /// finishing an older page late cannot rewind it.
    pub fn propagation_peer_cursor_advance(
        &self,
        peer_dest: &[u8; ADDRESS_LEN],
        through_seq: i64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO propagation_peer_cursor (peer_dest, through_seq) VALUES (?1, ?2) \
             ON CONFLICT(peer_dest) DO UPDATE SET \
             through_seq = MAX(through_seq, excluded.through_seq)",
            rusqlite::params![&peer_dest[..], through_seq],
        )?;
        Ok(())
    }

    /// Все очередённые сообщения для получателя, FIFO по времени приёма
    /// (старые первыми — порядок доставки при pull).
    ///
    /// SEC-14: расшифровывает payload каждого row через `open_propagation_payload`.
    /// Legacy-plaintext строки (до SEC-14) при заданном DEK молча мигрируются
    /// (per-row re-seal UPDATE). Two-phase: collect raw rows, ПОТОМ
    /// decrypt+UPDATE — иначе write-during-active-read = "database is locked".
    pub fn propagation_list_for_dest(&self, dest_hash: &[u8]) -> Result<Vec<PropagationEntry>> {
        self.propagation_list_for_dest_limited(dest_hash, 0)
    }

    /// [`Self::propagation_list_for_dest`], но не больше `limit` строк
    /// (`0` = без ограничения).
    ///
    /// `PROP-BACKLOG-TICK-REREADS-WHOLE-QUEUE`: у выборки есть колонка
    /// `payload`, то есть каждая лишняя строка — это тело конверта, поднятое
    /// в память и расшифрованное. Вызывающему из `node_loop` их нужно не
    /// больше, чем разрешает `max_concurrent_deliveries`, а тик добора идёт
    /// с периодом в полсекунды, поэтому «прочитать всё и взять четыре»
    /// стоило целой очереди на каждый тик.
    ///
    /// `LIMIT` стоит **в самом SQL**, а не отсечкой после сбора: иначе
    /// SQLite всё равно поднял бы все blob'ы, и правка была бы косметикой.
    /// Порядок тот же — FIFO по времени приёма, — значит ограничение режет
    /// хвост, а не середину, и голова очереди достаётся целиком.
    pub fn propagation_list_for_dest_limited(
        &self,
        dest_hash: &[u8],
        limit: usize,
    ) -> Result<Vec<PropagationEntry>> {
        struct RawProp {
            transient_id: Vec<u8>,
            dest_hash: Vec<u8>,
            payload: Vec<u8>,
            received_at_ms: i64,
            msg_size: i64,
            stamp_value: Option<i64>,
        }
        // `0` ⇒ без ограничения: `LIMIT -1` — штатная форма SQLite для «все».
        let sql_limit: i64 = if limit == 0 {
            -1
        } else {
            limit.try_into().unwrap_or(i64::MAX)
        };
        let raw: Vec<RawProp> = {
            let mut stmt = self.conn.prepare(
                "SELECT transient_id, dest_hash, payload, received_at_ms, msg_size, stamp_value \
                 FROM propagation_queue WHERE dest_hash = ?1 \
                 ORDER BY received_at_ms ASC, transient_id ASC LIMIT ?2",
            )?;
            let rows = stmt.query_map(rusqlite::params![dest_hash, sql_limit], |r| {
                Ok(RawProp {
                    transient_id: r.get(0)?,
                    dest_hash: r.get(1)?,
                    payload: r.get(2)?,
                    received_at_ms: r.get(3)?,
                    msg_size: r.get(4)?,
                    stamp_value: r.get(5)?,
                })
            })?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };

        let mut out = Vec::with_capacity(raw.len());
        for r in raw {
            let (plain, was_legacy) = self.open_propagation_payload(&r.payload)?;
            if was_legacy && self.dek.is_some() {
                let sealed = self.seal_propagation_payload(&plain)?;
                self.conn.execute(
                    "UPDATE propagation_queue SET payload = ?1 WHERE transient_id = ?2",
                    rusqlite::params![sealed, r.transient_id],
                )?;
            }
            out.push(PropagationEntry {
                transient_id: r.transient_id,
                dest_hash: r.dest_hash,
                payload: plain,
                received_at_ms: r.received_at_ms,
                msg_size: r.msg_size,
                stamp_value: r.stamp_value,
            });
        }
        Ok(out)
    }

    /// `PKT-F10d` G1: индекс очереди получателя — `(transient_id, msg_size)`
    /// **без расшифровки тел**. Это и есть ответ на клиентский `/get`-список:
    /// [`Self::propagation_list_for_dest`] пришлось бы распечатать всю очередь
    /// ради двух чисел на запись.
    ///
    /// Порядок — по размеру **по возрастанию** (порт `LXMRouter.py:1444`,
    /// `available_messages.sort(key=lambda e: e[1])`): мелкое уезжает первым,
    /// поэтому одна тяжёлая передача не блокирует весь синк. При равном
    /// размере — по `transient_id`, иначе порядок задавал бы SQLite.
    ///
    /// `limit = 0` ⇒ без ограничения. Строки, чей `transient_id` не той
    /// ширины, что кладёт живой ingest (16 байт, первые байты
    /// `SHA-256(конверт)`), **пропускаются**: синк-протокол кодирует id
    /// фиксированной шириной, и отдать такую строку он всё равно не смог бы.
    /// Наследство 32-байтных id мёртвого батч-пути (`min_lxmf::transient_id`)
    /// пересчитано one-shot'ом `0026_propagation_transient_id_cutover`, так что
    /// ненулевой `skipped_foreign_width` теперь означает нового продюсера
    /// чужой ширины, а не старую БД.
    pub fn propagation_index_for_dest(
        &self,
        dest_hash: &[u8],
        transient_id_len: usize,
        limit: usize,
    ) -> Result<PropagationIndex> {
        let mut stmt = self.conn.prepare(
            "SELECT transient_id, msg_size FROM propagation_queue \
             WHERE dest_hash = ?1 ORDER BY msg_size ASC, transient_id ASC",
        )?;
        let rows = stmt.query_map([dest_hash], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?))
        })?;
        let mut out = PropagationIndex::default();
        for row in rows {
            let (tid, size) = row?;
            if tid.len() != transient_id_len {
                out.skipped_foreign_width += 1;
                continue;
            }
            out.entries.push((tid, size));
            if limit > 0 && out.entries.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    /// `PKT-F10d` G1: достать ОДИН конверт, но только если он действительно
    /// адресован `dest_hash`.
    ///
    /// Проверка получателя стоит **в самом SQL** (тот же приём, что
    /// `known_dest_forget_unverified` и `outbox_mark_dead_unless_queued`):
    /// иначе клиент, назвавший чужой `transient_id`, вытянул бы чужой конверт,
    /// а забыть про сверку было бы можно в любом из вызывающих.
    /// `Ok(None)` — записи нет либо она чужая (разницу наружу не выдаём).
    pub fn propagation_get_for_dest(
        &self,
        transient_id: &[u8],
        dest_hash: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        let stored: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT payload FROM propagation_queue \
                 WHERE transient_id = ?1 AND dest_hash = ?2",
                rusqlite::params![transient_id, dest_hash],
                |r| r.get(0),
            )
            .optional()?;
        match stored {
            None => Ok(None),
            Some(blob) => {
                let (plain, _was_legacy) = self.open_propagation_payload(&blob)?;
                Ok(Some(plain))
            }
        }
    }

    /// `PROP-PEER-SYNC-DRIVER`: the whole envelope by its `transient_id`, for
    /// the push to a peer (decision F9 of `plans/prop-peer-sync.md`).
    ///
    /// No recipient argument, unlike [`Self::propagation_get_for_dest`], and
    /// that is deliberate rather than an oversight: there the id is named by a
    /// client over the wire, so the row has to be proved to be that client's;
    /// here the id comes from this node's own page of its own queue
    /// ([`Self::propagation_page_after`]) and there is no claimant to check.
    /// Nothing on the wire reaches this method.
    ///
    /// `Ok(None)` — the row went away between the page and the send (delivered
    /// and deleted by proof, evicted, or expired). The caller clears that row
    /// for the peer instead of sending it.
    pub fn propagation_body(&self, transient_id: &[u8]) -> Result<Option<Vec<u8>>> {
        let stored: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT payload FROM propagation_queue WHERE transient_id = ?1",
                [transient_id],
                |r| r.get(0),
            )
            .optional()?;
        match stored {
            None => Ok(None),
            Some(blob) => {
                let (plain, _was_legacy) = self.open_propagation_payload(&blob)?;
                Ok(Some(plain))
            }
        }
    }

    /// Удалить запись по `transient_id` (ack после подтверждённой доставки
    /// получателем — Explore D `have_transient_ids`). Возвращает `true`, если
    /// строка реально удалена.
    ///
    /// `PROP-SEEN-TABLE`: the deleted id is recorded in `propagation_seen` at
    /// `seen_at_ms` in the same transaction, so the same envelope uploaded
    /// again is recognised ([`Self::propagation_seen_contains`]). Only a row
    /// that was actually in the queue is recorded.
    pub fn propagation_delete(&self, transient_id: &[u8], seen_at_ms: i64) -> Result<bool> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO propagation_seen (transient_id, seen_at_ms) \
             SELECT transient_id, ?2 FROM propagation_queue WHERE transient_id = ?1",
            rusqlite::params![transient_id, seen_at_ms],
        )?;
        let n = tx.execute(
            "DELETE FROM propagation_queue WHERE transient_id = ?1",
            [transient_id],
        )?;
        tx.commit()?;
        Ok(n > 0)
    }

    /// `PROP-SEEN-TABLE`: has this envelope left the queue by the end of its
    /// life (delivered or expired) within the seen TTL. The live queue is a
    /// separate question ([`Self::propagation_contains`]); the ingest asks
    /// both.
    pub fn propagation_seen_contains(&self, transient_id: &[u8]) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM propagation_seen WHERE transient_id = ?1)",
            [transient_id],
            |r| r.get::<_, i64>(0),
        )? == 1)
    }

    /// `PROP-SEEN-TABLE`: forget seen ids older than `ttl_ms` relative to
    /// `now_ms`. Returns the number removed.
    pub fn propagation_seen_gc(&self, now_ms: i64, ttl_ms: i64) -> Result<usize> {
        let cutoff = now_ms.saturating_sub(ttl_ms);
        Ok(self.conn.execute(
            "DELETE FROM propagation_seen WHERE seen_at_ms < ?1",
            [cutoff],
        )?)
    }

    /// Лежит ли конверт в очереди. Нужен там, где вставка и вытеснение идут
    /// одним действием (`PROP-EVICT-AFTER-ACCEPT-SILENT`): после
    /// [`Store::propagation_evict_to_fit`] «вставка удалась» уже не значит
    /// «конверт хранится» — его мог унести тот же вызов.
    pub fn propagation_contains(&self, transient_id: &[u8]) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM propagation_queue WHERE transient_id = ?1)",
            [transient_id],
            |r| r.get::<_, i64>(0),
        )? == 1)
    }

    /// TTL-eviction: удалить записи старше `ttl_ms` относительно `now_ms`
    /// (LXMF `MESSAGE_EXPIRY` = 30 дней). Возвращает число удалённых.
    ///
    /// `PROP-SEEN-TABLE`: the expired ids are recorded in `propagation_seen`
    /// at `now_ms` first, in the same transaction as the delete.
    pub fn propagation_gc(&self, now_ms: i64, ttl_ms: i64) -> Result<usize> {
        let cutoff = now_ms.saturating_sub(ttl_ms);
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO propagation_seen (transient_id, seen_at_ms) \
             SELECT transient_id, ?2 FROM propagation_queue WHERE received_at_ms < ?1",
            rusqlite::params![cutoff, now_ms],
        )?;
        let n = tx.execute(
            "DELETE FROM propagation_queue WHERE received_at_ms < ?1",
            [cutoff],
        )?;
        tx.commit()?;
        Ok(n)
    }

    /// `PROP-NODE-STATS-ABSENT`: «сколько лежит» одним запросом.
    ///
    /// Отдельно от [`Self::propagation_total_bytes`], а не вместо него:
    /// тот считает ОДНУ величину и зовётся из горячего пути вытеснения
    /// (`propagation_evict_to_fit`), этот — четыре и зовётся из GC-тика.
    /// Слить их значило бы считать `COUNT(DISTINCT dest_hash)` на каждой
    /// вставке конверта.
    ///
    /// `oldest_received_at_ms` = `None` на пустой очереди (SQL `MIN` по
    /// нулю строк — NULL), и это отличается от «самая старая строка
    /// пришла в эпоху 0».
    pub fn propagation_stats(&self) -> Result<PropagationStats> {
        Ok(self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(msg_size), 0), COUNT(DISTINCT dest_hash), \
             MIN(received_at_ms) FROM propagation_queue",
            [],
            |r| {
                Ok(PropagationStats {
                    rows: r.get(0)?,
                    bytes: r.get(1)?,
                    dests: r.get(2)?,
                    oldest_received_at_ms: r.get(3)?,
                })
            },
        )?)
    }

    /// Суммарный размер очереди в байтах (по открытым `msg_size`, не по
    /// sealed-блобам — потолок оператор задаёт в терминах сообщений).
    pub fn propagation_total_bytes(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row(
                "SELECT COALESCE(SUM(msg_size), 0) FROM propagation_queue",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0))
    }

    /// Вытеснить очередь под потолки. Порт `LXMRouter.clean_message_store`
    /// (`LXMF/LXMRouter.py:1130-1170`): при превышении лимита строки сортируются
    /// по **весу** `max(1, возраст_в_четвертьнеделях) × размер` и удаляются
    /// самые тяжёлые, пока не влезем. Старое и крупное уходит первым.
    ///
    /// Два отличия от референса, оба намеренные:
    /// 1. **Потолок на получателя** (`max_per_dest_bytes`) у LXMF отсутствует.
    ///    Без него флуд в ОДИН адрес вытесняет чужие сообщения по всей очереди;
    ///    с ним вытеснение остаётся внутри переполненного адреса.
    /// 2. `priority_weight` (LXMF `prioritised_list`) не портирован: списка
    ///    приоритетных адресов у нас нет. Появится список — множитель вернётся
    ///    сюда, место для него в формуле оставлено.
    ///
    /// Возвращает число удалённых строк. `max_*_bytes <= 0` = потолок выключен.
    pub fn propagation_evict_to_fit(
        &self,
        now_ms: i64,
        max_total_bytes: i64,
        max_per_dest_bytes: i64,
    ) -> Result<usize> {
        let mut removed = 0usize;

        // (1) Потолок на получателя — вытесняем ВНУТРИ переполненного адреса.
        if max_per_dest_bytes > 0 {
            let over: Vec<Vec<u8>> = {
                let mut stmt = self.conn.prepare(
                    "SELECT dest_hash FROM propagation_queue \
                     GROUP BY dest_hash HAVING SUM(msg_size) > ?1",
                )?;
                let rows = stmt.query_map([max_per_dest_bytes], |r| r.get(0))?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            for dest in over {
                removed += self.evict_heaviest(now_ms, max_per_dest_bytes, Some(&dest))?;
            }
        }

        // (2) Общий потолок — вытесняем по всей очереди.
        if max_total_bytes > 0 {
            removed += self.evict_heaviest(now_ms, max_total_bytes, None)?;
        }
        Ok(removed)
    }

    /// Удалять самые тяжёлые строки (опционально — только одного получателя),
    /// пока сумма `msg_size` не станет `<= budget_bytes`.
    fn evict_heaviest(
        &self,
        now_ms: i64,
        budget_bytes: i64,
        only_dest: Option<&[u8]>,
    ) -> Result<usize> {
        /// Четверть недели в мс — единица возраста в весе LXMF
        /// (`(now - lxm_rcvd)/60/60/24/4`, секунды → дни → четверти).
        const AGE_UNIT_MS: f64 = 4.0 * 24.0 * 60.0 * 60.0 * 1000.0 / 4.0;

        struct Row {
            tid: Vec<u8>,
            size: i64,
            weight: f64,
        }
        let mut rows: Vec<Row> = {
            let (sql, dest_param): (&str, Option<&[u8]>) = match only_dest {
                Some(d) => (
                    "SELECT transient_id, msg_size, received_at_ms FROM propagation_queue \
                     WHERE dest_hash = ?1",
                    Some(d),
                ),
                None => (
                    "SELECT transient_id, msg_size, received_at_ms FROM propagation_queue",
                    None,
                ),
            };
            let mut stmt = self.conn.prepare(sql)?;
            let map = |r: &rusqlite::Row<'_>| -> rusqlite::Result<Row> {
                let size: i64 = r.get(1)?;
                let rcvd: i64 = r.get(2)?;
                let age_units = ((now_ms - rcvd) as f64 / AGE_UNIT_MS).max(1.0);
                Ok(Row {
                    tid: r.get(0)?,
                    size,
                    weight: age_units * size as f64,
                })
            };
            match dest_param {
                Some(d) => stmt
                    .query_map([d], map)?
                    .collect::<rusqlite::Result<Vec<_>>>()?,
                None => stmt
                    .query_map([], map)?
                    .collect::<rusqlite::Result<Vec<_>>>()?,
            }
        };

        let mut total: i64 = rows.iter().map(|r| r.size).sum();
        if total <= budget_bytes {
            return Ok(0);
        }
        // Тяжёлые первыми; при равном весе — по transient_id, иначе порядок
        // удаления зависел бы от порядка выдачи SQLite (недетерминированно).
        rows.sort_by(|a, b| {
            b.weight
                .partial_cmp(&a.weight)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.tid.cmp(&b.tid))
        });

        let mut removed = 0usize;
        for row in rows {
            if total <= budget_bytes {
                break;
            }
            let n = self.conn.execute(
                "DELETE FROM propagation_queue WHERE transient_id = ?1",
                [&row.tid],
            )?;
            if n > 0 {
                total -= row.size;
                removed += 1;
            }
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use crate::Store;

    const D1: &[u8] = &[0xA1; 16];
    const D2: &[u8] = &[0xB2; 16];

    fn tid(byte: u8) -> Vec<u8> {
        vec![byte; 32]
    }

    /// Ширина живого ingest'а (`ingest_propagation_envelope` — первые 16 байт
    /// `SHA-256(конверт)`); её и адресует синк-протокол.
    fn tid16(byte: u8) -> Vec<u8> {
        vec![byte; 16]
    }

    /// `PROP-BACKLOG-TICK-REREADS-WHOLE-QUEUE`: прибор — **счётчик байт,
    /// поднятых через границу API**, а не время.
    ///
    /// Именно эти байты вызывающий (`deliver_propagation_queue`, тик 500 мс)
    /// аллоцирует и расшифровывает синхронно в `node_loop`; сколько из них он
    /// потом использует, видно по потолку `max_concurrent_deliveries` = 4.
    /// Граница прибора названа: это байты на выходе `Store`, а не физическое
    /// чтение SQLite (страницы могут лежать в page-cache) — но аллокации и
    /// расшифровка платятся именно здесь.
    #[test]
    fn limited_list_reads_only_the_head_of_the_queue() {
        const ENVELOPE_BYTES: usize = 256 * 1024;
        const QUEUED: usize = 5;
        const CAP: usize = 4;

        let s = Store::open_in_memory().unwrap();
        let body = vec![0x5A; ENVELOPE_BYTES];
        for i in 0..QUEUED {
            assert!(
                s.propagation_store(&tid16(i as u8), D1, &body, 1000 + i as i64, None)
                    .unwrap(),
                "сцена: строка {i} действительно легла в очередь"
            );
        }

        let whole = s.propagation_list_for_dest(D1).unwrap();
        let head = s.propagation_list_for_dest_limited(D1, CAP).unwrap();

        // Справка об исполнении: обе руки прошли выборку, а не вернули пусто.
        assert_eq!(whole.len(), QUEUED, "без ограничения читается вся очередь");
        assert_eq!(head.len(), CAP, "с ограничением — ровно потолок");

        let whole_bytes: usize = whole.iter().map(|e| e.payload.len()).sum();
        let head_bytes: usize = head.iter().map(|e| e.payload.len()).sum();
        assert_eq!(whole_bytes, QUEUED * ENVELOPE_BYTES);
        assert_eq!(head_bytes, CAP * ENVELOPE_BYTES);
        assert!(
            head_bytes < whole_bytes,
            "ограничение обязано срезать байты, а не только строки"
        );

        // Режется ХВОСТ: голова FIFO достаётся целиком и в том же порядке.
        assert_eq!(
            head.iter()
                .map(|e| e.transient_id.clone())
                .collect::<Vec<_>>(),
            whole
                .iter()
                .take(CAP)
                .map(|e| e.transient_id.clone())
                .collect::<Vec<_>>(),
            "ограниченная выборка — префикс полной, а не другая её часть"
        );

        // `0` остаётся «без ограничения» — на нём стоит старый вызывающий.
        assert_eq!(
            s.propagation_list_for_dest_limited(D1, 0).unwrap().len(),
            QUEUED
        );
    }

    #[test]
    fn store_is_idempotent_by_transient_id() {
        let s = Store::open_in_memory().unwrap();
        assert!(s
            .propagation_store(&tid(1), D1, b"msg-1", 1000, Some(16))
            .unwrap());
        // Тот же transient_id — дубликат, no-op.
        assert!(!s
            .propagation_store(&tid(1), D1, b"msg-1-dup", 2000, None)
            .unwrap());
        let list = s.propagation_list_for_dest(D1).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].payload, b"msg-1");
        assert_eq!(list[0].msg_size, 5);
        assert_eq!(list[0].stamp_value, Some(16));
    }

    #[test]
    fn list_for_dest_is_fifo_and_isolated() {
        let s = Store::open_in_memory().unwrap();
        s.propagation_store(&tid(2), D1, b"second", 2000, None)
            .unwrap();
        s.propagation_store(&tid(1), D1, b"first", 1000, None)
            .unwrap();
        s.propagation_store(&tid(9), D2, b"other-dest", 1500, None)
            .unwrap();
        let list = s.propagation_list_for_dest(D1).unwrap();
        assert_eq!(list.len(), 2);
        // FIFO по received_at_ms.
        assert_eq!(list[0].payload, b"first");
        assert_eq!(list[1].payload, b"second");
        // D2 не протёк в выборку D1.
        assert_eq!(s.propagation_list_for_dest(D2).unwrap().len(), 1);
    }

    /// G1: индекс отдаёт мелкое первым (порт сортировки LXMF) и режется
    /// лимитом. Тела при этом не читаются — иначе список одной очереди стоил
    /// бы расшифровки всей очереди.
    #[test]
    fn index_is_size_ascending_and_capped() {
        let s = Store::open_in_memory().unwrap();
        let big = vec![0u8; 3000];
        let mid = vec![0u8; 900];
        let small = vec![0u8; 50];
        s.propagation_store(&tid16(1), D1, &big, 1000, None)
            .unwrap();
        s.propagation_store(&tid16(2), D1, &small, 1001, None)
            .unwrap();
        s.propagation_store(&tid16(3), D1, &mid, 1002, None)
            .unwrap();
        s.propagation_store(&tid16(9), D2, &small, 1003, None)
            .unwrap();

        let idx = s.propagation_index_for_dest(D1, 16, 0).unwrap();
        assert_eq!(
            idx.entries.iter().map(|(_, sz)| *sz).collect::<Vec<_>>(),
            vec![50, 900, 3000],
            "мелкое первым"
        );
        assert_eq!(idx.entries[0].0, tid16(2));
        assert_eq!(idx.skipped_foreign_width, 0);
        // Чужая очередь не протекла.
        assert!(idx.entries.iter().all(|(t, _)| *t != tid16(9)));

        let capped = s.propagation_index_for_dest(D1, 16, 2).unwrap();
        assert_eq!(capped.entries.len(), 2);
        assert_eq!(capped.entries[0].0, tid16(2));
    }

    /// Строка с чужой шириной `transient_id` (мёртвый батч-путь клал 32 байта)
    /// в синк не попадает: протокол кодирует id фиксированной шириной.
    #[test]
    fn index_skips_foreign_transient_id_width() {
        let s = Store::open_in_memory().unwrap();
        s.propagation_store(&tid(1), D1, b"legacy-32b-id", 1000, None)
            .unwrap();
        s.propagation_store(&tid16(2), D1, b"live-16b-id", 1001, None)
            .unwrap();
        let idx = s.propagation_index_for_dest(D1, 16, 0).unwrap();
        assert_eq!(idx.entries.len(), 1);
        assert_eq!(idx.entries[0].0, tid16(2));
        assert_eq!(
            idx.skipped_foreign_width, 1,
            "пропуск виден числом, а не молчанием"
        );
    }

    /// `PROP-SYNC-LEGACY-TID`: миграция 0026 пересчитывает 32-байтный
    /// `transient_id` мёртвого батч-пути в живые 16 байт, и строка становится
    /// видима синку.
    ///
    /// Ожидаемый id считается ЗДЕСЬ из хранимых байт по живому правилу
    /// (`SHA-256(payload)[..16]`), а не берётся усечением того, что записали, —
    /// иначе проверка была бы циклической: она подтверждала бы только то, что
    /// `substr` умеет резать. Совпадение доказывает саму посылку миграции:
    /// 32-байтный id был ПОЛНЫМ хешем тех же байт, а 16-байтный — его префикс.
    ///
    /// Контрольная рука — [`index_skips_foreign_transient_id_width`] выше: та же
    /// строка, положенная в уже мигрированную БД (миграция one-shot и повторно
    /// не исполняется), остаётся невидимой — `skipped_foreign_width = 1`,
    /// `entries = 1`. Здесь после пересчёта — `0` и `2`.
    #[test]
    fn migration_0026_recovers_legacy_transient_id_width() {
        use sha2::{Digest, Sha256};

        // Адрес пост-0021 ширины: строки с иной уже снесены cutover'ом 16→24.
        let dest = [0xC3u8; 24];
        let legacy_payload = b"legacy-batch-lxmf-wire".as_slice();
        let live_payload = b"live-envelope".as_slice();
        let legacy_tid_32 = Sha256::digest(legacy_payload).to_vec(); // min_lxmf::transient_id
        let live_tid_16 = Sha256::digest(live_payload)[..16].to_vec(); // живой ingest
        let recovered_tid_16 = Sha256::digest(legacy_payload)[..16].to_vec();
        assert_eq!(legacy_tid_32.len(), 32);

        let path = {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "min-store-prop0026-{}-{}.db",
                std::process::id(),
                rand::random::<u64>()
            ));
            p
        };
        let _ = std::fs::remove_file(&path);

        // БД, оставленная предыдущим бинарником: схема ровно v25, в очереди обе
        // ширины. Старая схема собирается из `MIGRATIONS`, а не из копии SQL, —
        // копия молча разъехалась бы с реальностью.
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            Store::configure(&conn).unwrap();
            conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
                .unwrap();
            for &(version, sql) in crate::MIGRATIONS.iter().filter(|(v, _)| *v <= 25) {
                conn.execute_batch(sql).unwrap();
                conn.execute(
                    "INSERT INTO schema_version (version) VALUES (?1)",
                    [version],
                )
                .unwrap();
            }
            for (tid, payload) in [
                (&legacy_tid_32, legacy_payload),
                (&live_tid_16, live_payload),
            ] {
                conn.execute(
                    "INSERT INTO propagation_queue \
                     (transient_id, dest_hash, payload, received_at_ms, msg_size, stamp_value) \
                     VALUES (?1, ?2, ?3, 1000, ?4, NULL)",
                    rusqlite::params![tid, dest, payload, payload.len() as i64],
                )
                .unwrap();
            }
        }

        // Открытие живым кодом = прогон миграции 0026.
        let store = Store::open(&path, None).unwrap();
        let idx = store.propagation_index_for_dest(&dest, 16, 0).unwrap();
        assert_eq!(
            idx.skipped_foreign_width, 0,
            "после пересчёта синку не видимых строк не осталось"
        );
        assert_eq!(idx.entries.len(), 2, "видимы ОБЕ записи, а не только живая");
        let ids: Vec<Vec<u8>> = idx.entries.iter().map(|(t, _)| t.clone()).collect();
        assert!(
            ids.contains(&recovered_tid_16),
            "восстановленный id = SHA-256(хранимых байт)[..16], как у живого ingest'а"
        );
        assert!(ids.contains(&live_tid_16));
        // Конверт по восстановленному id достаётся — id не просто «стал нужной
        // длины», он адресует ту же строку.
        assert_eq!(
            store
                .propagation_get_for_dest(&recovered_tid_16, &dest)
                .unwrap()
                .as_deref(),
            Some(legacy_payload)
        );
        let _ = std::fs::remove_file(&path);
    }

    /// Достать конверт можно только по СВОЕМУ адресу: назвать чужой
    /// `transient_id` недостаточно (проверка стоит в SQL).
    #[test]
    fn get_for_dest_refuses_someone_elses_envelope() {
        let s = Store::open_in_memory().unwrap();
        s.propagation_store(&tid16(1), D1, b"for-d1", 1000, None)
            .unwrap();
        assert_eq!(
            s.propagation_get_for_dest(&tid16(1), D1)
                .unwrap()
                .as_deref(),
            Some(&b"for-d1"[..])
        );
        assert!(
            s.propagation_get_for_dest(&tid16(1), D2).unwrap().is_none(),
            "чужой адрес не открывает конверт"
        );
        assert!(s.propagation_get_for_dest(&tid16(7), D1).unwrap().is_none());
    }

    /// SEC-14: одиночная выборка расшифровывает так же, как списочная —
    /// иначе синк отдавал бы получателю sealed-блоб вместо конверта.
    #[test]
    fn get_for_dest_opens_sealed_payload() {
        let path = {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "min-store-propget-{}-{}.db",
                std::process::id(),
                rand::random::<u64>()
            ));
            p
        };
        let store = Store::open(&path, Some([0x5A; 32])).unwrap();
        store
            .propagation_store(&tid16(1), D1, b"sealed-envelope", 1000, None)
            .unwrap();
        assert_eq!(
            store
                .propagation_get_for_dest(&tid16(1), D1)
                .unwrap()
                .as_deref(),
            Some(&b"sealed-envelope"[..])
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn delete_acks_one_and_reports_presence() {
        let s = Store::open_in_memory().unwrap();
        s.propagation_store(&tid(1), D1, b"x", 1000, None).unwrap();
        assert!(s.propagation_delete(&tid(1), 2000).unwrap());
        assert!(s.propagation_list_for_dest(D1).unwrap().is_empty());
        // Повторный delete — нечего удалять.
        assert!(!s.propagation_delete(&tid(1), 3000).unwrap());
    }

    /// SEC-14: payload sealed at-rest при наличии DEK. Проверяем что
    /// raw SELECT возвращает MNK1-маркер (sealed-формат), а
    /// `propagation_list_for_dest` всё ещё отдаёт открытый plaintext.
    #[test]
    fn sec14_payload_sealed_at_rest_with_dek() {
        let path = {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "min-store-sec14-{}-{}.db",
                std::process::id(),
                rand::random::<u64>()
            ));
            p
        };
        let store = Store::open(&path, Some([0x88; 32])).unwrap();
        store
            .propagation_store(&tid(1), D1, b"secret-lxmf-bytes", 1000, None)
            .unwrap();
        // Read-back через API — открытый.
        let list = store.propagation_list_for_dest(D1).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].payload, b"secret-lxmf-bytes");
        // Read-back raw из БД — sealed (MNK1-маркер).
        let raw_blob: Vec<u8> = store
            .conn
            .query_row(
                "SELECT payload FROM propagation_queue WHERE transient_id = ?1",
                [tid(1)],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            min_crypto::at_rest::is_sealed(&raw_blob),
            "payload должен быть sealed (MNK1-маркер), получено {:?}",
            &raw_blob[..raw_blob.len().min(8)]
        );
        // msg_size — РАЗМЕР открытого, не sealed-blob'а.
        assert_eq!(list[0].msg_size, b"secret-lxmf-bytes".len() as i64);
        let _ = std::fs::remove_file(&path);
    }

    /// SEC-14: legacy plaintext-строка (до SEC-14, payload не sealed) при
    /// активном DEK молча мигрируется через `propagation_list_for_dest`.
    #[test]
    fn sec14_legacy_row_auto_migrates_on_read() {
        let path = {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "min-store-sec14-legacy-{}-{}.db",
                std::process::id(),
                rand::random::<u64>()
            ));
            p
        };
        // 1) Открываем без DEK, кладём строку plaintext (имитация pre-SEC-14).
        {
            let s = Store::open(&path, None).unwrap();
            s.propagation_store(&tid(1), D1, b"legacy-payload", 1000, None)
                .unwrap();
        }
        // 2) Открываем с DEK — read должен мигрировать.
        let store = Store::open(&path, Some([0x77; 32])).unwrap();
        let list = store.propagation_list_for_dest(D1).unwrap();
        assert_eq!(list[0].payload, b"legacy-payload");
        // После миграции — sealed на диске.
        let raw_blob: Vec<u8> = store
            .conn
            .query_row(
                "SELECT payload FROM propagation_queue WHERE transient_id = ?1",
                [tid(1)],
                |r| r.get(0),
            )
            .unwrap();
        assert!(min_crypto::at_rest::is_sealed(&raw_blob));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn gc_evicts_only_expired() {
        let s = Store::open_in_memory().unwrap();
        let now = 1_000_000i64;
        let ttl = 30 * 24 * 60 * 60 * 1000i64; // 30 дней в ms
        s.propagation_store(&tid(1), D1, b"old", now - ttl - 1, None)
            .unwrap();
        s.propagation_store(&tid(2), D1, b"fresh", now - 1000, None)
            .unwrap();
        let removed = s.propagation_gc(now, ttl).unwrap();
        assert_eq!(removed, 1);
        let list = s.propagation_list_for_dest(D1).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].payload, b"fresh");
    }

    #[test]
    fn caps_disabled_by_zero_keep_everything() {
        let s = Store::open_in_memory().unwrap();
        for i in 0..5u8 {
            s.propagation_store(&tid(i), D1, &vec![i; 1000], 1000 + i as i64, None)
                .unwrap();
        }
        assert_eq!(s.propagation_total_bytes().unwrap(), 5000);
        assert_eq!(s.propagation_evict_to_fit(2000, 0, 0).unwrap(), 0);
        assert_eq!(s.propagation_list_for_dest(D1).unwrap().len(), 5);
    }

    #[test]
    fn total_cap_evicts_heaviest_first() {
        // Одинаковый размер ⇒ вес решает возраст: старейшее уходит первым
        // (порт `LXMRouter.get_weight` — age × size).
        let s = Store::open_in_memory().unwrap();
        let day = 24 * 60 * 60 * 1000i64;
        let now = 100 * day;
        s.propagation_store(&tid(1), D1, &vec![1; 1000], now - 40 * day, None)
            .unwrap(); // старейшее
        s.propagation_store(&tid(2), D1, &vec![2; 1000], now - 20 * day, None)
            .unwrap();
        s.propagation_store(&tid(3), D1, &vec![3; 1000], now - day, None)
            .unwrap(); // свежайшее

        let removed = s.propagation_evict_to_fit(now, 2000, 0).unwrap();
        assert_eq!(removed, 1, "хватило одной строки, чтобы влезть в потолок");
        let left: Vec<_> = s
            .propagation_list_for_dest(D1)
            .unwrap()
            .into_iter()
            .map(|e| e.transient_id)
            .collect();
        assert!(!left.contains(&tid(1)), "старейшее вытеснено");
        assert!(left.contains(&tid(2)) && left.contains(&tid(3)));
        assert!(s.propagation_total_bytes().unwrap() <= 2000);
    }

    #[test]
    fn size_outweighs_age_at_equal_age() {
        // При равном возрасте вес = размер ⇒ уходит крупное.
        let s = Store::open_in_memory().unwrap();
        let now = 10_000_000i64;
        s.propagation_store(&tid(1), D1, &vec![1; 5000], now - 1000, None)
            .unwrap();
        s.propagation_store(&tid(2), D1, &vec![2; 500], now - 1000, None)
            .unwrap();

        assert_eq!(s.propagation_evict_to_fit(now, 1000, 0).unwrap(), 1);
        let left = s.propagation_list_for_dest(D1).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(
            left[0].transient_id,
            tid(2),
            "крупное вытеснено, мелкое живо"
        );
    }

    #[test]
    fn per_dest_cap_does_not_touch_other_recipients() {
        // Флуд в ОДИН адрес не должен вытеснять чужую очередь — ровно то,
        // чего нет в LXMF (там только глобальный потолок).
        let s = Store::open_in_memory().unwrap();
        let now = 10_000_000i64;
        for i in 0..4u8 {
            s.propagation_store(
                &tid(i),
                D1,
                &vec![i; 1000],
                now - 1000 * (i as i64 + 1),
                None,
            )
            .unwrap();
        }
        s.propagation_store(&tid(200), D2, b"victim", now - 500, None)
            .unwrap();

        let removed = s.propagation_evict_to_fit(now, 0, 2000).unwrap();
        assert_eq!(removed, 2, "переполненный адрес ужат до потолка");
        assert_eq!(s.propagation_list_for_dest(D1).unwrap().len(), 2);
        assert_eq!(
            s.propagation_list_for_dest(D2).unwrap().len(),
            1,
            "чужая очередь не тронута"
        );
    }

    /// `PROP-NODE-STATS-ABSENT`: снимок отвечает на «сколько лежит» и
    /// различает пустую очередь от очереди с эпохой 0.
    #[test]
    fn stats_answer_how_much_is_queued() {
        use crate::propagation::PropagationStats;
        let store = Store::open_in_memory().unwrap();
        assert_eq!(
            store.propagation_stats().unwrap(),
            PropagationStats {
                rows: 0,
                bytes: 0,
                dests: 0,
                oldest_received_at_ms: None,
            },
            "на пустой очереди `oldest` = None, а не 0"
        );

        store
            .propagation_store(&tid16(1), D1, &[0u8; 100], 5_000, None)
            .unwrap();
        store
            .propagation_store(&tid16(2), D1, &[0u8; 30], 7_000, None)
            .unwrap();
        store
            .propagation_store(&tid16(3), D2, &[0u8; 7], 3_000, None)
            .unwrap();
        // Дубль по transient_id не считается дважды.
        store
            .propagation_store(&tid16(3), D2, &[0u8; 7], 9_000, None)
            .unwrap();

        // Четыре величины заведомо разные числа — перепутанные местами
        // колонки видны, а не гасят друг друга.
        assert_eq!(
            store.propagation_stats().unwrap(),
            PropagationStats {
                rows: 3,
                bytes: 137,
                dests: 2,
                oldest_received_at_ms: Some(3_000),
            }
        );
    }

    /// `seen_at_ms` of one seen row, read by SQL: the API answers only
    /// "is it there", and these tests also check WHEN it was recorded.
    fn seen_at(s: &Store, transient_id: &[u8]) -> Option<i64> {
        use rusqlite::OptionalExtension;
        s.conn
            .query_row(
                "SELECT seen_at_ms FROM propagation_seen WHERE transient_id = ?1",
                [transient_id],
                |r| r.get(0),
            )
            .optional()
            .unwrap()
    }

    fn temp_db_path(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "min-store-{tag}-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        p
    }

    /// `PROP-SEEN-TABLE` risk R5: the table stores the id and a time, and
    /// nothing that says who sent it, to whom, or from which peer.
    #[test]
    fn seen_table_has_exactly_two_columns() {
        let s = Store::open_in_memory().unwrap();
        let columns: Vec<String> = {
            let mut stmt = s
                .conn
                .prepare("SELECT name FROM pragma_table_info('propagation_seen') ORDER BY cid")
                .unwrap();
            let rows = stmt.query_map([], |r| r.get(0)).unwrap();
            rows.collect::<rusqlite::Result<Vec<_>>>().unwrap()
        };
        assert_eq!(
            columns,
            vec!["transient_id".to_string(), "seen_at_ms".to_string()],
            "a new column here is provenance on disk — see risk R5 of the plan"
        );
    }

    #[test]
    fn delete_records_the_deleted_id_as_seen() {
        let s = Store::open_in_memory().unwrap();
        s.propagation_store(&tid16(1), D1, b"x", 1000, None)
            .unwrap();
        assert!(!s.propagation_seen_contains(&tid16(1)).unwrap());

        assert!(s.propagation_delete(&tid16(1), 5_000).unwrap());
        assert!(s.propagation_seen_contains(&tid16(1)).unwrap());
        assert_eq!(seen_at(&s, &tid16(1)), Some(5_000));

        // An id the queue never held is not recorded: seen means "left THIS
        // queue", not "someone mentioned it".
        assert!(!s.propagation_delete(&tid16(2), 6_000).unwrap());
        assert!(!s.propagation_seen_contains(&tid16(2)).unwrap());
    }

    #[test]
    fn gc_records_expired_ids_as_seen_and_leaves_fresh_ones_alone() {
        let s = Store::open_in_memory().unwrap();
        let now = 100_000_000i64;
        let ttl = 1_000_000i64;
        s.propagation_store(&tid16(1), D1, b"old", now - ttl - 1, None)
            .unwrap();
        s.propagation_store(&tid16(2), D1, b"fresh", now - 1, None)
            .unwrap();

        assert_eq!(s.propagation_gc(now, ttl).unwrap(), 1);
        assert!(s.propagation_seen_contains(&tid16(1)).unwrap());
        assert_eq!(
            seen_at(&s, &tid16(1)),
            Some(now),
            "seen time is the moment the row left, not when it arrived"
        );
        assert!(
            !s.propagation_seen_contains(&tid16(2)).unwrap(),
            "a row still in the queue is not seen"
        );
    }

    /// The deviation from LXMF: the caps push a row out without recording it.
    #[test]
    fn eviction_records_nothing() {
        let s = Store::open_in_memory().unwrap();
        s.propagation_store(&tid16(1), D1, &[0u8; 100], 1000, None)
            .unwrap();
        assert_eq!(s.propagation_evict_to_fit(2000, 1, 0).unwrap(), 1);
        assert!(!s.propagation_contains(&tid16(1)).unwrap());
        assert!(!s.propagation_seen_contains(&tid16(1)).unwrap());
    }

    #[test]
    fn seen_gc_forgets_older_than_ttl_and_keeps_younger() {
        let s = Store::open_in_memory().unwrap();
        let now = 100_000_000i64;
        let ttl = 1_000_000i64;
        for (byte, seen_at_ms) in [(1u8, now - ttl - 1), (2, now - ttl), (3, now - 1)] {
            s.propagation_store(&tid16(byte), D1, b"x", 1000, None)
                .unwrap();
            assert!(s.propagation_delete(&tid16(byte), seen_at_ms).unwrap());
        }

        assert_eq!(s.propagation_seen_gc(now, ttl).unwrap(), 1);
        assert!(!s.propagation_seen_contains(&tid16(1)).unwrap());
        assert!(
            s.propagation_seen_contains(&tid16(2)).unwrap(),
            "exactly TTL old is kept, same boundary as the queue GC"
        );
        assert!(s.propagation_seen_contains(&tid16(3)).unwrap());
    }

    /// The reason for a durable table (decision 2026-09-08): an in-memory
    /// set would forget everything on restart.
    #[test]
    fn seen_survives_reopening_the_database() {
        let path = temp_db_path("prop-seen-reopen");
        {
            let s = Store::open(&path, None).unwrap();
            s.propagation_store(&tid16(1), D1, b"x", 1000, None)
                .unwrap();
            assert!(s.propagation_delete(&tid16(1), 2000).unwrap());
        }
        let s = Store::open(&path, None).unwrap();
        assert!(s.propagation_seen_contains(&tid16(1)).unwrap());
        assert_eq!(seen_at(&s, &tid16(1)), Some(2000));
        drop(s);
        let _ = std::fs::remove_file(&path);
    }

    /// Upgrade from v31: queued rows survive, the seen table starts empty.
    #[test]
    fn migration_0032_keeps_the_queue_and_starts_seen_empty() {
        let path = temp_db_path("prop0032");
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            Store::configure(&conn).unwrap();
            conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
                .unwrap();
            for &(version, sql) in crate::MIGRATIONS.iter().filter(|(v, _)| *v <= 31) {
                conn.execute_batch(sql).unwrap();
                conn.execute(
                    "INSERT INTO schema_version (version) VALUES (?1)",
                    [version],
                )
                .unwrap();
            }
            conn.execute(
                "INSERT INTO propagation_queue \
                 (transient_id, dest_hash, payload, received_at_ms, msg_size, stamp_value) \
                 VALUES (?1, ?2, ?3, 1000, 3, NULL)",
                rusqlite::params![tid16(1), D1, b"old"],
            )
            .unwrap();
        }

        let s = Store::open(&path, None).unwrap();
        let list = s.propagation_list_for_dest(D1).unwrap();
        assert_eq!(list.len(), 1, "the queued row survived the upgrade");
        assert_eq!(list[0].payload, b"old");
        let seen_rows: i64 = s
            .conn
            .query_row("SELECT COUNT(*) FROM propagation_seen", [], |r| r.get(0))
            .unwrap();
        assert_eq!(seen_rows, 0);
        drop(s);
        let _ = std::fs::remove_file(&path);
    }

    const PEER: [u8; min_identity::ADDRESS_LEN] = [0xE1; min_identity::ADDRESS_LEN];

    fn rowid_of(s: &Store, transient_id: &[u8]) -> i64 {
        s.conn
            .query_row(
                "SELECT rowid FROM propagation_queue WHERE transient_id = ?1",
                [transient_id],
                |r| r.get(0),
            )
            .unwrap()
    }

    fn page_ids(page: &[(i64, Vec<u8>)]) -> Vec<Vec<u8>> {
        page.iter().map(|(_, t)| t.clone()).collect()
    }

    /// `PROP-PEER-CURSOR` (plan step 4, arm a): SQLite hands a new row the
    /// rowid of a deleted maximum row, so a rowid cursor would never offer it.
    /// The receipt sequence does not go back.
    #[test]
    fn a_row_inserted_after_the_maximum_is_deleted_is_after_the_cursor() {
        let s = Store::open_in_memory().unwrap();
        for byte in 1..=3u8 {
            assert!(s
                .propagation_store(&tid16(byte), D1, b"x", 1000 + byte as i64, None)
                .unwrap());
        }
        let page = s.propagation_page_after(0, 0).unwrap();
        assert_eq!(page_ids(&page), vec![tid16(1), tid16(2), tid16(3)]);
        let through = page.last().unwrap().0;
        s.propagation_peer_cursor_advance(&PEER, through).unwrap();

        let max_rowid = rowid_of(&s, &tid16(3));
        assert!(s.propagation_delete(&tid16(3), 2000).unwrap());
        assert!(s
            .propagation_store(&tid16(4), D1, b"y", 3000, None)
            .unwrap());
        assert_eq!(
            rowid_of(&s, &tid16(4)),
            max_rowid,
            "control: SQLite reused the deleted maximum's rowid — a rowid \
             cursor would skip this row"
        );

        let cursor = s.propagation_peer_cursor(&PEER).unwrap();
        assert_eq!(cursor, through);
        let after = s.propagation_page_after(cursor, 0).unwrap();
        assert_eq!(page_ids(&after), vec![tid16(4)]);
        assert!(after[0].0 > cursor);
    }

    /// Receipt order, not wall-clock order: a row stamped "in the past" (the
    /// clock jumped back) still comes after the rows received before it.
    #[test]
    fn page_after_follows_receipt_order_and_honours_the_limit() {
        let s = Store::open_in_memory().unwrap();
        for (byte, received_at_ms) in [(1u8, 5000i64), (2, 3000), (3, 1000)] {
            s.propagation_store(&tid16(byte), D1, b"x", received_at_ms, None)
                .unwrap();
        }
        // A repeat of a queued id is not a new receipt.
        assert!(!s
            .propagation_store(&tid16(1), D1, b"x", 6000, None)
            .unwrap());

        let all = s.propagation_page_after(0, 0).unwrap();
        assert_eq!(page_ids(&all), vec![tid16(1), tid16(2), tid16(3)]);
        assert!(all.windows(2).all(|w| w[0].0 < w[1].0));

        let head = s.propagation_page_after(0, 2).unwrap();
        assert_eq!(page_ids(&head), vec![tid16(1), tid16(2)]);
        let rest = s.propagation_page_after(head[1].0, 0).unwrap();
        assert_eq!(page_ids(&rest), vec![tid16(3)]);
    }

    #[test]
    fn cursor_starts_at_zero_and_never_moves_backwards() {
        let s = Store::open_in_memory().unwrap();
        assert_eq!(s.propagation_peer_cursor(&PEER).unwrap(), 0);
        s.propagation_peer_cursor_advance(&PEER, 5).unwrap();
        s.propagation_peer_cursor_advance(&PEER, 3).unwrap();
        assert_eq!(s.propagation_peer_cursor(&PEER).unwrap(), 5);
        s.propagation_peer_cursor_advance(&PEER, 9).unwrap();
        assert_eq!(s.propagation_peer_cursor(&PEER).unwrap(), 9);
        let other = [0xE2; min_identity::ADDRESS_LEN];
        assert_eq!(
            s.propagation_peer_cursor(&other).unwrap(),
            0,
            "cursors are per peer"
        );
    }

    /// Plan step 4, arm b: the cursor and the counter are on disk.
    #[test]
    fn cursor_and_sequence_survive_reopening_the_database() {
        let path = temp_db_path("prop-cursor-reopen");
        let through = {
            let s = Store::open(&path, None).unwrap();
            s.propagation_store(&tid16(1), D1, b"x", 1000, None)
                .unwrap();
            let seq = s.propagation_page_after(0, 0).unwrap()[0].0;
            s.propagation_peer_cursor_advance(&PEER, seq).unwrap();
            // Delete the only row: after reopening, only the counter knows
            // which numbers were already handed out.
            assert!(s.propagation_delete(&tid16(1), 2000).unwrap());
            seq
        };
        let s = Store::open(&path, None).unwrap();
        assert_eq!(s.propagation_peer_cursor(&PEER).unwrap(), through);
        s.propagation_store(&tid16(2), D1, b"y", 3000, None)
            .unwrap();
        let after = s.propagation_page_after(through, 0).unwrap();
        assert_eq!(page_ids(&after), vec![tid16(2)]);
        assert!(after[0].0 > through);
        drop(s);
        let _ = std::fs::remove_file(&path);
    }

    /// Plan step 4, arm c: upgrade from v32 numbers the rows already queued,
    /// uniquely and in rowid order, and new rows continue after them.
    #[test]
    fn migration_0033_backfills_unique_increasing_sequence_numbers() {
        let path = temp_db_path("prop0033");
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            Store::configure(&conn).unwrap();
            conn.execute_batch("CREATE TABLE schema_version (version INTEGER PRIMARY KEY);")
                .unwrap();
            for &(version, sql) in crate::MIGRATIONS.iter().filter(|(v, _)| *v <= 32) {
                conn.execute_batch(sql).unwrap();
                conn.execute(
                    "INSERT INTO schema_version (version) VALUES (?1)",
                    [version],
                )
                .unwrap();
            }
            for byte in 1..=3u8 {
                conn.execute(
                    "INSERT INTO propagation_queue \
                     (transient_id, dest_hash, payload, received_at_ms, msg_size, stamp_value) \
                     VALUES (?1, ?2, ?3, ?4, 1, NULL)",
                    rusqlite::params![tid16(byte), D1, b"x", 5000 - byte as i64],
                )
                .unwrap();
            }
            // A gap in the rowids, as a delivered row leaves behind.
            conn.execute(
                "DELETE FROM propagation_queue WHERE transient_id = ?1",
                [tid16(2)],
            )
            .unwrap();
        }

        let s = Store::open(&path, None).unwrap();
        let null_seq: i64 = s
            .conn
            .query_row(
                "SELECT COUNT(*) FROM propagation_queue WHERE ingest_seq IS NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(null_seq, 0, "every queued row got a number");
        let all = s.propagation_page_after(0, 0).unwrap();
        assert_eq!(page_ids(&all), vec![tid16(1), tid16(3)], "rowid order");
        assert!(all[0].0 < all[1].0, "unique and increasing");

        s.propagation_store(&tid16(4), D1, b"y", 1, None).unwrap();
        let after = s.propagation_page_after(all[1].0, 0).unwrap();
        assert_eq!(
            page_ids(&after),
            vec![tid16(4)],
            "a new row continues after the backfilled numbers"
        );
        drop(s);
        let _ = std::fs::remove_file(&path);
    }

    /// `PROP-PEER-SYNC-DRIVER`: the page gives ids, and the push needs the
    /// bytes those ids name — the same bytes that were stored, whatever the
    /// payload is sealed with at rest.
    #[test]
    fn a_body_comes_back_by_id_alone_and_vanishes_with_its_row() {
        let s = Store::open_in_memory().unwrap();
        let envelope = b"\xc0 an opaque envelope, byte for byte";
        s.propagation_store(&tid16(1), D1, envelope, 1000, None)
            .unwrap();
        s.propagation_store(&tid16(2), D2, b"another", 1001, None)
            .unwrap();

        assert_eq!(
            s.propagation_body(&tid16(1)).unwrap().as_deref(),
            Some(&envelope[..]),
            "the body of a queued row comes back whole"
        );
        assert_eq!(
            s.propagation_body(&tid16(2)).unwrap().as_deref(),
            Some(&b"another"[..]),
            "control: the other row answers too, so the miss below is the row \
             and not the method"
        );
        assert_eq!(
            s.propagation_body(&tid16(9)).unwrap(),
            None,
            "an id that was never queued has no body"
        );

        assert!(s.propagation_delete(&tid16(1), 2000).unwrap());
        assert_eq!(
            s.propagation_body(&tid16(1)).unwrap(),
            None,
            "a row deleted between the page and the send has no body to push"
        );
    }
}
