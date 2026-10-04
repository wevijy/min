// SPDX-License-Identifier: Apache-2.0
//! Inbox — входящие сообщения, прошедшие decrypt + LXMF parse.

use min_identity::ADDRESS_LEN;
use rusqlite::params;

use crate::cells::{self, AttachCells};
use crate::{ReactionSide, Result, Store};

#[derive(Debug, Clone)]
pub struct InboxEntry {
    pub id: i64,
    pub from_hash: [u8; ADDRESS_LEN],
    pub title: Option<Vec<u8>>,
    pub content: Vec<u8>,
    pub received_at_ms: i64,
    pub read: bool,
    /// MSGR-REPLY-persist (v7): snapshot цитаты, на которую отвечает данное
    /// сообщение. Уже доходит по wire LXMF `fields[0xFD]={"min:reply": …}`
    /// (R1 codec, cap 120 chars / 512 bytes). `None` = не reply.
    pub reply_quote: Option<Vec<u8>>,
    /// MSGR-READ (v8): sender-set LXMF wire-timestamp (секунды, f64) из
    /// `LxmfMessage.timestamp`. Identical на обеих сторонах. Receiver
    /// использует MAX по пиру для построения cursor read-receipt'а
    /// (`inbox_max_lxmf_timestamp`). NOT sealed.
    pub lxmf_timestamp_f64: Option<f64>,
    /// MSGR-REACT (v9): emoji реакции ТЕКУЩЕГО устройства на эту строку
    /// (моя реакция на peer'ово сообщение). `None` = не реагировал/снято.
    pub reaction_mine_emoji: Option<String>,
    pub reaction_mine_at_ms: Option<i64>,
    /// MSGR-REACT (v9): emoji self-react peer'а на собственное сообщение
    /// (peer оставил реакцию на свою же входящую к нам строку). `None` —
    /// тривиальный случай.
    pub reaction_theirs_emoji: Option<String>,
    pub reaction_theirs_at_ms: Option<i64>,
    /// MSGR-EDITDEL (v12): новый text если author редактировал. UI:
    /// при наличии — заменить отображение + лейбл «(ред.)». `None` —
    /// оригинал. Sealed под device-DEK (Tier-2).
    pub edit_content: Option<Vec<u8>>,
    pub edit_at_ms: Option<i64>,
    /// MSGR-EDITDEL (v12): `Some(ts)` ⇒ удалено; UI рисует placeholder
    /// «(удалено)». Original `content` сохраняется (carry — tombstone
    /// wipe возможен позже).
    pub deleted_at_ms: Option<i64>,
    /// MSGR-ATTACH persist (v17, bug-2): байты картинки-вложения. Sealed
    /// под device-DEK (Tier-2). `None` = без картинки. Один за раз (UX).
    pub image_bytes: Option<Vec<u8>>,
    /// MSGR-ATTACH persist (v17): format-тег ("png"/"jpg"/"webp"). Plain
    /// TEXT (не чувствителен). `None` если нет картинки.
    pub image_type: Option<String>,
    /// MSGR-FILE persist (v17): имя файла-вложения. Sealed (может выдавать
    /// контент). `None` = без файла.
    pub file_name: Option<Vec<u8>>,
    /// MSGR-FILE persist (v17): байты файла-вложения. Sealed. `None` = нет.
    pub file_bytes: Option<Vec<u8>>,
    /// PROD-ANDROID-ATTACH-RAM: размер картинки в байтах (`length(image_bytes)`
    /// — без расшифровки blob). Заполняется всегда (и в lite-, и в full-list).
    /// UI рисует placeholder/чип по размеру, байты грузит лениво через
    /// [`Store::inbox_get_attachment`]. `None` = картинки нет.
    pub image_size: Option<u32>,
    /// PROD-ANDROID-ATTACH-RAM: размер файла в байтах. См. `image_size`.
    pub file_size: Option<u32>,
}

/// PROD-ANDROID-ATTACH-RAM: расшифрованные байты вложения одной строки,
/// загружаемые лениво по ключу `(peer, lxmf_timestamp_f64)`. Возвращается
/// из [`Store::inbox_get_attachment`] / [`Store::outbox_get_attachment`].
#[derive(Debug, Clone)]
pub struct AttachmentRow {
    pub image_bytes: Option<Vec<u8>>,
    pub image_type: Option<String>,
    pub file_name: Option<Vec<u8>>,
    pub file_bytes: Option<Vec<u8>>,
}

/// Sealed-вид вложения как лежит в БД (blob'ы ещё не распечатаны). Промежуток
/// между `query_row` и decrypt — общий для inbox/outbox get_attachment.
pub(crate) struct SealedAttach {
    pub image_bytes: Option<Vec<u8>>,
    pub image_type: Option<Vec<u8>>,
    pub file_name: Option<Vec<u8>>,
    pub file_bytes: Option<Vec<u8>>,
}

impl Store {
    /// Расшифровать sealed blob-колонки вложения (image_bytes/file_name/
    /// file_bytes) и image_type (META-1, legacy plain passes through).
    /// Re-seal на диск не делаем (read-only).
    /// Колонки post-SEC-1 ⇒ незапечатанное отвергается
    /// (`STORE-ACCEPTS-UNSEALED-BLOBS`).
    pub(crate) fn open_attachment(
        &self,
        at: AttachCells,
        s: SealedAttach,
    ) -> Result<AttachmentRow> {
        let image_bytes = match &s.image_bytes {
            Some(b) => Some(self.open_col_sealed_only(at.image_bytes, b)?),
            None => None,
        };
        let file_name = match &s.file_name {
            Some(b) => Some(self.open_col_sealed_only(at.file_name, b)?),
            None => None,
        };
        let file_bytes = match &s.file_bytes {
            Some(b) => Some(self.open_col_sealed_only(at.file_bytes, b)?),
            None => None,
        };
        Ok(AttachmentRow {
            image_bytes,
            image_type: self.open_text(at.image_type, s.image_type)?,
            file_name,
            file_bytes,
        })
    }
}

/// Сырая строка как лежит в БД (BLOB'ы ещё sealed/legacy, не распечатаны).
struct RawInbox {
    id: i64,
    from_hash: [u8; ADDRESS_LEN],
    title: Option<Vec<u8>>,
    content: Vec<u8>,
    received_at_ms: i64,
    read: bool,
    reply_quote: Option<Vec<u8>>,
    lxmf_timestamp_f64: Option<f64>,
    reaction_mine_emoji: Option<Vec<u8>>,
    reaction_mine_at_ms: Option<i64>,
    reaction_theirs_emoji: Option<Vec<u8>>,
    reaction_theirs_at_ms: Option<i64>,
    edit_content: Option<Vec<u8>>,
    edit_at_ms: Option<i64>,
    deleted_at_ms: Option<i64>,
    image_bytes: Option<Vec<u8>>,
    image_type: Option<Vec<u8>>,
    file_name: Option<Vec<u8>>,
    file_bytes: Option<Vec<u8>>,
    image_size: Option<i64>,
    file_size: Option<i64>,
}

/// PROD-STORE-TX: аргументы [`Store::inbox_insert_full`] (RORO — мирроринг
/// `EncodePayloadArgs` из REFACTOR-1; 11 полей одним вызовом вместо
/// `inbox_insert` + 4 сеттера). Поля-`Option` соответствуют производным
/// LXMF-данным (ttl / reply / wire-ts / attach), которые receive-path раньше
/// дописывал отдельными UPDATE.
pub struct InboxInsertFull<'a> {
    pub from_hash: [u8; ADDRESS_LEN],
    pub title: Option<&'a [u8]>,
    pub content: &'a [u8],
    /// epoch-миллисекунды (копия получателя).
    pub received_at_ms: i64,
    pub expires_at_ms: Option<i64>,
    pub reply_quote: Option<&'a [u8]>,
    /// LXMF wire-timestamp (секунды, f64) — идентичен на обеих сторонах.
    pub lxmf_timestamp_f64: Option<f64>,
    pub image_bytes: Option<&'a [u8]>,
    pub image_type: Option<&'a str>,
    pub file_name: Option<&'a [u8]>,
    pub file_bytes: Option<&'a [u8]>,
    /// `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: ключ дедупа —
    /// `truncated_hash(подписанный LXMF-wire)`, тот же, что отправитель кладёт
    /// в `outbox.msg_hash` и ждёт обратно в delivery-ACK'е. `Some` ⇒ повторная
    /// доставка того же сообщения (пересылка при потерянном ACK; прямая
    /// доставка + офлайн-конверт через propagation-ноду) молча схлопывается в
    /// одну строку. `None` ⇒ строка вне дедупа (частичный индекс не сводит
    /// NULL'ы вместе).
    pub msg_hash: Option<&'a [u8; min_identity::TRUNCATED_HASH_LEN]>,
}

impl Store {
    /// Вставка без дедупа — тестовый/legacy-хелпер. **Путь приёма обязан звать
    /// [`Store::inbox_insert_full`]**: только он несёт `msg_hash`, а без него
    /// повторная доставка того же сообщения даёт вторую строку в чате.
    pub fn inbox_insert(
        &self,
        from_hash: [u8; ADDRESS_LEN],
        title: Option<&[u8]>,
        content: &[u8],
        now_ms: i64,
    ) -> Result<i64> {
        // SEC-1 Tier-2: чувствительные колонки sealed под device-DEK
        // (passthrough если DEK не задан — legacy backward-compat).
        // SEC-9: при locked-Store seal_col вернёт Err(Locked) → caller
        // warn+drop (higher-layer retransmit покрывает).
        let sealed_title: Option<Vec<u8>> = match title {
            Some(t) => Some(self.seal_col(cells::INBOX_TITLE, t)?),
            None => None,
        };
        let sealed_content = self.seal_col(cells::INBOX_CONTENT, content)?;
        self.conn.execute(
            "INSERT INTO inbox (from_hash, title, content, received_at_ms, read) \
             VALUES (?1, ?2, ?3, ?4, 0)",
            params![&from_hash[..], sealed_title, sealed_content, now_ms],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// PROD-STORE-TX: атомарная вставка входящего сообщения вместе со всеми
    /// производными полями (expiry / reply-quote / wire-timestamp / вложение)
    /// одним `INSERT`. Раньше receive-path делал `inbox_insert` + до 4
    /// отдельных UPDATE-сеттеров, каждый — самостоятельный авто-commit ⇒ краш
    /// между ними оставлял частичную строку (сообщение без цитаты/ts/картинки).
    /// Один `INSERT` атомарен по гарантии SQLite — транзакция-обёртка не нужна.
    /// SEC-9: `seal_col(content)` первым ⇒ `Err(Locked)` ДО любой записи
    /// (caller спулит/дропает — точно как у `inbox_insert`). Oversized-вложение
    /// (> `MAX_ATTACH_BYTES`) молча отбрасывается (обе blob-колонки → NULL),
    /// сообщение сохраняется — зеркало прежнего `inbox_set_attachment` warn+keep
    /// (наблюдаемость потери = PROD-OBS-CRASH).
    ///
    /// `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: `INSERT OR IGNORE` по частичному
    /// UNIQUE-индексу на `msg_hash` ⇒ `Ok(None)` = это сообщение уже лежит в
    /// inbox'е, второй строки не появилось. Тип `Option`, а не «id = 0» как у
    /// `roster_post_insert`: у sentinel-нуля слишком легко забыть проверку и
    /// уехать сеттером в несуществующую строку. **`Ok(None)` не значит
    /// «потеря»** — caller обязан всё равно подтвердить приём (иначе
    /// отправитель будет слать повтор до самого TTL очереди).
    pub fn inbox_insert_full(&self, a: InboxInsertFull) -> Result<Option<i64>> {
        let sealed_content = self.seal_col(cells::INBOX_CONTENT, a.content)?;
        let sealed_title: Option<Vec<u8>> = match a.title {
            Some(t) => Some(self.seal_col(cells::INBOX_TITLE, t)?),
            None => None,
        };
        let sealed_quote: Option<Vec<u8>> = match a.reply_quote {
            Some(q) => Some(self.seal_col(cells::INBOX_REPLY_QUOTE, q)?),
            None => None,
        };
        // Oversized ⇒ отбрасываем ОБА вложения (mirror `inbox_set_attachment`,
        // который reject'ил пару), сообщение остаётся.
        let attach_ok = crate::check_attach_size(a.image_bytes).is_ok()
            && crate::check_attach_size(a.file_bytes).is_ok();
        let (img_b, img_t, fname, fbytes) = if attach_ok {
            (a.image_bytes, a.image_type, a.file_name, a.file_bytes)
        } else {
            (None, None, None, None)
        };
        let sealed_img_t = self.seal_text(cells::INBOX_IMAGE_TYPE, img_t)?;
        let sealed_img: Option<Vec<u8>> = match img_b {
            Some(b) => Some(self.seal_col(cells::INBOX_IMAGE_BYTES, b)?),
            None => None,
        };
        let sealed_fname: Option<Vec<u8>> = match fname {
            Some(b) => Some(self.seal_col(cells::INBOX_FILE_NAME, b)?),
            None => None,
        };
        let sealed_fbytes: Option<Vec<u8>> = match fbytes {
            Some(b) => Some(self.seal_col(cells::INBOX_FILE_BYTES, b)?),
            None => None,
        };
        let changes = self.conn.execute(
            "INSERT OR IGNORE INTO inbox (from_hash, title, content, received_at_ms, read, \
             expires_at_ms, reply_quote, lxmf_timestamp_f64, \
             image_bytes, image_type, file_name, file_bytes, msg_hash) \
             VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                &a.from_hash[..],
                sealed_title,
                sealed_content,
                a.received_at_ms,
                a.expires_at_ms,
                sealed_quote,
                a.lxmf_timestamp_f64,
                sealed_img,
                sealed_img_t,
                sealed_fname,
                sealed_fbytes,
                a.msg_hash.map(|h| &h[..]),
            ],
        )?;
        // `last_insert_rowid()` при ignored-INSERT'е вернул бы id ПРЕДЫДУЩЕЙ
        // вставки — то есть чужую строку. Решает только счётчик изменений.
        if changes == 0 {
            return Ok(None);
        }
        Ok(Some(self.conn.last_insert_rowid()))
    }

    /// Возвращает последние `limit` сообщений (сначала свежие). Расшифровывает
    /// sealed-колонки; legacy-plaintext строки (до SEC-1) при заданном DEK
    /// молча мигрируются (per-row re-seal UPDATE). Two-phase: сначала
    /// collect сырых строк (stmt финализируется), ПОТОМ decrypt+UPDATE —
    /// иначе write-during-active-read = "database table is locked".
    pub fn inbox_list(&self, limit: usize) -> Result<Vec<InboxEntry>> {
        self.inbox_list_inner(limit, true)
    }

    /// PROD-ANDROID-ATTACH-RAM: как [`Store::inbox_list`], но БЕЗ расшифровки
    /// больших blob-вложений — `image_bytes`/`file_bytes` остаются `None`,
    /// `image_size`/`file_size` несут `length(...)`. `history()` (min-ffi)
    /// использует этот вариант: байты ≤500 строк больше не держатся в RAM,
    /// грузятся лениво через [`Store::inbox_get_attachment`]. Прочие sealed-
    /// колонки (content/title/reply_quote/edit/file_name) расшифровываются как
    /// обычно (малые). Legacy-миграция применяется так же.
    pub fn inbox_list_lite(&self, limit: usize) -> Result<Vec<InboxEntry>> {
        self.inbox_list_inner(limit, false)
    }

    fn inbox_list_inner(&self, limit: usize, load_bytes: bool) -> Result<Vec<InboxEntry>> {
        // Blob-колонки (image_bytes/file_bytes) выбираем ТОЛЬКО при load_bytes
        // (последними — индексы фиксированных колонок не зависят от режима).
        // Размеры через length() — дёшево, без чтения blob в память.
        let sql = if load_bytes {
            "SELECT id, from_hash, title, content, received_at_ms, read, reply_quote, lxmf_timestamp_f64, \
                    CAST(reaction_mine_emoji AS BLOB), reaction_mine_at_ms, \
                    CAST(reaction_theirs_emoji AS BLOB), reaction_theirs_at_ms, \
                    edit_content, edit_at_ms, deleted_at_ms, \
                    CAST(image_type AS BLOB), file_name, length(image_bytes), length(file_bytes), \
                    image_bytes, file_bytes \
             FROM inbox ORDER BY received_at_ms DESC LIMIT ?1"
        } else {
            "SELECT id, from_hash, title, content, received_at_ms, read, reply_quote, lxmf_timestamp_f64, \
                    CAST(reaction_mine_emoji AS BLOB), reaction_mine_at_ms, \
                    CAST(reaction_theirs_emoji AS BLOB), reaction_theirs_at_ms, \
                    edit_content, edit_at_ms, deleted_at_ms, \
                    CAST(image_type AS BLOB), file_name, length(image_bytes), length(file_bytes) \
             FROM inbox ORDER BY received_at_ms DESC LIMIT ?1"
        };
        let raw: Vec<RawInbox> = {
            let mut stmt = self.conn.prepare(sql)?;
            let rows = stmt
                .query_map(params![limit as i64], |row| {
                    let from_blob: Vec<u8> = row.get(1)?;
                    let from_hash: [u8; ADDRESS_LEN] =
                        from_blob.try_into().map_err(|v: Vec<u8>| {
                            rusqlite::Error::FromSqlConversionFailure(
                                1,
                                rusqlite::types::Type::Blob,
                                format!("from_hash: expected {ADDRESS_LEN} bytes, got {}", v.len())
                                    .into(),
                            )
                        })?;
                    Ok(RawInbox {
                        id: row.get(0)?,
                        from_hash,
                        title: row.get(2)?,
                        content: row.get(3)?,
                        received_at_ms: row.get(4)?,
                        read: row.get::<_, i64>(5)? != 0,
                        reply_quote: row.get(6)?,
                        lxmf_timestamp_f64: row.get(7)?,
                        reaction_mine_emoji: row.get(8)?,
                        reaction_mine_at_ms: row.get(9)?,
                        reaction_theirs_emoji: row.get(10)?,
                        reaction_theirs_at_ms: row.get(11)?,
                        edit_content: row.get(12)?,
                        edit_at_ms: row.get(13)?,
                        deleted_at_ms: row.get(14)?,
                        image_type: row.get(15)?,
                        file_name: row.get(16)?,
                        image_size: row.get(17)?,
                        file_size: row.get(18)?,
                        image_bytes: if load_bytes { row.get(19)? } else { None },
                        file_bytes: if load_bytes { row.get(20)? } else { None },
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        }; // stmt здесь dropped → можно писать (миграция-UPDATE)

        let mut out = Vec::with_capacity(raw.len());
        for r in raw {
            let (content, c_legacy) = self.open_col(cells::INBOX_CONTENT, &r.content)?;
            let (title, t_legacy) = match &r.title {
                Some(tb) => {
                    let (p, l) = self.open_col(cells::INBOX_TITLE, tb)?;
                    (Some(p), l)
                }
                None => (None, false),
            };
            let (reply_quote, q_legacy) = match &r.reply_quote {
                Some(qb) => {
                    let (p, l) = self.open_col(cells::INBOX_REPLY_QUOTE, qb)?;
                    (Some(p), l)
                }
                None => (None, false),
            };
            if self.dek.is_some() && (c_legacy || t_legacy || q_legacy) {
                let st: Option<Vec<u8>> = match title.as_deref() {
                    Some(t) => Some(self.seal_col(cells::INBOX_TITLE, t)?),
                    None => None,
                };
                let sc = self.seal_col(cells::INBOX_CONTENT, &content)?;
                let sq: Option<Vec<u8>> = match reply_quote.as_deref() {
                    Some(q) => Some(self.seal_col(cells::INBOX_REPLY_QUOTE, q)?),
                    None => None,
                };
                self.conn.execute(
                    "UPDATE inbox SET title = ?1, content = ?2, reply_quote = ?3 WHERE id = ?4",
                    params![st, sc, sq, r.id],
                )?;
            }
            // MSGR-EDITDEL (v12): edit_content sealed под тем же DEK что и
            // content/title. Legacy migrate здесь не задействован — в pre-v12
            // БД колонки нет вовсе, поэтому незапечатанное в ней отвергается
            // (`open_col_sealed_only`, `STORE-ACCEPTS-UNSEALED-BLOBS`).
            let edit_content = match &r.edit_content {
                Some(eb) => Some(self.open_col_sealed_only(cells::INBOX_EDIT_CONTENT, eb)?),
                None => None,
            };
            // MSGR-ATTACH/FILE persist (v17): sealed-колонки unseal'ятся как
            // edit_content — и так же требуют печати (post-SEC-1 колонки).
            // image_type и реакции sealed как TEXT-колонки (META-1).
            let image_bytes = match &r.image_bytes {
                Some(b) => Some(self.open_col_sealed_only(cells::INBOX_IMAGE_BYTES, b)?),
                None => None,
            };
            let file_name = match &r.file_name {
                Some(b) => Some(self.open_col_sealed_only(cells::INBOX_FILE_NAME, b)?),
                None => None,
            };
            let file_bytes = match &r.file_bytes {
                Some(b) => Some(self.open_col(cells::INBOX_FILE_BYTES, b)?.0),
                None => None,
            };
            out.push(InboxEntry {
                id: r.id,
                from_hash: r.from_hash,
                title,
                content,
                received_at_ms: r.received_at_ms,
                read: r.read,
                reply_quote,
                lxmf_timestamp_f64: r.lxmf_timestamp_f64,
                reaction_mine_emoji: self
                    .open_text(cells::INBOX_REACTION_MINE, r.reaction_mine_emoji)?,
                reaction_mine_at_ms: r.reaction_mine_at_ms,
                reaction_theirs_emoji: self
                    .open_text(cells::INBOX_REACTION_THEIRS, r.reaction_theirs_emoji)?,
                reaction_theirs_at_ms: r.reaction_theirs_at_ms,
                edit_content,
                edit_at_ms: r.edit_at_ms,
                deleted_at_ms: r.deleted_at_ms,
                image_bytes,
                image_type: self.open_text(cells::INBOX_IMAGE_TYPE, r.image_type)?,
                file_name,
                file_bytes,
                image_size: r.image_size.map(|n| n as u32),
                file_size: r.file_size.map(|n| n as u32),
            });
        }
        Ok(out)
    }

    /// PROD-ANDROID-ATTACH-RAM: лениво загрузить байты вложения ОДНОЙ inbox-
    /// строки по ключу `(peer=from_hash, lxmf_timestamp_f64)` — тот же primary-
    /// резолвер, что MSGR-REACT/READ/EDITDEL. Расшифровывает sealed blob'ы
    /// (mirror `inbox_list` decrypt-блок). `None` если строки нет (pre-v17 /
    /// NULL lxmf_ts / неверный peer). Re-seal на диск не делаем (read-only).
    pub fn inbox_get_attachment(
        &self,
        peer_hash: [u8; ADDRESS_LEN],
        lxmf_ts: f64,
    ) -> Result<Option<AttachmentRow>> {
        use rusqlite::OptionalExtension;
        let sealed = self
            .conn
            .query_row(
                "SELECT image_bytes, CAST(image_type AS BLOB), file_name, file_bytes FROM inbox \
                 WHERE from_hash = ?1 AND lxmf_timestamp_f64 = ?2 LIMIT 1",
                params![&peer_hash[..], lxmf_ts],
                |r| {
                    Ok(SealedAttach {
                        image_bytes: r.get(0)?,
                        image_type: r.get(1)?,
                        file_name: r.get(2)?,
                        file_bytes: r.get(3)?,
                    })
                },
            )
            .optional()?;
        match sealed {
            Some(s) => Ok(Some(self.open_attachment(cells::INBOX_ATTACH, s)?)),
            None => Ok(None),
        }
    }

    /// MSGR-ATTACH/FILE persist (v17, bug-2): задать вложение inbox-строки
    /// post-`inbox_insert` (no-ripple сеттер, mirror `inbox_set_reply_quote`).
    /// Receiver вызывает с `lxmf.image`/`lxmf.files.first()`. SEC-1 Tier-2:
    /// `image_bytes`/`file_name`/`file_bytes` sealed под device-DEK;
    /// `image_type` тоже (META-1). SEC-9: locked-Store ⇒ seal_col вернёт Err(Locked).
    /// Все `None` = no-op-friendly (просто запишет NULL). Несуществующий id = no-op.
    pub fn inbox_set_attachment(
        &self,
        id: i64,
        image_bytes: Option<&[u8]>,
        image_type: Option<&str>,
        file_name: Option<&[u8]>,
        file_bytes: Option<&[u8]>,
    ) -> Result<()> {
        // PROD-STORE-RETENTION: отвергаем oversized blob ДО seal/UPDATE —
        // ничего не пишем на диск (защита от unbounded роста / OOM).
        crate::check_attach_size(image_bytes)?;
        crate::check_attach_size(file_bytes)?;
        let s_img: Option<Vec<u8>> = match image_bytes {
            Some(b) => Some(self.seal_col(cells::INBOX_IMAGE_BYTES, b)?),
            None => None,
        };
        let s_fname: Option<Vec<u8>> = match file_name {
            Some(b) => Some(self.seal_col(cells::INBOX_FILE_NAME, b)?),
            None => None,
        };
        let s_fbytes: Option<Vec<u8>> = match file_bytes {
            Some(b) => Some(self.seal_col(cells::INBOX_FILE_BYTES, b)?),
            None => None,
        };
        let s_type = self.seal_text(cells::INBOX_IMAGE_TYPE, image_type)?;
        self.conn.execute(
            "UPDATE inbox SET image_bytes = ?1, image_type = ?2, file_name = ?3, file_bytes = ?4 \
             WHERE id = ?5",
            params![s_img, s_type, s_fname, s_fbytes, id],
        )?;
        Ok(())
    }

    /// PROD-STORE-RETENTION: оставить только `keep_last_n` самых свежих строк
    /// inbox (по `received_at_ms` DESC, tie-break по `id`), остальные удалить.
    /// Глобально (не per-peer) — простой cap на рост таблицы. `keep_last_n <= 0`
    /// удаляет всё. Возвращает число удалённых строк. Ещё НЕ вызывается из
    /// node.rs (periodic-tick wiring — отложенный follow-up); покрыта unit-тестом.
    pub fn inbox_gc(&self, keep_last_n: i64) -> Result<usize> {
        let affected = self.conn.execute(
            "DELETE FROM inbox WHERE id NOT IN ( \
                 SELECT id FROM inbox ORDER BY received_at_ms DESC, id DESC LIMIT ?1 \
             )",
            params![keep_last_n.max(0)],
        )?;
        Ok(affected)
    }

    pub fn inbox_mark_read(&self, id: i64) -> Result<()> {
        self.conn
            .execute("UPDATE inbox SET read = 1 WHERE id = ?1", params![id])?;
        Ok(())
    }

    /// MSGR-EPHEMERAL (E2): задать/снять TTL-дедлайн входящей строки.
    /// Recipient вызывает с `received_at_ms + ttl` (from-received —
    /// mesh-задержка не должна истечь до доставки), декодировав
    /// `fields[0xFD]={"min:ttl_s":…}` из LXMF. `None` = снять. No-ripple
    /// (insert-сигнатуру не трогаем); несуществующий id = no-op.
    pub fn inbox_set_expires(&self, id: i64, expires_at_ms: Option<i64>) -> Result<()> {
        self.conn.execute(
            "UPDATE inbox SET expires_at_ms = ?1 WHERE id = ?2",
            params![expires_at_ms, id],
        )?;
        Ok(())
    }

    /// MSGR-REPLY-persist (v7): задать/снять snapshot цитаты входящей строки.
    /// Recipient вызывает после `inbox_insert` с `lxmf.reply_quote.as_deref()`
    /// (LXMF wire `fields[0xFD]={"min:reply": …}`, R1 codec cap'нул на 120
    /// chars / 512 bytes). `None` = снять. No-ripple-сеттер (зеркало
    /// `inbox_set_expires`): insert-сигнатуру не трогаем, один UPDATE
    /// дешевле, чем менять контракт. Несуществующий id = no-op.
    /// SEC-1 Tier-2: sealed под device-DEK (фрагмент чужого сообщения).
    /// SEC-9: при locked-Store seal_col вернёт Err(Locked).
    pub fn inbox_set_reply_quote(&self, id: i64, quote: Option<&[u8]>) -> Result<()> {
        let sealed: Option<Vec<u8>> = match quote {
            Some(q) => Some(self.seal_col(cells::INBOX_REPLY_QUOTE, q)?),
            None => None,
        };
        self.conn.execute(
            "UPDATE inbox SET reply_quote = ?1 WHERE id = ?2",
            params![sealed, id],
        )?;
        Ok(())
    }

    /// MSGR-READ (v8): задать sender-set LXMF wire-timestamp для inbox-строки
    /// (`LxmfMessage.timestamp` parsed payload). Receiver вызывает после
    /// `inbox_insert` тем же значением, что в `lxmf.timestamp` (f64 секунд).
    /// No-ripple-сеттер (mirror `inbox_set_reply_quote`); NOT sealed.
    pub fn inbox_set_lxmf_timestamp(&self, id: i64, ts_f64: f64) -> Result<()> {
        self.conn.execute(
            "UPDATE inbox SET lxmf_timestamp_f64 = ?1 WHERE id = ?2",
            params![ts_f64, id],
        )?;
        Ok(())
    }

    /// MSGR-READ (v8): максимальный sender-set wire-timestamp по входящим
    /// от `peer_hash`. Receiver использует это значение как cursor для
    /// отправки read-receipt'а пиру (`min:read_to = max_ts`). `None` если
    /// сообщений от пира нет либо ни одно не имеет lxmf_timestamp_f64.
    pub fn inbox_max_lxmf_timestamp(&self, peer_hash: [u8; ADDRESS_LEN]) -> Result<Option<f64>> {
        let v: Option<f64> = self.conn.query_row(
            "SELECT MAX(lxmf_timestamp_f64) FROM inbox WHERE from_hash = ?1",
            params![&peer_hash[..]],
            |row| row.get(0),
        )?;
        Ok(v)
    }

    /// MSGR-REACT (v9): задать/снять emoji-реакцию для inbox-строки,
    /// идентифицируемой парой `(from_hash=peer_hash, lxmf_timestamp_f64=
    /// target_ts_f64)`. Возвращает число обновлённых строк (0 = target
    /// не найден — пред-v9 / NULL lxmf_ts; UI обычно показывает реакцию
    /// оптимистично, но wire-side это no-op).
    ///
    /// `emoji` пустой (`""`) ⇒ NULL обеих колонок слота (clear,
    /// эквивалент «снять реакцию»). Не-пустой ⇒ записать + at_ms.
    /// LWW-семантика per-slot (mine/theirs не пересекаются).
    pub fn inbox_set_reaction(
        &self,
        peer_hash: [u8; ADDRESS_LEN],
        target_ts_f64: f64,
        side: ReactionSide,
        emoji: &str,
        now_ms: i64,
    ) -> Result<u64> {
        let (emoji_cell, at_col) = match side {
            ReactionSide::Mine => (cells::INBOX_REACTION_MINE, "reaction_mine_at_ms"),
            ReactionSide::Theirs => (cells::INBOX_REACTION_THEIRS, "reaction_theirs_at_ms"),
        };
        let emoji_col = emoji_cell.column;
        let (emoji_val, at_val): (Option<&str>, Option<i64>) = if emoji.is_empty() {
            (None, None)
        } else {
            (Some(emoji), Some(now_ms))
        };
        let emoji_val = self.seal_text(emoji_cell, emoji_val)?;
        // SQL формируется из enum-маппа (whitelist колонок), НЕ из user-
        // input — injection невозможен (только две константных пары).
        let sql = format!(
            "UPDATE inbox SET {emoji_col} = ?3, {at_col} = ?4 \
             WHERE from_hash = ?1 AND lxmf_timestamp_f64 = ?2"
        );
        let n = self.conn.execute(
            &sql,
            params![&peer_hash[..], target_ts_f64, emoji_val, at_val],
        )?;
        Ok(n as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StoreError;

    #[test]
    fn insert_and_list_newest_first() {
        let store = Store::open_in_memory().unwrap();
        store
            .inbox_insert([1; ADDRESS_LEN], Some(b"t1"), b"old", 1000)
            .unwrap();
        store
            .inbox_insert([2; ADDRESS_LEN], None, b"new", 2000)
            .unwrap();
        let list = store.inbox_list(10).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].content, b"new");
        assert_eq!(list[0].from_hash, [2; ADDRESS_LEN]);
        assert!(list[0].title.is_none());
        assert_eq!(list[1].content, b"old");
        assert_eq!(list[1].title.as_deref(), Some(&b"t1"[..]));
    }

    #[test]
    fn mark_read_flips_flag() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .inbox_insert([1; ADDRESS_LEN], None, b"hi", 1000)
            .unwrap();
        assert!(!store.inbox_list(1).unwrap()[0].read);
        store.inbox_mark_read(id).unwrap();
        assert!(store.inbox_list(1).unwrap()[0].read);
    }

    // ── PROD-STORE-TX (атомарный insert_full) ─────────────────────────────

    /// `inbox_insert_full` пишет все производные поля одним INSERT'ом и они
    /// round-trip'ят через `inbox_list` (раньше — insert + 4 сеттера).
    #[test]
    fn insert_full_roundtrips_all_fields() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .inbox_insert_full(InboxInsertFull {
                from_hash: [7; ADDRESS_LEN],
                title: Some(b"ttl"),
                content: b"hello",
                received_at_ms: 5000,
                expires_at_ms: Some(9000),
                reply_quote: Some(b"quoted"),
                lxmf_timestamp_f64: Some(1750000000.5),
                image_bytes: Some(b"\x89PNGdata"),
                image_type: Some("png"),
                file_name: Some(b"doc.pdf"),
                file_bytes: Some(b"%PDF-1.4"),
                msg_hash: None,
            })
            .unwrap()
            .expect("свежая строка — не дубль");
        let e = &store.inbox_list(10).unwrap()[0];
        assert_eq!(e.id, id);
        assert_eq!(e.from_hash, [7; ADDRESS_LEN]);
        assert_eq!(e.content, b"hello");
        assert_eq!(e.title.as_deref(), Some(&b"ttl"[..]));
        assert!(!e.read);
        assert_eq!(e.reply_quote.as_deref(), Some(&b"quoted"[..]));
        assert_eq!(e.lxmf_timestamp_f64, Some(1750000000.5));
        assert_eq!(e.image_bytes.as_deref(), Some(&b"\x89PNGdata"[..]));
        assert_eq!(e.image_type.as_deref(), Some("png"));
        assert_eq!(e.file_name.as_deref(), Some(&b"doc.pdf"[..]));
        assert_eq!(e.file_bytes.as_deref(), Some(&b"%PDF-1.4"[..]));
        // expires_at_ms (нет в InboxEntry — читаем колонку напрямую).
        let exp: Option<i64> = store
            .conn
            .query_row(
                "SELECT expires_at_ms FROM inbox WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(exp, Some(9000));
    }

    // ── PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER: дедуп по msg_hash ──────────

    fn dedup_row(
        content: &'static [u8],
        hash: Option<&'static [u8; 16]>,
    ) -> InboxInsertFull<'static> {
        InboxInsertFull {
            from_hash: [3; ADDRESS_LEN],
            title: None,
            content,
            received_at_ms: 1000,
            expires_at_ms: None,
            reply_quote: None,
            lxmf_timestamp_f64: Some(1.0),
            image_bytes: None,
            image_type: None,
            file_name: None,
            file_bytes: None,
            msg_hash: hash,
        }
    }

    /// Повторная доставка того же сообщения (тот же `msg_hash`) не плодит
    /// вторую строку, и второй вызов честно говорит об этом `Ok(None)`.
    #[test]
    fn same_msg_hash_inserts_once() {
        let store = Store::open_in_memory().unwrap();
        let h = &[0xAB; 16];
        let first = store
            .inbox_insert_full(dedup_row(b"hello", Some(h)))
            .unwrap();
        assert!(first.is_some(), "первая доставка кладёт строку");
        // Байт-идентичный повтор: тот же wire ⇒ тот же хэш. Содержимое
        // повторяем ДРУГОЕ намеренно — арбитр дедупа ровно один, индекс.
        let second = store
            .inbox_insert_full(dedup_row(b"hello-again", Some(h)))
            .unwrap();
        assert_eq!(second, None, "дубль схлопнут");
        assert_eq!(store.inbox_list(10).unwrap().len(), 1);
        assert_eq!(store.inbox_list(10).unwrap()[0].content, b"hello");
    }

    /// Разные сообщения (разный хэш) — две строки. Контрфакт к тесту выше:
    /// без него «дедуп» мог бы схлопывать вообще всё от одного пира.
    #[test]
    fn different_msg_hash_inserts_twice() {
        let store = Store::open_in_memory().unwrap();
        assert!(store
            .inbox_insert_full(dedup_row(b"one", Some(&[1; 16])))
            .unwrap()
            .is_some());
        assert!(store
            .inbox_insert_full(dedup_row(b"two", Some(&[2; 16])))
            .unwrap()
            .is_some());
        assert_eq!(store.inbox_list(10).unwrap().len(), 2);
    }

    /// `msg_hash = NULL` (строки до миграции 0022 и пути без хэша) остаются
    /// ВНЕ дедупа: частичный индекс не сводит NULL'ы вместе. Иначе первое же
    /// сообщение без хэша заблокировало бы все последующие.
    #[test]
    fn null_msg_hash_rows_are_not_deduped() {
        let store = Store::open_in_memory().unwrap();
        assert!(store
            .inbox_insert_full(dedup_row(b"a", None))
            .unwrap()
            .is_some());
        assert!(store
            .inbox_insert_full(dedup_row(b"b", None))
            .unwrap()
            .is_some());
        assert_eq!(store.inbox_list(10).unwrap().len(), 2);
    }

    /// SEC-9: locked-Store ⇒ `inbox_insert_full` возвращает Err(Locked) ДО
    /// какой-либо записи (атомарность: ни частичной, ни полной строки).
    #[test]
    fn insert_full_locked_writes_nothing() {
        let path = tmpdb();
        {
            let mut store = Store::open(&path, Some(dek())).unwrap();
            store.lock();
            let r = store.inbox_insert_full(InboxInsertFull {
                from_hash: [1; ADDRESS_LEN],
                title: None,
                content: b"x",
                received_at_ms: 1,
                expires_at_ms: None,
                reply_quote: None,
                lxmf_timestamp_f64: None,
                image_bytes: None,
                image_type: None,
                file_name: None,
                file_bytes: None,
                msg_hash: None,
            });
            assert!(matches!(r, Err(StoreError::Locked)));
            let n: i64 = store
                .conn
                .query_row("SELECT COUNT(*) FROM inbox", [], |r| r.get(0))
                .unwrap();
            assert_eq!(n, 0, "при Locked ничего не записано");
        }
        let _ = std::fs::remove_file(&path);
    }

    // ── SEC-1 Tier-2 S4a (inbox at-rest) ──────────────────────────────────

    fn tmpdb() -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "min-store-sec1-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        p
    }
    fn dek() -> [u8; 32] {
        [0x7C; 32]
    }

    /// Raw BLOB колонки `content` строки (минуя расшифровку) — для проверки
    /// что на диске реально ciphertext, а не plaintext.
    fn raw_content(store: &Store, id: i64) -> Vec<u8> {
        store
            .conn
            .query_row(
                "SELECT content FROM inbox WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .unwrap()
    }

    #[test]
    fn sealed_roundtrip_and_disk_is_ciphertext() {
        let path = tmpdb();
        {
            let store = Store::open(&path, Some(dek())).unwrap();
            let id = store
                .inbox_insert(
                    [9; ADDRESS_LEN],
                    Some(b"secret-title"),
                    b"secret-body",
                    1000,
                )
                .unwrap();
            // На диске — ciphertext (MNK1), НЕ plaintext.
            let raw = raw_content(&store, id);
            assert!(
                min_crypto::at_rest::is_sealed(&raw),
                "content sealed на диске"
            );
            assert!(!raw.windows(11).any(|w| w == b"secret-body"));
            // list расшифровывает обратно byte-exact.
            let list = store.inbox_list(10).unwrap();
            assert_eq!(list[0].content, b"secret-body");
            assert_eq!(list[0].title.as_deref(), Some(&b"secret-title"[..]));
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn legacy_plaintext_row_migrates_on_read() {
        let path = tmpdb();
        // 1) записать legacy plaintext (DEK не задан).
        {
            let store = Store::open(&path, None).unwrap();
            store
                .inbox_insert([3; ADDRESS_LEN], Some(b"t"), b"legacy-msg", 500)
                .unwrap();
        }
        // 2) переоткрыть с DEK → read должен расшифровать-как-legacy +
        //    мигрировать (re-seal) → на диске станет ciphertext.
        {
            let store = Store::open(&path, Some(dek())).unwrap();
            let list = store.inbox_list(10).unwrap();
            assert_eq!(list[0].content, b"legacy-msg", "legacy читается верно");
            assert_eq!(list[0].title.as_deref(), Some(&b"t"[..]));
            let raw = raw_content(&store, list[0].id);
            assert!(
                min_crypto::at_rest::is_sealed(&raw),
                "legacy-строка мигрирована в sealed на read"
            );
            // повторный read (уже sealed) — тоже корректно.
            assert_eq!(store.inbox_list(10).unwrap()[0].content, b"legacy-msg");
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn wrong_dek_errs_loud() {
        let path = tmpdb();
        {
            let s = Store::open(&path, Some(dek())).unwrap();
            s.inbox_insert([1; ADDRESS_LEN], None, b"x", 1).unwrap();
        }
        // META-1: a foreign DEK no longer opens the SQLCipher file at all;
        // the loud Decrypt now comes from Store::open, before any column.
        assert!(matches!(
            Store::open(&path, Some([0x11; 32])),
            Err(StoreError::Decrypt)
        ));
        let _ = std::fs::remove_file(&path);
    }

    // ── MSGR-EPHEMERAL E2-примитив: inbox_set_expires ─────────────────────

    #[test]
    fn set_expires_then_purge_removes_inbox_row() {
        let store = Store::open_in_memory().unwrap();
        let a = store
            .inbox_insert([1; ADDRESS_LEN], None, b"a", 1000)
            .unwrap();
        store
            .inbox_insert([2; ADDRESS_LEN], None, b"b", 1000)
            .unwrap(); // NULL ttl
        store.inbox_set_expires(a, Some(500)).unwrap();
        assert_eq!(store.purge_expired(1000).unwrap(), 1);
        let list = store.inbox_list(10).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].content, b"b", "NULL-TTL строка выжила");
    }

    // ── MSGR-REPLY-persist (v7): inbox_set_reply_quote ───────────────────

    #[test]
    fn set_reply_quote_roundtrip_through_list() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .inbox_insert([1; ADDRESS_LEN], None, b"answer", 1000)
            .unwrap();
        // До set: None.
        assert!(store.inbox_list(1).unwrap()[0].reply_quote.is_none());
        store
            .inbox_set_reply_quote(id, Some(b"orig msg snippet"))
            .unwrap();
        assert_eq!(
            store.inbox_list(1).unwrap()[0].reply_quote.as_deref(),
            Some(&b"orig msg snippet"[..])
        );
        // Снять через None.
        store.inbox_set_reply_quote(id, None).unwrap();
        assert!(store.inbox_list(1).unwrap()[0].reply_quote.is_none());
    }

    #[test]
    fn inbox_reply_quote_sealed_at_rest() {
        // SEC-1 Tier-2: фрагмент чужого сообщения = чувствительный контент,
        // ciphertext на диске.
        let path = tmpdb();
        {
            let store = Store::open(&path, Some(dek())).unwrap();
            let id = store
                .inbox_insert([1; ADDRESS_LEN], None, b"reply", 1000)
                .unwrap();
            store
                .inbox_set_reply_quote(id, Some(b"sensitive-quote"))
                .unwrap();
            let raw: Vec<u8> = store
                .conn
                .query_row(
                    "SELECT reply_quote FROM inbox WHERE id = ?1",
                    params![id],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(
                min_crypto::at_rest::is_sealed(&raw),
                "reply_quote sealed на диске"
            );
            assert!(!raw.windows(15).any(|w| w == b"sensitive-quote"));
            // list расшифровывает обратно.
            assert_eq!(
                store.inbox_list(1).unwrap()[0].reply_quote.as_deref(),
                Some(&b"sensitive-quote"[..])
            );
        }
        let _ = std::fs::remove_file(&path);
    }

    // ── MSGR-ATTACH/FILE persist (v17, bug-2): inbox_set_attachment ──────

    #[test]
    fn inbox_set_attachment_roundtrip_through_list() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .inbox_insert([1; ADDRESS_LEN], None, b"caption", 1000)
            .unwrap();
        // До set: всё None.
        let row = &store.inbox_list(1).unwrap()[0];
        assert!(row.image_bytes.is_none());
        assert!(row.file_bytes.is_none());

        store
            .inbox_set_attachment(id, Some(b"\x89PNG-bytes"), Some("png"), None, None)
            .unwrap();
        let row = &store.inbox_list(1).unwrap()[0];
        assert_eq!(row.image_bytes.as_deref(), Some(&b"\x89PNG-bytes"[..]));
        assert_eq!(row.image_type.as_deref(), Some("png"));
        assert!(row.file_name.is_none());

        // Файл (имя+байты), картинку снять (None).
        store
            .inbox_set_attachment(id, None, None, Some(b"doc.pdf"), Some(b"%PDF-data"))
            .unwrap();
        let row = &store.inbox_list(1).unwrap()[0];
        assert!(row.image_bytes.is_none());
        assert_eq!(row.file_name.as_deref(), Some(&b"doc.pdf"[..]));
        assert_eq!(row.file_bytes.as_deref(), Some(&b"%PDF-data"[..]));
    }

    // ── PROD-ANDROID-ATTACH-RAM: lite-list + lazy get_attachment ─────────

    /// `inbox_list_lite` НЕ несёт байт вложений (image_bytes/file_bytes=None),
    /// но даёт `image_size`/`file_size` (length) + image_type/file_name.
    /// `inbox_list` (full) по-прежнему несёт байты И размеры.
    #[test]
    fn inbox_list_lite_omits_bytes_keeps_size() {
        let store = Store::open_in_memory().unwrap();
        store
            .inbox_insert_full(InboxInsertFull {
                from_hash: [5; ADDRESS_LEN],
                title: None,
                content: b"caption",
                received_at_ms: 1000,
                expires_at_ms: None,
                reply_quote: None,
                lxmf_timestamp_f64: Some(42.0),
                image_bytes: Some(b"\x89PNG-12byte"), // 11 байт
                image_type: Some("png"),
                file_name: Some(b"doc.pdf"),
                file_bytes: Some(b"%PDF-data!"), // 10 байт
                msg_hash: None,
            })
            .unwrap();

        // lite: байт нет, размеры и метаданные есть.
        let lite = &store.inbox_list_lite(10).unwrap()[0];
        assert!(lite.image_bytes.is_none(), "lite не грузит image_bytes");
        assert!(lite.file_bytes.is_none(), "lite не грузит file_bytes");
        assert_eq!(lite.image_size, Some(11));
        assert_eq!(lite.file_size, Some(10));
        assert_eq!(lite.image_type.as_deref(), Some("png"));
        assert_eq!(lite.file_name.as_deref(), Some(&b"doc.pdf"[..]));
        assert_eq!(lite.content, b"caption");

        // full: байты И размеры.
        let full = &store.inbox_list(10).unwrap()[0];
        assert_eq!(full.image_bytes.as_deref(), Some(&b"\x89PNG-12byte"[..]));
        assert_eq!(full.file_bytes.as_deref(), Some(&b"%PDF-data!"[..]));
        assert_eq!(full.image_size, Some(11));
        assert_eq!(full.file_size, Some(10));
    }

    /// `inbox_get_attachment` грузит байты по (peer, lxmf_ts); None для
    /// несуществующей строки (неверный ts / peer).
    #[test]
    fn inbox_get_attachment_roundtrip_and_missing() {
        let store = Store::open_in_memory().unwrap();
        let peer = [0xAB; ADDRESS_LEN];
        store
            .inbox_insert_full(InboxInsertFull {
                from_hash: peer,
                title: None,
                content: b"c",
                received_at_ms: 1000,
                expires_at_ms: None,
                reply_quote: None,
                lxmf_timestamp_f64: Some(7.5),
                image_bytes: Some(b"img-bytes"),
                image_type: Some("jpg"),
                file_name: Some(b"a.bin"),
                file_bytes: Some(b"file-bytes"),
                msg_hash: None,
            })
            .unwrap();

        let got = store.inbox_get_attachment(peer, 7.5).unwrap().unwrap();
        assert_eq!(got.image_bytes.as_deref(), Some(&b"img-bytes"[..]));
        assert_eq!(got.image_type.as_deref(), Some("jpg"));
        assert_eq!(got.file_name.as_deref(), Some(&b"a.bin"[..]));
        assert_eq!(got.file_bytes.as_deref(), Some(&b"file-bytes"[..]));

        // Неверный ts → None; неверный peer → None.
        assert!(store.inbox_get_attachment(peer, 9.9).unwrap().is_none());
        assert!(store
            .inbox_get_attachment([0xCC; ADDRESS_LEN], 7.5)
            .unwrap()
            .is_none());
    }

    #[test]
    fn inbox_attachment_sealed_at_rest() {
        // SEC-1 Tier-2: байты картинки/файла + имя = ciphertext на диске;
        // image_type sealed too since META-1 (checked in
        // `inbox_reactions_and_image_type_sealed_at_rest`).
        let path = tmpdb();
        {
            let store = Store::open(&path, Some(dek())).unwrap();
            let id = store
                .inbox_insert([1; ADDRESS_LEN], None, b"c", 1000)
                .unwrap();
            store
                .inbox_set_attachment(
                    id,
                    Some(b"secret-image"),
                    Some("png"),
                    Some(b"secret.pdf"),
                    Some(b"secret-file"),
                )
                .unwrap();
            let raw_img: Vec<u8> = store
                .conn
                .query_row(
                    "SELECT image_bytes FROM inbox WHERE id=?1",
                    params![id],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(
                min_crypto::at_rest::is_sealed(&raw_img),
                "image_bytes sealed"
            );
            assert!(!raw_img.windows(12).any(|w| w == b"secret-image"));
            // list расшифровывает byte-exact.
            let row = &store.inbox_list(1).unwrap()[0];
            assert_eq!(row.image_bytes.as_deref(), Some(&b"secret-image"[..]));
            assert_eq!(row.file_name.as_deref(), Some(&b"secret.pdf"[..]));
            assert_eq!(row.file_bytes.as_deref(), Some(&b"secret-file"[..]));
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn inbox_set_expires_none_clears() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .inbox_insert([1; ADDRESS_LEN], None, b"x", 1000)
            .unwrap();
        store.inbox_set_expires(id, Some(100)).unwrap();
        store.inbox_set_expires(id, None).unwrap(); // снять
        assert_eq!(store.purge_expired(9_999).unwrap(), 0);
        assert_eq!(store.inbox_list(10).unwrap().len(), 1);
    }

    // ── MSGR-REACT (v9): inbox_set_reaction ──────────────────────────────

    #[test]
    fn inbox_set_reaction_mine_then_theirs_independent_slots() {
        // Два слота в одной строке независимы: mine vs theirs пишутся в
        // разные колонки, LWW per-slot.
        let store = Store::open_in_memory().unwrap();
        let alice = [0xAA; ADDRESS_LEN];
        let id = store.inbox_insert(alice, None, b"hi", 1_000).unwrap();
        store.inbox_set_lxmf_timestamp(id, 1.5).unwrap();

        // mine = 👍
        let n = store
            .inbox_set_reaction(alice, 1.5, ReactionSide::Mine, "👍", 2_000)
            .unwrap();
        assert_eq!(n, 1);
        let row = &store.inbox_list(1).unwrap()[0];
        assert_eq!(row.reaction_mine_emoji.as_deref(), Some("👍"));
        assert_eq!(row.reaction_mine_at_ms, Some(2_000));
        assert!(row.reaction_theirs_emoji.is_none());

        // theirs = ❤️
        let n = store
            .inbox_set_reaction(alice, 1.5, ReactionSide::Theirs, "❤️", 3_000)
            .unwrap();
        assert_eq!(n, 1);
        let row = &store.inbox_list(1).unwrap()[0];
        assert_eq!(
            row.reaction_mine_emoji.as_deref(),
            Some("👍"),
            "mine не задет"
        );
        assert_eq!(row.reaction_theirs_emoji.as_deref(), Some("❤️"));
        assert_eq!(row.reaction_theirs_at_ms, Some(3_000));
    }

    #[test]
    fn inbox_set_reaction_empty_emoji_clears_slot() {
        // Empty emoji (wire unreact) ⇒ NULL обеих колонок слота.
        let store = Store::open_in_memory().unwrap();
        let alice = [0xAA; ADDRESS_LEN];
        let id = store.inbox_insert(alice, None, b"hi", 1_000).unwrap();
        store.inbox_set_lxmf_timestamp(id, 1.5).unwrap();
        store
            .inbox_set_reaction(alice, 1.5, ReactionSide::Mine, "👍", 2_000)
            .unwrap();
        // clear:
        let n = store
            .inbox_set_reaction(alice, 1.5, ReactionSide::Mine, "", 4_000)
            .unwrap();
        assert_eq!(n, 1);
        let row = &store.inbox_list(1).unwrap()[0];
        assert!(row.reaction_mine_emoji.is_none(), "emoji NULL");
        assert!(row.reaction_mine_at_ms.is_none(), "at_ms NULL (парно)");
    }

    #[test]
    fn inbox_set_reaction_no_match_returns_zero() {
        // Target_ts/peer не найдены ⇒ 0 affected, не ошибка. Например,
        // legacy-row без lxmf_timestamp_f64 (NULL) или неверный peer.
        let store = Store::open_in_memory().unwrap();
        let alice = [0xAA; ADDRESS_LEN];
        let id = store.inbox_insert(alice, None, b"hi", 1_000).unwrap();
        let _ = id; // namespace_кl
                    // ts не выставлен ⇒ NULL ≠ 1.5
        assert_eq!(
            store
                .inbox_set_reaction(alice, 1.5, ReactionSide::Mine, "👍", 2_000)
                .unwrap(),
            0
        );
        // правильный ts, но чужой peer:
        store.inbox_set_lxmf_timestamp(id, 1.5).unwrap();
        let other = [0xBB; ADDRESS_LEN];
        assert_eq!(
            store
                .inbox_set_reaction(other, 1.5, ReactionSide::Mine, "👍", 2_000)
                .unwrap(),
            0
        );
        // целевой ОК:
        assert_eq!(
            store
                .inbox_set_reaction(alice, 1.5, ReactionSide::Mine, "👍", 2_000)
                .unwrap(),
            1
        );
    }

    // ── PROD-STORE-RETENTION: inbox_gc + attachment size cap ─────────────

    #[test]
    fn inbox_gc_keeps_newest_n() {
        let store = Store::open_in_memory().unwrap();
        // 5 строк, received_at_ms = 100..500.
        for i in 1..=5 {
            store
                .inbox_insert(
                    [i as u8; ADDRESS_LEN],
                    None,
                    format!("m{i}").as_bytes(),
                    (i as i64) * 100,
                )
                .unwrap();
        }
        // Оставить 2 самых свежих → удалить 3.
        let removed = store.inbox_gc(2).unwrap();
        assert_eq!(removed, 3);
        let list = store.inbox_list(10).unwrap();
        assert_eq!(list.len(), 2);
        // Самые свежие — m5 (500) и m4 (400), DESC.
        assert_eq!(list[0].content, b"m5");
        assert_eq!(list[1].content, b"m4");
        // Повторный GC с тем же N — no-op.
        assert_eq!(store.inbox_gc(2).unwrap(), 0);
        // keep_last_n=0 → всё.
        assert_eq!(store.inbox_gc(0).unwrap(), 2);
        assert!(store.inbox_list(10).unwrap().is_empty());
    }

    #[test]
    fn inbox_set_attachment_rejects_oversized_blob() {
        use crate::{StoreError, MAX_ATTACH_BYTES};
        let store = Store::open_in_memory().unwrap();
        let id = store
            .inbox_insert([1; ADDRESS_LEN], None, b"caption", 1000)
            .unwrap();
        let big = vec![0u8; MAX_ATTACH_BYTES + 1];
        // image_bytes oversized → отклонено, ничего не записано.
        let err = store
            .inbox_set_attachment(id, Some(&big), Some("png"), None, None)
            .unwrap_err();
        assert!(matches!(
            err,
            StoreError::AttachmentTooLarge { size, max }
                if size == MAX_ATTACH_BYTES + 1 && max == MAX_ATTACH_BYTES
        ));
        // На диске вложения нет (текст сообщения цел).
        let row = &store.inbox_list(1).unwrap()[0];
        assert!(row.image_bytes.is_none());
        assert_eq!(row.content, b"caption");
        // file_bytes тоже проверяется.
        let err2 = store
            .inbox_set_attachment(id, None, None, Some(b"f.bin"), Some(&big))
            .unwrap_err();
        assert!(matches!(err2, StoreError::AttachmentTooLarge { .. }));
        assert!(store.inbox_list(1).unwrap()[0].file_bytes.is_none());
        // Ровно на лимите — OK.
        let ok = vec![0u8; MAX_ATTACH_BYTES];
        store
            .inbox_set_attachment(id, Some(&ok), Some("png"), None, None)
            .unwrap();
        assert_eq!(
            store.inbox_list(1).unwrap()[0]
                .image_bytes
                .as_deref()
                .map(|b| b.len()),
            Some(MAX_ATTACH_BYTES)
        );
    }

    #[test]
    fn inbox_max_lxmf_timestamp_returns_max_per_peer() {
        // MSGR-READ S2: helper для receiver-cursor'а — MAX(lxmf_ts) по
        // пиру, NULL/other-peer не учитываются.
        let store = Store::open_in_memory().unwrap();
        let alice = [0xAA; ADDRESS_LEN];
        let bob = [0xBB; ADDRESS_LEN];
        let id1 = store.inbox_insert(alice, None, b"hi", 1000).unwrap();
        let id2 = store.inbox_insert(alice, None, b"hi2", 2000).unwrap();
        let id3 = store.inbox_insert(alice, None, b"hi3", 3000).unwrap();
        let id_bob = store.inbox_insert(bob, None, b"bob", 4000).unwrap();
        store.inbox_set_lxmf_timestamp(id1, 1.5).unwrap();
        store.inbox_set_lxmf_timestamp(id2, 2.5).unwrap();
        // id3 без timestamp — не должен влиять.
        store.inbox_set_lxmf_timestamp(id_bob, 9.9).unwrap();
        let _ = id3;

        assert_eq!(store.inbox_max_lxmf_timestamp(alice).unwrap(), Some(2.5));
        assert_eq!(store.inbox_max_lxmf_timestamp(bob).unwrap(), Some(9.9));
        let other = [0xCC; ADDRESS_LEN];
        assert_eq!(store.inbox_max_lxmf_timestamp(other).unwrap(), None);
    }

    // ── STORE-ACCEPTS-UNSEALED-BLOBS ──────────────────────────────────────

    /// Колонки, заведённые ПОСЛЕ SEC-1 (`edit_content` v12,
    /// `image_bytes`/`file_name`/`file_bytes` v17), legacy-plaintext содержать
    /// не могут **по построению**: в pre-SEC-1 БД их нет вовсе — это записано
    /// в самом коде выше («edit_content в pre-v12 БД отсутствует»). Значит
    /// незапечатанный blob в них — не наследие, а чужая запись в файл БД, и
    /// приниматься он не должен.
    ///
    /// ДО правки `inbox_list` отдавал подложенный открытый текст наверх как
    /// подлинное содержимое, `inbox_get_attachment` — тоже.
    ///
    /// Контрольная рука обязательна с обеих сторон: (а) нетронутая строка
    /// читается, иначе зеленел бы отказ вообще всему; (б) legacy-режим без DEK
    /// по-прежнему passthrough, иначе правка ломала бы pre-SEC-1 БД.
    #[test]
    fn post_sec1_columns_refuse_unsealed_blobs() {
        let path = tmpdb();
        let peer = [9u8; ADDRESS_LEN];
        {
            let store = Store::open(&path, Some(dek())).unwrap();
            let id = store.inbox_insert(peer, Some(b"t"), b"body", 700).unwrap();
            store
                .conn
                .execute(
                    "UPDATE inbox SET lxmf_timestamp_f64 = ?1 WHERE id = ?2",
                    params![7.0f64, id],
                )
                .unwrap();
            store
                .inbox_set_attachment(id, Some(b"PNGDATA"), Some("png"), Some(b"f.pdf"), None)
                .unwrap();
            store
                .conn
                .execute(
                    "UPDATE inbox SET edit_content = ?1 WHERE id = ?2",
                    params![
                        store
                            .seal_col(cells::INBOX_EDIT_CONTENT, b"edited")
                            .unwrap(),
                        id
                    ],
                )
                .unwrap();

            // (а) контроль сцены: всё запечатано — строка читается.
            let list = store.inbox_list(10).unwrap();
            assert_eq!(list.len(), 1, "справка: сцена собрана");
            assert_eq!(list[0].edit_content.as_deref(), Some(&b"edited"[..]));
            assert_eq!(list[0].file_name.as_deref(), Some(&b"f.pdf"[..]));

            // Подмена: чужая запись кладёт ОТКРЫТЫЙ текст в каждую из трёх
            // post-SEC-1 колонок. Считаем подменённые — ноль без счётчика
            // значил бы «не видно», а не «нет».
            let mut planted = 0usize;
            for col in ["edit_content", "image_bytes", "file_name"] {
                planted += store
                    .conn
                    .execute(
                        &format!("UPDATE inbox SET {col} = ?1 WHERE id = ?2"),
                        params![&b"forged-plaintext"[..], id],
                    )
                    .unwrap();
            }
            assert_eq!(planted, 3, "подменено колонок {planted}");

            assert!(
                matches!(store.inbox_list(10).unwrap_err(), StoreError::Decrypt),
                "незапечатанный blob в post-SEC-1 колонке обязан быть отвергнут"
            );
            assert!(
                matches!(
                    store.inbox_get_attachment(peer, 7.0).unwrap_err(),
                    StoreError::Decrypt
                ),
                "тот же отказ на ленивой загрузке вложения"
            );
        }
        let _ = std::fs::remove_file(&path);
        // (б) контроль: без DEK (pre-SEC-1 режим) passthrough сохранён.
        // META-1: the keyed file above is SQLCipher-encrypted and does not
        // open without its key, so the control runs on a plain database.
        {
            let store = Store::open(&path, None).unwrap();
            let id = store.inbox_insert(peer, Some(b"t"), b"body", 700).unwrap();
            store
                .conn
                .execute(
                    "UPDATE inbox SET edit_content = ?1 WHERE id = ?2",
                    params![&b"forged-plaintext"[..], id],
                )
                .unwrap();
            let list = store.inbox_list(10).unwrap();
            assert_eq!(
                list[0].edit_content.as_deref(),
                Some(&b"forged-plaintext"[..]),
                "legacy-режим без DEK читает колонки как есть"
            );
        }
        let _ = std::fs::remove_file(&path);
    }

    /// META-1 item 2: reactions and the image MIME tag are content, not
    /// query keys, so they are sealed at rest like the text they annotate.
    fn raw_cell(store: &Store, col: &str, id: i64) -> (String, Vec<u8>) {
        store
            .conn
            .query_row(
                &format!("SELECT typeof({col}), CAST({col} AS BLOB) FROM inbox WHERE id=?1"),
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
    }

    #[test]
    fn inbox_reactions_and_image_type_sealed_at_rest() {
        let path = tmpdb();
        {
            let store = Store::open(&path, Some(dek())).unwrap();
            let alice = [0xAA; ADDRESS_LEN];
            let id = store.inbox_insert(alice, None, b"hi", 1_000).unwrap();
            store.inbox_set_lxmf_timestamp(id, 1.5).unwrap();
            store
                .inbox_set_reaction(alice, 1.5, ReactionSide::Mine, "👍", 2_000)
                .unwrap();
            store
                .inbox_set_reaction(alice, 1.5, ReactionSide::Theirs, "❤️", 3_000)
                .unwrap();
            store
                .inbox_set_attachment(id, Some(b"img"), Some("png"), None, None)
                .unwrap();
            for col in ["reaction_mine_emoji", "reaction_theirs_emoji", "image_type"] {
                let (kind, bytes) = raw_cell(&store, col, id);
                assert_eq!(kind, "blob", "{col} stored as a sealed blob");
                assert!(min_crypto::at_rest::is_sealed(&bytes), "{col} sealed");
            }
            let row = &store.inbox_list(1).unwrap()[0];
            assert_eq!(row.reaction_mine_emoji.as_deref(), Some("👍"));
            assert_eq!(row.reaction_theirs_emoji.as_deref(), Some("❤️"));
            assert_eq!(row.image_type.as_deref(), Some("png"));
            let lite = &store.inbox_list_lite(1).unwrap()[0];
            assert_eq!(lite.image_type.as_deref(), Some("png"));
            let att = store.inbox_get_attachment(alice, 1.5).unwrap().unwrap();
            assert_eq!(att.image_type.as_deref(), Some("png"));
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn legacy_plain_reactions_and_image_type_resealed_on_open_with_dek() {
        // Rows written before META-1 hold these columns as plain TEXT.
        let path = tmpdb();
        let alice = [0xAA; ADDRESS_LEN];
        let id = {
            let store = Store::open(&path, Some(dek())).unwrap();
            let id = store.inbox_insert(alice, None, b"hi", 1_000).unwrap();
            store.inbox_set_lxmf_timestamp(id, 1.5).unwrap();
            store
                .conn
                .execute(
                    "UPDATE inbox SET reaction_mine_emoji = '👍', \
                     reaction_theirs_emoji = '❤️', image_type = 'png' WHERE id = ?1",
                    params![id],
                )
                .unwrap();
            // Before the reopen the legacy text still reads back as is.
            let row = &store.inbox_list(1).unwrap()[0];
            assert_eq!(row.reaction_mine_emoji.as_deref(), Some("👍"));
            assert_eq!(row.image_type.as_deref(), Some("png"));
            id
        };
        {
            let store = Store::open(&path, Some(dek())).unwrap();
            for col in ["reaction_mine_emoji", "reaction_theirs_emoji", "image_type"] {
                let (kind, bytes) = raw_cell(&store, col, id);
                assert_eq!(kind, "blob", "{col} resealed on open");
                assert!(min_crypto::at_rest::is_sealed(&bytes), "{col} sealed");
            }
            let row = &store.inbox_list(1).unwrap()[0];
            assert_eq!(row.reaction_mine_emoji.as_deref(), Some("👍"));
            assert_eq!(row.reaction_theirs_emoji.as_deref(), Some("❤️"));
            assert_eq!(row.image_type.as_deref(), Some("png"));
        }
        let _ = std::fs::remove_file(&path);
    }
}
