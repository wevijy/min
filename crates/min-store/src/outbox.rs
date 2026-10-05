// SPDX-License-Identifier: Apache-2.0
//! Outbox — исходящие сообщения с tracking'ом доставки.
//!
//! Состояния:
//! - `pending`           — ожидает первой/следующей попытки (`next_attempt_at_ms`).
//! - `in_flight`         — отправлено, ждём PROOF.
//! - `delivered_packet`  — пришёл Packet-PROOF (Layer-3).
//! - `delivered_lxmf`    — пришёл LXMF-PROOF (app-level, финальное "доставлено").
//! - `stored_on_node`    — propagation-нода приняла конверт на ХРАНЕНИЕ
//!   (`PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF`). Не доставка: адресат заберёт
//!   конверт своим синком, и о том, что он это сделал, отправитель не узнаёт
//!   вовсе — нода чистит запись delete-on-proof'ом, а обратного канала к
//!   заливающему нет. Терминален в смысле «не перезаливать», и только.
//! - `dead`              — exhausted MAX_ATTEMPTS, ручной resurrect нужен.
//!
//! Переходы:
//!   pending → in_flight (claim_due)
//!   in_flight → pending (mark_failed с Some(next_attempt_at))
//!   in_flight → dead    (mark_failed с None)
//!   in_flight → delivered_packet → delivered_lxmf
//!   in_flight → stored_on_node (вердикт ноды `Accepted`; ветка офлайн-заливки,
//!               с delivered_* не смешивается ни в одну сторону)

use min_identity::ADDRESS_LEN;
use rusqlite::{params, OptionalExtension};

use crate::{cells, ReactionSide, Result, Store};

/// Полный список колонок outbox в порядке, ожидаемом [`row_to_raw`]
/// (indices 0..=27). Один источник для всех пяти full-read SELECT'ов
/// (`get`/`get_by_send_id`/`list`/`list_pending`/`claim_due`) — раньше
/// строка копировалась дословно, добавление колонки требовало править 5 мест
/// в синхроне с `row_to_raw`. Lite-путь (`row_to_raw_lite`) выбирает
/// `length(image_bytes/file_bytes)` вместо blob'ов и остаётся отдельным.
const OUTBOX_COLS: &str = "id, dest_hash, payload, status, attempts, created_at_ms, \
    next_attempt_at_ms, last_error, send_id, content, title, reply_quote, lxmf_timestamp_f64, \
    read_at_ms, CAST(reaction_mine_emoji AS BLOB), reaction_mine_at_ms, \
    CAST(reaction_theirs_emoji AS BLOB), reaction_theirs_at_ms, edit_content, edit_at_ms, \
    deleted_at_ms, image_bytes, CAST(image_type AS BLOB), file_name, file_bytes, expires_at_ms, waiting_peer_since_ms, payload_kind";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pending,
    InFlight,
    DeliveredPacket,
    DeliveredLxmf,
    /// Конверт лежит на propagation-ноде. См. шапку модуля: это НЕ доставка,
    /// и повышаться до `DeliveredLxmf` эта строка не будет — доказательства
    /// вручения адресату у отправителя офлайн-пути нет по построению.
    StoredOnNode,
    Dead,
    /// Единица 12 («Избранное»): строка создана на этом устройстве и по
    /// проводу НЕ ехала — заметка себе. Отдельный статус, а не
    /// `DeliveredLxmf`, именно потому, что доставки не было: перепись чужого
    /// статуса ради экономии enum'а — ровно та ложь в данных, которую цикл
    /// снимал в единицах 9 и 10. Ни один двигатель очереди её не видит: все
    /// они фильтруют `pending`/`in_flight` явным списком.
    Local,
    /// `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`: сообщение написано, когда не
    /// был включён ни один транспорт, то есть узел не работал вовсе. Кадра у
    /// такой строки нет и взяться ему было неоткуда — собирать его умеет
    /// только `node_loop`, а его не существовало в момент написания.
    ///
    /// Отдельный статус, а не `Pending`, по той же причине, что и `Local`:
    /// `pending` означает «кадр собран, ждём попытки», и все двигатели
    /// очереди читают его именно так. Строка без кадра, попав в `pending`,
    /// была бы помечена мёртвой первым же проходом (`process_outbox_row`,
    /// ветка пустого payload'а) — то есть «сохранили» превратилось бы в «не
    /// доставлено» на ближайшем старте. Разбирает такие строки один
    /// вызывающий — startup-drain узла, который прогоняет их через обычный
    /// send-путь.
    AwaitingTransport,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Pending => "pending",
            Status::InFlight => "in_flight",
            Status::DeliveredPacket => "delivered_packet",
            Status::DeliveredLxmf => "delivered_lxmf",
            Status::StoredOnNode => "stored_on_node",
            Status::Dead => "dead",
            Status::Local => "local",
            Status::AwaitingTransport => "awaiting_transport",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "pending" => Self::Pending,
            "in_flight" => Self::InFlight,
            "delivered_packet" => Self::DeliveredPacket,
            "delivered_lxmf" => Self::DeliveredLxmf,
            "stored_on_node" => Self::StoredOnNode,
            "dead" => Self::Dead,
            "local" => Self::Local,
            "awaiting_transport" => Self::AwaitingTransport,
            _ => return None,
        })
    }
}

/// `OUTBOX-PAYLOAD-KIND`: stored value of [`PayloadKind::Empty`].
///
/// These integers are also written as literals by the v30 backfill
/// (`migrations/0030_outbox_payload_kind.sql`), which SQL cannot tie to Rust
/// constants; `migration_backfills_payload_kind_like_the_retired_sniff` in
/// `lib.rs` reads the backfilled rows back through [`PayloadKind::from_i64`]
/// and goes red if the two sides disagree.
const PAYLOAD_KIND_EMPTY: i64 = 0;
/// Stored value of [`PayloadKind::DataPacket`].
const PAYLOAD_KIND_DATA_PACKET: i64 = 1;
/// Stored value of [`PayloadKind::RawLxmf`].
const PAYLOAD_KIND_RAW_LXMF: i64 = 2;
/// Stored value of [`PayloadKind::PropagationEnvelope`].
const PAYLOAD_KIND_PROPAGATION_ENVELOPE: i64 = 3;
/// Stored value of [`PayloadKind::SignedLxmf`].
const PAYLOAD_KIND_SIGNED_LXMF: i64 = 4;

/// `OUTBOX-PAYLOAD-KIND`: what the `payload` BLOB of an outbox row holds.
///
/// The column carries three different wire formats plus "nothing yet", and
/// the replay dispatch used to tell them apart by sniffing the bytes
/// (`payload[..ADDRESS_LEN] == dest_hash`, `parse_envelope_outer`). The sniff
/// was patched twice (`7c652fc`, `f6e318a`), each time after a form it did not
/// know was broadcast as a garbage packet. The writer knows what it stores, so
/// the writer records it; readers match on this and never on the bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadKind {
    /// No replayable wire: a path-miss row before resolution, a secure 1-1
    /// queue row (its frame lives in `retry_frame`), an awaiting-transport row,
    /// a local note. Also every row the v30 backfill could not read (sealed
    /// under the device DEK) — see `0030_outbox_payload_kind.sql`.
    Empty,
    /// Opportunistic single-packet `DataPacket` wire, replayable by broadcast.
    DataPacket,
    /// Raw signed LXMF wire sent to the recipient as a Resource over a Link.
    RawLxmf,
    /// Propagation envelope uploaded to a propagation node as a Resource.
    PropagationEnvelope,
    /// Signed LXMF wire the pair funnel seals on every send (TASK-170 §7.1),
    /// a replay after a restart too: what goes on the wire depends on the
    /// pair at the time of the send, so the row keeps the message, not a
    /// packet.
    SignedLxmf,
}

impl PayloadKind {
    pub fn as_i64(self) -> i64 {
        match self {
            PayloadKind::Empty => PAYLOAD_KIND_EMPTY,
            PayloadKind::DataPacket => PAYLOAD_KIND_DATA_PACKET,
            PayloadKind::RawLxmf => PAYLOAD_KIND_RAW_LXMF,
            PayloadKind::PropagationEnvelope => PAYLOAD_KIND_PROPAGATION_ENVELOPE,
            PayloadKind::SignedLxmf => PAYLOAD_KIND_SIGNED_LXMF,
        }
    }

    pub fn from_i64(v: i64) -> Option<Self> {
        Some(match v {
            PAYLOAD_KIND_EMPTY => Self::Empty,
            PAYLOAD_KIND_DATA_PACKET => Self::DataPacket,
            PAYLOAD_KIND_RAW_LXMF => Self::RawLxmf,
            PAYLOAD_KIND_PROPAGATION_ENVELOPE => Self::PropagationEnvelope,
            PAYLOAD_KIND_SIGNED_LXMF => Self::SignedLxmf,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofKind {
    Packet,
    Lxmf,
}

/// MSGR-DELIVERY: строка, улетевшая без подтверждения дольше ACK-дедлайна.
/// Только plain-колонки — выборка работает при запертом device-DEK (фоновая
/// досылка). См. [`Store::outbox_due_unacked`].
#[derive(Debug, Clone)]
pub struct UnackedRow {
    pub id: i64,
    pub dest_hash: [u8; ADDRESS_LEN],
    pub attempts: u32,
    pub created_at_ms: i64,
    pub send_id: Option<String>,
    /// Есть ли сохранённый MLS-кадр. `false` ⇒ повтор требует re-encrypt из
    /// `content`, то есть разблокированного DEK (после rotate сессии либо для
    /// строк, поставленных в очередь до установления сессии).
    pub has_retry_frame: bool,
    /// What the row's `payload` holds: a [`PayloadKind::SignedLxmf`] row is
    /// sent and resent by the pair funnel, not by the delivery tick.
    pub payload_kind: PayloadKind,
}

#[derive(Debug, Clone)]
pub struct OutboxEntry {
    pub id: i64,
    pub dest_hash: [u8; ADDRESS_LEN],
    pub payload: Vec<u8>,
    /// `OUTBOX-PAYLOAD-KIND` (v30): what `payload` holds, as its writer said.
    pub payload_kind: PayloadKind,
    pub status: Status,
    pub attempts: u32,
    pub created_at_ms: i64,
    pub next_attempt_at_ms: i64,
    pub last_error: Option<String>,
    /// Публичный идентификатор отправки (Stage-4 Phase 3a). `None` для
    /// legacy строк, добавленных до schema v2.
    pub send_id: Option<String>,
    /// Plaintext content/title (schema v3). `None` для legacy строк (< v3) —
    /// payload зашифрован, восстановить текст из них нельзя.
    pub content: Option<Vec<u8>>,
    pub title: Option<Vec<u8>>,
    /// MSGR-REPLY-persist (v7): snapshot цитаты для history-rehydrate.
    /// Sealed под device-DEK (Tier-2), как content/title.
    pub reply_quote: Option<Vec<u8>>,
    /// MSGR-READ (v8): sender-set LXMF wire-timestamp (секунды, f64) —
    /// тот же что в `min_lxmf::build_*(timestamp=…)`. Identical на обеих
    /// сторонах ⇒ ключ для сравнения с cursor'ом read-receipt'а
    /// (`outbox_mark_read_to`). `None` для legacy/неустановленных строк
    /// (mark_read_to такие пропускает).
    pub lxmf_timestamp_f64: Option<f64>,
    /// MSGR-READ (v8): wall-clock момент применения receipt'а
    /// (UI-статус «прочитано»). `None` = не прочитано.
    pub read_at_ms: Option<i64>,
    /// MSGR-REACT (v9): моя self-react на собственное outbox-сообщение.
    /// `None` = не реагировал/снято.
    pub reaction_mine_emoji: Option<String>,
    pub reaction_mine_at_ms: Option<i64>,
    /// MSGR-REACT (v9): реакция peer'а на моё outbox-сообщение.
    /// `None` = peer не реагировал/снял.
    pub reaction_theirs_emoji: Option<String>,
    pub reaction_theirs_at_ms: Option<i64>,
    /// MSGR-EDITDEL (v12): новый text если автор (мы) редактировал своё
    /// сообщение. Sealed под device-DEK. UI показывает в Bubble + лейбл.
    pub edit_content: Option<Vec<u8>>,
    pub edit_at_ms: Option<i64>,
    /// MSGR-EDITDEL (v12): `Some(ts)` ⇒ это сообщение удалено автором.
    /// UI рисует placeholder; original `content` сохраняется до tombstone-wipe.
    pub deleted_at_ms: Option<i64>,
    /// MSGR-ATTACH persist (v17, bug-2): байты исходящей картинки. Sealed
    /// (Tier-2). `None` = без картинки. Один за раз (UX).
    pub image_bytes: Option<Vec<u8>>,
    /// MSGR-ATTACH persist (v17): format-тег ("png"/...). Plain TEXT.
    pub image_type: Option<String>,
    /// MSGR-FILE persist (v17): имя исходящего файла. Sealed. `None` = нет.
    pub file_name: Option<Vec<u8>>,
    /// MSGR-FILE persist (v17): байты исходящего файла. Sealed. `None` = нет.
    pub file_bytes: Option<Vec<u8>>,
    /// PROD-ANDROID-ATTACH-RAM: размер картинки в байтах. В full-list берётся
    /// из длины загруженного blob; в lite-list — из `length(image_bytes)` без
    /// чтения blob. `None` = картинки нет. См. [`Store::outbox_get_attachment`].
    pub image_size: Option<u32>,
    /// PROD-ANDROID-ATTACH-RAM: размер файла в байтах. См. `image_size`.
    pub file_size: Option<u32>,
    /// MSGR-EPHEMERAL: момент истечения СВОЕЙ копии. MSGR-DELIVERY читает его,
    /// чтобы повтор восстановил исходный `ttl_secs` и собрал байт-идентичный
    /// wire (иначе у сообщения сменился бы хэш, а у адресата пропал бы срок
    /// жизни). `None` в lite-выборке и в claim_due — там он не нужен.
    pub expires_at_ms: Option<i64>,
    /// `OFFLINE-WAIT-NOT-DURABLE`: момент, когда офлайн-плечо ПЕРВЫЙ раз
    /// отказалось собрать hand-off для этой строки («адресат недостижим, и
    /// сдать письмо некому»). `None` = такого отказа не было.
    ///
    /// Читать его в отрыве от [`Self::status`] нельзя, и это не оговорка, а
    /// конструкция: отметка НЕ снимается при переходе строки в терминальное
    /// состояние. Доставленная строка вправе унести с собой непустую
    /// отметку — именно поэтому «ждём адресата» выводится из ПАРЫ (статус не
    /// терминален И отметка есть), а не из одной отметки. Единственный
    /// переход, обязанный снять её на месте, — «hand-off теперь собирается»,
    /// и он ровно один.
    pub waiting_peer_since_ms: Option<i64>,
}

/// PROD-STORE-TX: аргументы [`Store::outbox_insert_full`] (RORO; одним вызовом
/// вместо `outbox_insert_with_send_id` + 4 сеттера). Все send-path call-sites
/// идут через `send_id`, поэтому он обязателен (не `Option`).
pub struct OutboxInsertFull<'a> {
    pub send_id: &'a str,
    pub dest_hash: [u8; ADDRESS_LEN],
    pub payload: &'a [u8],
    /// `OUTBOX-PAYLOAD-KIND`: what `payload` is. No default on purpose — every
    /// writer states it, because the replay dispatch trusts it blindly.
    pub payload_kind: PayloadKind,
    pub title: Option<&'a [u8]>,
    pub content: &'a [u8],
    /// epoch-миллисекунды (момент постановки в очередь).
    pub now_ms: i64,
    pub expires_at_ms: Option<i64>,
    pub reply_quote: Option<&'a [u8]>,
    /// LXMF wire-timestamp (секунды, f64) — cursor для receipt'ов.
    pub lxmf_timestamp_f64: Option<f64>,
    pub image_bytes: Option<&'a [u8]>,
    pub image_type: Option<&'a str>,
    pub file_name: Option<&'a [u8]>,
    pub file_bytes: Option<&'a [u8]>,
}

impl Store {
    /// Вставить новое исходящее сообщение. Возвращает row-id.
    ///
    /// `OUTBOX-PAYLOAD-KIND`: `payload` is an opportunistic `DataPacket` wire
    /// ([`PayloadKind::DataPacket`]) — the only thing the table held before it
    /// learned other kinds, and what the one production caller (`min-cli`)
    /// stores. Any other kind goes through [`Store::outbox_insert_full`] or
    /// [`Store::outbox_update_payload`].
    pub fn outbox_insert(
        &self,
        dest_hash: [u8; ADDRESS_LEN],
        payload: &[u8],
        now_ms: i64,
    ) -> Result<i64> {
        let sealed_payload = self.seal_col(cells::OUTBOX_PAYLOAD, payload)?;
        self.conn.execute(
            "INSERT INTO outbox (dest_hash, payload, status, attempts, created_at_ms, next_attempt_at_ms, payload_kind) \
             VALUES (?1, ?2, 'pending', 0, ?3, ?3, ?4)",
            params![
                &dest_hash[..],
                sealed_payload,
                now_ms,
                PayloadKind::DataPacket.as_i64()
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Вставить новое исходящее сообщение с явным `send_id`.
    /// Используется Phase 3a `node_loop`, чтобы caller (FFI) мог coррелировать
    /// `NodeCommand::SendLxmf { send_id }` с последующими `SendReceipt` событиями.
    /// `payload` is a `DataPacket` wire, as for [`Store::outbox_insert`].
    pub fn outbox_insert_with_send_id(
        &self,
        send_id: &str,
        dest_hash: [u8; ADDRESS_LEN],
        payload: &[u8],
        title: Option<&[u8]>,
        content: &[u8],
        now_ms: i64,
    ) -> Result<i64> {
        // SEC-9: pre-seal все три blob'а — если Store locked, не делаем
        // никакой INSERT (warn+drop). Альтернатива (lazy seal в params!)
        // потребовала бы fallible-`map`, params!-макрос не поддерживает `?`.
        let sealed_payload = self.seal_col(cells::OUTBOX_PAYLOAD, payload)?;
        let sealed_content = self.seal_col(cells::OUTBOX_CONTENT, content)?;
        let sealed_title: Option<Vec<u8>> = match title {
            Some(t) => Some(self.seal_col(cells::OUTBOX_TITLE, t)?),
            None => None,
        };
        self.conn.execute(
            "INSERT INTO outbox (dest_hash, payload, status, attempts, created_at_ms, next_attempt_at_ms, send_id, content, title, payload_kind) \
             VALUES (?1, ?2, 'pending', 0, ?3, ?3, ?4, ?5, ?6, ?7)",
            params![
                &dest_hash[..],
                sealed_payload,
                now_ms,
                send_id,
                sealed_content,
                sealed_title,
                PayloadKind::DataPacket.as_i64(),
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// PROD-STORE-TX: атомарная вставка исходящего сообщения вместе со всеми
    /// производными полями (expiry / reply-quote / wire-timestamp / вложение)
    /// одним `INSERT`. Раньше send-path делал `outbox_insert_with_send_id` + до
    /// 4 отдельных UPDATE-сеттеров (каждый — авто-commit) ⇒ краш между ними
    /// оставлял частичную строку. Один `INSERT` атомарен по гарантии SQLite.
    /// SEC-9: `seal_col(payload)` первым ⇒ `Err(Locked)` ДО любой записи
    /// (caller warn+fail — точно как `outbox_insert_with_send_id`). Статус-
    /// переход `pending→in_flight` остаётся отдельным шагом (`outbox_promote_
    /// to_in_flight`) — это state-machine, не часть atomic-создания строки
    /// (краш до promote ⇒ строка pending, безопасно ретраится). Oversized-
    /// вложение молча отбрасывается (обе колонки NULL), сообщение остаётся.
    pub fn outbox_insert_full(&self, a: OutboxInsertFull) -> Result<i64> {
        self.outbox_insert_row(a, Status::Pending)
    }

    /// `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`: та же вставка, но статусом
    /// [`Status::AwaitingTransport`] — сообщение написано без единого
    /// включённого транспорта, кадра у него нет и быть не может.
    ///
    /// Вызывается НЕ из `node_loop`, а store-direct с FFI-стороны: узла в этот
    /// момент не существует. Образец пути — `outbox_insert_local_note`
    /// («Избранное»), который ровно поэтому и store-direct.
    ///
    /// `payload` обязан быть пуст: колонка `NOT NULL`, а wire-байтов у
    /// ненаписанного кадра нет. Собирать «как будто кадр» здесь нельзя — его
    /// сборка требует публичного ключа адресата и живого пути.
    pub fn outbox_insert_awaiting_transport(&self, a: OutboxInsertFull) -> Result<i64> {
        self.outbox_insert_row(a, Status::AwaitingTransport)
    }

    fn outbox_insert_row(&self, a: OutboxInsertFull, status: Status) -> Result<i64> {
        let sealed_payload = self.seal_col(cells::OUTBOX_PAYLOAD, a.payload)?;
        let sealed_content = self.seal_col(cells::OUTBOX_CONTENT, a.content)?;
        let sealed_title: Option<Vec<u8>> = match a.title {
            Some(t) => Some(self.seal_col(cells::OUTBOX_TITLE, t)?),
            None => None,
        };
        let sealed_quote: Option<Vec<u8>> = match a.reply_quote {
            Some(q) => Some(self.seal_col(cells::OUTBOX_REPLY_QUOTE, q)?),
            None => None,
        };
        let attach_ok = crate::check_attach_size(a.image_bytes).is_ok()
            && crate::check_attach_size(a.file_bytes).is_ok();
        let (img_b, img_t, fname, fbytes) = if attach_ok {
            (a.image_bytes, a.image_type, a.file_name, a.file_bytes)
        } else {
            (None, None, None, None)
        };
        let sealed_img_t = self.seal_text(cells::OUTBOX_IMAGE_TYPE, img_t)?;
        let sealed_img: Option<Vec<u8>> = match img_b {
            Some(b) => Some(self.seal_col(cells::OUTBOX_IMAGE_BYTES, b)?),
            None => None,
        };
        let sealed_fname: Option<Vec<u8>> = match fname {
            Some(b) => Some(self.seal_col(cells::OUTBOX_FILE_NAME, b)?),
            None => None,
        };
        let sealed_fbytes: Option<Vec<u8>> = match fbytes {
            Some(b) => Some(self.seal_col(cells::OUTBOX_FILE_BYTES, b)?),
            None => None,
        };
        self.conn.execute(
            "INSERT INTO outbox (dest_hash, payload, status, attempts, created_at_ms, \
             next_attempt_at_ms, send_id, content, title, expires_at_ms, reply_quote, \
             lxmf_timestamp_f64, image_bytes, image_type, file_name, file_bytes, payload_kind) \
             VALUES (?1, ?2, ?14, 0, ?3, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?15)",
            params![
                &a.dest_hash[..],
                sealed_payload,
                a.now_ms,
                a.send_id,
                sealed_content,
                sealed_title,
                a.expires_at_ms,
                sealed_quote,
                a.lxmf_timestamp_f64,
                sealed_img,
                sealed_img_t,
                sealed_fname,
                sealed_fbytes,
                status.as_str(),
                a.payload_kind.as_i64(),
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Lookup outbox-строки по `send_id`. Для legacy строк (send_id NULL)
    /// никогда не возвращает совпадение.
    pub fn outbox_get_by_send_id(&self, send_id: &str) -> Result<Option<OutboxEntry>> {
        let raw = self
            .conn
            .query_row(
                &format!("SELECT {OUTBOX_COLS} FROM outbox WHERE send_id = ?1"),
                params![send_id],
                row_to_raw,
            )
            .optional()?;
        Ok(self
            .finalize_outbox_rows(raw.into_iter().collect())?
            .into_iter()
            .next())
    }

    /// Прописать сгенерированный send_id в существующую строку. Идемпотентно
    /// относительно состояния, не overwrite'ит уже выставленный send_id.
    pub fn outbox_set_send_id(&self, id: i64, send_id: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE outbox SET send_id = ?1 WHERE id = ?2 AND send_id IS NULL",
            params![send_id, id],
        )?;
        Ok(())
    }

    /// MSGR-EPHEMERAL (E1b): задать/снять TTL-дедлайн исходящей строки.
    /// Send-path вызывает post-insert с `created_at_ms + ttl` (from-send,
    /// своя копия). `None` = снять (не истекает). No-ripple-сеттер:
    /// insert-сигнатуры не трогаем (много call-сайтов в min-node/FFI),
    /// один UPDATE дешевле, чем менять контракт. Несуществующий id =
    /// no-op (0 строк, `Ok`).
    pub fn outbox_set_expires(&self, id: i64, expires_at_ms: Option<i64>) -> Result<()> {
        self.conn.execute(
            "UPDATE outbox SET expires_at_ms = ?1 WHERE id = ?2",
            params![expires_at_ms, id],
        )?;
        Ok(())
    }

    /// MSGR-REPLY-persist (v7): задать/снять snapshot цитаты исходящей строки.
    /// Send-path вызывает post-`outbox_insert_with_send_id` с
    /// `cmd.reply_quote.as_deref()` (R3 UI long-press→DropdownMenu). No-ripple
    /// сеттер (зеркало `outbox_set_expires`). `None` = снять. SEC-1 Tier-2:
    /// sealed под device-DEK. SEC-9: при locked-Store seal_col вернёт
    /// Err(Locked). Несуществующий id = no-op.
    pub fn outbox_set_reply_quote(&self, id: i64, quote: Option<&[u8]>) -> Result<()> {
        let sealed: Option<Vec<u8>> = match quote {
            Some(q) => Some(self.seal_col(cells::OUTBOX_REPLY_QUOTE, q)?),
            None => None,
        };
        self.conn.execute(
            "UPDATE outbox SET reply_quote = ?1 WHERE id = ?2",
            params![sealed, id],
        )?;
        Ok(())
    }

    /// MSGR-ATTACH/FILE persist (v17, bug-2): задать вложение outbox-строки
    /// post-`outbox_insert_with_send_id` (no-ripple, mirror
    /// `outbox_set_reply_quote`). Send-path вызывает с `cmd.image`/
    /// `cmd.files.first()`. SEC-1 Tier-2: `image_bytes`/`file_name`/
    /// `file_bytes` sealed; `image_type` тоже (META-1). SEC-9: locked ⇒ Err(Locked).
    /// Несуществующий id = no-op.
    pub fn outbox_set_attachment(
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
            Some(b) => Some(self.seal_col(cells::OUTBOX_IMAGE_BYTES, b)?),
            None => None,
        };
        let s_fname: Option<Vec<u8>> = match file_name {
            Some(b) => Some(self.seal_col(cells::OUTBOX_FILE_NAME, b)?),
            None => None,
        };
        let s_fbytes: Option<Vec<u8>> = match file_bytes {
            Some(b) => Some(self.seal_col(cells::OUTBOX_FILE_BYTES, b)?),
            None => None,
        };
        self.conn.execute(
            "UPDATE outbox SET image_bytes = ?1, image_type = ?2, file_name = ?3, file_bytes = ?4 \
             WHERE id = ?5",
            params![
                s_img,
                self.seal_text(cells::OUTBOX_IMAGE_TYPE, image_type)?,
                s_fname,
                s_fbytes,
                id
            ],
        )?;
        Ok(())
    }

    /// MSGR-READ (v8): задать sender-set LXMF wire-timestamp (секунды, f64).
    /// Вызывается send-path'ом сразу после `outbox_insert_with_send_id` тем
    /// же значением, что уходит в LXMF как `timestamp` —
    /// тогда обе стороны видят идентичный cursor (no-ripple сеттер, mirror
    /// `outbox_set_reply_quote`). NOT sealed (cursor — публичный момент
    /// отправки, cmp-по-индексу). Несуществующий id = no-op.
    pub fn outbox_set_lxmf_timestamp(&self, id: i64, ts_f64: f64) -> Result<()> {
        self.conn.execute(
            "UPDATE outbox SET lxmf_timestamp_f64 = ?1 WHERE id = ?2",
            params![ts_f64, id],
        )?;
        Ok(())
    }

    /// MSGR-READ (v8): применить incoming read-receipt — пометить все
    /// outbox-строки к `peer_hash` с `lxmf_timestamp_f64 <= read_to_f64` и
    /// без уже выставленного `read_at_ms` как прочитанные (`read_at_ms =
    /// now_ms`). NULL `lxmf_timestamp_f64` (legacy / не установлен) молча
    /// пропускается — иначе legacy-строки попадали бы под cursor=∞ ложно.
    /// Идемпотентно (re-mark не перезаписывает: `read_at_ms IS NULL` guard).
    /// Возвращает число помеченных строк.
    pub fn outbox_mark_read_to(
        &self,
        peer_hash: [u8; ADDRESS_LEN],
        read_to_f64: f64,
        now_ms: i64,
    ) -> Result<u64> {
        let n = self.conn.execute(
            "UPDATE outbox SET read_at_ms = ?3 \
             WHERE dest_hash = ?1 \
               AND read_at_ms IS NULL \
               AND lxmf_timestamp_f64 IS NOT NULL \
               AND lxmf_timestamp_f64 <= ?2",
            params![&peer_hash[..], read_to_f64, now_ms],
        )?;
        Ok(n as u64)
    }

    /// MSGR-REACT (v9): задать/снять emoji-реакцию для outbox-строки,
    /// идентифицируемой парой `(dest_hash=peer_hash, lxmf_timestamp_f64=
    /// target_ts_f64)`. Зеркало `inbox_set_reaction` (см. её doc).
    ///
    /// `emoji=""` ⇒ clear (NULL обеих колонок слота, LWW). Возвращает
    /// число обновлённых строк (0 = target не найден).
    pub fn outbox_set_reaction(
        &self,
        peer_hash: [u8; ADDRESS_LEN],
        target_ts_f64: f64,
        side: ReactionSide,
        emoji: &str,
        now_ms: i64,
    ) -> Result<u64> {
        let (emoji_cell, at_col) = match side {
            ReactionSide::Mine => (cells::OUTBOX_REACTION_MINE, "reaction_mine_at_ms"),
            ReactionSide::Theirs => (cells::OUTBOX_REACTION_THEIRS, "reaction_theirs_at_ms"),
        };
        let emoji_col = emoji_cell.column;
        let (emoji_val, at_val): (Option<&str>, Option<i64>) = if emoji.is_empty() {
            (None, None)
        } else {
            (Some(emoji), Some(now_ms))
        };
        let emoji_val = self.seal_text(emoji_cell, emoji_val)?;
        let sql = format!(
            "UPDATE outbox SET {emoji_col} = ?3, {at_col} = ?4 \
             WHERE dest_hash = ?1 AND lxmf_timestamp_f64 = ?2"
        );
        let n = self.conn.execute(
            &sql,
            params![&peer_hash[..], target_ts_f64, emoji_val, at_val],
        )?;
        Ok(n as u64)
    }

    /// Перезаписать payload outbox-строки. Используется Phase 3b pathfinder'ом:
    /// при path-miss строка инсёртится с пустым payload, после AnnounceReceived
    /// payload восстанавливается заново собранным LXMF.
    ///
    /// `OUTBOX-PAYLOAD-KIND`: the kind is rewritten in the same statement —
    /// new bytes under the old kind are exactly the mismatch the column exists
    /// to rule out.
    pub fn outbox_update_payload(
        &self,
        id: i64,
        payload: &[u8],
        payload_kind: PayloadKind,
    ) -> Result<()> {
        let sealed_payload = self.seal_col(cells::OUTBOX_PAYLOAD, payload)?;
        self.conn.execute(
            "UPDATE outbox SET payload = ?1, payload_kind = ?3 WHERE id = ?2",
            params![sealed_payload, id, payload_kind.as_i64()],
        )?;
        Ok(())
    }

    /// Пометить строку `dead` из любого недоставленного состояния.
    /// В отличие от `outbox_mark_failed(id, None, _)`, не требует
    /// `status='in_flight'` — нужно для строк, оставшихся в `pending`
    /// после исчерпания pathfinder retries.
    ///
    /// AUDIT-4: a row the peer already proved (`delivered_*`) or one that
    /// never went on the wire (`local`) is left alone — a late verdict must
    /// not turn "delivered" into "not delivered".
    pub fn outbox_mark_dead(&self, id: i64, reason: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE outbox SET status = 'dead', last_error = ?1 WHERE id = ?2 \
             AND status NOT IN ('delivered_packet', 'delivered_lxmf', 'local')",
            params![reason, id],
        )?;
        Ok(())
    }

    /// PKT-F9: пометить строку `dead` — но ТОЛЬКО если она не принадлежит
    /// долговременной очереди 1-1. Возвращает `true`, если строка умерла.
    ///
    /// Нужен всем местам, где не сложилась ОДНА попытка передачи (LinkProof не
    /// пришёл, Resource-Link оборвался, ADV не собрался). Для одноразовой
    /// отправки такой исход честно терминален, для строки очереди — нет: у неё
    /// впереди `queue_ttl_secs` и повторы delivery-тика, и `dead` их отменял.
    /// Именно так включение propagation-ноды СНИЖАЛО надёжность: без ноды
    /// строка ждала возвращения адресата семь суток, с нодой — умирала через
    /// `RESOURCE_LINK_TTL` (10 с) от одного потерянного `LinkProof`.
    ///
    /// Условие стоит **в самом SQL** (как в `known_dest_forget_unverified`):
    /// строку очереди метод не убьёт, чей бы код его ни позвал. Собственный
    /// вердикт очереди — истечение её TTL — по-прежнему делается безусловным
    /// [`Store::outbox_mark_dead`], и это единственный путь такой строки в
    /// «не доставлено».
    ///
    /// Маркер принадлежности к очереди — `msg_hash IS NOT NULL`
    /// (см. `0020_delivery_retry.sql`): он ставится сразу, как только тело
    /// подписано, и до успешного шифрования.
    pub fn outbox_mark_dead_unless_queued(&self, id: i64, reason: &str) -> Result<bool> {
        let n = self.conn.execute(
            "UPDATE outbox SET status = 'dead', last_error = ?1 \
             WHERE id = ?2 AND msg_hash IS NULL",
            params![reason, id],
        )?;
        Ok(n > 0)
    }

    /// Resurrect: сбросить `in_flight` строки обратно в `pending`,
    /// выставив `next_attempt_at_ms = now_ms` (готовы к replay'у сразу).
    /// Вызывается на старте `node_loop` — restart нашего процесса
    /// прерывает доставки, но PROOF мог никогда не прийти.
    /// Возвращает число resurrected строк.
    ///
    /// MSGR-DELIVERY: строки с `msg_hash` (secure-очередь 1-1) НЕ трогаем —
    /// они остаются `in_flight` и принадлежат delivery-тику. Раньше их сюда
    /// затягивало, replay видел пустой `payload` и честно, но фатально
    /// помечал `dead` с причиной «lost-during-resolution»: единственный
    /// путь такого сообщения в «не доставлено» был перезапуск приложения.
    /// Их дедлайн уже в прошлом ⇒ delivery-тик подхватит и повторит сразу.
    pub fn outbox_resurrect_in_flight(&self, now_ms: i64) -> Result<usize> {
        let affected = self.conn.execute(
            "UPDATE outbox SET status = 'pending', next_attempt_at_ms = ?1 \
             WHERE status = 'in_flight' AND msg_hash IS NULL",
            params![now_ms],
        )?;
        Ok(affected)
    }

    /// Список `pending` строк с `next_attempt_at_ms <= now_ms`, без mutation
    /// статуса. Caller сам решает, какие промоутить (`outbox_promote_to_in_flight`).
    /// Используется для startup-replay и periodic re-send.
    pub fn outbox_list_pending(&self, now_ms: i64, limit: usize) -> Result<Vec<OutboxEntry>> {
        let raws: Vec<RawOutbox> = {
            let mut stmt = self.conn.prepare(&format!(
                "SELECT {OUTBOX_COLS} FROM outbox \
                 WHERE status = 'pending' AND next_attempt_at_ms <= ?1 \
                 ORDER BY next_attempt_at_ms ASC, id ASC \
                 LIMIT ?2"
            ))?;
            let rows = stmt
                .query_map(params![now_ms, limit as i64], row_to_raw)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        self.finalize_outbox_rows(raws)
    }

    /// Targeted promote: одна строка `pending` → `in_flight`, `attempts += 1`.
    /// Замена `outbox_claim_due(now_ms, N)` в местах, где caller точно знает,
    /// какую конкретно row он отправляет — нет случайных claim'ов соседних
    /// pending'ов. Возвращает `true` если переход состоялся.
    pub fn outbox_promote_to_in_flight(&self, id: i64) -> Result<bool> {
        let n = self.conn.execute(
            "UPDATE outbox SET status = 'in_flight', attempts = attempts + 1 \
             WHERE id = ?1 AND status = 'pending'",
            params![id],
        )?;
        Ok(n > 0)
    }

    /// MSGR-DELIVERY: promote `pending → in_flight` с явным дедлайном ACK'а.
    /// `next_attempt_at_ms` на in_flight-строке = момент, после которого
    /// отсутствие подтверждения считается потерей и строка возвращается в
    /// `pending` ([`Store::outbox_due_unacked`]). Переиспользует существующий
    /// индекс `idx_outbox_due(status, next_attempt_at_ms)` — отдельная колонка
    /// «когда улетело» не нужна.
    pub fn outbox_promote_to_in_flight_until(&self, id: i64, ack_deadline_ms: i64) -> Result<bool> {
        let n = self.conn.execute(
            "UPDATE outbox SET status = 'in_flight', attempts = attempts + 1, \
             next_attempt_at_ms = ?2 \
             WHERE id = ?1 AND status = 'pending'",
            params![id, ack_deadline_ms],
        )?;
        Ok(n > 0)
    }

    /// MSGR-DELIVERY: сохранить байты для повторной отправки secure-сообщения.
    ///
    /// `frame` = MLS `PrivateMessage` (выход `Session::encrypt`), `flags` =
    /// wrapper-флаги, `msg_hash` = `truncated_hash(lxmf_wire)` — ключ, по
    /// которому входящий delivery-ACK находит эту строку.
    ///
    /// **Намеренно НЕ sealed** (в отличие от `payload`/`content`): это уже
    /// шифротекст для peer'а, а «Досылка в фоне» обязана работать при
    /// запертом DEK. Поэтому метод не зовёт `seal_col` и не проверяет
    /// `self.locked` — он пишет только plain-колонки. См. `0020_delivery_retry.sql`.
    pub fn outbox_set_retry_frame(
        &self,
        id: i64,
        frame: &[u8],
        flags: u8,
        msg_hash: &[u8; 16],
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE outbox SET retry_frame = ?1, retry_flags = ?2, msg_hash = ?3 WHERE id = ?4",
            params![frame, i64::from(flags), &msg_hash[..], id],
        )?;
        Ok(())
    }

    /// MSGR-DELIVERY: пометить строку как принадлежащую secure-очереди.
    ///
    /// `msg_hash` известен сразу после сборки подписанного LXMF-wire — ДО
    /// шифрования, и записывать его надо именно тогда. Иначе сообщение,
    /// отправленное при мёртвом Link'е (адресат ушёл), до шифрования не
    /// доходит, остаётся с `msg_hash IS NULL` и потому невидимо для
    /// [`Store::outbox_has_unacked`] — announce вернувшегося адресата не
    /// поднимает сессию, и вся очередь к нему стоит до истечения TTL.
    pub fn outbox_set_msg_hash(&self, id: i64, msg_hash: &[u8; 16]) -> Result<()> {
        self.conn.execute(
            "UPDATE outbox SET msg_hash = ?1 WHERE id = ?2",
            params![&msg_hash[..], id],
        )?;
        Ok(())
    }

    /// MSGR-DELIVERY: байты для повтора. `None` = строки нет либо кадр не
    /// сохранён/сброшен (после rekey — тогда нужен re-encrypt из `content`,
    /// а он требует разблокированного DEK). Работает при locked-Store.
    pub fn outbox_retry_frame(&self, id: i64) -> Result<Option<(Vec<u8>, u8)>> {
        let row: Option<(Option<Vec<u8>>, Option<i64>)> = self
            .conn
            .query_row(
                "SELECT retry_frame, retry_flags FROM outbox WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(match row {
            Some((Some(frame), Some(flags))) => Some((frame, flags as u8)),
            _ => None,
        })
    }

    /// MSGR-DELIVERY: найти строку по `msg_hash` из входящего delivery-ACK.
    /// Возвращает `(id, send_id)` — `send_id` нужен, чтобы адресовать
    /// `SendReceipt` конкретному пузырю в UI. Статус-переход делает caller
    /// через [`Store::outbox_mark_delivered`] (он же гасит дубли ACK своим
    /// `WHERE status IN (...)`). Обе колонки plain ⇒ работает при locked-Store.
    ///
    /// `ACK-MATCHES-ROW-WITHOUT-CHECKING-SENDER`: поиск заскоплен на
    /// `dest_hash` — адресата строки. `msg_hash` сам по себе ключ НЕ
    /// авторизующий: он снимается с подписанного wire'а, и подтверждение от
    /// пира B без этого предиката закрывало строку очереди к пиру A. Тот же
    /// предикат снимает неадверсарный исход `LIMIT 1` — две строки к разным
    /// адресатам с одинаковым хэшем больше не конкурируют.
    pub fn outbox_by_msg_hash(
        &self,
        msg_hash: &[u8; 16],
        dest_hash: &[u8; ADDRESS_LEN],
    ) -> Result<Option<(i64, Option<String>)>> {
        let row = self
            .conn
            .query_row(
                "SELECT id, send_id FROM outbox WHERE msg_hash = ?1 AND dest_hash = ?2 \
                 ORDER BY id DESC LIMIT 1",
                params![&msg_hash[..], &dest_hash[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row)
    }

    /// MSGR-DELIVERY: сбросить сохранённые кадры всем неотправленным строкам
    /// к `dest_hash`. Зовётся при rotate secure-сессии (A-S4c2): старый
    /// шифротекст сделан прежним ratchet'ом и новой сессией не откроется —
    /// строка должна быть перешифрована из `content`. Возвращает число строк.
    pub fn outbox_clear_retry_frames(&self, dest_hash: [u8; ADDRESS_LEN]) -> Result<usize> {
        let n = self.conn.execute(
            "UPDATE outbox SET retry_frame = NULL, retry_flags = NULL \
             WHERE dest_hash = ?1 AND status IN ('pending', 'in_flight')",
            params![&dest_hash[..]],
        )?;
        Ok(n)
    }

    /// MSGR-DELIVERY: отложить следующую попытку, оставив строку `in_flight`.
    ///
    /// Именно так очередь и «тикает»: строка НЕ возвращается в `pending`, потому
    /// что `pending` принадлежит opportunistic-replay'ю, который отправил бы её
    /// пустой `payload` (fail-closed P1b) или деградировал бы 1-1 тело до
    /// classical. Растущий `attempts` даёт backoff, а `next_attempt_at_ms` —
    /// момент следующего захода. Только plain-колонки ⇒ работает при
    /// locked-Store.
    pub fn outbox_reschedule_unacked(&self, id: i64, next_attempt_at_ms: i64) -> Result<bool> {
        let n = self.conn.execute(
            "UPDATE outbox SET attempts = attempts + 1, next_attempt_at_ms = ?2 \
             WHERE id = ?1 AND status = 'in_flight'",
            params![id, next_attempt_at_ms],
        )?;
        Ok(n > 0)
    }

    /// Единица 12 («Избранное»): заметка себе. Строка выглядит как исходящее
    /// сообщение (чтобы `history`/`search_messages` показали её без единой
    /// новой выборки и без новой таблицы), но статус — [`Status::Local`],
    /// поэтому её не подберёт ни один двигатель очереди: `outbox_list_pending`
    /// и `claim_due` фильтруют `status = 'pending'`, redrive/resurrect —
    /// `'in_flight'`, а `outbox_revive_for_resend` дополнительно требует
    /// `msg_hash IS NOT NULL` (у заметки его нет и взяться ему неоткуда).
    ///
    /// `payload` пуст осознанно: колонка `NOT NULL`, а wire-байтов у заметки
    /// не существует — она никуда не ехала. Пустой blob честнее, чем
    /// сохранённый «как будто кадр».
    pub fn outbox_insert_local_note(
        &self,
        send_id: &str,
        dest_hash: [u8; ADDRESS_LEN],
        content: &[u8],
        now_ms: i64,
    ) -> Result<i64> {
        let sealed_payload = self.seal_col(cells::OUTBOX_PAYLOAD, &[])?;
        let sealed_content = self.seal_col(cells::OUTBOX_CONTENT, content)?;
        self.conn.execute(
            "INSERT INTO outbox (dest_hash, payload, status, attempts, created_at_ms, \
             next_attempt_at_ms, send_id, content, payload_kind) \
             VALUES (?1, ?2, 'local', 0, ?3, ?3, ?4, ?5, ?6)",
            params![
                &dest_hash[..],
                sealed_payload,
                now_ms,
                send_id,
                sealed_content,
                PayloadKind::Empty.as_i64(),
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Единица 12: удалить заметку по `send_id`. Гейт `status = 'local'` —
    /// не оптимизация, а предохранитель: тем же вызовом нельзя снести
    /// настоящее сообщение, даже если `send_id` пришёл чужой.
    pub fn outbox_delete_local(&self, send_id: &str) -> Result<bool> {
        let n = self.conn.execute(
            "DELETE FROM outbox WHERE send_id = ?1 AND status = 'local'",
            params![send_id],
        )?;
        Ok(n > 0)
    }

    /// `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`: строки, написанные при
    /// выключенных транспортах, старые → новые. Читает startup-drain узла.
    /// Порядок — порядок написания: пользователь ждёт свою переписку в том
    /// виде, в каком набирал её.
    pub fn outbox_list_awaiting_transport(&self, limit: usize) -> Result<Vec<OutboxEntry>> {
        let raws: Vec<RawOutbox> = {
            let mut stmt = self.conn.prepare(&format!(
                "SELECT {OUTBOX_COLS} FROM outbox \
                 WHERE status = 'awaiting_transport' \
                 ORDER BY created_at_ms ASC, id ASC \
                 LIMIT ?1"
            ))?;
            let rows = stmt
                .query_map(params![limit as i64], row_to_raw)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        self.finalize_outbox_rows(raws)
    }

    /// `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`: снять строку с ожидания —
    /// startup-drain забрал её содержимое и сейчас отправит обычным путём,
    /// который заведёт свою строку под тем же `send_id`.
    ///
    /// Удалять ДО отправки обязательно, а не после: индекс `send_id` уникален
    /// (`0002_send_id.sql`), поэтому вставка send-пути упёрлась бы в
    /// constraint и сообщение молча не ушло бы. Гейт `status =
    /// 'awaiting_transport'` — предохранитель того же рода, что у
    /// `outbox_delete_local`: этим вызовом нельзя снести настоящую строку
    /// очереди, даже придя с чужим `send_id`.
    pub fn outbox_drop_awaiting_transport(&self, send_id: &str) -> Result<bool> {
        let n = self.conn.execute(
            "DELETE FROM outbox WHERE send_id = ?1 AND status = 'awaiting_transport'",
            params![send_id],
        )?;
        Ok(n > 0)
    }

    /// MSGR-DELIVERY: ручной повтор — воскресить строку очереди по `send_id`.
    ///
    /// Строка возвращается в `in_flight` с дедлайном «сейчас», поэтому
    /// ближайший delivery-тик отправит её тем же путём, что и оригинал
    /// (сохранённый кадр либо пересборка). `send_id` при этом СОХРАНЯЕТСЯ —
    /// UI обновляет существующий пузырь, а не заводит второй; порядок и
    /// дедупликация тоже целы.
    ///
    /// `created_at_ms` сдвигается на «сейчас»: пользователь явно попросил
    /// отправить снова, и отсчитывать 7-дневный TTL от исходного момента
    /// значило бы для просроченного сообщения мгновенно вернуть «не
    /// доставлено». Возвращает `id` воскрешённой строки.
    ///
    /// `stored_on_node` из запрета НЕ исключён, и это решение, а не недосмотр:
    /// конверт лежит на ноде, но адресату не вручён, поэтому явную просьбу
    /// пользователя «отправить снова» запрещать нечем. Повторная заливка
    /// придёт на ноду тем же конвертом и вернётся `IngestOutcome::Duplicate`
    /// ⇒ вердикт `Accepted`, без второй записи в очереди ноды.
    pub fn outbox_revive_for_resend(&self, send_id: &str, now_ms: i64) -> Result<Option<i64>> {
        let n = self.conn.execute(
            "UPDATE outbox SET status = 'in_flight', next_attempt_at_ms = ?2, \
             created_at_ms = ?2, last_error = NULL \
             WHERE send_id = ?1 AND msg_hash IS NOT NULL \
             AND status NOT IN ('delivered_packet', 'delivered_lxmf')",
            params![send_id, now_ms],
        )?;
        if n == 0 {
            return Ok(None);
        }
        let id: Option<i64> = self
            .conn
            .query_row(
                "SELECT id FROM outbox WHERE send_id = ?1",
                params![send_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(id)
    }

    /// MSGR-DELIVERY: есть ли к пиру неподтверждённые сообщения. Нужен
    /// announce-обработчику: увидев вернувшегося пира, узел поднимает secure-
    /// сессию заново, иначе повтор упрётся в мёртвый Link и очередь простоит
    /// до следующего backoff'а впустую. Plain-колонки ⇒ работает при
    /// locked-Store.
    pub fn outbox_has_unacked(&self, dest_hash: [u8; ADDRESS_LEN]) -> Result<bool> {
        let n: i64 = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM outbox WHERE dest_hash = ?1 AND status = 'in_flight' \
             AND msg_hash IS NOT NULL)",
            params![&dest_hash[..]],
            |r| r.get(0),
        )?;
        Ok(n != 0)
    }

    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: have we ever written to this
    /// address ourselves?
    ///
    /// The prompt queue keeps most of its room for senders the user chose to
    /// talk to, and this row is the predicate for "chose". It cannot be
    /// forged at any price, because the only thing that creates it is the
    /// victim's own outgoing message — which is what separates it from
    /// everything else that looks like acquaintance: a PQ bundle or an inbox
    /// row costs the flooder one announce or one message.
    ///
    /// Reads the same `(outbox, dest_hash)` pair that [`Store::forget_contact`]
    /// deletes, so forgetting a contact also forgets that he was known here.
    /// Plain column ⇒ works while the Store is locked.
    pub fn outbox_has_any_to(&self, dest_hash: &[u8; ADDRESS_LEN]) -> Result<bool> {
        let n: i64 = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM outbox WHERE dest_hash = ?1)",
            params![&dest_hash[..]],
            |r| r.get(0),
        )?;
        Ok(n != 0)
    }

    /// MSGR-DELIVERY: пир снова в сети — сделать все его неподтверждённые
    /// строки готовыми к отправке прямо сейчас. `attempts` НЕ трогаем: это
    /// не новая попытка, а перенос уже запланированной на «сейчас», и накрутка
    /// счётчика раздула бы backoff за каждый announce пира.
    /// Только plain-колонки ⇒ работает при locked-Store.
    pub fn outbox_redrive_unacked(
        &self,
        dest_hash: [u8; ADDRESS_LEN],
        now_ms: i64,
    ) -> Result<usize> {
        let n = self.conn.execute(
            "UPDATE outbox SET next_attempt_at_ms = ?2 \
             WHERE dest_hash = ?1 AND status = 'in_flight' AND next_attempt_at_ms > ?2",
            params![&dest_hash[..], now_ms],
        )?;
        Ok(n)
    }

    /// PKT-F19: то же, но ТОЛЬКО для строк, уже проваливших хотя бы один
    /// дедлайн — тех, что стоят на backoff'е (30 с → 60 с → … → час).
    ///
    /// Отличие от [`Store::outbox_redrive_unacked`] держит инвариант «ACK-окно
    /// неприкосновенно». Зовётся в момент появления сессии, а он бывает и
    /// возобновлением (`restore_established`) сессии с пиром, которому мы
    /// только что отправляли: у таких строк дедлайн ACK'а ещё не истёк, и
    /// безусловный перенос на «сейчас» отправил бы их вторым экземпляром.
    /// Замер: на mesh-4 из `topology_sim::same_seed_same_counts` это давало
    /// 27 приёмов на 20 доставок.
    ///
    /// `attempts` = 1 сразу после promote (первая отправка), ≥ 2 — после
    /// первого пропущенного дедлайна ([`Store::outbox_reschedule_unacked`]).
    /// Отсюда строгое `> 1`.
    pub fn outbox_redrive_retried(
        &self,
        dest_hash: [u8; ADDRESS_LEN],
        now_ms: i64,
    ) -> Result<usize> {
        let n = self.conn.execute(
            "UPDATE outbox SET next_attempt_at_ms = ?2 \
             WHERE dest_hash = ?1 AND status = 'in_flight' AND next_attempt_at_ms > ?2 \
               AND attempts > 1",
            params![&dest_hash[..], now_ms],
        )?;
        Ok(n)
    }

    /// MSGR-DELIVERY: `in_flight`-строки, чей ACK-дедлайн истёк. Lite-выборка
    /// (только plain-колонки) ⇒ работает при locked-Store, в отличие от
    /// [`Store::outbox_claim_due`]. Caller решает: повтор с backoff'ом или
    /// `dead` по истечении TTL очереди.
    pub fn outbox_due_unacked(&self, now_ms: i64, limit: usize) -> Result<Vec<UnackedRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, dest_hash, attempts, created_at_ms, send_id, retry_frame IS NOT NULL, \
             payload_kind \
             FROM outbox \
             WHERE status = 'in_flight' AND next_attempt_at_ms <= ?1 \
             ORDER BY next_attempt_at_ms ASC, id ASC \
             LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![now_ms, limit as i64], |row| {
                let dest_blob: Vec<u8> = row.get(1)?;
                let dest_hash: [u8; ADDRESS_LEN] = dest_blob.try_into().map_err(|v: Vec<u8>| {
                    rusqlite::Error::FromSqlConversionFailure(
                        1,
                        rusqlite::types::Type::Blob,
                        format!("dest_hash: expected {ADDRESS_LEN} bytes, got {}", v.len()).into(),
                    )
                })?;
                Ok(UnackedRow {
                    id: row.get(0)?,
                    dest_hash,
                    attempts: row.get::<_, i64>(2)? as u32,
                    created_at_ms: row.get(3)?,
                    send_id: row.get(4)?,
                    has_retry_frame: row.get(5)?,
                    payload_kind: payload_kind_at(row, 6)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Атомарно забрать N сообщений готовых к отправке и пометить in_flight (inc attempts).
    pub fn outbox_claim_due(&mut self, now_ms: i64, limit: usize) -> Result<Vec<OutboxEntry>> {
        // SEC-9: гейт на входе — free fns crate::{seal,open}_with не различают
        // locked vs legacy, поэтому проверяем тут перед tx (иначе locked-Store
        // вернул бы ciphertext-as-plaintext и сломал outbox row'ы).
        if self.locked {
            return Err(crate::StoreError::Locked);
        }
        // `dek` берём borrow'ом ДО tx (disjoint-field-borrow с
        // self.conn): `tx` берёт `&mut self.conn`, `&self`-методы
        // (`open_col`/`seal_col`) внутри недоступны → используем
        // free-fns `crate::{open,seal}_with` с `Option<&[u8;32]>`.
        let dek: Option<&[u8; 32]> = self.dek.as_deref();
        let tx = self.conn.transaction()?;
        let raws: Vec<RawOutbox> = {
            let mut stmt = tx.prepare(&format!(
                "SELECT {OUTBOX_COLS} FROM outbox \
                 WHERE status = 'pending' AND next_attempt_at_ms <= ?1 \
                 ORDER BY next_attempt_at_ms ASC, id ASC \
                 LIMIT ?2"
            ))?;
            let rows = stmt
                .query_map(params![now_ms, limit as i64], row_to_raw)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        let mut entries = Vec::with_capacity(raws.len());
        for raw in raws {
            let (payload, pl) = crate::open_with(dek, cells::OUTBOX_PAYLOAD, &raw.payload)?;
            let (content, cl) = match &raw.content {
                Some(c) => {
                    let (p, l) = crate::open_with(dek, cells::OUTBOX_CONTENT, c)?;
                    (Some(p), l)
                }
                None => (None, false),
            };
            let (title, tl) = match &raw.title {
                Some(t) => {
                    let (p, l) = crate::open_with(dek, cells::OUTBOX_TITLE, t)?;
                    (Some(p), l)
                }
                None => (None, false),
            };
            let (reply_quote, ql) = match &raw.reply_quote {
                Some(q) => {
                    let (p, l) = crate::open_with(dek, cells::OUTBOX_REPLY_QUOTE, q)?;
                    (Some(p), l)
                }
                None => (None, false),
            };
            let id = raw.id;
            // Миграция legacy-строки — в ЭТОЙ ЖЕ транзакции (атомарно
            // вместе со status-переходом; tmp+rename S2 не нужен — БД-движок).
            if (pl || cl || tl || ql) && dek.is_some() {
                tx.execute(
                    "UPDATE outbox SET payload = ?1, content = ?2, title = ?3, reply_quote = ?4 WHERE id = ?5",
                    params![
                        crate::seal_with(dek, cells::OUTBOX_PAYLOAD, &payload),
                        content.as_deref().map(|c| crate::seal_with(dek, cells::OUTBOX_CONTENT, c)),
                        title.as_deref().map(|t| crate::seal_with(dek, cells::OUTBOX_TITLE, t)),
                        reply_quote.as_deref().map(|q| crate::seal_with(dek, cells::OUTBOX_REPLY_QUOTE, q)),
                        id
                    ],
                )?;
            }
            tx.execute(
                "UPDATE outbox SET status = 'in_flight', attempts = attempts + 1 WHERE id = ?1",
                params![id],
            )?;
            entries.push(OutboxEntry {
                id,
                dest_hash: raw.dest_hash,
                payload,
                payload_kind: raw.payload_kind,
                status: Status::InFlight,
                attempts: raw.attempts + 1,
                created_at_ms: raw.created_at_ms,
                next_attempt_at_ms: raw.next_attempt_at_ms,
                last_error: raw.last_error,
                send_id: raw.send_id,
                content,
                title,
                reply_quote,
                lxmf_timestamp_f64: raw.lxmf_timestamp_f64,
                read_at_ms: raw.read_at_ms,
                reaction_mine_emoji: crate::open_text_with(
                    dek,
                    cells::OUTBOX_REACTION_MINE,
                    raw.reaction_mine_emoji,
                )?,
                reaction_mine_at_ms: raw.reaction_mine_at_ms,
                reaction_theirs_emoji: crate::open_text_with(
                    dek,
                    cells::OUTBOX_REACTION_THEIRS,
                    raw.reaction_theirs_emoji,
                )?,
                reaction_theirs_at_ms: raw.reaction_theirs_at_ms,
                // MSGR-EDITDEL (v12): outbox_claim_due — pending → in-flight
                // path, edit/deleted state не релевантен (отправляем оригинал).
                // Carrying through для consistent OutboxEntry shape.
                edit_content: None,
                edit_at_ms: raw.edit_at_ms,
                deleted_at_ms: raw.deleted_at_ms,
                // v17: claim_due — send-replay; вложение едет в готовом
                // `payload` (wire), отдельные поля не нужны (как edit_content).
                image_bytes: None,
                image_type: None,
                file_name: None,
                file_bytes: None,
                image_size: None,
                file_size: None,
                expires_at_ms: None,
                // Отметку НЕ снимаем на взятии попытки, хотя соблазн есть.
                // Снятие здесь дало бы окно между «попытка началась» и
                // «офлайн-плечо снова отказало» — короткое, но того же рода
                // враньё, что и чинит слайс. Снимает её ровно один переход:
                // hand-off собрался (`outbox_clear_waiting_peer`).
                waiting_peer_since_ms: raw.waiting_peer_since_ms,
            });
        }
        tx.commit()?;
        Ok(entries)
    }

    /// PROD-STORE-RETENTION: оставить только `keep_last_n` самых свежих строк
    /// outbox (по `created_at_ms` DESC, tie-break по `id`), остальные удалить.
    /// Глобально — простой cap на рост таблицы. `keep_last_n <= 0` удаляет всё,
    /// кроме очереди.
    ///
    /// AUDIT-4: rows still waiting to go out (`pending`, `in_flight`,
    /// `awaiting_transport`) are never deleted here — the cap is for history.
    /// The queue is bounded by its own TTL verdict, which turns them `dead`.
    /// Возвращает число удалённых строк. FK `proof_index.outbox_id` каскадит
    /// (ON DELETE CASCADE). Called by the node's retention tick
    /// (`node/ticks.rs`, `MESSAGE_RETENTION_KEEP_LAST`).
    pub fn outbox_gc(&self, keep_last_n: i64) -> Result<usize> {
        let affected = self.conn.execute(
            "DELETE FROM outbox \
             WHERE status NOT IN ('pending', 'in_flight', 'awaiting_transport') \
               AND id NOT IN ( \
                 SELECT id FROM outbox ORDER BY created_at_ms DESC, id DESC LIMIT ?1 \
             )",
            params![keep_last_n.max(0)],
        )?;
        Ok(affected)
    }

    /// PROOF получен — фиксируем уровень доставки.
    pub fn outbox_mark_delivered(&self, id: i64, kind: ProofKind) -> Result<()> {
        let new_status = match kind {
            ProofKind::Packet => Status::DeliveredPacket,
            ProofKind::Lxmf => Status::DeliveredLxmf,
        };
        // Apex: только повышаем уровень; не откатываемся (например LXMF после Packet — OK,
        // Packet после LXMF — игнор через WHERE-clause).
        let allowed_prev: &[&str] = match kind {
            ProofKind::Packet => &["in_flight"],
            ProofKind::Lxmf => &["in_flight", "delivered_packet"],
        };
        let placeholders = allowed_prev
            .iter()
            .enumerate()
            .map(|(i, _)| format!("?{}", i + 3))
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "UPDATE outbox SET status = ?1 WHERE id = ?2 AND status IN ({})",
            placeholders
        );
        let mut p: Vec<rusqlite::types::Value> = vec![
            rusqlite::types::Value::Text(new_status.as_str().into()),
            rusqlite::types::Value::Integer(id),
        ];
        for s in allowed_prev {
            p.push(rusqlite::types::Value::Text((*s).into()));
        }
        let p_refs: Vec<&dyn rusqlite::ToSql> =
            p.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
        self.conn.execute(&sql, p_refs.as_slice())?;
        Ok(())
    }

    /// `PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF`: propagation-нода сказала
    /// `Accepted` — конверт на хранении. Отдельный вызов, а НЕ третий
    /// `ProofKind`: proof'а здесь нет вовсе, есть прикладной вердикт, и
    /// смешать их значило бы вернуть ту же ложь другим именем.
    ///
    /// `in_flight` — единственный допустимый предыдущий статус: строка,
    /// доехавшая до `delivered_*` прямым путём, вердиктом ноды понижена быть
    /// не может (перекрёстных сцен нет, но SQL держит инвариант сам).
    /// Возвращает `true`, если строка действительно перешла.
    pub fn outbox_mark_stored_on_node(&self, id: i64) -> Result<bool> {
        let n = self.conn.execute(
            "UPDATE outbox SET status = 'stored_on_node' WHERE id = ?1 AND status = 'in_flight'",
            params![id],
        )?;
        Ok(n > 0)
    }

    /// Send failed: вернуть в pending для retry, или mark dead если `None`.
    pub fn outbox_mark_failed(
        &self,
        id: i64,
        next_attempt_at_ms: Option<i64>,
        error: &str,
    ) -> Result<()> {
        match next_attempt_at_ms {
            Some(t) => {
                self.conn.execute(
                    "UPDATE outbox SET status = 'pending', next_attempt_at_ms = ?1, last_error = ?2 \
                     WHERE id = ?3 AND status = 'in_flight'",
                    params![t, error, id],
                )?;
            }
            None => {
                self.conn.execute(
                    "UPDATE outbox SET status = 'dead', last_error = ?1 \
                     WHERE id = ?2 AND status = 'in_flight'",
                    params![error, id],
                )?;
            }
        }
        Ok(())
    }

    pub fn outbox_get(&self, id: i64) -> Result<Option<OutboxEntry>> {
        let raw = self
            .conn
            .query_row(
                &format!("SELECT {OUTBOX_COLS} FROM outbox WHERE id = ?1"),
                params![id],
                row_to_raw,
            )
            .optional()?;
        Ok(self
            .finalize_outbox_rows(raw.into_iter().collect())?
            .into_iter()
            .next())
    }

    /// Все исходящие строки (любой статус), старые → новые. Для history-readback
    /// на старте Android. Legacy строки без plaintext (`content IS NULL`,
    /// schema < v3) исключены — их текст невосстановим.
    pub fn outbox_list(&self, limit: usize) -> Result<Vec<OutboxEntry>> {
        // content sealed = НЕ NULL blob → `content IS NOT NULL` всё ещё
        // корректно исключает legacy <v3 (там content реально NULL).
        let raws: Vec<RawOutbox> = {
            // HISTORY-OUTBOX-CAP-KEEPS-OLDEST: кап обязан оставлять СВЕЖЕЕ.
            // Плоский `ORDER BY created_at_ms ASC LIMIT ?1` резал таблицу с
            // другого конца, чем `inbox_list_lite` (`DESC`): при упёртом капе
            // лента показывала первые сообщения переписки, а последние
            // становились невидимыми. Внутренний срез берёт свежие, внешний
            // возвращает их в документированном порядке «старые → новые» —
            // контракт функции при этом не меняется.
            let mut stmt = self.conn.prepare(&format!(
                "SELECT * FROM ( \
                     SELECT {OUTBOX_COLS} FROM outbox \
                     WHERE content IS NOT NULL \
                     ORDER BY created_at_ms DESC, id DESC \
                     LIMIT ?1 \
                 ) ORDER BY created_at_ms ASC, id ASC"
            ))?;
            let rows = stmt
                .query_map(params![limit as i64], row_to_raw)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        self.finalize_outbox_rows(raws)
    }

    /// PROD-ANDROID-ATTACH-RAM: как [`Store::outbox_list`], но БЕЗ blob-
    /// вложений — `image_bytes`/`file_bytes` остаются `None`, `image_size`/
    /// `file_size` несут `length(...)`. `history()` (min-ffi) использует этот
    /// вариант: байты исходящих картинок/файлов больше не держатся в RAM,
    /// грузятся лениво через [`Store::outbox_get_attachment`]. `payload`/
    /// `content`/`title` decrypt + legacy-миграция — как в full-варианте.
    pub fn outbox_list_lite(&self, limit: usize) -> Result<Vec<OutboxEntry>> {
        let raws: Vec<RawOutbox> = {
            // HISTORY-OUTBOX-CAP-KEEPS-OLDEST — см. `outbox_list`.
            let mut stmt = self.conn.prepare(
                "SELECT * FROM ( \
                 SELECT id, dest_hash, payload, status, attempts, created_at_ms, next_attempt_at_ms, last_error, send_id, content, title, reply_quote, lxmf_timestamp_f64, read_at_ms, CAST(reaction_mine_emoji AS BLOB), reaction_mine_at_ms, CAST(reaction_theirs_emoji AS BLOB), reaction_theirs_at_ms, edit_content, edit_at_ms, deleted_at_ms, CAST(image_type AS BLOB), file_name, length(image_bytes), length(file_bytes), waiting_peer_since_ms, payload_kind \
                 FROM outbox \
                 WHERE content IS NOT NULL \
                 ORDER BY created_at_ms DESC, id DESC \
                 LIMIT ?1 \
             ) ORDER BY created_at_ms ASC, id ASC",
            )?;
            let rows = stmt
                .query_map(params![limit as i64], row_to_raw_lite)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        self.finalize_outbox_rows(raws)
    }

    /// `OFFLINE-WAIT-NOT-DURABLE`: отметить строку как ждущую адресата.
    ///
    /// Идемпотентна и НЕ переписывает уже стоящую отметку (`IS NULL` в
    /// `WHERE`): офлайн-плечо отказывает на каждом тике, и перезапись
    /// превращала бы «ждём с 14:03» в «ждём с сейчас» — то есть в
    /// «ждём нисколько», навсегда.
    pub fn outbox_mark_waiting_peer(&self, id: i64, now_ms: i64) -> Result<bool> {
        let n = self.conn.execute(
            "UPDATE outbox SET waiting_peer_since_ms = ?1 \
             WHERE id = ?2 AND waiting_peer_since_ms IS NULL",
            params![now_ms, id],
        )?;
        Ok(n > 0)
    }

    /// `OFFLINE-WAIT-NOT-DURABLE`: снять отметку ожидания.
    ///
    /// Единственный переход, который обязан её снять, — «hand-off теперь
    /// собирается»: строка остаётся нетерминальной, поэтому оставленная
    /// отметка продолжила бы говорить «ждём адресата» у письма, которое уже
    /// поехало. Все прочие выходы из ожидания терминальны, и их отсекает
    /// чтение по ПАРЕ (статус + отметка), а не эта функция.
    pub fn outbox_clear_waiting_peer(&self, id: i64) -> Result<bool> {
        let n = self.conn.execute(
            "UPDATE outbox SET waiting_peer_since_ms = NULL WHERE id = ?1",
            params![id],
        )?;
        Ok(n > 0)
    }

    /// PROD-ANDROID-ATTACH-RAM: лениво загрузить байты вложения ОДНОЙ outbox-
    /// строки по ключу `(dest_hash, lxmf_timestamp_f64)`. Зеркало
    /// [`Store::inbox_get_attachment`]. `None` если строки нет.
    pub fn outbox_get_attachment(
        &self,
        dest_hash: [u8; ADDRESS_LEN],
        lxmf_ts: f64,
    ) -> Result<Option<crate::inbox::AttachmentRow>> {
        use rusqlite::OptionalExtension;
        let sealed = self
            .conn
            .query_row(
                "SELECT image_bytes, CAST(image_type AS BLOB), file_name, file_bytes FROM outbox \
                 WHERE dest_hash = ?1 AND lxmf_timestamp_f64 = ?2 LIMIT 1",
                params![&dest_hash[..], lxmf_ts],
                |r| {
                    Ok(crate::inbox::SealedAttach {
                        image_bytes: r.get(0)?,
                        image_type: r.get(1)?,
                        file_name: r.get(2)?,
                        file_bytes: r.get(3)?,
                    })
                },
            )
            .optional()?;
        match sealed {
            Some(s) => Ok(Some(self.open_attachment(cells::OUTBOX_ATTACH, s)?)),
            None => Ok(None),
        }
    }

    // ── SEC-1 Tier-2 S4b: outbox at-rest decrypt/migrate helpers ──────────

    /// Расшифровать `payload`/`content`/`title`/`reply_quote`. `was_legacy=true`
    /// если хоть одна была plaintext при заданном DEK (→ caller мигрирует).
    /// Битый sealed-blob → `StoreError::Decrypt` (loud, как S2/S3).
    fn decrypt_outbox(&self, raw: RawOutbox) -> Result<(OutboxEntry, bool)> {
        let (payload, pl) = self.open_col(cells::OUTBOX_PAYLOAD, &raw.payload)?;
        let (content, cl) = match &raw.content {
            Some(c) => {
                let (p, l) = self.open_col(cells::OUTBOX_CONTENT, c)?;
                (Some(p), l)
            }
            None => (None, false),
        };
        let (title, tl) = match &raw.title {
            Some(t) => {
                let (p, l) = self.open_col(cells::OUTBOX_TITLE, t)?;
                (Some(p), l)
            }
            None => (None, false),
        };
        let (reply_quote, ql) = match &raw.reply_quote {
            Some(q) => {
                let (p, l) = self.open_col(cells::OUTBOX_REPLY_QUOTE, q)?;
                (Some(p), l)
            }
            None => (None, false),
        };
        // MSGR-EDITDEL (v12): edit_content sealed под тем же DEK; legacy
        // (pre-v12) → NULL, distillation тривиальна.
        let edit_content = match &raw.edit_content {
            Some(eb) => Some(self.open_col_sealed_only(cells::OUTBOX_EDIT_CONTENT, eb)?),
            None => None,
        };
        // MSGR-ATTACH/FILE persist (v17): sealed-колонки unseal'ятся как
        // edit_content — и так же требуют печати (post-SEC-1 колонки,
        // `STORE-ACCEPTS-UNSEALED-BLOBS`); re-seal на диск не делаем.
        let image_bytes = match &raw.image_bytes {
            Some(b) => Some(self.open_col_sealed_only(cells::OUTBOX_IMAGE_BYTES, b)?),
            None => None,
        };
        let file_name = match &raw.file_name {
            Some(b) => Some(self.open_col_sealed_only(cells::OUTBOX_FILE_NAME, b)?),
            None => None,
        };
        let file_bytes = match &raw.file_bytes {
            Some(b) => Some(self.open_col_sealed_only(cells::OUTBOX_FILE_BYTES, b)?),
            None => None,
        };
        // PROD-ANDROID-ATTACH-RAM: lite-путь даёт размер из length(); full-путь
        // — из длины загруженного blob. Вычисляем ДО move в литерал.
        let image_size = raw
            .image_size
            .map(|n| n as u32)
            .or_else(|| image_bytes.as_ref().map(|b| b.len() as u32));
        let file_size = raw
            .file_size
            .map(|n| n as u32)
            .or_else(|| file_bytes.as_ref().map(|b| b.len() as u32));
        Ok((
            OutboxEntry {
                id: raw.id,
                dest_hash: raw.dest_hash,
                payload,
                payload_kind: raw.payload_kind,
                status: raw.status,
                attempts: raw.attempts,
                created_at_ms: raw.created_at_ms,
                next_attempt_at_ms: raw.next_attempt_at_ms,
                last_error: raw.last_error,
                send_id: raw.send_id,
                content,
                title,
                reply_quote,
                lxmf_timestamp_f64: raw.lxmf_timestamp_f64,
                read_at_ms: raw.read_at_ms,
                reaction_mine_emoji: self
                    .open_text(cells::OUTBOX_REACTION_MINE, raw.reaction_mine_emoji)?,
                reaction_mine_at_ms: raw.reaction_mine_at_ms,
                reaction_theirs_emoji: self
                    .open_text(cells::OUTBOX_REACTION_THEIRS, raw.reaction_theirs_emoji)?,
                reaction_theirs_at_ms: raw.reaction_theirs_at_ms,
                edit_content,
                edit_at_ms: raw.edit_at_ms,
                deleted_at_ms: raw.deleted_at_ms,
                image_bytes,
                image_type: self.open_text(cells::OUTBOX_IMAGE_TYPE, raw.image_type)?,
                file_name,
                file_bytes,
                image_size,
                file_size,
                expires_at_ms: raw.expires_at_ms,
                waiting_peer_since_ms: raw.waiting_peer_since_ms,
            },
            pl || cl || tl || ql,
        ))
    }

    /// Re-seal legacy outbox-строки in-place через `self.conn` (миграция).
    /// НЕ для `outbox_claim_due` — там свой активный `tx` (re-seal инлайн).
    fn migrate_outbox(&self, e: &OutboxEntry) -> Result<()> {
        // SEC-9: pre-seal — params!-макрос не пробрасывает `?`. Locked ⇒
        // Err(Locked) на первом же seal_col.
        let sealed_payload = self.seal_col(cells::OUTBOX_PAYLOAD, &e.payload)?;
        let sealed_content: Option<Vec<u8>> = match e.content.as_deref() {
            Some(c) => Some(self.seal_col(cells::OUTBOX_CONTENT, c)?),
            None => None,
        };
        let sealed_title: Option<Vec<u8>> = match e.title.as_deref() {
            Some(t) => Some(self.seal_col(cells::OUTBOX_TITLE, t)?),
            None => None,
        };
        let sealed_quote: Option<Vec<u8>> = match e.reply_quote.as_deref() {
            Some(q) => Some(self.seal_col(cells::OUTBOX_REPLY_QUOTE, q)?),
            None => None,
        };
        self.conn.execute(
            "UPDATE outbox SET payload = ?1, content = ?2, title = ?3, reply_quote = ?4 WHERE id = ?5",
            params![sealed_payload, sealed_content, sealed_title, sealed_quote, e.id],
        )?;
        Ok(())
    }

    /// Decrypt + (DEK && legacy) → мигрировать набор сырых строк через
    /// `self.conn`. DRY для get/get_by_send_id/list/list_pending.
    fn finalize_outbox_rows(&self, raws: Vec<RawOutbox>) -> Result<Vec<OutboxEntry>> {
        let mut out = Vec::with_capacity(raws.len());
        for raw in raws {
            let (e, was_legacy) = self.decrypt_outbox(raw)?;
            if was_legacy && self.dek.is_some() {
                self.migrate_outbox(&e)?;
            }
            out.push(e);
        }
        Ok(out)
    }
}

/// Сырая outbox-строка как лежит в БД (`payload`/`content`/`title` ещё
/// sealed/legacy, не распечатаны). SEC-1 Tier-2 S4b: расшифровка вынесена
/// в [`Store::decrypt_outbox`] (нужен `&self` для DEK), `row_to_raw` —
/// чистый column-extract без крипто (используется во всех 5 read-методах).
struct RawOutbox {
    id: i64,
    dest_hash: [u8; ADDRESS_LEN],
    payload: Vec<u8>,
    payload_kind: PayloadKind,
    status: Status,
    attempts: u32,
    created_at_ms: i64,
    next_attempt_at_ms: i64,
    last_error: Option<String>,
    send_id: Option<String>,
    content: Option<Vec<u8>>,
    title: Option<Vec<u8>>,
    reply_quote: Option<Vec<u8>>,
    lxmf_timestamp_f64: Option<f64>,
    read_at_ms: Option<i64>,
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
    /// PROD-ANDROID-ATTACH-RAM: `length(image_bytes)`/`length(file_bytes)` —
    /// заполняет ТОЛЬКО lite-closure (`row_to_raw_lite`); full `row_to_raw`
    /// ставит `None`, размер деривится из blob в `decrypt_outbox`.
    image_size: Option<i64>,
    file_size: Option<i64>,
    /// MSGR-EPHEMERAL / MSGR-DELIVERY: момент истечения своей копии. Читается
    /// (индекс 25 — добавлен в КОНЕЦ `OUTBOX_COLS`, прежние не сдвинулись),
    /// чтобы повтор отправки мог восстановить исходный `ttl_secs` и собрать
    /// байт-идентичный wire.
    expires_at_ms: Option<i64>,
    /// `OFFLINE-WAIT-NOT-DURABLE`: см. [`OutboxEntry::waiting_peer_since_ms`].
    waiting_peer_since_ms: Option<i64>,
}

fn row_to_raw(row: &rusqlite::Row) -> rusqlite::Result<RawOutbox> {
    let dest_blob: Vec<u8> = row.get(1)?;
    let dest_hash: [u8; ADDRESS_LEN] = dest_blob.try_into().map_err(|v: Vec<u8>| {
        rusqlite::Error::FromSqlConversionFailure(
            1,
            rusqlite::types::Type::Blob,
            format!("dest_hash: expected {ADDRESS_LEN} bytes, got {}", v.len()).into(),
        )
    })?;
    let status_str: String = row.get(3)?;
    let status = Status::parse(&status_str).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Text,
            format!("unknown outbox status: {:?}", status_str).into(),
        )
    })?;
    Ok(RawOutbox {
        id: row.get(0)?,
        dest_hash,
        payload: row.get(2)?,
        status,
        attempts: row.get::<_, i64>(4)? as u32,
        created_at_ms: row.get(5)?,
        next_attempt_at_ms: row.get(6)?,
        last_error: row.get(7)?,
        send_id: row.get(8)?,
        content: row.get(9)?,
        title: row.get(10)?,
        reply_quote: row.get(11)?,
        lxmf_timestamp_f64: row.get(12)?,
        read_at_ms: row.get(13)?,
        reaction_mine_emoji: row.get(14)?,
        reaction_mine_at_ms: row.get(15)?,
        reaction_theirs_emoji: row.get(16)?,
        reaction_theirs_at_ms: row.get(17)?,
        edit_content: row.get(18)?,
        edit_at_ms: row.get(19)?,
        deleted_at_ms: row.get(20)?,
        image_bytes: row.get(21)?,
        image_type: row.get(22)?,
        file_name: row.get(23)?,
        file_bytes: row.get(24)?,
        image_size: None,
        file_size: None,
        expires_at_ms: row.get(25)?,
        waiting_peer_since_ms: row.get(26)?,
        payload_kind: payload_kind_at(row, 27)?,
    })
}

/// `OUTBOX-PAYLOAD-KIND`: decode the stored kind. An unknown integer is a
/// loud conversion error, exactly like an unknown `status` string — guessing a
/// kind is the defect this column exists to remove.
fn payload_kind_at(row: &rusqlite::Row, idx: usize) -> rusqlite::Result<PayloadKind> {
    let stored: i64 = row.get(idx)?;
    PayloadKind::from_i64(stored).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            idx,
            rusqlite::types::Type::Integer,
            format!("unknown outbox payload_kind: {stored}").into(),
        )
    })
}

/// PROD-ANDROID-ATTACH-RAM: lite column-extract — БЕЗ blob-колонок
/// `image_bytes`/`file_bytes` (последние не выбираются), вместо них
/// `length(...)` в `image_size`/`file_size`. `file_name`/`image_type`/
/// `payload`/`content` остаются (малые либо требуются для decrypt/migrate).
/// Колонки 0..20 идентичны `row_to_raw`; 21=image_type, 22=file_name,
/// 23=length(image_bytes), 24=length(file_bytes), 25=waiting_peer_since_ms,
/// 26=payload_kind.
fn row_to_raw_lite(row: &rusqlite::Row) -> rusqlite::Result<RawOutbox> {
    let dest_blob: Vec<u8> = row.get(1)?;
    let dest_hash: [u8; ADDRESS_LEN] = dest_blob.try_into().map_err(|v: Vec<u8>| {
        rusqlite::Error::FromSqlConversionFailure(
            1,
            rusqlite::types::Type::Blob,
            format!("dest_hash: expected {ADDRESS_LEN} bytes, got {}", v.len()).into(),
        )
    })?;
    let status_str: String = row.get(3)?;
    let status = Status::parse(&status_str).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Text,
            format!("unknown outbox status: {:?}", status_str).into(),
        )
    })?;
    Ok(RawOutbox {
        id: row.get(0)?,
        dest_hash,
        payload: row.get(2)?,
        status,
        attempts: row.get::<_, i64>(4)? as u32,
        created_at_ms: row.get(5)?,
        next_attempt_at_ms: row.get(6)?,
        last_error: row.get(7)?,
        send_id: row.get(8)?,
        content: row.get(9)?,
        title: row.get(10)?,
        reply_quote: row.get(11)?,
        lxmf_timestamp_f64: row.get(12)?,
        read_at_ms: row.get(13)?,
        reaction_mine_emoji: row.get(14)?,
        reaction_mine_at_ms: row.get(15)?,
        reaction_theirs_emoji: row.get(16)?,
        reaction_theirs_at_ms: row.get(17)?,
        edit_content: row.get(18)?,
        edit_at_ms: row.get(19)?,
        deleted_at_ms: row.get(20)?,
        image_type: row.get(21)?,
        file_name: row.get(22)?,
        image_bytes: None,
        file_bytes: None,
        image_size: row.get(23)?,
        file_size: row.get(24)?,
        // Lite-путь обслуживает список истории — срок истечения ему не нужен
        // (его читает только повтор отправки, а тот идёт полным `outbox_get`).
        expires_at_ms: None,
        // А эта отметка lite-пути НУЖНА: именно он обслуживает историю чата,
        // ради пузыря которой колонка и заведена.
        waiting_peer_since_ms: row.get(25)?,
        payload_kind: payload_kind_at(row, 26)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_and_get() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .outbox_insert([0x11; ADDRESS_LEN], b"hello", 1000)
            .unwrap();
        assert_eq!(id, 1);
        let e = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.dest_hash, [0x11; ADDRESS_LEN]);
        assert_eq!(e.payload, b"hello");
        assert_eq!(e.status, Status::Pending);
        assert_eq!(e.attempts, 0);
        assert_eq!(e.next_attempt_at_ms, 1000);
    }

    /// MSGR-DELIVERY: ядро фоновой досылки — retry-кадр кладётся и читается
    /// при ЗАПЕРТОМ device-DEK. Именно это отличает его от `payload`, который
    /// sealed и при locked-Store недоступен (`Err(Locked)`).
    #[test]
    fn retry_frame_roundtrips_while_store_locked() {
        let mut store = Store::open_in_memory().unwrap();
        store.unlock([7u8; 32]);
        let id = store
            .outbox_insert([1; ADDRESS_LEN], b"plain payload", 1000)
            .unwrap();
        store
            .outbox_set_retry_frame(id, b"mls-ciphertext", 0b0000_0010, &[0xAB; 16])
            .unwrap();

        store.lock();
        assert!(store.is_locked());
        // Sealed-путь при locked действительно закрыт — контроль, что тест
        // проверяет реальное свойство, а не совпадение.
        assert!(matches!(
            store.outbox_get(id),
            Err(crate::StoreError::Locked)
        ));
        // …а retry-путь работает.
        let (frame, flags) = store.outbox_retry_frame(id).unwrap().unwrap();
        assert_eq!(frame, b"mls-ciphertext");
        assert_eq!(flags, 0b0000_0010);
        let (found, _) = store
            .outbox_by_msg_hash(&[0xAB; 16], &[1; ADDRESS_LEN])
            .unwrap()
            .unwrap();
        assert_eq!(found, id);
    }

    #[test]
    fn unacked_rows_surface_only_after_ack_deadline() {
        let store = Store::open_in_memory().unwrap();
        let id = store.outbox_insert([1; ADDRESS_LEN], b"hi", 1000).unwrap();
        store.outbox_promote_to_in_flight_until(id, 31_000).unwrap();

        assert!(
            store.outbox_due_unacked(30_999, 10).unwrap().is_empty(),
            "до дедлайна строка не считается потерянной"
        );
        let due = store.outbox_due_unacked(31_000, 10).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].id, id);
        assert_eq!(due[0].attempts, 1);
        assert_eq!(due[0].created_at_ms, 1000);
        assert!(!due[0].has_retry_frame, "кадр не сохраняли");

        // Подтверждение доставки убирает строку из выборки.
        store.outbox_mark_delivered(id, ProofKind::Lxmf).unwrap();
        assert!(store.outbox_due_unacked(99_999, 10).unwrap().is_empty());
    }

    /// Дубль delivery-ACK не должен ни менять статус второй раз, ни
    /// откатывать его: `outbox_mark_delivered` гасит повтор своим
    /// `WHERE status IN (...)`. Класс багов SIM-FIND-4 (идемпотентность дублей).
    #[test]
    fn duplicate_delivery_ack_is_idempotent() {
        let store = Store::open_in_memory().unwrap();
        let id = store.outbox_insert([1; ADDRESS_LEN], b"hi", 1000).unwrap();
        store.outbox_promote_to_in_flight_until(id, 31_000).unwrap();

        store.outbox_mark_delivered(id, ProofKind::Lxmf).unwrap();
        let after_first = store.outbox_get(id).unwrap().unwrap();
        store.outbox_mark_delivered(id, ProofKind::Lxmf).unwrap();
        let after_second = store.outbox_get(id).unwrap().unwrap();

        assert_eq!(after_first.status, Status::DeliveredLxmf);
        assert_eq!(after_second.status, Status::DeliveredLxmf);
        assert_eq!(after_second.attempts, after_first.attempts);
    }

    /// `PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF`: «принято нодой» — своя
    /// ветка, а не ступень к доставке. Проверяется и то, чего делать НЕЛЬЗЯ:
    /// понизить уже доставленную строку вердиктом ноды.
    #[test]
    fn stored_on_node_is_its_own_branch_and_never_touches_delivered() {
        let store = Store::open_in_memory().unwrap();

        let uploaded = store.outbox_insert([1; ADDRESS_LEN], b"hi", 1000).unwrap();
        store
            .outbox_promote_to_in_flight_until(uploaded, 31_000)
            .unwrap();
        assert!(store.outbox_mark_stored_on_node(uploaded).unwrap());
        assert_eq!(
            store.outbox_get(uploaded).unwrap().unwrap().status,
            Status::StoredOnNode
        );
        // Повторный вердикт (ретрансмит ноды) ничего не меняет.
        assert!(!store.outbox_mark_stored_on_node(uploaded).unwrap());

        // И обратно: строка, доставленная прямым путём, вердиктом ноды не
        // понижается — иначе перекрёстная сцена стёрла бы настоящий ACK.
        let delivered = store.outbox_insert([2; ADDRESS_LEN], b"yo", 1000).unwrap();
        store
            .outbox_promote_to_in_flight_until(delivered, 31_000)
            .unwrap();
        store
            .outbox_mark_delivered(delivered, ProofKind::Lxmf)
            .unwrap();
        assert!(!store.outbox_mark_stored_on_node(delivered).unwrap());
        assert_eq!(
            store.outbox_get(delivered).unwrap().unwrap().status,
            Status::DeliveredLxmf
        );

        // Строка на ноде НЕ воскресает автоматикой рестарта: `resurrect`
        // берёт только `in_flight`, иначе принятое залилось бы повторно.
        assert_eq!(store.outbox_resurrect_in_flight(2000).unwrap(), 0);
        assert_eq!(
            store.outbox_get(uploaded).unwrap().unwrap().status,
            Status::StoredOnNode
        );
        // А ручной повтор по кнопке — можно: адресату конверт не вручён.
        assert!(store
            .outbox_revive_for_resend("no-such-send-id", 3000)
            .unwrap()
            .is_none());
    }

    /// `ACK-MATCHES-ROW-WITHOUT-CHECKING-SENDER`: delivery-ACK опознаётся по
    /// `msg_hash` подписанного тела, но закрывать он имеет право только строку
    /// СВОЕГО адресата. Без предиката по `dest_hash` подтверждение от пира B
    /// гасит строку очереди к пиру A — и то же самое неадверсарно ловит
    /// `LIMIT 1` при двух строках с одинаковым хэшем.
    #[test]
    fn msg_hash_lookup_is_scoped_to_dest() {
        let store = Store::open_in_memory().unwrap();
        let mine = store
            .outbox_insert([1; ADDRESS_LEN], b"to peer A", 1000)
            .unwrap();
        store
            .outbox_set_retry_frame(mine, b"ct", 2, &[0xAB; 16])
            .unwrap();
        // Свой ACK строку находит — положительный контроль, что предикат не
        // просто «всегда None».
        let (found, _) = store
            .outbox_by_msg_hash(&[0xAB; 16], &[1; ADDRESS_LEN])
            .unwrap()
            .unwrap();
        assert_eq!(found, mine);
        assert!(
            store
                .outbox_by_msg_hash(&[0xAB; 16], &[2; ADDRESS_LEN])
                .unwrap()
                .is_none(),
            "строка к пиру A нашлась по подтверждению от пира B"
        );
    }

    /// Rotate secure-сессии (A-S4c2): старый шифротекст новой сессией не
    /// откроется ⇒ кадры к этому peer'у сбрасываются, а к другим — нет.
    #[test]
    fn clear_retry_frames_is_scoped_to_dest() {
        let store = Store::open_in_memory().unwrap();
        let mine = store.outbox_insert([1; ADDRESS_LEN], b"a", 1000).unwrap();
        let other = store.outbox_insert([2; ADDRESS_LEN], b"b", 1000).unwrap();
        store
            .outbox_set_retry_frame(mine, b"frame-a", 2, &[0xA1; 16])
            .unwrap();
        store
            .outbox_set_retry_frame(other, b"frame-b", 2, &[0xB2; 16])
            .unwrap();

        assert_eq!(
            store.outbox_clear_retry_frames([1; ADDRESS_LEN]).unwrap(),
            1
        );
        assert!(store.outbox_retry_frame(mine).unwrap().is_none());
        assert!(store.outbox_retry_frame(other).unwrap().is_some());
        // msg_hash переживает сброс — ACK на уже улетевший кадр всё ещё
        // найдёт строку (сообщение могло дойти прямо перед rotate).
        let (found, _) = store
            .outbox_by_msg_hash(&[0xA1; 16], &[1; ADDRESS_LEN])
            .unwrap()
            .unwrap();
        assert_eq!(found, mine);
    }

    /// Рестарт приложения не должен отдавать строки secure-очереди
    /// opportunistic-реплею: у них пустой `payload`, и тот честно, но фатально
    /// пометил бы их `dead`. Именно так «в пути» превращалось в «не доставлено»
    /// при первом же перезапуске.
    #[test]
    fn resurrect_skips_delivery_queue_rows() {
        let store = Store::open_in_memory().unwrap();
        let queued = store.outbox_insert([1; ADDRESS_LEN], b"", 1000).unwrap();
        let plain = store
            .outbox_insert([2; ADDRESS_LEN], b"wire", 1000)
            .unwrap();
        store
            .outbox_set_retry_frame(queued, b"ct", 2, &[0xC3; 16])
            .unwrap();
        store
            .outbox_promote_to_in_flight_until(queued, 5000)
            .unwrap();
        store
            .outbox_promote_to_in_flight_until(plain, 5000)
            .unwrap();

        assert_eq!(store.outbox_resurrect_in_flight(9_000).unwrap(), 1);
        assert_eq!(
            store.outbox_get(queued).unwrap().unwrap().status,
            Status::InFlight,
            "строка очереди остаётся за delivery-тиком",
        );
        assert_eq!(
            store.outbox_get(plain).unwrap().unwrap().status,
            Status::Pending,
            "обычная строка по-прежнему воскресает",
        );
    }

    /// Пир вернулся ⇒ его строки готовы немедленно, но счётчик попыток не
    /// растёт (иначе каждый announce раздувал бы backoff), и чужие строки
    /// не трогаются.
    #[test]
    fn redrive_pulls_only_target_peer_without_bumping_attempts() {
        let store = Store::open_in_memory().unwrap();
        let mine = store.outbox_insert([1; ADDRESS_LEN], b"a", 1000).unwrap();
        let other = store.outbox_insert([2; ADDRESS_LEN], b"b", 1000).unwrap();
        // `has_unacked` считает только строки secure-очереди (с `msg_hash`) —
        // обычные outbox-строки принадлежат opportunistic-пути.
        store
            .outbox_set_retry_frame(mine, b"ct", 2, &[0xD4; 16])
            .unwrap();
        store
            .outbox_promote_to_in_flight_until(mine, 3_600_000)
            .unwrap();
        store
            .outbox_promote_to_in_flight_until(other, 3_600_000)
            .unwrap();
        let attempts_before = store.outbox_get(mine).unwrap().unwrap().attempts;

        assert_eq!(
            store
                .outbox_redrive_unacked([1; ADDRESS_LEN], 50_000)
                .unwrap(),
            1
        );
        let due = store.outbox_due_unacked(50_000, 10).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].id, mine);
        assert_eq!(
            due[0].attempts, attempts_before,
            "re-drive — не новая попытка"
        );
        assert!(store.outbox_has_unacked([1; ADDRESS_LEN]).unwrap());
        assert!(
            !store.outbox_has_unacked([2; ADDRESS_LEN]).unwrap(),
            "обычная outbox-строка в secure-очередь не считается",
        );

        // Повторный re-drive на уже-готовой строке ничего не меняет.
        assert_eq!(
            store
                .outbox_redrive_unacked([1; ADDRESS_LEN], 50_000)
                .unwrap(),
            0
        );
    }

    /// `DELIVERY-REDRIVE-POLICY`: узкий re-drive, а следом широкий, дают
    /// разложение подтянутых строк без остатка — именно на этом порядке
    /// держится метрика `node.redrive_*`, различающая руки политики. Перепутай
    /// порядок, и широкий заберёт обе строки, а узкому не достанется ничего:
    /// цена широкой руки станет неотличима от нуля, ничего не сломав.
    #[test]
    fn narrow_then_wide_redrive_splits_rows_without_remainder() {
        let store = Store::open_in_memory().unwrap();
        let fresh = store.outbox_insert([1; ADDRESS_LEN], b"a", 1000).unwrap();
        let retried = store.outbox_insert([1; ADDRESS_LEN], b"b", 1000).unwrap();
        store
            .outbox_promote_to_in_flight_until(fresh, 3_600_000)
            .unwrap();
        store
            .outbox_promote_to_in_flight_until(retried, 3_600_000)
            .unwrap();
        // Одна строка уже провалила дедлайн ⇒ attempts > 1, ACK-окно закрыто.
        store.outbox_reschedule_unacked(retried, 3_600_000).unwrap();

        assert_eq!(
            store
                .outbox_redrive_retried([1; ADDRESS_LEN], 50_000)
                .unwrap(),
            1,
            "узкая рука берёт только строку с закрытым ACK-окном"
        );
        assert_eq!(
            store
                .outbox_redrive_unacked([1; ADDRESS_LEN], 50_000)
                .unwrap(),
            1,
            "широкой достаётся ровно остаток — строка в открытом окне"
        );
        assert_eq!(
            store
                .outbox_redrive_unacked([1; ADDRESS_LEN], 50_000)
                .unwrap(),
            0,
            "подтягивать больше нечего"
        );
        let due: Vec<i64> = store
            .outbox_due_unacked(50_000, 10)
            .unwrap()
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert!(due.contains(&fresh) && due.contains(&retried));
    }

    #[test]
    fn reschedule_keeps_row_in_flight_and_grows_attempts() {
        let store = Store::open_in_memory().unwrap();
        let id = store.outbox_insert([1; ADDRESS_LEN], b"a", 1000).unwrap();
        store.outbox_promote_to_in_flight_until(id, 5_000).unwrap();

        assert!(store.outbox_reschedule_unacked(id, 65_000).unwrap());
        let e = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.status, Status::InFlight, "в pending не уходим");
        assert_eq!(e.attempts, 2);
        assert_eq!(e.next_attempt_at_ms, 65_000);
        assert!(store.outbox_due_unacked(64_999, 10).unwrap().is_empty());

        // Доставленную строку переносить уже нечего.
        store.outbox_mark_delivered(id, ProofKind::Lxmf).unwrap();
        assert!(!store.outbox_reschedule_unacked(id, 99_000).unwrap());
    }

    #[test]
    fn claim_due_promotes_to_in_flight() {
        let mut store = Store::open_in_memory().unwrap();
        store.outbox_insert([1; ADDRESS_LEN], b"a", 1000).unwrap();
        store.outbox_insert([2; ADDRESS_LEN], b"b", 1500).unwrap();
        let due = store.outbox_claim_due(1200, 10).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].dest_hash, [1; ADDRESS_LEN]);
        assert_eq!(due[0].status, Status::InFlight);
        assert_eq!(due[0].attempts, 1);
        // Second call — no pending in due-window
        let due2 = store.outbox_claim_due(1200, 10).unwrap();
        assert!(due2.is_empty());
    }

    #[test]
    fn mark_failed_returns_to_pending() {
        let mut store = Store::open_in_memory().unwrap();
        let id = store.outbox_insert([1; ADDRESS_LEN], b"hi", 1000).unwrap();
        store.outbox_claim_due(1000, 10).unwrap();
        store
            .outbox_mark_failed(id, Some(5000), "tcp closed")
            .unwrap();
        let e = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.status, Status::Pending);
        assert_eq!(e.next_attempt_at_ms, 5000);
        assert_eq!(e.last_error.as_deref(), Some("tcp closed"));
        // Re-claim at t=5000 increments attempts.
        let due = store.outbox_claim_due(5000, 10).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].attempts, 2);
    }

    #[test]
    fn mark_failed_none_marks_dead() {
        let mut store = Store::open_in_memory().unwrap();
        let id = store.outbox_insert([1; ADDRESS_LEN], b"hi", 1000).unwrap();
        store.outbox_claim_due(1000, 10).unwrap();
        store.outbox_mark_failed(id, None, "max attempts").unwrap();
        let e = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.status, Status::Dead);
    }

    #[test]
    fn proof_packet_then_lxmf() {
        let mut store = Store::open_in_memory().unwrap();
        let id = store.outbox_insert([1; ADDRESS_LEN], b"hi", 1000).unwrap();
        store.outbox_claim_due(1000, 10).unwrap();

        store.outbox_mark_delivered(id, ProofKind::Packet).unwrap();
        assert_eq!(
            store.outbox_get(id).unwrap().unwrap().status,
            Status::DeliveredPacket
        );

        store.outbox_mark_delivered(id, ProofKind::Lxmf).unwrap();
        assert_eq!(
            store.outbox_get(id).unwrap().unwrap().status,
            Status::DeliveredLxmf
        );
    }

    #[test]
    fn insert_with_send_id_roundtrip() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .outbox_insert_with_send_id(
                "sid-1",
                [0x22; ADDRESS_LEN],
                b"payload",
                Some(b"subj"),
                b"hello",
                1000,
            )
            .unwrap();
        let by_id = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(by_id.send_id.as_deref(), Some("sid-1"));
        assert_eq!(by_id.content.as_deref(), Some(b"hello".as_ref()));
        assert_eq!(by_id.title.as_deref(), Some(b"subj".as_ref()));
        let by_sid = store.outbox_get_by_send_id("sid-1").unwrap().unwrap();
        assert_eq!(by_sid.id, id);
        assert_eq!(by_sid.dest_hash, [0x22; ADDRESS_LEN]);
        assert_eq!(by_sid.content.as_deref(), Some(b"hello".as_ref()));
        assert!(store.outbox_get_by_send_id("missing").unwrap().is_none());
    }

    /// PROD-STORE-TX: `outbox_insert_full` пишет все производные поля одним
    /// атомарным INSERT'ом (раньше — insert_with_send_id + 4 сеттера).
    #[test]
    fn insert_full_roundtrips_all_fields() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .outbox_insert_full(OutboxInsertFull {
                send_id: "sid-full",
                dest_hash: [0x33; ADDRESS_LEN],
                payload: b"wire-bytes",
                payload_kind: PayloadKind::RawLxmf,
                title: Some(b"subj"),
                content: b"body",
                now_ms: 2000,
                expires_at_ms: Some(7000),
                reply_quote: Some(b"quoted"),
                lxmf_timestamp_f64: Some(1750000000.25),
                image_bytes: Some(b"\x89PNGx"),
                image_type: Some("png"),
                file_name: Some(b"a.bin"),
                file_bytes: Some(b"\x00\x01\x02"),
            })
            .unwrap();
        let e = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.send_id.as_deref(), Some("sid-full"));
        assert_eq!(e.dest_hash, [0x33; ADDRESS_LEN]);
        assert_eq!(e.payload, b"wire-bytes");
        assert_eq!(e.payload_kind, PayloadKind::RawLxmf);
        assert_eq!(e.content.as_deref(), Some(b"body".as_ref()));
        assert_eq!(e.title.as_deref(), Some(b"subj".as_ref()));
        assert_eq!(e.status, Status::Pending);
        assert_eq!(e.attempts, 0);
        assert_eq!(e.reply_quote.as_deref(), Some(b"quoted".as_ref()));
        assert_eq!(e.lxmf_timestamp_f64, Some(1750000000.25));
        assert_eq!(e.image_bytes.as_deref(), Some(b"\x89PNGx".as_ref()));
        assert_eq!(e.image_type.as_deref(), Some("png"));
        assert_eq!(e.file_name.as_deref(), Some(b"a.bin".as_ref()));
        assert_eq!(e.file_bytes.as_deref(), Some(b"\x00\x01\x02".as_ref()));
        // expires_at_ms (нет в OutboxEntry — читаем колонку напрямую).
        let exp: Option<i64> = store
            .conn
            .query_row(
                "SELECT expires_at_ms FROM outbox WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(exp, Some(7000));
    }

    // ── PROD-ANDROID-ATTACH-RAM: lite-list + lazy get_attachment ─────────

    /// `outbox_list_lite` НЕ несёт байт вложений, но даёт size + метаданные;
    /// full `outbox_list` несёт байты И размеры.
    #[test]
    fn outbox_list_lite_omits_bytes_keeps_size() {
        let store = Store::open_in_memory().unwrap();
        store
            .outbox_insert_full(OutboxInsertFull {
                send_id: "sid-lite",
                dest_hash: [6; ADDRESS_LEN],
                payload: b"wire",
                payload_kind: PayloadKind::DataPacket,
                title: None,
                content: b"body",
                now_ms: 1000,
                expires_at_ms: None,
                reply_quote: None,
                lxmf_timestamp_f64: Some(50.0),
                image_bytes: Some(b"\x89PNG-12byte"), // 11
                image_type: Some("png"),
                file_name: Some(b"x.bin"),
                file_bytes: Some(b"%PDF-data!"), // 10
            })
            .unwrap();

        let lite = &store.outbox_list_lite(10).unwrap()[0];
        assert!(lite.image_bytes.is_none(), "lite не грузит image_bytes");
        assert!(lite.file_bytes.is_none(), "lite не грузит file_bytes");
        assert_eq!(lite.image_size, Some(11));
        assert_eq!(lite.file_size, Some(10));
        assert_eq!(lite.image_type.as_deref(), Some("png"));
        assert_eq!(lite.file_name.as_deref(), Some(&b"x.bin"[..]));
        assert_eq!(lite.content.as_deref(), Some(&b"body"[..]));

        let full = &store.outbox_list(10).unwrap()[0];
        assert_eq!(full.image_bytes.as_deref(), Some(&b"\x89PNG-12byte"[..]));
        assert_eq!(full.file_bytes.as_deref(), Some(&b"%PDF-data!"[..]));
        assert_eq!(full.image_size, Some(11), "full деривит size из blob");
        assert_eq!(full.file_size, Some(10));
    }

    /// `outbox_get_attachment` грузит байты по (dest, lxmf_ts); None для miss.
    #[test]
    fn outbox_get_attachment_roundtrip_and_missing() {
        let store = Store::open_in_memory().unwrap();
        let dest = [0xDD; ADDRESS_LEN];
        store
            .outbox_insert_full(OutboxInsertFull {
                send_id: "sid-att",
                dest_hash: dest,
                payload: b"wire",
                payload_kind: PayloadKind::DataPacket,
                title: None,
                content: b"c",
                now_ms: 1000,
                expires_at_ms: None,
                reply_quote: None,
                lxmf_timestamp_f64: Some(3.25),
                image_bytes: Some(b"img-bytes"),
                image_type: Some("jpg"),
                file_name: Some(b"a.bin"),
                file_bytes: Some(b"file-bytes"),
            })
            .unwrap();

        let got = store.outbox_get_attachment(dest, 3.25).unwrap().unwrap();
        assert_eq!(got.image_bytes.as_deref(), Some(&b"img-bytes"[..]));
        assert_eq!(got.image_type.as_deref(), Some("jpg"));
        assert_eq!(got.file_name.as_deref(), Some(&b"a.bin"[..]));
        assert_eq!(got.file_bytes.as_deref(), Some(&b"file-bytes"[..]));
        assert!(store.outbox_get_attachment(dest, 9.9).unwrap().is_none());
        assert!(store
            .outbox_get_attachment([0xEE; ADDRESS_LEN], 3.25)
            .unwrap()
            .is_none());
    }

    #[test]
    fn insert_with_duplicate_send_id_fails() {
        let store = Store::open_in_memory().unwrap();
        store
            .outbox_insert_with_send_id("sid-dup", [1; ADDRESS_LEN], b"a", None, b"a", 1000)
            .unwrap();
        let err = store
            .outbox_insert_with_send_id("sid-dup", [2; ADDRESS_LEN], b"b", None, b"b", 1001)
            .unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("UNIQUE") || msg.contains("constraint"),
            "expected UNIQUE constraint failure, got: {msg}"
        );
    }

    #[test]
    fn legacy_insert_has_null_send_id_and_can_be_filled_in() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .outbox_insert([3; ADDRESS_LEN], b"legacy", 500)
            .unwrap();
        let e = store.outbox_get(id).unwrap().unwrap();
        assert!(e.send_id.is_none());
        store.outbox_set_send_id(id, "sid-late").unwrap();
        let e = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.send_id.as_deref(), Some("sid-late"));
        // Повторный set_send_id с другим значением — игнорируется (idempotency guard).
        store.outbox_set_send_id(id, "sid-other").unwrap();
        let e = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.send_id.as_deref(), Some("sid-late"));
    }

    #[test]
    fn update_payload_replaces_bytes() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .outbox_insert_with_send_id("sid-x", [5; ADDRESS_LEN], b"", None, b"draft", 1000)
            .unwrap();
        store
            .outbox_update_payload(id, b"refilled wire", PayloadKind::PropagationEnvelope)
            .unwrap();
        let e = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.payload, b"refilled wire");
        // `OUTBOX-PAYLOAD-KIND`: the kind moves together with the bytes.
        assert_eq!(e.payload_kind, PayloadKind::PropagationEnvelope);
        // status не трогаем — должен остаться pending.
        assert_eq!(e.status, Status::Pending);
    }

    /// `OUTBOX-PAYLOAD-KIND`: every reader carries the kind the writer stated,
    /// and every insert path states one. Non-default kinds are used where the
    /// API allows, so a reader that silently fell back to the column default
    /// (`Empty`) or to the legacy meaning (`DataPacket`) would be caught.
    #[test]
    fn payload_kind_is_what_the_writer_said_on_every_read_path() {
        let mut store = Store::open_in_memory().unwrap();
        let dest = [0x5C; ADDRESS_LEN];
        let full = |send_id, kind| OutboxInsertFull {
            send_id,
            dest_hash: dest,
            payload: b"bytes",
            payload_kind: kind,
            title: None,
            content: b"body",
            now_ms: 1000,
            expires_at_ms: None,
            reply_quote: None,
            lxmf_timestamp_f64: None,
            image_bytes: None,
            image_type: None,
            file_name: None,
            file_bytes: None,
        };
        let raw = store
            .outbox_insert_full(full("sid-raw", PayloadKind::RawLxmf))
            .unwrap();
        let envelope = store
            .outbox_insert_full(full("sid-env", PayloadKind::PropagationEnvelope))
            .unwrap();
        let legacy = store.outbox_insert(dest, b"wire", 1000).unwrap();
        let with_send_id = store
            .outbox_insert_with_send_id("sid-legacy", dest, b"wire", None, b"c", 1000)
            .unwrap();
        let note = store
            .outbox_insert_local_note("sid-note", dest, b"note", 1000)
            .unwrap();
        store
            .outbox_insert_awaiting_transport(full("sid-wait", PayloadKind::Empty))
            .unwrap();

        let expected = [
            (raw, PayloadKind::RawLxmf),
            (envelope, PayloadKind::PropagationEnvelope),
            (legacy, PayloadKind::DataPacket),
            (with_send_id, PayloadKind::DataPacket),
            (note, PayloadKind::Empty),
        ];
        for (id, kind) in expected {
            assert_eq!(store.outbox_get(id).unwrap().unwrap().payload_kind, kind);
        }
        assert_eq!(
            store
                .outbox_get_by_send_id("sid-env")
                .unwrap()
                .unwrap()
                .payload_kind,
            PayloadKind::PropagationEnvelope
        );
        let by_id = |rows: Vec<OutboxEntry>| -> Vec<(i64, PayloadKind)> {
            rows.into_iter().map(|e| (e.id, e.payload_kind)).collect()
        };
        let lite = by_id(store.outbox_list_lite(10).unwrap());
        let list = by_id(store.outbox_list(10).unwrap());
        // `content IS NOT NULL` keeps legacy `outbox_insert` out of both lists.
        assert_eq!(lite.len(), 5, "лента: {lite:?}");
        assert_eq!(lite, list, "lite и full читают kind с разных индексов");
        assert!(lite.contains(&(envelope, PayloadKind::PropagationEnvelope)));
        assert_eq!(
            by_id(store.outbox_list_awaiting_transport(10).unwrap())[0].1,
            PayloadKind::Empty
        );
        let pending = by_id(store.outbox_list_pending(2000, 10).unwrap());
        assert!(
            pending.contains(&(raw, PayloadKind::RawLxmf)),
            "{pending:?}"
        );
        let claimed = by_id(store.outbox_claim_due(2000, 10).unwrap());
        assert!(claimed.contains(&(envelope, PayloadKind::PropagationEnvelope)));
        assert_eq!(claimed.len(), 4, "claim_due: {claimed:?}");
    }

    #[test]
    fn payload_kind_roundtrips_through_its_stored_integer() {
        for kind in [
            PayloadKind::Empty,
            PayloadKind::DataPacket,
            PayloadKind::RawLxmf,
            PayloadKind::PropagationEnvelope,
            PayloadKind::SignedLxmf,
        ] {
            assert_eq!(PayloadKind::from_i64(kind.as_i64()), Some(kind));
        }
        assert_eq!(PayloadKind::from_i64(-1), None);
    }

    #[test]
    fn resurrect_in_flight_moves_rows_back_to_pending() {
        let mut store = Store::open_in_memory().unwrap();
        store.outbox_insert([1; ADDRESS_LEN], b"a", 1000).unwrap();
        store.outbox_insert([2; ADDRESS_LEN], b"b", 1000).unwrap();
        store.outbox_insert([3; ADDRESS_LEN], b"c", 1000).unwrap();
        // Промоут первых двух в in_flight через claim_due (старый путь).
        let due = store.outbox_claim_due(1000, 2).unwrap();
        assert_eq!(due.len(), 2);
        // Resurrect должен вернуть их в pending; третья (уже pending) не трогается.
        let n = store.outbox_resurrect_in_flight(5000).unwrap();
        assert_eq!(n, 2);
        for id in [1, 2, 3] {
            let e = store.outbox_get(id).unwrap().unwrap();
            assert_eq!(e.status, Status::Pending);
            // Resurrected получают next_attempt = now (5000); третья — 1000 (исходный).
            let expected = if id == 3 { 1000 } else { 5000 };
            assert_eq!(e.next_attempt_at_ms, expected, "row {id}");
        }
    }

    #[test]
    fn list_pending_returns_due_rows_ordered() {
        let store = Store::open_in_memory().unwrap();
        // next_attempt_at_ms задаётся = created_at_ms.
        store
            .outbox_insert([1; ADDRESS_LEN], b"early", 1000)
            .unwrap();
        store
            .outbox_insert([2; ADDRESS_LEN], b"later", 2000)
            .unwrap();
        store
            .outbox_insert([3; ADDRESS_LEN], b"toolate", 5000)
            .unwrap();
        // now=2500: должны вернуться id=1 и id=2, в порядке next_attempt_at_ms ASC.
        let rows = store.outbox_list_pending(2500, 10).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].dest_hash, [1; ADDRESS_LEN]);
        assert_eq!(rows[1].dest_hash, [2; ADDRESS_LEN]);
        // Limit cap.
        let rows = store.outbox_list_pending(2500, 1).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].dest_hash, [1; ADDRESS_LEN]);
    }

    #[test]
    fn outbox_list_returns_all_ordered_skips_null_content() {
        let store = Store::open_in_memory().unwrap();
        // Две v3-строки с plaintext (разный created_at_ms) + одна legacy без content.
        store
            .outbox_insert_with_send_id("s2", [2; ADDRESS_LEN], b"w2", None, b"second", 2000)
            .unwrap();
        store
            .outbox_insert_with_send_id("s1", [1; ADDRESS_LEN], b"w1", Some(b"t"), b"first", 1000)
            .unwrap();
        store
            .outbox_insert([9; ADDRESS_LEN], b"legacy-wire", 1500)
            .unwrap();
        let rows = store.outbox_list(10).unwrap();
        // legacy (content NULL) исключена; порядок created_at_ms ASC.
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].content.as_deref(), Some(b"first".as_ref()));
        assert_eq!(rows[0].title.as_deref(), Some(b"t".as_ref()));
        assert_eq!(rows[1].content.as_deref(), Some(b"second".as_ref()));
        assert_eq!(rows[1].title, None);
        // Limit cap. HISTORY-OUTBOX-CAP-KEEPS-OLDEST: до правки здесь стояло
        // `"first"` — тест фиксировал сам дефект как ожидаемое поведение.
        // Кап истории обязан оставлять СВЕЖЕЕ, поэтому при limit=1 выживает
        // последнее сообщение, а не первое.
        let one = store.outbox_list(1).unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].content.as_deref(), Some(b"second".as_ref()));
    }

    /// `HISTORY-OUTBOX-CAP-KEEPS-OLDEST`: обе ленты истории обязаны резать
    /// таблицу с ОДНОГО конца — свежее остаётся, старое отваливается.
    /// До правки `outbox_*` резали с противоположного конца относительно
    /// `inbox_*`, и при упёртом капе пользователь видел начало переписки
    /// вместо её конца.
    ///
    /// Проверяются ОБА варианта (`outbox_list` и `outbox_list_lite`): это один
    /// класс дефекта на двух сайтах, а не одна функция.
    #[test]
    fn history_cap_keeps_newest_in_both_feeds() {
        let store = Store::open_in_memory().unwrap();
        for i in 1..=5i64 {
            store
                .outbox_insert_with_send_id(
                    &format!("s{i}"),
                    [i as u8; ADDRESS_LEN],
                    b"wire",
                    None,
                    format!("msg{i}").as_bytes(),
                    i * 1000,
                )
                .unwrap();
            store
                .inbox_insert(
                    [i as u8; ADDRESS_LEN],
                    None,
                    format!("in{i}").as_bytes(),
                    i * 1000,
                )
                .unwrap();
        }

        let full = store.outbox_list(2).unwrap();
        let lite = store.outbox_list_lite(2).unwrap();
        for (label, rows) in [("outbox_list", &full), ("outbox_list_lite", &lite)] {
            let texts: Vec<_> = rows
                .iter()
                .map(|r| String::from_utf8(r.content.clone().unwrap()).unwrap())
                .collect();
            assert_eq!(
                texts,
                vec!["msg4".to_string(), "msg5".to_string()],
                "{label}: кап обязан оставить свежие и вернуть их старые→новые"
            );
        }

        // Контроль второго конца класса: inbox уже резал правильно, и эта
        // строка сторожит, что правка outbox не развела ленты снова.
        let inbox = store.inbox_list_lite(2).unwrap();
        let inbox_texts: Vec<_> = inbox
            .iter()
            .map(|r| String::from_utf8(r.content.clone()).unwrap())
            .collect();
        assert_eq!(
            inbox_texts,
            vec!["in5".to_string(), "in4".to_string()],
            "inbox_list_lite отдаёт свежие (порядок DESC — его собственный контракт)"
        );
    }

    #[test]
    fn promote_to_in_flight_targeted() {
        let store = Store::open_in_memory().unwrap();
        let id = store.outbox_insert([1; ADDRESS_LEN], b"x", 1000).unwrap();
        // Pending → in_flight, attempts++.
        assert!(store.outbox_promote_to_in_flight(id).unwrap());
        let e = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.status, Status::InFlight);
        assert_eq!(e.attempts, 1);
        // Повторный promote не работает (status уже in_flight).
        assert!(!store.outbox_promote_to_in_flight(id).unwrap());
        let e = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.attempts, 1, "attempts must not double-increment");
        // Несуществующий id → false без ошибки.
        assert!(!store.outbox_promote_to_in_flight(9999).unwrap());
    }

    #[test]
    fn mark_dead_works_from_pending() {
        let store = Store::open_in_memory().unwrap();
        let id = store.outbox_insert([1; ADDRESS_LEN], b"x", 1000).unwrap();
        // Row остаётся pending — outbox_mark_failed(_, None, _) не сработает
        // здесь (guard на in_flight), а outbox_mark_dead — должен сработать.
        store.outbox_mark_dead(id, "NoPath exhausted").unwrap();
        let e = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.status, Status::Dead);
        assert_eq!(e.last_error.as_deref(), Some("NoPath exhausted"));
    }

    /// PKT-F9: одна неудачная попытка передачи хоронит одноразовую отправку,
    /// но НЕ строку долговременной очереди — та ждёт своего TTL и повторов.
    #[test]
    fn mark_dead_unless_queued_spares_the_delivery_queue() {
        let store = Store::open_in_memory().unwrap();

        // Одноразовая отправка (msg_hash нет) — умирает, как и раньше.
        let one_shot = store.outbox_insert([1; ADDRESS_LEN], b"x", 1000).unwrap();
        assert!(store
            .outbox_mark_dead_unless_queued(one_shot, "LinkProof timeout")
            .unwrap());
        let e = store.outbox_get(one_shot).unwrap().unwrap();
        assert_eq!(e.status, Status::Dead);
        assert_eq!(e.last_error.as_deref(), Some("LinkProof timeout"));

        // Строка очереди (msg_hash есть, in_flight с ACK-дедлайном) — цела:
        // ни статус, ни дедлайн, ни last_error не тронуты.
        let queued = store.outbox_insert([2; ADDRESS_LEN], b"y", 1000).unwrap();
        store.outbox_set_msg_hash(queued, &[7u8; 16]).unwrap();
        store
            .outbox_promote_to_in_flight_until(queued, 31_000)
            .unwrap();
        assert!(!store
            .outbox_mark_dead_unless_queued(queued, "LinkProof timeout")
            .unwrap());
        let e = store.outbox_get(queued).unwrap().unwrap();
        assert_eq!(e.status, Status::InFlight, "строка очереди пережила отказ");
        assert_eq!(e.last_error, None);
        assert_eq!(
            store.outbox_due_unacked(31_000, 10).unwrap().len(),
            1,
            "delivery-тик по-прежнему видит её как ждущую ACK"
        );

        // Вердикт самой очереди (TTL) остаётся безусловным.
        store
            .outbox_mark_dead(queued, "истёк срок ожидания")
            .unwrap();
        assert_eq!(
            store.outbox_get(queued).unwrap().unwrap().status,
            Status::Dead
        );
    }

    #[test]
    fn packet_proof_does_not_downgrade_lxmf() {
        let mut store = Store::open_in_memory().unwrap();
        let id = store.outbox_insert([1; ADDRESS_LEN], b"hi", 1000).unwrap();
        store.outbox_claim_due(1000, 10).unwrap();
        store.outbox_mark_delivered(id, ProofKind::Lxmf).unwrap();
        // Out-of-order: Packet-PROOF приехал после LXMF-PROOF — игнорируем.
        store.outbox_mark_delivered(id, ProofKind::Packet).unwrap();
        assert_eq!(
            store.outbox_get(id).unwrap().unwrap().status,
            Status::DeliveredLxmf
        );
    }

    // ── PROD-STORE-RETENTION: outbox_gc + attachment size cap ────────────

    #[test]
    fn outbox_gc_keeps_newest_n() {
        let mut store = Store::open_in_memory().unwrap();
        // 4 строки, created_at_ms = 100..400, все доставлены.
        let mut ids = Vec::new();
        for i in 1..=4 {
            ids.push(
                store
                    .outbox_insert(
                        [i as u8; ADDRESS_LEN],
                        format!("p{i}").as_bytes(),
                        (i as i64) * 100,
                    )
                    .unwrap(),
            );
        }
        store.outbox_claim_due(9_999, 10).unwrap();
        for id in &ids {
            store.outbox_mark_delivered(*id, ProofKind::Lxmf).unwrap();
        }
        // Оставить 1 самую свежую → удалить 3.
        let removed = store.outbox_gc(1).unwrap();
        assert_eq!(removed, 3);
        // Осталась только p4 (created_at=400).
        assert!(store.outbox_get(ids[3]).unwrap().is_some());
        assert!(store.outbox_get(ids[2]).unwrap().is_none());
        assert_eq!(store.outbox_gc(1).unwrap(), 0, "повторный GC — no-op");
        assert_eq!(store.outbox_gc(0).unwrap(), 1);
    }

    /// AUDIT-4: the retention cap is for history, not for the queue. A row
    /// still waiting to go out survives however many newer rows push it past
    /// `keep`; its own way out is the queue's TTL verdict (`dead`).
    #[test]
    fn outbox_gc_spares_rows_not_yet_sent() {
        let mut store = Store::open_in_memory().unwrap();
        let mut newer = Vec::new();
        for i in 3..=6u8 {
            let id = store
                .outbox_insert([i; ADDRESS_LEN], b"newer", i as i64 * 100)
                .unwrap();
            newer.push(id);
        }
        store.outbox_claim_due(9_999, 10).unwrap();
        for id in &newer {
            store.outbox_mark_delivered(*id, ProofKind::Lxmf).unwrap();
        }
        let pending = store
            .outbox_insert([1; ADDRESS_LEN], b"pending", 100)
            .unwrap();
        let in_flight = store
            .outbox_insert([2; ADDRESS_LEN], b"flight", 200)
            .unwrap();
        assert!(store.outbox_promote_to_in_flight(in_flight).unwrap());
        assert_eq!(
            store.outbox_get(pending).unwrap().unwrap().status,
            Status::Pending
        );

        assert_eq!(store.outbox_gc(1).unwrap(), 3, "three delivered rows go");
        assert!(
            store.outbox_get(pending).unwrap().is_some(),
            "pending survives"
        );
        assert!(
            store.outbox_get(in_flight).unwrap().is_some(),
            "in_flight survives"
        );
        assert!(store.outbox_get(newer[3]).unwrap().is_some(), "newest kept");
    }

    /// AUDIT-4: `dead` is a verdict on a row that never got through. A late
    /// verdict (queue TTL, an exhausted pathfinder) on a row the peer already
    /// proved must not turn "delivered" into "not delivered".
    #[test]
    fn mark_dead_leaves_a_delivered_row_alone() {
        let mut store = Store::open_in_memory().unwrap();
        let id = store.outbox_insert([1; ADDRESS_LEN], b"x", 1000).unwrap();
        store.outbox_claim_due(1000, 10).unwrap();
        store.outbox_mark_delivered(id, ProofKind::Packet).unwrap();
        store.outbox_mark_dead(id, "истёк срок ожидания").unwrap();
        let e = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(e.status, Status::DeliveredPacket);
        assert_eq!(e.last_error, None);
    }

    #[test]
    fn outbox_set_attachment_rejects_oversized_blob() {
        use crate::{StoreError, MAX_ATTACH_BYTES};
        let store = Store::open_in_memory().unwrap();
        let id = store
            .outbox_insert_with_send_id("sid", [1; ADDRESS_LEN], b"w", None, b"body", 1000)
            .unwrap();
        let big = vec![0u8; MAX_ATTACH_BYTES + 1];
        let err = store
            .outbox_set_attachment(id, Some(&big), Some("png"), None, None)
            .unwrap_err();
        assert!(matches!(
            err,
            StoreError::AttachmentTooLarge { size, max }
                if size == MAX_ATTACH_BYTES + 1 && max == MAX_ATTACH_BYTES
        ));
        // Вложение не записано, текст цел.
        let e = store.outbox_get(id).unwrap().unwrap();
        assert!(e.image_bytes.is_none());
        assert_eq!(e.content.as_deref(), Some(b"body".as_ref()));
        // file_bytes тоже проверяется.
        let err2 = store
            .outbox_set_attachment(id, None, None, Some(b"f.bin"), Some(&big))
            .unwrap_err();
        assert!(matches!(err2, StoreError::AttachmentTooLarge { .. }));
        assert!(store.outbox_get(id).unwrap().unwrap().file_bytes.is_none());
        // На лимите — OK.
        let ok = vec![0u8; MAX_ATTACH_BYTES];
        store
            .outbox_set_attachment(id, Some(&ok), Some("png"), None, None)
            .unwrap();
        assert_eq!(
            store
                .outbox_get(id)
                .unwrap()
                .unwrap()
                .image_bytes
                .as_deref()
                .map(|b| b.len()),
            Some(MAX_ATTACH_BYTES)
        );
    }

    // ── SEC-1 Tier-2 S4b (outbox at-rest) ─────────────────────────────────

    fn tmpdb() -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "min-store-ob-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        p
    }
    fn dek() -> [u8; 32] {
        [0x3E; 32]
    }
    fn raw_payload(s: &Store, id: i64) -> Vec<u8> {
        s.conn
            .query_row("SELECT payload FROM outbox WHERE id=?1", params![id], |r| {
                r.get(0)
            })
            .unwrap()
    }

    #[test]
    fn sealed_roundtrip_disk_is_ciphertext() {
        let path = tmpdb();
        {
            let s = Store::open(&path, Some(dek())).unwrap();
            let id = s
                .outbox_insert_with_send_id(
                    "sid",
                    [7; ADDRESS_LEN],
                    b"wire-bytes",
                    Some(b"subj"),
                    b"body-text",
                    1000,
                )
                .unwrap();
            let raw = raw_payload(&s, id);
            assert!(
                min_crypto::at_rest::is_sealed(&raw),
                "payload sealed на диске"
            );
            assert!(!raw.windows(10).any(|w| w == b"wire-bytes"));
            // get / get_by_send_id / list расшифровывают byte-exact.
            let e = s.outbox_get(id).unwrap().unwrap();
            assert_eq!(e.payload, b"wire-bytes");
            assert_eq!(e.content.as_deref(), Some(b"body-text".as_ref()));
            assert_eq!(e.title.as_deref(), Some(b"subj".as_ref()));
            assert_eq!(
                s.outbox_get_by_send_id("sid").unwrap().unwrap().payload,
                b"wire-bytes"
            );
            assert_eq!(
                s.outbox_list(10).unwrap()[0].content.as_deref(),
                Some(b"body-text".as_ref())
            );
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn claim_due_hot_path_decrypts_and_keeps_sealed() {
        let path = tmpdb();
        {
            let mut s = Store::open(&path, Some(dek())).unwrap();
            s.outbox_insert([1; ADDRESS_LEN], b"due-wire", 1000)
                .unwrap();
            let due = s.outbox_claim_due(1500, 10).unwrap();
            assert_eq!(due.len(), 1);
            assert_eq!(due[0].payload, b"due-wire", "claim_due расшифровал payload");
            assert_eq!(due[0].status, Status::InFlight);
            assert_eq!(due[0].attempts, 1);
            // На диске payload остался sealed (claim не разгерметизировал).
            assert!(min_crypto::at_rest::is_sealed(&raw_payload(&s, due[0].id)));
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn legacy_outbox_row_migrates_on_read() {
        let path = tmpdb();
        {
            let s = Store::open(&path, None).unwrap(); // legacy plaintext
            s.outbox_insert_with_send_id(
                "s",
                [2; ADDRESS_LEN],
                b"legacy-w",
                Some(b"t"),
                b"legacy-c",
                500,
            )
            .unwrap();
        }
        {
            let s = Store::open(&path, Some(dek())).unwrap();
            let e = s.outbox_get_by_send_id("s").unwrap().unwrap();
            assert_eq!(e.payload, b"legacy-w");
            assert_eq!(e.content.as_deref(), Some(b"legacy-c".as_ref()));
            // прочитали legacy → мигрировано в sealed на диске.
            assert!(min_crypto::at_rest::is_sealed(&raw_payload(&s, e.id)));
            // повторный read (уже sealed) корректен.
            assert_eq!(s.outbox_get(e.id).unwrap().unwrap().payload, b"legacy-w");
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn wrong_dek_errs_loud() {
        let path = tmpdb();
        let id = {
            let s = Store::open(&path, Some(dek())).unwrap();
            // С content (иначе outbox_list фильтрует content IS NOT NULL);
            // проверяем через outbox_get — без content-фильтра.
            s.outbox_insert_with_send_id("s", [1; ADDRESS_LEN], b"x", None, b"c", 1)
                .unwrap()
        };
        // META-1: a foreign DEK no longer opens the SQLCipher file at all;
        // the loud Decrypt now comes from Store::open, before any column.
        assert!(matches!(
            Store::open(&path, Some([0x99; 32])),
            Err(crate::StoreError::Decrypt)
        ));
        // The row itself is intact under the right key.
        let s = Store::open(&path, Some(dek())).unwrap();
        assert_eq!(s.outbox_get(id).unwrap().unwrap().payload, b"x");
        let _ = std::fs::remove_file(&path);
    }

    // ── MSGR-EPHEMERAL E1b: outbox_set_expires ───────────────────────────

    #[test]
    fn set_expires_then_purge_removes_only_expired() {
        let store = Store::open_in_memory().unwrap();
        let a = store.outbox_insert([1; ADDRESS_LEN], b"a", 1000).unwrap();
        let b = store.outbox_insert([2; ADDRESS_LEN], b"b", 1000).unwrap();
        store.outbox_set_expires(a, Some(500)).unwrap(); // истёк к now=1000
                                                         // b — без TTL (NULL) → вечный.
        assert_eq!(store.purge_expired(1000).unwrap(), 1);
        assert!(store.outbox_get(a).unwrap().is_none(), "истёкший удалён");
        assert!(store.outbox_get(b).unwrap().is_some(), "NULL-TTL выжил");
    }

    #[test]
    fn set_expires_none_clears_ttl() {
        let store = Store::open_in_memory().unwrap();
        let id = store.outbox_insert([1; ADDRESS_LEN], b"x", 1000).unwrap();
        store.outbox_set_expires(id, Some(100)).unwrap();
        store.outbox_set_expires(id, None).unwrap(); // снять TTL
        assert_eq!(store.purge_expired(9_999).unwrap(), 0);
        assert!(store.outbox_get(id).unwrap().is_some());
    }

    #[test]
    fn set_expires_nonexistent_is_noop() {
        let store = Store::open_in_memory().unwrap();
        store.outbox_set_expires(999, Some(1)).unwrap(); // нет строки → Ok
    }

    // ── MSGR-REPLY-persist (v7): outbox_set_reply_quote ──────────────────

    #[test]
    fn set_reply_quote_outbox_roundtrip_via_list_and_get() {
        let store = Store::open_in_memory().unwrap();
        let id = store
            .outbox_insert_with_send_id("sid", [1; ADDRESS_LEN], b"wire", None, b"my reply", 1000)
            .unwrap();
        assert!(store.outbox_get(id).unwrap().unwrap().reply_quote.is_none());
        store
            .outbox_set_reply_quote(id, Some(b"quoted bit"))
            .unwrap();
        assert_eq!(
            store
                .outbox_get(id)
                .unwrap()
                .unwrap()
                .reply_quote
                .as_deref(),
            Some(&b"quoted bit"[..])
        );
        assert_eq!(
            store.outbox_list(10).unwrap()[0].reply_quote.as_deref(),
            Some(&b"quoted bit"[..])
        );
        // Снять.
        store.outbox_set_reply_quote(id, None).unwrap();
        assert!(store.outbox_get(id).unwrap().unwrap().reply_quote.is_none());
    }

    #[test]
    fn outbox_reply_quote_sealed_at_rest_and_survives_claim_due() {
        let path = tmpdb();
        {
            let mut s = Store::open(&path, Some(dek())).unwrap();
            let id = s
                .outbox_insert_with_send_id("sid", [1; ADDRESS_LEN], b"wire", None, b"body", 1000)
                .unwrap();
            s.outbox_set_reply_quote(id, Some(b"original-snippet"))
                .unwrap();
            // На диске ciphertext.
            let raw: Vec<u8> = s
                .conn
                .query_row(
                    "SELECT reply_quote FROM outbox WHERE id = ?1",
                    params![id],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(min_crypto::at_rest::is_sealed(&raw));
            assert!(!raw.windows(16).any(|w| w == b"original-snippet"));
            // claim_due расшифровывает reply_quote.
            let due = s.outbox_claim_due(1500, 10).unwrap();
            assert_eq!(due.len(), 1);
            assert_eq!(
                due[0].reply_quote.as_deref(),
                Some(&b"original-snippet"[..])
            );
        }
        let _ = std::fs::remove_file(&path);
    }

    // ── MSGR-ATTACH/FILE persist (v17, bug-2): outbox_set_attachment ─────

    #[test]
    fn outbox_set_attachment_roundtrip_and_sealed() {
        let path = tmpdb();
        {
            let s = Store::open(&path, Some(dek())).unwrap();
            let id = s
                .outbox_insert_with_send_id(
                    "sid",
                    [1; ADDRESS_LEN],
                    b"wire",
                    None,
                    b"caption",
                    1000,
                )
                .unwrap();
            assert!(s.outbox_get(id).unwrap().unwrap().image_bytes.is_none());
            s.outbox_set_attachment(
                id,
                Some(b"my-image"),
                Some("jpg"),
                Some(b"a.pdf"),
                Some(b"file-data"),
            )
            .unwrap();
            // get/list расшифровывают byte-exact.
            let e = s.outbox_get(id).unwrap().unwrap();
            assert_eq!(e.image_bytes.as_deref(), Some(&b"my-image"[..]));
            assert_eq!(e.image_type.as_deref(), Some("jpg"));
            assert_eq!(e.file_name.as_deref(), Some(&b"a.pdf"[..]));
            assert_eq!(e.file_bytes.as_deref(), Some(&b"file-data"[..]));
            assert_eq!(
                s.outbox_list(10).unwrap()[0].image_bytes.as_deref(),
                Some(&b"my-image"[..])
            );
            // На диске image_bytes — ciphertext; image_type и реакция тоже
            // (META-1).
            let raw_img: Vec<u8> = s
                .conn
                .query_row(
                    "SELECT image_bytes FROM outbox WHERE id=?1",
                    params![id],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(min_crypto::at_rest::is_sealed(&raw_img));
            assert!(!raw_img.windows(8).any(|w| w == b"my-image"));
            s.outbox_set_lxmf_timestamp(id, 1.5).unwrap();
            s.outbox_set_reaction([1; ADDRESS_LEN], 1.5, ReactionSide::Theirs, "👍", 2_000)
                .unwrap();
            for col in ["image_type", "reaction_theirs_emoji"] {
                let (kind, raw): (String, Vec<u8>) = s
                    .conn
                    .query_row(
                        &format!(
                            "SELECT typeof({col}), CAST({col} AS BLOB) FROM outbox WHERE id=?1"
                        ),
                        params![id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .unwrap();
                assert_eq!(kind, "blob", "{col} sealed blob");
                assert!(min_crypto::at_rest::is_sealed(&raw), "{col} sealed");
            }
            let e = s.outbox_get(id).unwrap().unwrap();
            assert_eq!(e.reaction_theirs_emoji.as_deref(), Some("👍"));
            let lite = &s.outbox_list_lite(10).unwrap()[0];
            assert_eq!(lite.image_type.as_deref(), Some("jpg"));
            assert_eq!(lite.reaction_theirs_emoji.as_deref(), Some("👍"));
            let att = s
                .outbox_get_attachment([1; ADDRESS_LEN], 1.5)
                .unwrap()
                .unwrap();
            assert_eq!(att.image_type.as_deref(), Some("jpg"));
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn mark_read_to_marks_only_le_cursor_and_known_timestamp() {
        // MSGR-READ S2: cursor cmp + NULL-skip + не трогает чужого пира.
        let store = Store::open_in_memory().unwrap();
        let peer = [0xAA; ADDRESS_LEN];
        let other = [0xBB; ADDRESS_LEN];
        let id1 = store.outbox_insert(peer, b"a", 1000).unwrap();
        let id2 = store.outbox_insert(peer, b"b", 1100).unwrap();
        let id3 = store.outbox_insert(peer, b"c", 1200).unwrap();
        let id_other = store.outbox_insert(other, b"x", 1000).unwrap();
        store.outbox_set_lxmf_timestamp(id1, 100.0).unwrap();
        store.outbox_set_lxmf_timestamp(id2, 200.0).unwrap();
        // id3 без lxmf_timestamp ⇒ должен быть пропущен.
        store.outbox_set_lxmf_timestamp(id_other, 50.0).unwrap();

        let marked = store.outbox_mark_read_to(peer, 150.0, 9999).unwrap();
        assert_eq!(marked, 1, "ровно id1 (ts=100 <= 150)");
        assert_eq!(
            store.outbox_get(id1).unwrap().unwrap().read_at_ms,
            Some(9999)
        );
        assert_eq!(
            store.outbox_get(id2).unwrap().unwrap().read_at_ms,
            None,
            "id2 ts=200 > cursor"
        );
        assert_eq!(
            store.outbox_get(id3).unwrap().unwrap().read_at_ms,
            None,
            "NULL ts пропускается"
        );
        assert_eq!(
            store.outbox_get(id_other).unwrap().unwrap().read_at_ms,
            None,
            "чужой пир не тронут",
        );
    }

    #[test]
    fn mark_read_to_is_idempotent_does_not_overwrite() {
        // MSGR-READ S2: re-mark с тем же или большим cursor'ом не
        // обновляет read_at_ms (read_at_ms IS NULL guard).
        let store = Store::open_in_memory().unwrap();
        let peer = [0xAA; ADDRESS_LEN];
        let id = store.outbox_insert(peer, b"a", 1000).unwrap();
        store.outbox_set_lxmf_timestamp(id, 100.0).unwrap();
        let first = store.outbox_mark_read_to(peer, 200.0, 5000).unwrap();
        assert_eq!(first, 1);
        let again = store.outbox_mark_read_to(peer, 200.0, 7777).unwrap();
        assert_eq!(again, 0, "уже прочитано — игнор");
        assert_eq!(
            store.outbox_get(id).unwrap().unwrap().read_at_ms,
            Some(5000),
            "оригинальный read_at_ms не перетёрт",
        );
    }

    // ── MSGR-REACT (v9): outbox_set_reaction ─────────────────────────────

    #[test]
    fn outbox_set_reaction_both_slots_independent_and_clear() {
        // mine/theirs пишутся в разные колонки; empty emoji = clear.
        let store = Store::open_in_memory().unwrap();
        let peer = [0xBB; ADDRESS_LEN];
        let id = store.outbox_insert(peer, b"hi", 1_000).unwrap();
        store.outbox_set_lxmf_timestamp(id, 1.5).unwrap();

        let n = store
            .outbox_set_reaction(peer, 1.5, ReactionSide::Theirs, "👍", 2_000)
            .unwrap();
        assert_eq!(n, 1);
        let row = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(row.reaction_theirs_emoji.as_deref(), Some("👍"));
        assert_eq!(row.reaction_theirs_at_ms, Some(2_000));
        assert!(row.reaction_mine_emoji.is_none());

        // Добавить mine отдельно.
        let n = store
            .outbox_set_reaction(peer, 1.5, ReactionSide::Mine, "🔥", 2_500)
            .unwrap();
        assert_eq!(n, 1);
        let row = store.outbox_get(id).unwrap().unwrap();
        assert_eq!(
            row.reaction_theirs_emoji.as_deref(),
            Some("👍"),
            "theirs не задет"
        );
        assert_eq!(row.reaction_mine_emoji.as_deref(), Some("🔥"));

        // Clear theirs (empty emoji).
        let n = store
            .outbox_set_reaction(peer, 1.5, ReactionSide::Theirs, "", 3_000)
            .unwrap();
        assert_eq!(n, 1);
        let row = store.outbox_get(id).unwrap().unwrap();
        assert!(row.reaction_theirs_emoji.is_none());
        assert!(row.reaction_theirs_at_ms.is_none());
        assert_eq!(row.reaction_mine_emoji.as_deref(), Some("🔥"), "mine выжил");
    }

    #[test]
    fn outbox_set_reaction_no_match_returns_zero() {
        // Не совпало по peer ИЛИ ts ⇒ 0 affected, не ошибка.
        let store = Store::open_in_memory().unwrap();
        let peer = [0xBB; ADDRESS_LEN];
        let id = store.outbox_insert(peer, b"hi", 1_000).unwrap();
        // Без set_lxmf_timestamp колонка NULL ≠ 1.5
        assert_eq!(
            store
                .outbox_set_reaction(peer, 1.5, ReactionSide::Mine, "👍", 1)
                .unwrap(),
            0
        );
        store.outbox_set_lxmf_timestamp(id, 1.5).unwrap();
        // Чужой peer.
        let other = [0xCC; ADDRESS_LEN];
        assert_eq!(
            store
                .outbox_set_reaction(other, 1.5, ReactionSide::Mine, "👍", 1)
                .unwrap(),
            0
        );
        // Целевой ОК.
        assert_eq!(
            store
                .outbox_set_reaction(peer, 1.5, ReactionSide::Mine, "👍", 1)
                .unwrap(),
            1
        );
    }

    // ------------------------------------------------------------------
    // Единица 12 («Избранное»): заметка себе живёт в outbox со статусом
    // `local`. Замер тремя руками на ОДНОЙ сцене (один стор, один адрес):
    // рука «до» — заметка отправкой; рука «после» — заметка `local`;
    // контрольная рука — обычное сообщение, которое обязано остаться в
    // очереди отправки, иначе «после» ломает продукт, а не чинит.
    // ------------------------------------------------------------------

    /// РУКА «ДО»: единственный доступный сегодня способ «сохранить себе» —
    /// отправить сообщение на собственный адрес. Строка встаёт `pending`,
    /// то есть уезжает в эфир на ближайшем тике доставки.
    #[test]
    fn arm_before_note_to_self_goes_into_the_send_queue() {
        let store = Store::open_in_memory().unwrap();
        let me = [0x5A; ADDRESS_LEN];
        store
            .outbox_insert_with_send_id("snd-1", me, b"wire", None, "заметка".as_bytes(), 1000)
            .unwrap();
        let pending = store.outbox_list_pending(2000, 10).unwrap();
        assert_eq!(
            pending.len(),
            1,
            "рука «до»: заметка стоит в очереди отправки"
        );
        assert_eq!(pending[0].status, Status::Pending);
    }

    /// РУКА «ПОСЛЕ»: та же заметка, тот же адрес — но её не видит ни один
    /// двигатель очереди, при этом она есть в ленте (`outbox_list_lite`).
    #[test]
    fn arm_after_local_note_is_invisible_to_every_queue_engine() {
        let mut store = Store::open_in_memory().unwrap();
        let me = [0x5A; ADDRESS_LEN];
        store
            .outbox_insert_local_note("note-1", me, "заметка".as_bytes(), 1000)
            .unwrap();

        assert!(
            store.outbox_list_pending(2000, 10).unwrap().is_empty(),
            "отправитель не должен видеть заметку"
        );
        assert!(
            store.outbox_claim_due(2000, 10).unwrap().is_empty(),
            "claim_due не должен видеть заметку"
        );
        assert_eq!(
            store.outbox_resurrect_in_flight(2000).unwrap(),
            0,
            "resurrect не должен трогать заметку"
        );
        assert_eq!(
            store.outbox_revive_for_resend("note-1", 2000).unwrap(),
            None,
            "ручной повтор не должен воскрешать заметку"
        );
        assert!(
            !store.outbox_has_unacked(me).unwrap(),
            "заметка не является неподтверждённым сообщением"
        );

        let feed = store.outbox_list_lite(10).unwrap();
        assert_eq!(feed.len(), 1, "но в ленте она есть");
        assert_eq!(feed[0].status, Status::Local);
        assert_eq!(feed[0].content.as_deref(), Some("заметка".as_bytes()));
    }

    /// КОНТРОЛЬНАЯ РУКА: обычное сообщение соседу по-прежнему уходит в
    /// очередь. Без неё «пусто в pending» одинаково означало бы и «заметки
    /// не отправляются», и «сломана отправка вообще».
    #[test]
    fn control_arm_ordinary_message_still_queues() {
        let store = Store::open_in_memory().unwrap();
        store
            .outbox_insert_local_note("note-1", [0x5A; ADDRESS_LEN], "заметка".as_bytes(), 1000)
            .unwrap();
        store
            .outbox_insert_with_send_id(
                "snd-1",
                [0xBB; ADDRESS_LEN],
                b"wire",
                None,
                "письмо".as_bytes(),
                1000,
            )
            .unwrap();
        let pending = store.outbox_list_pending(2000, 10).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].dest_hash, [0xBB; ADDRESS_LEN]);
    }

    /// Удаление заметки не может снести настоящее сообщение, даже если
    /// `send_id` пришёл чужой: гейт `status = 'local'` в самом DELETE.
    #[test]
    fn delete_local_refuses_a_real_message() {
        let store = Store::open_in_memory().unwrap();
        store
            .outbox_insert_with_send_id(
                "snd-1",
                [0xBB; ADDRESS_LEN],
                b"wire",
                None,
                "письмо".as_bytes(),
                1000,
            )
            .unwrap();
        store
            .outbox_insert_local_note("note-1", [0x5A; ADDRESS_LEN], "заметка".as_bytes(), 1000)
            .unwrap();

        assert!(
            !store.outbox_delete_local("snd-1").unwrap(),
            "чужой send_id"
        );
        assert_eq!(store.outbox_list_lite(10).unwrap().len(), 2);

        assert!(store.outbox_delete_local("note-1").unwrap());
        let left = store.outbox_list_lite(10).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].send_id.as_deref(), Some("snd-1"));
    }

    /// Статус переживает круг «строка → строка»: если `parse` не знает
    /// `local`, чтение ленты падает, а не молча теряет заметку.
    #[test]
    fn local_status_roundtrips_through_text() {
        assert_eq!(Status::parse(Status::Local.as_str()), Some(Status::Local));
    }

    // ------------------------------------------------------------------
    // `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`: очередь «ждёт транспорта».
    // ------------------------------------------------------------------

    fn awaiting<'a>(
        send_id: &'a str,
        dest: [u8; ADDRESS_LEN],
        body: &'a str,
    ) -> OutboxInsertFull<'a> {
        OutboxInsertFull {
            send_id,
            dest_hash: dest,
            payload: &[],
            payload_kind: PayloadKind::Empty,
            title: None,
            content: body.as_bytes(),
            now_ms: 1000,
            expires_at_ms: None,
            reply_quote: None,
            lxmf_timestamp_f64: None,
            image_bytes: None,
            image_type: None,
            file_name: None,
            file_bytes: None,
        }
    }

    /// Ни один двигатель очереди не видит строку без кадра — иначе первый же
    /// проход пометил бы её мёртвой (пустой payload), и «сохранили» стало бы
    /// «не доставлено».
    #[test]
    fn awaiting_transport_row_is_invisible_to_every_queue_engine() {
        let mut store = Store::open_in_memory().unwrap();
        let peer = [0xBB; ADDRESS_LEN];
        store
            .outbox_insert_awaiting_transport(awaiting("snd-off", peer, "письмо в тишину"))
            .unwrap();

        assert!(store.outbox_list_pending(2000, 10).unwrap().is_empty());
        assert!(store.outbox_claim_due(2000, 10).unwrap().is_empty());
        assert_eq!(store.outbox_resurrect_in_flight(2000).unwrap(), 0);
        assert_eq!(
            store.outbox_revive_for_resend("snd-off", 2000).unwrap(),
            None
        );
        assert!(!store.outbox_has_unacked(peer).unwrap());

        let feed = store.outbox_list_lite(10).unwrap();
        assert_eq!(feed.len(), 1, "но в ленте она есть — иначе это потеря");
        assert_eq!(feed[0].status, Status::AwaitingTransport);
        assert_eq!(
            feed[0].content.as_deref(),
            Some("письмо в тишину".as_bytes())
        );
    }

    /// Startup-drain берёт строки в порядке написания и снимает их с ожидания.
    #[test]
    fn awaiting_transport_rows_are_drained_oldest_first() {
        let store = Store::open_in_memory().unwrap();
        let peer = [0xBB; ADDRESS_LEN];
        let mut first = awaiting("snd-1", peer, "первое");
        first.now_ms = 1000;
        store.outbox_insert_awaiting_transport(first).unwrap();
        let mut second = awaiting("snd-2", peer, "второе");
        second.now_ms = 2000;
        store.outbox_insert_awaiting_transport(second).unwrap();

        let queued = store.outbox_list_awaiting_transport(10).unwrap();
        assert_eq!(queued.len(), 2);
        assert_eq!(queued[0].send_id.as_deref(), Some("snd-1"));
        assert_eq!(queued[1].send_id.as_deref(), Some("snd-2"));

        assert!(store.outbox_drop_awaiting_transport("snd-1").unwrap());
        assert_eq!(store.outbox_list_awaiting_transport(10).unwrap().len(), 1);
    }

    /// Снятие с ожидания не может снести настоящую строку очереди — гейт
    /// статуса стоит в самом DELETE, как у заметки.
    #[test]
    fn drop_awaiting_refuses_a_real_message() {
        let store = Store::open_in_memory().unwrap();
        store
            .outbox_insert_with_send_id(
                "snd-real",
                [0xBB; ADDRESS_LEN],
                b"wire",
                None,
                "письмо".as_bytes(),
                1000,
            )
            .unwrap();
        assert!(!store.outbox_drop_awaiting_transport("snd-real").unwrap());
        assert_eq!(store.outbox_list_lite(10).unwrap().len(), 1);
    }

    /// Обычная вставка после правки статуса всё ещё `pending`: иначе
    /// параметризация статуса тихо увела бы в ожидание всю отправку.
    #[test]
    fn control_arm_insert_full_still_lands_in_pending() {
        let store = Store::open_in_memory().unwrap();
        store
            .outbox_insert_full(OutboxInsertFull {
                send_id: "snd-ok",
                dest_hash: [0xBB; ADDRESS_LEN],
                payload: b"wire",
                payload_kind: PayloadKind::DataPacket,
                title: None,
                content: "письмо".as_bytes(),
                now_ms: 1000,
                expires_at_ms: None,
                reply_quote: None,
                lxmf_timestamp_f64: None,
                image_bytes: None,
                image_type: None,
                file_name: None,
                file_bytes: None,
            })
            .unwrap();
        let pending = store.outbox_list_pending(2000, 10).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].status, Status::Pending);
    }

    #[test]
    fn awaiting_transport_status_roundtrips_through_text() {
        assert_eq!(
            Status::parse(Status::AwaitingTransport.as_str()),
            Some(Status::AwaitingTransport)
        );
    }
}
