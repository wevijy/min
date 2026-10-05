// SPDX-License-Identifier: Apache-2.0
//! `PKT-F10d` **G1**: offer/want между клиентом и propagation-нодой.
//!
//! Порт `LXMPeer.MESSAGE_GET_PATH` (`/get`, `LXMF/LXMPeer.py:16`) и
//! обработчика `LXMRouter.message_get_request` (`LXMF/LXMRouter.py:1426-1504`):
//! почта с ноды забирается **инициативой клиента**, а не пушем по announce.
//!
//! # Что взято у референса, а что нет
//!
//! **Взято:** сам путь `/get` (и его 16-байтовый `request_path_hash`),
//! двухфазность «сначала список, потом тела», сортировка списка по размеру
//! по возрастанию (`LXMRouter.py:1444` — мелкое уезжает первым, чтобы одна
//! потерянная передача не блокировала весь синк) и коды отказа
//! (`LXMPeer.py:24-30`, те же числа).
//!
//! **Не взято, и это осознанно:**
//! 1. **Полезная нагрузка — не msgpack, а наш компактный формат.** Кодек
//!    REQUEST/RESPONSE (`min_packet::request`) byte-exact против python-rns и
//!    поддерживает `data` = nil/bin — списки/словари в него намеренно не
//!    входят (honest-boundary в его же доке). Складывать msgpack-массив
//!    внутрь bin'а значило бы завести ВТОРОЙ msgpack-кодек ради структуры,
//!    которую с LXMF всё равно не свести: адрес у нас 24 байта против 16
//!    (`ANNOUNCE-A1`), а тело — opaque-конверт SEC-3, а не plain-LXMF.
//! 2. **Фаза `haves` (клиент подтверждает приём → нода удаляет) отсутствует.**
//!    У нас тела едут Resource'ом, и запись удаляется по **Resource-proof**
//!    получателя (`delete-on-proof`, `PQ-BODY-1 P2-A.2`) — то есть по
//!    подтверждению, которое и так есть на транспортном уровне. Отдельный
//!    round-trip добавил бы третий REQUEST и ничего не доказал бы сверх.
//! 3. **Ответ не промотируется в Resource.** У RNS длинный ответ на REQUEST
//!    едет Resource'ом автоматически; у нас такого нет, поэтому список
//!    жёстко ограничен [`MAX_SYNC_IDS`] записями. Это потолок **одного
//!    ответа**, а не одного синка: `PKT-F10d-G1-SYNC-CAP` — клиент, получив
//!    полную страницу, сам просит следующую по тому же Link'у, пока страницы
//!    не кончатся ([`MAX_SYNC_ROUNDS`] — потолок раундов). Отдельного поля
//!    «сколько осталось» на проводе нет намеренно, см. [`MAX_SYNC_ROUNDS`].
//!
//! # Формат (все константы — целочисленные литералы)
//!
//! REQUEST `data` (bin внутри `min_packet::request::Request`):
//! ```text
//! [0]      0x01              версия payload'а (PROP_SYNC_V1)
//! [1]      op                0x01 = LIST, 0x02 = WANT
//! [2..26]  dest_hash         ADDRESS_LEN = 24 байта
//! WANT:    [26..28] u16 BE   count ≤ MAX_SYNC_IDS
//!          затем count × 16B transient_id
//! ```
//!
//! RESPONSE `response` (bin внутри `min_packet::request::Response`):
//! ```text
//! [0]      0x01              версия
//! [1]      op                какой запрос отвечён (self-describing)
//! [2]      status            0x00 OK, иначе код отказа
//! LIST-OK: [3..5] u16 BE count, затем count × (16B transient_id ‖ u32 BE size)
//! WANT-OK: [3..5] u16 BE     сколько конвертов нода отправит Resource'ом
//! отказ:   тело пустое
//! ```

use min_identity::ADDRESS_LEN;
use thiserror::Error;

/// Путь запроса — тот же, что у LXMF (`LXMPeer.MESSAGE_GET_PATH`).
pub const SYNC_PATH: &[u8] = b"/get";

/// Ширина `transient_id` на проводе. Живой ingest один
/// ([`crate::propagation::ingest_propagation_envelope`]) и он кладёт первые
/// 16 байт `SHA-256(конверт)`. Мёртвый батч-путь клал 32 байта
/// (`min_lxmf::transient_id`); наследство таких строк пересчитано миграцией
/// `0026_propagation_transient_id_cutover` (`PROP-SYNC-LEGACY-TID`).
pub const TRANSIENT_ID_LEN: usize = 16;

/// Ширина, под которую написан SQL-cutover, обязана совпадать с протокольной:
/// внутри миграции стоит литерал `16`, а компилятор SQL не читает. Смена
/// [`TRANSIENT_ID_LEN`] без новой миграции уронит сборку ЗДЕСЬ — иначе старый
/// `DELETE … WHERE length(transient_id) <> 16` снёс бы на свежей БД уже
/// корректные строки, и заметно это стало бы по пропавшей очереди.
const _: () = assert!(
    TRANSIENT_ID_LEN == min_store::TRANSIENT_ID_LEN_AT_MIGRATION_0026,
    "ширина transient_id изменилась: `0026_propagation_transient_id_cutover.sql` написан \
     под старую и удалит корректные строки — добавьте новую миграцию-cutover"
);

/// Версия payload'а. Не флаг: смена набора полей меняет длину, и разобрать
/// новый payload старым кодом нельзя (тот же приём, что `ver=4` у конверта).
const PROP_SYNC_V1: u8 = 0x01;

/// Потолок числа `transient_id` в одном запросе/ответе.
///
/// Не «на всякий случай», а арифметика: REQUEST/RESPONSE едут **одним
/// пакетом** поверх Link (Resource-промоушена ответа у нас нет), бюджет
/// пакета — `min_packet::mtu::ORIGINATOR_WIRE_MAX` = 475 Б, из которых Link-
/// заголовок 19 Б, AEAD-конверт 41 Б и msgpack-обёртка REQUEST ≈ 31 Б.
/// Остаётся ≈ 384 Б; запись списка — 20 Б (16 + 4), запись want — 16 Б.
/// 16 записей = 320 Б списка ⇒ влезает с запасом на любой из двух форм.
/// Остаток очереди клиент забирает следующей страницей ([`MAX_SYNC_ROUNDS`]).
pub const MAX_SYNC_IDS: usize = 16;

/// `PKT-F10d-G1-SYNC-CAP`: потолок страниц (`список → тела`) за один синк.
///
/// # Почему продолжение, а не поле «остаток» на проводе
///
/// Поля `remaining` в [`SyncResponse`] нет и добавить его дёшево **нельзя**:
/// оба декодера требуют точного конца буфера (`expect_eof`), поэтому лишний
/// байт в ответе ломает СТАРОГО клиента (`Decode("trailing bytes")` →
/// `Failed`), а лишний байт в запросе — старую ноду. Совместимо это делается
/// только через новый `op` с откатом на `InvalidData`, то есть лишним
/// round-trip'ом против каждой старой ноды — ради числа, которое продолжение
/// делает ненужным: клиент узнаёт об остатке, спросив следующую страницу.
/// Поэтому байты на проводе не изменились ни в одну сторону.
///
/// # Откуда именно это число
///
/// Оно ограничивает не «сколько бывает почты», а **сколько передач может
/// лететь одновременно**. Следующая страница запрашивается по ответу на
/// `want`, то есть НЕ дожидаясь тел: дождаться их нечем — у входящего
/// Resource'а `transient_id` не написан, и сопоставить его со страницей
/// клиент не может. Значит в худшем случае (медленный Link, ни один proof не
/// успел) на одном Link'е живёт `(1 + MAX_SYNC_ROUNDS) × MAX_SYNC_IDS` = 144
/// передачи. До продолжения потолок был 16 — ровно одна страница; 144 — это
/// сознательная цена за то, что очередь глубже одного ответа доезжает сама, и
/// она же удерживает от 1024, куда уехал бы «щедрый» потолок.
///
/// # Почему потолок вообще есть
///
/// Продолжение само по себе конечно: раунд, не принёсший НИ ОДНОГО нового
/// `transient_id`, синк завершает (так же выглядит и старая нода, которая
/// страницу не сдвигает). Но враждебная нода может выдавать бесконечный поток
/// выдуманных id — тел за ними не будет, а раунды будут. Потолок ограничивает
/// и эту работу тем же числом.
///
/// Queues deeper than 144 envelopes exist: the default per-recipient ceiling
/// is 4 MiB (`config::DEFAULT_MAX_QUEUE_BYTES_PER_DEST`), and a `ver=3`
/// envelope is never under ~1.6 KiB (it carries an ML-KEM-1024 ciphertext,
/// 1568 B), so up to ~2600 of them. The remainder is taken by a continuation
/// sync [`crate::sync_debt::SYNC_CONTINUE_AFTER_CAP`] later
/// (`PROP-SYNC-PASS-CAP`): the cap bounds one Link's in-flight transfers, not
/// how much mail is taken.
pub const MAX_SYNC_ROUNDS: u32 = 8;

/// Что спрашивает клиент.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncOp {
    /// «Что для меня есть?» — ответом список `(transient_id, размер)`.
    List,
    /// «Пришли вот эти» — ответом счётчик, тела едут Resource'ом.
    Want,
}

impl SyncOp {
    fn to_byte(self) -> u8 {
        match self {
            SyncOp::List => 0x01,
            SyncOp::Want => 0x02,
        }
    }

    fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(SyncOp::List),
            0x02 => Some(SyncOp::Want),
            _ => None,
        }
    }
}

/// Исход запроса на стороне ноды. Числа — те же, что у LXMF
/// (`LXMPeer.py:24-30`): при расхождении реализаций один и тот же отказ
/// читался бы двумя разными кодами, а сверять их было бы не с чем.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncStatus {
    /// Запрос обслужен.
    Ok,
    /// Клиент не назвался по `LINKIDENTIFY` — нода не знает, чью почту отдавать.
    NoIdentity,
    /// Клиент назвался, но заявленный адрес принадлежит не ему.
    NoAccess,
    /// Payload не разобран / нарушены потолки.
    InvalidData,
    /// Нода не знает такого адреса (визитки не было) ⇒ проверить владение нечем.
    NotFound,
    /// `PROP-NO-ADMISSION-NO-THROTTLE`: слишком много отказов подряд от этой
    /// личности — нода временно отвечает `0xF6`. `LXMPeer.ERROR_THROTTLED`.
    Throttled,
}

impl SyncStatus {
    /// `pub(crate)` for `crate::prop_offer`: `/offer` answers with the same
    /// numbers, and a second table of them would be a second place to get
    /// them wrong.
    pub(crate) fn to_byte(self) -> u8 {
        match self {
            SyncStatus::Ok => 0x00,
            SyncStatus::NoIdentity => 0xF0,
            SyncStatus::NoAccess => 0xF1,
            SyncStatus::InvalidData => 0xF4,
            SyncStatus::Throttled => 0xF6,
            SyncStatus::NotFound => 0xFD,
        }
    }

    /// See [`Self::to_byte`] for why this is `pub(crate)`.
    pub(crate) fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x00 => Some(SyncStatus::Ok),
            0xF0 => Some(SyncStatus::NoIdentity),
            0xF1 => Some(SyncStatus::NoAccess),
            0xF4 => Some(SyncStatus::InvalidData),
            0xF6 => Some(SyncStatus::Throttled),
            0xFD => Some(SyncStatus::NotFound),
            _ => None,
        }
    }

    /// `PKT-F10d-G1-NOTFOUND`: что пользователю с этим отказом ДЕЛАТЬ.
    ///
    /// Наружу отказ уходит текстом в `PropagationSyncStatus::Failed{reason}` и
    /// оттуда — в поле `reason` FFI-события. До этого там стояло
    /// `format!("нода отказала: {status:?}")`, то есть имя варианта Rust'а:
    /// `NotFound` в UI читается как «отказ без причины», хотя причина
    /// известна точно и лечится одним действием — анонсом.
    ///
    /// Машинный контракт не трогаем: `state` остаётся `"failed"`
    /// (`min-ffi/src/lib.rs`, «стабильные строки» — Kotlin матчит по ним),
    /// меняется только человекочитаемое поле.
    pub fn reason(self) -> &'static str {
        match self {
            SyncStatus::Ok => "нода запрос обслужила",
            SyncStatus::NoIdentity => {
                "нода не приняла LINKIDENTIFY: назваться не удалось — повторите синк"
            }
            SyncStatus::NoAccess => {
                "этот адрес нода знает с другими ключами — заявленный адрес не ваш"
            }
            SyncStatus::InvalidData => {
                "нода не разобрала запрос — вероятно, у неё другая версия протокола"
            }
            SyncStatus::NotFound => {
                "нода не знает вашего адреса: анонсируйтесь (announce) и повторите синк"
            }
            SyncStatus::Throttled => {
                "нода временно ограничила вас за частые отказы — подождите и повторите"
            }
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SyncCodecError {
    #[error("propagation-sync payload decode failed: {0}")]
    Decode(String),
}

/// Одна доступная запись в ответе на [`SyncOp::List`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncEntry {
    pub transient_id: [u8; TRANSIENT_ID_LEN],
    /// Размер конверта в байтах (клиент решает, что тянуть первым).
    pub size: u32,
}

/// Запрос клиента к ноде.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncRequest {
    pub op: SyncOp,
    /// Адрес, почту которого клиент забирает. Нода **обязана** проверить
    /// владение (см. `node.rs::authorize_sync_dest`): сам по себе адрес —
    /// заявление, а не доказательство.
    pub dest_hash: [u8; ADDRESS_LEN],
    /// Запрошенные конверты ([`SyncOp::Want`]); у [`SyncOp::List`] пусто.
    pub want: Vec<[u8; TRANSIENT_ID_LEN]>,
}

impl SyncRequest {
    /// Запрос списка «что для меня есть».
    pub fn list(dest_hash: [u8; ADDRESS_LEN]) -> Self {
        Self {
            op: SyncOp::List,
            dest_hash,
            want: Vec::new(),
        }
    }

    /// Запрос тел. `want` обрезается до [`MAX_SYNC_IDS`] — потолок пакета
    /// режется ЗДЕСЬ, а не у вызывающего: иначе каждый caller считал бы
    /// его заново и однажды посчитал бы иначе.
    pub fn want(dest_hash: [u8; ADDRESS_LEN], want: Vec<[u8; TRANSIENT_ID_LEN]>) -> Self {
        let mut want = want;
        want.truncate(MAX_SYNC_IDS);
        Self {
            op: SyncOp::Want,
            dest_hash,
            want,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + ADDRESS_LEN + 2 + self.want.len() * TRANSIENT_ID_LEN);
        out.push(PROP_SYNC_V1);
        out.push(self.op.to_byte());
        out.extend_from_slice(&self.dest_hash);
        if self.op == SyncOp::Want {
            let n = self.want.len().min(MAX_SYNC_IDS);
            out.extend_from_slice(&(n as u16).to_be_bytes());
            for tid in &self.want[..n] {
                out.extend_from_slice(tid);
            }
        }
        out
    }

    /// Прочитать ТОЛЬКО `op`, не разбирая остального.
    ///
    /// Нужно ровно для отказа: на нечитаемый payload нода обязана ответить
    /// `InvalidData`, а ответ самоописателен — в нём есть поле `op`. Без
    /// peek'а пришлось бы подставить туда произвольное значение, то есть
    /// соврать клиенту о том, на какой запрос это ответ.
    pub fn peek_op(buf: &[u8]) -> Option<SyncOp> {
        if buf.len() < 2 || buf[0] != PROP_SYNC_V1 {
            return None;
        }
        SyncOp::from_byte(buf[1])
    }

    pub fn decode(buf: &[u8]) -> Result<Self, SyncCodecError> {
        let mut cur = Cursor::new(buf);
        cur.expect_version()?;
        let op = SyncOp::from_byte(cur.byte()?)
            .ok_or_else(|| SyncCodecError::Decode("unknown op".into()))?;
        let dest_hash = cur.address()?;
        let mut want = Vec::new();
        if op == SyncOp::Want {
            let n = cur.u16()? as usize;
            if n > MAX_SYNC_IDS {
                return Err(SyncCodecError::Decode(format!(
                    "want count {n} > cap {MAX_SYNC_IDS}"
                )));
            }
            for _ in 0..n {
                want.push(cur.transient_id()?);
            }
        }
        cur.expect_eof()?;
        Ok(Self {
            op,
            dest_hash,
            want,
        })
    }
}

/// Ответ ноды.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncResponse {
    /// Какой запрос отвечён — ответ самоописателен, чтобы клиенту не
    /// приходилось помнить op по `request_id` (и не перепутать при двух
    /// запросах в полёте).
    pub op: SyncOp,
    pub status: SyncStatus,
    /// [`SyncOp::List`]: что лежит на ноде. Иначе пусто.
    pub entries: Vec<SyncEntry>,
    /// [`SyncOp::Want`]: сколько конвертов нода отправит Resource'ом.
    pub accepted: u16,
}

impl SyncResponse {
    /// Отказ: тело пустое, причина в статусе.
    pub fn error(op: SyncOp, status: SyncStatus) -> Self {
        Self {
            op,
            status,
            entries: Vec::new(),
            accepted: 0,
        }
    }

    /// Ответ на список. Обрезается до [`MAX_SYNC_IDS`] по той же причине,
    /// что и `want`.
    pub fn list(entries: Vec<SyncEntry>) -> Self {
        let mut entries = entries;
        entries.truncate(MAX_SYNC_IDS);
        Self {
            op: SyncOp::List,
            status: SyncStatus::Ok,
            entries,
            accepted: 0,
        }
    }

    /// Ответ на want: сколько тел поедет.
    pub fn accepted(n: u16) -> Self {
        Self {
            op: SyncOp::Want,
            status: SyncStatus::Ok,
            entries: Vec::new(),
            accepted: n,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + self.entries.len() * (TRANSIENT_ID_LEN + 4));
        out.push(PROP_SYNC_V1);
        out.push(self.op.to_byte());
        out.push(self.status.to_byte());
        if self.status != SyncStatus::Ok {
            return out;
        }
        match self.op {
            SyncOp::List => {
                let n = self.entries.len().min(MAX_SYNC_IDS);
                out.extend_from_slice(&(n as u16).to_be_bytes());
                for e in &self.entries[..n] {
                    out.extend_from_slice(&e.transient_id);
                    out.extend_from_slice(&e.size.to_be_bytes());
                }
            }
            SyncOp::Want => out.extend_from_slice(&self.accepted.to_be_bytes()),
        }
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, SyncCodecError> {
        let mut cur = Cursor::new(buf);
        cur.expect_version()?;
        let op = SyncOp::from_byte(cur.byte()?)
            .ok_or_else(|| SyncCodecError::Decode("unknown op".into()))?;
        let status = SyncStatus::from_byte(cur.byte()?)
            .ok_or_else(|| SyncCodecError::Decode("unknown status".into()))?;
        if status != SyncStatus::Ok {
            cur.expect_eof()?;
            return Ok(Self::error(op, status));
        }
        let mut entries = Vec::new();
        let mut accepted = 0u16;
        match op {
            SyncOp::List => {
                let n = cur.u16()? as usize;
                if n > MAX_SYNC_IDS {
                    return Err(SyncCodecError::Decode(format!(
                        "list count {n} > cap {MAX_SYNC_IDS}"
                    )));
                }
                for _ in 0..n {
                    let transient_id = cur.transient_id()?;
                    let size = cur.u32()?;
                    entries.push(SyncEntry { transient_id, size });
                }
            }
            SyncOp::Want => accepted = cur.u16()?,
        }
        cur.expect_eof()?;
        Ok(Self {
            op,
            status,
            entries,
            accepted,
        })
    }
}

/// `request_path_hash` для [`SYNC_PATH`] — `SHA-256("/get")[:16]`, mirror
/// `RNS.Identity.truncated_hash` (`Identity.py:360-367`).
pub fn sync_path_hash() -> [u8; min_packet::request::TRUNCATED_HASH_LEN] {
    min_packet::request::truncated_hash(SYNC_PATH)
}

// ───────────────────────────── cursor primitives ─────────────────────────────

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], SyncCodecError> {
        if self.pos + n > self.buf.len() {
            return Err(SyncCodecError::Decode(format!(
                "truncated: need {n} at {}, have {}",
                self.pos,
                self.buf.len()
            )));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn byte(&mut self) -> Result<u8, SyncCodecError> {
        Ok(self.take(1)?[0])
    }

    fn expect_version(&mut self) -> Result<(), SyncCodecError> {
        let v = self.byte()?;
        if v != PROP_SYNC_V1 {
            return Err(SyncCodecError::Decode(format!("unknown version 0x{v:02X}")));
        }
        Ok(())
    }

    fn u16(&mut self) -> Result<u16, SyncCodecError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, SyncCodecError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn address(&mut self) -> Result<[u8; ADDRESS_LEN], SyncCodecError> {
        let b = self.take(ADDRESS_LEN)?;
        let mut out = [0u8; ADDRESS_LEN];
        out.copy_from_slice(b);
        Ok(out)
    }

    fn transient_id(&mut self) -> Result<[u8; TRANSIENT_ID_LEN], SyncCodecError> {
        let b = self.take(TRANSIENT_ID_LEN)?;
        let mut out = [0u8; TRANSIENT_ID_LEN];
        out.copy_from_slice(b);
        Ok(out)
    }

    fn expect_eof(&mut self) -> Result<(), SyncCodecError> {
        if self.pos != self.buf.len() {
            return Err(SyncCodecError::Decode(format!(
                "trailing bytes: {} != {}",
                self.pos,
                self.buf.len()
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Путь совпадает с LXMF побайтово. Golden посчитан **вне Rust**
    /// (`python3 -c "hashlib.sha256(b'/get').hexdigest()[:32]"`) — иначе
    /// проверка была бы циклической: та же функция сверялась бы с собой.
    #[test]
    fn sync_path_hash_matches_lxmf_message_get_path() {
        assert_eq!(SYNC_PATH, b"/get");
        assert_eq!(
            hex::encode(sync_path_hash()),
            "9dc1a72883468f57fed571e796e9ce98"
        );
    }

    /// Golden-байты LIST-запроса: версия, op, адрес — и ничего больше.
    #[test]
    fn golden_list_request_bytes() {
        let req = SyncRequest::list([0xAB; ADDRESS_LEN]);
        let mut want = vec![0x01, 0x01];
        want.extend_from_slice(&[0xAB; ADDRESS_LEN]);
        assert_eq!(req.encode(), want);
        assert_eq!(req.encode().len(), 2 + ADDRESS_LEN);
        assert_eq!(SyncRequest::decode(&req.encode()).unwrap(), req);
    }

    #[test]
    fn golden_want_request_bytes() {
        let req = SyncRequest::want([0x11; ADDRESS_LEN], vec![[0x22; 16], [0x33; 16]]);
        let mut want = vec![0x01, 0x02];
        want.extend_from_slice(&[0x11; ADDRESS_LEN]);
        want.extend_from_slice(&[0x00, 0x02]);
        want.extend_from_slice(&[0x22; 16]);
        want.extend_from_slice(&[0x33; 16]);
        assert_eq!(req.encode(), want);
        assert_eq!(SyncRequest::decode(&want).unwrap(), req);
    }

    #[test]
    fn golden_list_response_bytes() {
        let resp = SyncResponse::list(vec![SyncEntry {
            transient_id: [0x44; 16],
            size: 0x0102_0304,
        }]);
        let mut want = vec![0x01, 0x01, 0x00, 0x00, 0x01];
        want.extend_from_slice(&[0x44; 16]);
        want.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
        assert_eq!(resp.encode(), want);
        assert_eq!(SyncResponse::decode(&want).unwrap(), resp);
    }

    #[test]
    fn golden_accepted_response_bytes() {
        let resp = SyncResponse::accepted(3);
        assert_eq!(resp.encode(), vec![0x01, 0x02, 0x00, 0x00, 0x03]);
        assert_eq!(SyncResponse::decode(&resp.encode()).unwrap(), resp);
    }

    /// `PKT-F10d-G1-NOTFOUND`: отказ обязан говорить, ЧТО ДЕЛАТЬ. Текст
    /// проверяется точный, а не «непустая строка»: именно он и уезжает в UI.
    #[test]
    fn notfound_tells_the_user_to_announce() {
        assert_eq!(
            SyncStatus::NotFound.reason(),
            "нода не знает вашего адреса: анонсируйтесь (announce) и повторите синк"
        );
        // Четыре отказа — четыре РАЗНЫХ текста: совпади они, UI перестал бы
        // различать причины, ради чего всё и затевалось.
        let mut reasons: Vec<&str> = [
            SyncStatus::NoIdentity,
            SyncStatus::NoAccess,
            SyncStatus::InvalidData,
            SyncStatus::NotFound,
        ]
        .iter()
        .map(|s| s.reason())
        .collect();
        reasons.sort_unstable();
        reasons.dedup();
        assert_eq!(reasons.len(), 4);
    }

    /// Коды отказа — те же числа, что у `LXMPeer` (`LXMPeer.py:24-30`).
    #[test]
    fn error_codes_match_lxmf_numbers() {
        for (status, byte) in [
            (SyncStatus::NoIdentity, 0xF0u8),
            (SyncStatus::NoAccess, 0xF1),
            (SyncStatus::InvalidData, 0xF4),
            (SyncStatus::NotFound, 0xFD),
        ] {
            let resp = SyncResponse::error(SyncOp::List, status);
            assert_eq!(resp.encode(), vec![0x01, 0x01, byte], "status {status:?}");
            assert_eq!(SyncResponse::decode(&resp.encode()).unwrap(), resp);
        }
    }

    /// Потолок режется кодеком, а не вызывающим: 40 запрошенных id
    /// превращаются в 16 и на проводе, и после round-trip.
    #[test]
    fn want_is_capped_at_max_sync_ids() {
        let ids: Vec<[u8; 16]> = (0..40u8).map(|i| [i; 16]).collect();
        let req = SyncRequest::want([0x01; ADDRESS_LEN], ids);
        assert_eq!(req.want.len(), MAX_SYNC_IDS);
        let back = SyncRequest::decode(&req.encode()).unwrap();
        assert_eq!(back.want.len(), MAX_SYNC_IDS);
    }

    /// Заявленный count больше потолка — отказ разбора, а не аллокация по
    /// чужому числу (`n` пришёл с провода).
    #[test]
    fn oversized_count_is_rejected_not_allocated() {
        let mut buf = vec![0x01, 0x02];
        buf.extend_from_slice(&[0x00; ADDRESS_LEN]);
        buf.extend_from_slice(&[0xFF, 0xFF]);
        assert!(matches!(
            SyncRequest::decode(&buf),
            Err(SyncCodecError::Decode(_))
        ));
    }

    #[test]
    fn unknown_version_is_rejected() {
        let mut buf = vec![0x02, 0x01];
        buf.extend_from_slice(&[0x00; ADDRESS_LEN]);
        assert!(matches!(
            SyncRequest::decode(&buf),
            Err(SyncCodecError::Decode(_))
        ));
    }

    #[test]
    fn trailing_bytes_are_rejected() {
        let mut buf = SyncRequest::list([0x07; ADDRESS_LEN]).encode();
        buf.push(0xEE);
        assert!(matches!(
            SyncRequest::decode(&buf),
            Err(SyncCodecError::Decode(_))
        ));
    }

    /// Полный список (потолок) обязан влезать в один пакет — иначе синк
    /// «работал бы» ровно до заполнения очереди.
    #[test]
    fn full_list_response_fits_one_link_packet() {
        let entries: Vec<SyncEntry> = (0..MAX_SYNC_IDS as u8)
            .map(|i| SyncEntry {
                transient_id: [i; 16],
                size: 4096,
            })
            .collect();
        let payload = SyncResponse::list(entries).encode();
        let wire = min_packet::request::Response {
            request_id: [0; 16],
            response: Some(payload),
        }
        .pack();
        // Link-заголовок + AEAD-конверт поверх msgpack-обёртки.
        let budget = min_packet::mtu::ORIGINATOR_WIRE_MAX
            - min_packet::mtu::HEADER_MINSIZE_LINK
            - min_packet::mtu::AEAD_WIRE_OVERHEAD;
        assert!(
            wire.len() <= budget,
            "полный список {} Б не влезает в бюджет пакета {budget} Б",
            wire.len()
        );
    }

    /// То же для запроса: 16 want-id + адрес.
    #[test]
    fn full_want_request_fits_one_link_packet() {
        let ids: Vec<[u8; 16]> = (0..MAX_SYNC_IDS as u8).map(|i| [i; 16]).collect();
        let payload = SyncRequest::want([0x09; ADDRESS_LEN], ids).encode();
        let wire = min_packet::request::Request {
            time_s: 1_700_000_000.0,
            path_hash: sync_path_hash(),
            data: Some(payload),
        }
        .pack();
        let budget = min_packet::mtu::ORIGINATOR_WIRE_MAX
            - min_packet::mtu::HEADER_MINSIZE_LINK
            - min_packet::mtu::AEAD_WIRE_OVERHEAD;
        assert!(
            wire.len() <= budget,
            "полный want {} Б не влезает в бюджет пакета {budget} Б",
            wire.len()
        );
    }
}
