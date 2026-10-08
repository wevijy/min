// SPDX-License-Identifier: Apache-2.0
//! A-S4c2: `RatchetRegistry` — оркестрация PQXDH→MLS handshake'ов и
//! app-message encrypt/decrypt поверх direct-Link (sans-io).
//!
//! Wire — `DataPacket-over-Link` с `ctx = CONTEXT_RATCHET` (0x10):
//!   `seal_link(link_key, link_id, dir, flags, plain)`
//!   - `flags = F_MLS_HANDSHAKE` ⇒ `plain` = handshake-stream
//!     (subtype-prefixed, см. [`min_ratchet::handshake`]);
//!   - `flags = F_MLS_APP_MESSAGE` ⇒ `plain` = TLS-bytes MLS PrivateMessage
//!     (`Session::encrypt` output).
//!
//! `RELAY-DOES-NOT-CHECK-MTU` (R): ML-KEM-1024 делает handshake-стадии
//! структурно негабаритными для релея (BUNDLE_REQUEST 1711 Б / RESPONSE_AND_KP
//! 2056 Б / WELCOME 992 Б на потолке 499 Б) — стадия, не влезающая в
//! [`min_packet::mtu::LINK_MDU`], едет Resource'ом поверх уже поднятого Link'а
//! вместо одного сырого кадра (`wrap_handshake_resource`/`send_ratchet_stage`
//! в `min-node/src/node.rs`), тем же приёмом, что `PKT-F12-mtu-policy` — для
//! app-тела. BUNDLE_REQUEST — единственная стадия без адресата на приёмной
//! стороне (`dest_for_link` ещё пуст), поэтому ей предшествует пустой
//! raw-маркер `F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE`
//! (см. [`RatchetRegistry::accepts_resource_handshake`]).
//!
//! Identity-binding (MITM-defense): после Established сверяем
//! `Session::other_member_credential()` с long-term Ed25519 пира из
//! path_table; несовпадение ⇒ `Failed` (НЕ Established).
//!
//! Concurrent-init tiebreak: `my_dest_hash < peer_dest_hash` ⇒ keep my
//! Initiator, drop received bundle; иначе ⇒ drop my, transition в Responder.
//! См. unit-test ниже.
//!
//! Sans-io: возвращает [`RatchetAction`] caller'у — он сам wrap'ит,
//! broadcast'ит и emit'ит `NodeEvent`. Зеркало паттерна `resource_session`.
//!
//! ## Что тут решено (бывший блок «Carries» A-S4c1 — все шесть закрыты)
//! - **Персист.** Session рестарт переживает: каждая state-mutating операция
//!   идёт через `persist_after_op` → `mls_state_save_cas`, restore — на boot.
//! - **Link.** Время жизни сессии синхронизировано с Link'ом
//!   (`on_link_closed` → [`LinkClosedOutcome`]), а не «новый Link на каждый
//!   handshake».
//! - **N>2.** Групповой wire живёт в [`crate::group_session`]; здесь ровно
//!   1:1, и это by design, а не отложенное.
//! - **Несколько сессий на пира = rotate.** Established + новый
//!   BUNDLE_REQUEST = rekey-слот (peer потерял MLS-state — при живом
//!   snapshot'е он шёл бы restore-LR fast-path'ом, не BUNDLE). Rotate
//!   завершается ТОЛЬКО валидным WELCOME (identity-binding); до того старая
//!   сессия работает — спуф-bundle не сносит рабочую сессию (anti-DoS).
//!   Параллельные сессии на НЕСКОЛЬКО устройств одного identity = MULTIDEV
//!   (post-v1, отдельный identity-handoff design).
//! - **Роутинг.** PQ-BODY-1 P1b: 1-1 `SendLxmf` (`channel_id_hex == None`)
//!   перехватывается в `node_loop` и уезжает через secure-MLS — дефолт
//!   флипнут, opportunistic-fallback'а для тела 1-1 нет (fail-closed).
//!   `SendLxmfSecure` остался явной командой поверх уже Established сессии.
//! - **MISS.** Pathfinder-resume подключён: PathRequest +
//!   `pending_secure_establish`, возобновление по `AnnounceReceived`
//!   (а не honest Failed, как планировалось изначально).

use min_identity::ADDRESS_LEN;
use min_packet::LINK_ID_LEN;
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use crate::clock::Clock;
use min_crypto::wrapper::flags::*;
use min_identity::PrivateIdentity;
use min_packet::CONTEXT_RATCHET;
use min_ratchet::handshake::{
    HandshakeInitiator, HandshakeResponder, HS_TYPE_BUNDLE_REQUEST, HS_TYPE_RESPONSE_AND_KP,
    HS_TYPE_WELCOME, INITIATOR_DEST_HASH_LEN,
};
use min_ratchet::{Identity, RatchetError, Session};

use crate::events::LinkRole;

/// TTL для Pending-сессий (handshake-timeout). LP/BUNDLE/RESPONSE/WELCOME
/// должны завершиться в этот срок; иначе `gc_expired` эвиктит + caller
/// эмитит `SecureSessionFailed{reason="handshake timeout"}`.
pub const RATCHET_PENDING_TTL: Duration = Duration::from_secs(30);

/// SIM-FIND-6: база backoff'а ретрансмита handshake-стадий поверх Link'а
/// (BUNDLE_REQUEST / RESPONSE_AND_KP / WELCOME). Один дроп любой стадии
/// раньше = стойло до 30s-gc (потерян RESPONSE) или перманентная дивергенция
/// Established-initiator ↔ PendingResponder (потерян WELCOME). Расписание
/// 1s/2s/4s, сумма 7s « [`RATCHET_PENDING_TTL`]. Дубли безопасны:
/// BUNDLE идемпотентен (SIM-FIND-4), stray RESPONSE/WELCOME кладут entry
/// на место (put-back).
pub const HS_RETRANSMIT_BASE: Duration = Duration::from_secs(1);
/// SIM-FIND-6: максимум ретрансмитов одной handshake-стадии.
pub const HS_RETRANSMIT_MAX_ATTEMPTS: u32 = 3;

/// SIM-FIND-6: пора ли ретранслировать стадию (экспоненциальный backoff).
fn hs_retransmit_due(now: Instant, last_sent: Instant, attempts: u32) -> bool {
    attempts < HS_RETRANSMIT_MAX_ATTEMPTS
        && now.saturating_duration_since(last_sent) >= HS_RETRANSMIT_BASE * (1u32 << attempts)
}

/// `COLD-START-STALL-UNDER-LOSS`: стадия исчерпала ретрансмиты и её последнее
/// окно тоже вышло — ждать от неё больше нечего.
///
/// Дословно то же условие, по которому [`Entry::Established`] выбрасывает
/// `welcome_retx`; здесь оно применяется к самому handshake'у.
/// Почему запись снята [`RatchetRegistry::gc_expired`]. Различитель нужен не
/// отчёту, а пользователю: `Ttl` — handshake действительно не состоялся, честный
/// `Failed` на экран; `StageExhausted` — стадия сдалась, очередь тут же поднимет
/// новую попытку, и ошибка в UI была бы ложной. Раньше оба случая летели в UI
/// одним текстом «timeout (>30s без завершения)», и с fail-fast он стал вдвойне
/// неверен (`COLD-START-STALL-UNDER-LOSS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiredBy {
    /// Запись старше [`RATCHET_PENDING_TTL`].
    Ttl,
    /// Стадия handshake'а исчерпала ретрансмиты (+ отсрочка, если задана).
    StageExhausted,
}

fn hs_stage_exhausted(now: Instant, last_sent: Instant, attempts: u32, grace: Duration) -> bool {
    attempts >= HS_RETRANSMIT_MAX_ATTEMPTS
        && now.saturating_duration_since(last_sent)
            >= HS_RETRANSMIT_BASE * (1u32 << (HS_RETRANSMIT_MAX_ATTEMPTS - 1)) + grace
}

#[derive(Debug, thiserror::Error)]
pub enum RatchetSessionError {
    #[error("ratchet wrap/unwrap: {0}")]
    Wrap(String),
    #[error("ratchet: {0}")]
    Ratchet(String),
    #[error("registry: {0}")]
    Registry(String),
}

/// Исход попытки начать handshake со стороны инициатора.
///
/// ANNOUNCE-A5: «уже в полёте» перестало быть ошибкой. До слима handshake
/// начинался сразу на отправке и успевал завершиться между визитками; после
/// слима первый контакт стоит подтяжки бандла, и в это окно штатно попадает
/// announce-driven resume — то есть ВТОРАЯ попытка establish'а к тому же пиру.
/// Считать её отказом значило бы валить пользовательскую отправку ровно тогда,
/// когда сессия уже поднимается (SIM-FIND-4: дубль обязан быть no-op'ом).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartInitiator {
    /// Handshake начат — вызывающий обязан отправить LR.
    Started,
    /// Handshake с этим пиром уже идёт; делать нечего, ждать существующий.
    AlreadyInFlight,
}

impl From<RatchetError> for RatchetSessionError {
    fn from(e: RatchetError) -> Self {
        RatchetSessionError::Ratchet(e.to_string())
    }
}

/// Output sans-io: caller сам делает I/O (broadcast / emit-event /
/// store-update).
#[derive(Debug, Clone)]
pub enum RatchetAction {
    /// Завернуть `plain` через [`wrap_for_ratchet`] и отправить как
    /// `DataPacket::new_for_link(link_id, wrapped, CONTEXT_RATCHET)`.
    SendOnLink {
        link_id: [u8; 16],
        wrapper_flags: u8,
        plain: Vec<u8>,
    },
    /// Эмит `NodeEvent::SecureSessionEstablished`.
    Established {
        dest_hash: [u8; ADDRESS_LEN],
        role: LinkRole,
    },
    /// Эмит `NodeEvent::SecureSessionFailed{reason}`.
    Failed {
        dest_hash: [u8; ADDRESS_LEN],
        reason: String,
    },
    /// Расшифрованное app-сообщение (TLS-bytes raw signed LXMF по
    /// конвенции `SendLxmfSecure`). Caller парсит через `min_lxmf` и
    /// эмитит `LxmfReceived`.
    DecryptedApp {
        dest_hash: [u8; ADDRESS_LEN],
        plaintext: Vec<u8>,
    },
    /// `A-S1-DRIFT-AUTHENTICATED-PATH`: эмит `NodeEvent::SessionDesyncDetected`.
    ///
    /// Отдаётся, когда подряд [`DESYNC_DECRYPT_FAILURES`] app-сообщений не
    /// открылись на **Established**-сессии. Это и есть аутентифицированный
    /// путь: сессия установлена через identity-binding, пакет приехал на её
    /// link, ключ link'а сошёлся — то есть автор именно тот пир, а не сосед по
    /// интерфейсу, угадавший epoch. Ровно этого не хватало сигналу по
    /// restore-LR, из-за чего тот и был снят (см. `link_restore`).
    ///
    /// Диагноз тут честно двоякий и различается эпохами: `peer_epoch !=
    /// own_epoch` — стороны разъехались по эпохам; равные — разъехалось
    /// состояние на одной эпохе. Обе ветки сами не сходятся: пир считает
    /// сессию исправной и BUNDLE_REQUEST не пришлёт.
    DesyncDetected {
        dest_hash: [u8; ADDRESS_LEN],
        peer_credential_pk: Vec<u8>,
        own_epoch: u64,
        peer_epoch: u64,
    },
    /// TASK-177: the peer sealed a new message under a generation we had
    /// opened — its state was rolled back, and every further message would
    /// reuse a message key. The session is already dropped here; the caller
    /// starts a new one.
    StaleSender { dest_hash: [u8; ADDRESS_LEN] },
}

/// `A-S1-DRIFT-AUTHENTICATED-PATH`: сколько подряд неудачных расшифровок на
/// Established-сессии считать расхождением, а не помехой.
///
/// **Это суждение, а не замер.** Одиночный промах бывает штатным: дубль
/// ретрансмита, кадр из уже пройденной эпохи, гонка с только что завершённым
/// rotate. Три подряд без единой удачи между ними такими причинами уже не
/// объясняются — а цена ошибки в другую сторону высока: событие ведёт к
/// диалогу, предлагающему снести рабочую сессию.
pub const DESYNC_DECRYPT_FAILURES: u32 = 3;

/// TASK-177: hashes of the latest opened app messages a session keeps, to
/// tell a copy of one (a retransmit after a lost ACK) from a new message a
/// rolled-back peer sealed under a spent generation. Both fail as
/// [`min_ratchet::DecryptFailure::Reused`]; only the copy matches a hash.
const OPENED_HASHES_KEPT: usize = 64;

/// Peek по context-байту входящего `DataPacket-over-Link` — это ratchet?
/// Mirror `is_resource_context` в [`crate::resource_session`].
pub fn is_ratchet_context(ctx: u8) -> bool {
    ctx == CONTEXT_RATCHET
}

/// `PKT-F12-mtu-policy`: префикс payload'а Resource'а, который несёт
/// MLS-шифротекст 1-1. Соседи по неймспейсу: `0xC0` — офлайн-конверт
/// (`min_crypto::propagation`), `0xC3`/`0xC4` — части PQ-бандла
/// (`min_ratchet::pq_bundle`).
///
/// Зачем вообще тег: по одному Link'у Resource'ом ездит больше одного вида
/// груза, а собранный ресурс — просто байты. Но **тега мало, и это уже
/// стоило бага**: подписанный LXMF начинается со случайного байта
/// `destination_hash`, поэтому «сниффинг по первому байту» уводил бы каждое
/// 256-е сообщение не в ту ветку (`BUG-ENVELOPE-PREFIX-COLLISION`). Поэтому
/// демукс на приёме решает КОНТЕКСТ — Link, на котором стоит established
/// MLS-сессия с этим пиром, — а тег лишь подтверждает форму.
/// `PKT-F21`: замеренный ПОТОЛОК накладных MLS-app-сообщения (`encrypt_app`)
/// над открытым LXMF-wire — то есть насколько шифротекст длиннее тела.
///
/// Число замерено, а не выведено, и держится тестом
/// `secure_path_overhead_is_measured` (там же раскладка на 206 Б всего
/// secure-пакета: Link-заголовок + конверт + эти 145..146 Б MLS). Берётся
/// верхняя граница диапазона: колеблется он на 1 Б от varint'а длины, и
/// занижение превратило бы точную границу в редкий ложный отказ.
///
/// Единственный читатель — [`crate::sender::SECURE_RETRY_FRAME_MAX`]: повтору
/// из delivery-тика достаётся уже шифротекст, а решение «одним пакетом или
/// Resource'ом» первая отправка принимала по открытому телу.
pub const MLS_APP_OVERHEAD_MAX: usize = 146;

pub const SECURE_RESOURCE_PREFIX: u8 = 0xC5;

/// Версия обёртки [`SECURE_RESOURCE_PREFIX`]. Версия, а не флаг: сменится
/// раскладка — сменится и она, и старый приёмник честно не опознает груз
/// вместо того, чтобы разобрать его наполовину.
pub const SECURE_RESOURCE_VER: u8 = 1;

/// Завернуть MLS-шифротекст для отправки Resource'ом поверх secure-Link'а.
pub fn wrap_secure_resource(mls_ct: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + mls_ct.len());
    out.push(SECURE_RESOURCE_PREFIX);
    out.push(SECURE_RESOURCE_VER);
    out.extend_from_slice(mls_ct);
    out
}

/// Обратное [`wrap_secure_resource`]: `Some(mls_ct)`, если payload собранного
/// Resource'а — наша обёртка. Пустое тело отвергается: MLS-шифротекст пустым
/// не бывает, а `Some(&[])` увёл бы дальше по пути заведомо дохлый груз.
pub fn unwrap_secure_resource(raw: &[u8]) -> Option<&[u8]> {
    match raw {
        [SECURE_RESOURCE_PREFIX, SECURE_RESOURCE_VER, ct @ ..] if !ct.is_empty() => Some(ct),
        _ => None,
    }
}

/// `RELAY-DOES-NOT-CHECK-MTU` (R): тот же приём, что [`SECURE_RESOURCE_PREFIX`],
/// но для handshake-стадии (`plain` = subtype-prefixed handshake-stream, см.
/// [`min_ratchet::handshake`]), а не MLS app-шифротекста. Отдельный тег —
/// демукс на приёме не должен путать «рукопожатие» с «телом уже установленной
/// сессии»: у первого `dest_for_link` может ещё не существовать.
pub const HANDSHAKE_RESOURCE_PREFIX: u8 = 0xC6;

/// Версия обёртки [`HANDSHAKE_RESOURCE_PREFIX`] (см. [`SECURE_RESOURCE_VER`]).
pub const HANDSHAKE_RESOURCE_VER: u8 = 1;

/// Завернуть handshake-стадию для отправки Resource'ом поверх Link'а.
pub fn wrap_handshake_resource(plain: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + plain.len());
    out.push(HANDSHAKE_RESOURCE_PREFIX);
    out.push(HANDSHAKE_RESOURCE_VER);
    out.extend_from_slice(plain);
    out
}

/// Обратное [`wrap_handshake_resource`]. Пустой payload отвергается тем же
/// доводом, что у [`unwrap_secure_resource`]: `dispatch_handshake` пустой
/// `plain` не читает никогда.
pub fn unwrap_handshake_resource(raw: &[u8]) -> Option<&[u8]> {
    match raw {
        [HANDSHAKE_RESOURCE_PREFIX, HANDSHAKE_RESOURCE_VER, plain @ ..] if !plain.is_empty() => {
            Some(plain)
        }
        _ => None,
    }
}

/// `RELAY-DOES-NOT-CHECK-MTU` (R): нужен ли raw-маркер
/// (`F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE`) перед Resource-ADV этой стадии.
/// Только BUNDLE_REQUEST: остальные стадии отвечают на что-то, уже
/// зарегистрировавшее `dest_for_link` на приёмной стороне.
pub fn handshake_stage_needs_announce(plain: &[u8]) -> bool {
    plain.first() == Some(&HS_TYPE_BUNDLE_REQUEST)
}

/// WIRE-CRYPTO-2 S4: XChaCha20-Poly1305 AEAD-обёртка байтов для отправки
/// `RatchetAction::SendOnLink`. `dir` = `tx_dir` НАШЕЙ роли в Link (anti-
/// reflection); `wrapper_flags` (F_MLS_*) едут cleartext-байтом, аутентифицированы
/// AAD. Возвращает `encrypted_token` для `DataPacket::new_for_link`.
pub fn wrap_for_ratchet(
    plain: &[u8],
    link_id: &[u8; 16],
    dir: u8,
    wrapper_flags: u8,
    link_key: &[u8; 64],
) -> Vec<u8> {
    min_crypto::seal_link(link_key, link_id, dir, wrapper_flags, plain)
}

/// Зеркало [`wrap_for_ratchet`]: `open_link` → `(wrapper_flags, plain)`.
/// `dir` = ОЖИДАЕМЫЙ `tx_dir` ПИРА (= наш `rx_dir`); подмена dir/flags/suite →
/// `AeadError` ⇒ `RatchetSessionError::Wrap`.
pub fn unwrap_ratchet(
    wrapped: &[u8],
    link_id: &[u8; 16],
    dir: u8,
    link_key: &[u8; 64],
) -> Result<(u8, Vec<u8>), RatchetSessionError> {
    min_crypto::open_link(link_key, link_id, dir, wrapped)
        .map_err(|e| RatchetSessionError::Wrap(e.to_string()))
}

/// Rotate-in-progress: peer прислал BUNDLE_REQUEST при живой Established-
/// сессии (потерял MLS-state: reinstall / restore identity из бэкапа).
/// Живёт внутри [`Entry::Established`] до валидного WELCOME; старая сессия
/// продолжает работать (anti-DoS: неподтверждённый bundle её не сносит).
struct PendingRekey {
    handshake: HandshakeResponder,
    link_id: [u8; 16],
    started_at: Instant,
    /// SIM-FIND-4 (ratchet-слой): hash BUNDLE_REQUEST-plain'а, породившего
    /// этот rekey. Дубль того же bundle (flood-копия) НЕ пересоздаёт
    /// handshake — ре-шлём сохранённый RESPONSE (иначе initiator'ов WELCOME
    /// матчит первый RESPONSE, а наше состояние уже второе = дивергенция).
    bundle_hash: [u8; 32],
    /// RESPONSE_AND_KP-plain для идемпотентного ре-send'а на дубль bundle.
    response_plain: Vec<u8>,
}

/// SIM-FIND-6: retransmit-state WELCOME'а у Established-initiator'а. WELCOME
/// не ack'ается протоколом — храним plain до первого входящего app-сообщения
/// peer'а (оно возможно ТОЛЬКО после принятого WELCOME = implicit ack) либо
/// исчерпания попыток.
struct WelcomeRetx {
    plain: Vec<u8>,
    link_id: [u8; 16],
    last_sent: Instant,
    attempts: u32,
}

/// State одной 1:1-сессии с конкретным peer'ом.
enum Entry {
    /// Локально инициированный handshake; ждём LP пира (link не Established).
    PendingInitiator {
        handshake: HandshakeInitiator,
        link_id: Option<[u8; 16]>,
        started_at: Instant,
        /// SIM-FIND-6: BUNDLE_REQUEST-plain после отправки (`Some` = post-LP,
        /// BUNDLE ушёл; ретрансмитим по backoff пока нет RESPONSE).
        bundle_plain: Option<Vec<u8>>,
        /// Когда последняя стадия уходила на wire (init/ретрансмит).
        last_hs_sent: Instant,
        /// Счётчик backoff-ретрансмитов текущей стадии.
        hs_attempts: u32,
    },
    /// Локально responder: обработали BUNDLE_REQUEST, отправили
    /// RESPONSE_AND_KP, ждём WELCOME.
    PendingResponder {
        handshake: HandshakeResponder,
        link_id: [u8; 16],
        started_at: Instant,
        /// SIM-FIND-4 (ratchet-слой): см. [`PendingRekey::bundle_hash`].
        bundle_hash: [u8; 32],
        /// См. [`PendingRekey::response_plain`].
        response_plain: Vec<u8>,
        /// SIM-FIND-6: когда RESPONSE уходил на wire последний раз.
        last_hs_sent: Instant,
        /// SIM-FIND-6: счётчик backoff-ретрансмитов RESPONSE.
        hs_attempts: u32,
    },
    /// Установлено: encrypt/decrypt доступны.
    Established {
        session: Session,
        link_id: [u8; 16],
        /// Credential пира, зафиксированный identity-binding'ом на
        /// установлении. Он же адресует строку `mls_state` пира — уезжает в
        /// `SessionDesyncDetected`, чтобы UI знал, что именно сбрасывать.
        peer_credential: Vec<u8>,
        /// Какая сторона мы. Carry: возможный UI-нюанс A-S4d.
        #[allow(dead_code)]
        role: LinkRole,
        /// A-S1-persist S3: monotonic version, известная store'у. На каждую
        /// state-mutating операцию registry зовёт `mls_state_save_cas` с
        /// `expected=persisted_version`; на успех — увеличивает.
        /// 0 = ещё не персистилось (после restore — > 0).
        ///
        /// TASK-261: `None` — версия строки на диске ещё не прочитана. Новая
        /// сессия продолжает CAS-цепочку прежней строки пира, а запертое
        /// хранилище её версии не отдаёт; читаем при первой записи.
        persisted_version: Option<u64>,
        /// TASK-261: состояние в ОЗУ ушло дальше диска, потому что запертое
        /// хранилище отказало в записи. Пишет [`RatchetRegistry::persist_unsaved`]
        /// на разблокировке либо первая следующая запись.
        unsaved: bool,
        /// Rotate-in-progress (см. [`PendingRekey`]). `None` = штатный режим.
        rekey: Option<Box<PendingRekey>>,
        /// SIM-FIND-6: см. [`WelcomeRetx`]. `Some` только у initiator'а сразу
        /// после отправки WELCOME; сбрасывается первым входящим app-сообщением
        /// peer'а либо исчерпанием попыток.
        welcome_retx: Option<Box<WelcomeRetx>>,
        /// `A-S1-DRIFT-AUTHENTICATED-PATH`: сколько app-сообщений подряд не
        /// открылись на этой сессии. Любая удача обнуляет.
        ///
        /// Живёт только в RAM и в snapshot не едет намеренно: рестарт читает
        /// состояние с диска заново, и тащить через него старое подозрение —
        /// значит показывать диалог по поводу, которого может уже не быть.
        decrypt_failures: u32,
        /// TASK-177: [`OPENED_HASHES_KEPT`] latest opened app messages, by
        /// hash. RAM only: after a restart a copy of an earlier message reads
        /// as a stale sender and costs one new handshake.
        opened: VecDeque<[u8; 32]>,
    },
}

/// TASK-261: what [`RatchetRegistry::persist_after_op`] does when the store
/// is locked.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OnLocked {
    /// Keep the state in RAM, mark it unsaved, report success.
    Defer,
    /// Return the store's refusal.
    Fail,
}

/// In-memory registry secure-сессий одного узла. Keyed by peer LXMF dest_hash.
pub struct RatchetRegistry {
    entries: HashMap<[u8; ADDRESS_LEN], Entry>,
    /// link_id → peer LXMF dest_hash. Заполняется при on_link_established
    /// (initiator) или при decode BUNDLE_REQUEST (responder).
    /// `link_id → dest_hash`: ключ — link_id (16), значение — адрес.
    link_to_dest: HashMap<[u8; LINK_ID_LEN], [u8; ADDRESS_LEN]>,
    /// Owner's LXMF dest_hash — нужен для concurrent-init tiebreak
    /// (lower-dest_hash-wins) и embed в BUNDLE_REQUEST.
    my_dest_hash: [u8; ADDRESS_LEN],
    /// SIM-1 S1b: источник `started_at` для pending-TTL (`gc_expired`).
    /// Дефолт = Real; node_loop инжектирует ctx.clock через [`Self::set_clock`]
    /// (сигнатуры `start_initiator`/`on_link_message` не раздуваем — 17+
    /// call-сайтов).
    clock: Clock,
    /// `COLD-START-STALL-UNDER-LOSS`: снимать ли handshake сразу, как только
    /// его стадия исчерпала ретрансмиты, не досиживая до
    /// [`RATCHET_PENDING_TTL`]. Выключатель существует ради контрфактной руки
    /// замера (`SIM-AB-SPLIT-NO-CONFIG-LEVER`: две руки обязаны выбираться
    /// конфигом, а не пересборкой).
    handshake_fail_fast: bool,
    /// `COLD-START-STALL-UNDER-LOSS`: отсрочка сноса после исчерпания стадии
    /// (`0` — снимать сразу). Нужна фиктивной руке замера и медленным каналам,
    /// где ответ пира не успевает в окно стадии.
    hs_stage_grace: Duration,
    /// Сколько handshake'ов снято именно по исчерпанию ретрансмитов. Без
    /// этого счётчика руки замера неразличимы: обе дают «сессии нет».
    hs_exhausted: u64,
    /// `RELAY-DOES-NOT-CHECK-MTU` (R): link_id'ы, на которые ушёл
    /// `F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE` — на этом Link'е ждём
    /// Resource-доставленный BUNDLE_REQUEST, даже пока `dest_for_link` для
    /// него ещё пуст (демукс `recv_resource.rs`). Одноразовая запись:
    /// снимается в [`Self::on_resource_handshake_message`] и в
    /// [`Self::on_link_closed`] (Link умер раньше передачи).
    expected_bundle_via_resource: HashSet<[u8; LINK_ID_LEN]>,
}

impl RatchetRegistry {
    pub fn new(my_dest_hash: [u8; ADDRESS_LEN]) -> Self {
        Self {
            entries: HashMap::new(),
            link_to_dest: HashMap::new(),
            my_dest_hash,
            clock: Clock::real(),
            handshake_fail_fast: crate::config::DEFAULT_RATCHET_HANDSHAKE_FAIL_FAST,
            hs_stage_grace: Duration::from_secs(
                crate::config::DEFAULT_RATCHET_HANDSHAKE_STAGE_GRACE_SECS,
            ),
            hs_exhausted: 0,
            expected_bundle_via_resource: HashSet::new(),
        }
    }
}

/// **ТОЛЬКО** placeholder для `mem::take` (`node_loop` Group A collapse,
/// `crates/min-node/src/node.rs`) — временно вынуть `RatchetRegistry` из
/// `NodeLoopState`-поля, отдать owned-значение в spawn_blocking и сразу
/// положить обратно. Placeholder никогда не читается, поэтому нулевой
/// `my_dest_hash` безвреден — `RatchetRegistry::new` не делает I/O, дёшево
/// в отличие от `Store::default()` (там дороже — см. min-store).
impl Default for RatchetRegistry {
    fn default() -> Self {
        Self::new([0u8; ADDRESS_LEN])
    }
}

impl RatchetRegistry {
    /// SIM-1 S1b: инъекция источника времени (node_loop, после конструкции).
    pub fn set_clock(&mut self, clock: Clock) {
        self.clock = clock;
    }

    /// `COLD-START-STALL-UNDER-LOSS`: включить/выключить fail-fast (см. поле).
    pub fn set_handshake_fail_fast(&mut self, on: bool) {
        self.handshake_fail_fast = on;
    }

    /// `COLD-START-STALL-UNDER-LOSS`: отсрочка сноса после исчерпания стадии.
    pub fn set_handshake_stage_grace(&mut self, grace: Duration) {
        self.hs_stage_grace = grace;
    }

    /// Сколько handshake'ов снято по исчерпанию ретрансмитов за время жизни
    /// реестра (метрика `node.ratchet_hs_exhausted`).
    pub fn hs_exhausted(&self) -> u64 {
        self.hs_exhausted
    }

    /// `true` ⇒ есть Established-сессия c этим peer'ом.
    pub fn is_established(&self, peer_dest: &[u8; ADDRESS_LEN]) -> bool {
        matches!(self.entries.get(peer_dest), Some(Entry::Established { .. }))
    }

    /// MSGR-DELIVERY (SIM-FIND-8): `link_id` живой Established-сессии с пиром.
    /// Нужен повтору отправки: он пересылает СОХРАНЁННЫЙ MLS-кадр, а не шифрует
    /// заново (тело лежит в sealed-колонке и при запертом DEK недоступно), —
    /// поэтому `link_id` неоткуда взять из `encrypt_app`, как это делает обычный
    /// send-путь. `None` для Pending/отсутствующей сессии.
    pub fn established_link_id(&self, peer_dest: &[u8; ADDRESS_LEN]) -> Option<[u8; LINK_ID_LEN]> {
        match self.entries.get(peer_dest) {
            Some(Entry::Established { link_id, .. }) => Some(*link_id),
            _ => None,
        }
    }

    /// Contact-delete S2: drop **всех** in-memory state'ов сессии с пиром
    /// (Pending / PendingResponder / Established) + связанные `link_id`-
    /// mapping'и. Возвращает `true` если что-то было удалено. Idempotent.
    /// `mls_state` в Store **НЕ** трогается — это отдельный slice
    /// (ResetRatchet) или часть Store::forget_contact.
    pub fn remove(&mut self, peer_dest: &[u8; ADDRESS_LEN]) -> bool {
        let had_entry = self.entries.remove(peer_dest).is_some();
        // link_to_dest может иметь несколько link_id'ов для одного peer'а
        // (исторические Pending'и); чистим все.
        let links_before = self.link_to_dest.len();
        self.link_to_dest.retain(|_, dest| dest != peer_dest);
        let had_links = self.link_to_dest.len() < links_before;
        had_entry || had_links
    }

    /// `Some(dest_hash)` если для `link_id` есть associated peer
    /// (initiator-side после LP, responder-side после BUNDLE_REQUEST).
    pub fn dest_for_link(&self, link_id: &[u8; LINK_ID_LEN]) -> Option<[u8; ADDRESS_LEN]> {
        self.link_to_dest.get(link_id).copied()
    }

    /// `RELAY-DOES-NOT-CHECK-MTU` (R): гейт демукса `recv_resource.rs` для
    /// Resource-доставленной handshake-стадии — mirror `state.bundle_pulls`
    /// у ANNOUNCE-A3b, обобщённый на обе стороны Link'а. `true`, если этот
    /// `link_id` уже привязан к пиру (RESPONSE_AND_KP/WELCOME отвечают на
    /// что-то, что сами и завели), либо получил raw-маркер
    /// `F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE` (первый BUNDLE_REQUEST — до
    /// `dest_for_link` адресата ещё нет). Тег `0xC6` лишь подтверждает форму:
    /// тег без контекста не демукс (`BUG-ENVELOPE-PREFIX-COLLISION`).
    pub fn accepts_resource_handshake(&self, link_id: &[u8; LINK_ID_LEN]) -> bool {
        self.dest_for_link(link_id).is_some() || self.expected_bundle_via_resource.contains(link_id)
    }

    /// §16.5 D5: the chat Link of a pre-LP initiator is proved and starts its
    /// upgrade, which has a deadline of its own (`LINK_PQ_UPGRADE_DEADLINE`).
    /// The pending TTL does not count the upgrade: in a busy medium LR phase
    /// and upgrade together outlived it, and the upgraded Link found no
    /// initiator to start the BUNDLE from. Nor does it run alongside it: two
    /// equal windows from the same instant let the sweep win the race and
    /// name a handshake timeout where the upgrade failed. The window resumes
    /// after the upgrade deadline; the BUNDLE restarts it anyway.
    pub fn note_link_proved(&mut self, peer_dest: &[u8; ADDRESS_LEN]) {
        if let Some(Entry::PendingInitiator {
            link_id: None,
            started_at,
            ..
        }) = self.entries.get_mut(peer_dest)
        {
            *started_at = self.clock.now() + min_ratchet::link_upgrade::LINK_PQ_UPGRADE_DEADLINE;
        }
    }

    /// SIM-FIND-9: снять осиротевший pre-LP `PendingInitiator` (`link_id:
    /// None`). Осиротевший = его LR умер по `RATCHET_LINK_TTL` (caller
    /// проверил, что `pending_ratchet_links`-entry для peer'а снят ⇒ LP
    /// физически некому обработать), а Pending блокировал `start_initiator`
    /// («handshake уже в Pending») до 30s-gc — новые establish-попытки
    /// проваливались впустую. Post-LP (`link_id: Some`, BUNDLE в полёте),
    /// Responder и Established НЕ трогаем. Возвращает `true` если снят.
    pub fn clear_orphaned_initiator(&mut self, peer_dest: &[u8; ADDRESS_LEN]) -> bool {
        if matches!(
            self.entries.get(peer_dest),
            Some(Entry::PendingInitiator { link_id: None, .. })
        ) {
            self.entries.remove(peer_dest);
            return true;
        }
        false
    }

    /// ANNOUNCE-A4 (сторона отвечающего): снять `PendingResponder`, созданный
    /// `BUNDLE_REQUEST`'ом пира, чью личность мы ещё не можем проверить.
    ///
    /// BUNDLE_REQUEST — первый момент, когда мы узнаём АДРЕС собеседника
    /// (Link-уровень знает лишь эфемерный ключ). Если PQ-ключ этого адреса нам
    /// неизвестен, проверить подпись его сообщений нечем: `lxmf_source_hash`
    /// выводится из полной identity, а у core-only её пересчитать нельзя — и
    /// каждое сообщение приходило бы неподтверждённым, то есть с обрезанным
    /// SEC-5 телом. Поэтому сессию не начинаем, пока не подтянем бандл.
    ///
    /// Снимаем состояние, а не «откладываем»: повтор BUNDLE_REQUEST'а
    /// прилетит через секунду (SIM-FIND-6) и застанет нас готовыми, а
    /// идемпотентность дублей (SIM-FIND-4) считает его свежим. `Established`
    /// и `PendingInitiator` НЕ трогаем — живую сессию отсутствие бандла не
    /// отменяет. Возвращает `true`, если состояние было снято.
    pub fn drop_pending_responder(&mut self, peer_dest: &[u8; ADDRESS_LEN]) -> bool {
        if !matches!(
            self.entries.get(peer_dest),
            Some(Entry::PendingResponder { .. })
        ) {
            return false;
        }
        self.entries.remove(peer_dest);
        self.link_to_dest.retain(|_, dest| dest != peer_dest);
        true
    }

    /// Caller вызывает на `NodeCommand::EstablishSecureSession`.
    /// `Err` — только настоящий отказ (`Identity::from_min_identity`);
    /// повторный вызов при живом handshake'е — [`StartInitiator::AlreadyInFlight`].
    pub fn start_initiator(
        &mut self,
        peer_dest_hash: [u8; ADDRESS_LEN],
        me: &PrivateIdentity,
    ) -> Result<StartInitiator, RatchetSessionError> {
        if matches!(
            self.entries.get(&peer_dest_hash),
            Some(Entry::PendingInitiator { .. } | Entry::PendingResponder { .. })
        ) {
            return Ok(StartInitiator::AlreadyInFlight);
        }
        let identity = Identity::from_min_identity(me)?;
        let hs = HandshakeInitiator::new(identity, self.my_dest_hash);
        self.entries.insert(
            peer_dest_hash,
            Entry::PendingInitiator {
                handshake: hs,
                link_id: None,
                started_at: self.clock.now(),
                bundle_plain: None,
                last_hs_sent: self.clock.now(),
                hs_attempts: 0,
            },
        );
        Ok(StartInitiator::Started)
    }

    /// LP пришёл для PendingInitiator. Отправляем BUNDLE_REQUEST поверх Link.
    pub fn on_link_established_as_initiator(
        &mut self,
        peer_dest_hash: [u8; ADDRESS_LEN],
        link_id: [u8; 16],
    ) -> Result<Vec<RatchetAction>, RatchetSessionError> {
        let entry = self.entries.get_mut(&peer_dest_hash).ok_or_else(|| {
            RatchetSessionError::Registry(format!(
                "no PendingInitiator for {}",
                hex::encode(peer_dest_hash)
            ))
        })?;
        let Entry::PendingInitiator {
            handshake,
            link_id: link_id_slot,
            started_at,
            bundle_plain,
            last_hs_sent,
            hs_attempts,
        } = entry
        else {
            return Err(RatchetSessionError::Registry(
                "ожидался PendingInitiator".into(),
            ));
        };
        let plain = handshake.start()?;
        *link_id_slot = Some(link_id);
        // §16.5 D5: the handshake starts now; the upgrade before it had a
        // deadline of its own (see `note_link_proved`).
        *started_at = self.clock.now();
        // SIM-FIND-6: BUNDLE ушёл — включаем backoff-ретрансмит стадии.
        *bundle_plain = Some(plain.clone());
        *last_hs_sent = self.clock.now();
        *hs_attempts = 0;
        self.link_to_dest.insert(link_id, peer_dest_hash);
        Ok(vec![RatchetAction::SendOnLink {
            link_id,
            wrapper_flags: F_MLS_HANDSHAKE,
            plain,
        }])
    }

    /// Driver для входящего `DataPacket-over-Link` c `ctx=CONTEXT_RATCHET`.
    /// `peer_pub_lookup` — fn `peer_dest_hash → Ed25519 long-term pubkey 32B`
    /// (caller передаёт closure поверх PathTable). `me` нужен для
    /// `Identity::from_min_identity` при создании PendingResponder.
    #[allow(clippy::too_many_arguments)]
    pub fn on_link_message(
        &mut self,
        link_id: [u8; 16],
        link_key: impl Into<zeroize::Zeroizing<[u8; 64]>>,
        peer_dir: u8,
        wrapped: &[u8],
        link_peer: Option<[u8; ADDRESS_LEN]>,
        me: &PrivateIdentity,
        peer_pub_lookup: impl Fn(&[u8; ADDRESS_LEN]) -> Option<[u8; 32]>,
        store: &mut min_store::Store,
    ) -> Result<Vec<RatchetAction>, RatchetSessionError> {
        // S4: `peer_dir` = ожидаемый tx_dir ПИРА (= наш rx_dir; caller считает из
        // link_state::LinkRole сессии). Anti-reflection: отражённый назад наш пакет
        // несёт наш tx_dir ≠ peer_dir → AEAD-тег не сойдётся.
        let link_key = link_key.into();
        let (flags, plain) = unwrap_ratchet(wrapped, &link_id, peer_dir, &link_key)?;
        // `RELAY-DOES-NOT-CHECK-MTU` (R): raw-маркер перед Resource-ADV
        // BUNDLE_REQUEST'а — пустой `plain` намеренно (см. флаг), поэтому
        // проверяется ДО общего guard'а «plain пуст».
        if flags & F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE != 0 {
            self.expected_bundle_via_resource.insert(link_id);
            return Ok(vec![]);
        }
        if plain.is_empty() {
            return Err(RatchetSessionError::Wrap("ratchet plain пуст".into()));
        }
        if flags & F_MLS_HANDSHAKE != 0 {
            self.dispatch_handshake(link_id, &plain, link_peer, me, &peer_pub_lookup, store)
        } else if flags & F_MLS_APP_MESSAGE != 0 {
            self.dispatch_app(link_id, &plain, store)
        } else {
            Err(RatchetSessionError::Wrap(format!(
                "wrapper flags 0x{:02X} без MLS-флага",
                flags
            )))
        }
    }

    /// `PKT-F12-mtu-policy`: то же app-сообщение, но приехавшее **Resource'ом**,
    /// а не одним пакетом. Внешний Link-слой и обёртку
    /// [`unwrap_secure_resource`] снял вызывающий, поэтому здесь — сразу
    /// MLS-шифротекст, и дальше он идёт в ТОТ ЖЕ `dispatch_app`, что и
    /// single-packet путь: одно место, где ratchet продвигается и persist'ится.
    ///
    /// Здесь же и живёт контекстная половина демукса: сессию ищет `dispatch_app`
    /// по `link_id`, и если на этом Link'е MLS-сессии нет, расшифровать нечем —
    /// то есть «случайно совпавший тег» дальше этой точки не проходит
    /// (`tag_alone_is_not_a_discriminator_context_is`).
    pub fn on_resource_app_message(
        &mut self,
        link_id: [u8; 16],
        mls_ct: &[u8],
        store: &mut min_store::Store,
    ) -> Result<Vec<RatchetAction>, RatchetSessionError> {
        if mls_ct.is_empty() {
            return Err(RatchetSessionError::Wrap("resource-app ct пуст".into()));
        }
        self.dispatch_app(link_id, mls_ct, store)
    }

    /// `RELAY-DOES-NOT-CHECK-MTU` (R): mirror [`Self::on_resource_app_message`]
    /// для handshake-стадий — та же экономия: внешний Link-слой и
    /// [`unwrap_handshake_resource`] снял вызывающий, дальше — ТОТ ЖЕ
    /// `dispatch_handshake`, что и single-packet путь (персист, dedup,
    /// concurrent-init tiebreak — всё в одном месте). Снимает
    /// `expected_bundle_via_resource`-маркер безусловно (одноразовый —
    /// повторная передача либо не понадобится, либо получит свежий маркер).
    pub fn on_resource_handshake_message(
        &mut self,
        link_id: [u8; 16],
        plain: &[u8],
        link_peer: Option<[u8; ADDRESS_LEN]>,
        me: &PrivateIdentity,
        peer_pub_lookup: impl Fn(&[u8; ADDRESS_LEN]) -> Option<[u8; 32]>,
        store: &mut min_store::Store,
    ) -> Result<Vec<RatchetAction>, RatchetSessionError> {
        self.expected_bundle_via_resource.remove(&link_id);
        if plain.is_empty() {
            return Err(RatchetSessionError::Wrap(
                "resource-handshake plain пуст".into(),
            ));
        }
        self.dispatch_handshake(link_id, plain, link_peer, me, &peer_pub_lookup, store)
    }

    /// A-S1-persist S3: snapshot Established-сессии в store. CAS-save с
    /// expected=persisted_version → защита от rollback. На успех обновляет
    /// persisted_version. Save fail → propagated up; caller возвращает
    /// Err и НЕ broadcast'ит action (save-before-send invariant).
    ///
    /// A-S1-RESTORE-SCAN-PREAUTH: вместе с blob'ом пишется его
    /// `StateFingerprint` — по нему responder находит сессию под restore-LR
    /// одним индексным SELECT'ом вместо перебора таблицы с расшифровкой
    /// каждой строки. Write-through здесь, в единственной точке персиста
    /// established-сессии: индекс не может отстать от blob'а, потому что
    /// пишется той же транзакцией.
    ///
    /// TASK-261: with [`OnLocked::Defer`] a locked store is not an error —
    /// RAM stays authoritative and the entry is marked unsaved. Sending
    /// passes [`OnLocked::Fail`]: a ciphertext out before its state is on
    /// disk lets a restart encrypt again under the same message key.
    fn persist_after_op(
        &mut self,
        peer_dest: &[u8; ADDRESS_LEN],
        store: &mut min_store::Store,
        on_locked: OnLocked,
    ) -> Result<(), RatchetSessionError> {
        let entry = self.entries.get_mut(peer_dest).ok_or_else(|| {
            RatchetSessionError::Registry(format!(
                "persist_after_op: no entry for {}",
                hex::encode(peer_dest)
            ))
        })?;
        let Entry::Established {
            session,
            persisted_version,
            unsaved,
            ..
        } = entry
        else {
            return Err(RatchetSessionError::Registry(
                "persist_after_op: not Established".into(),
            ));
        };
        let defer = |unsaved: &mut bool, e: &min_store::StoreError| {
            let deferred =
                matches!(e, min_store::StoreError::Locked) && on_locked == OnLocked::Defer;
            *unsaved |= deferred;
            deferred
        };
        let expected = match *persisted_version {
            Some(v) => v,
            None => match store.mls_state_load(peer_dest) {
                Ok(row) => *persisted_version.insert(row.map_or(0, |r| r.version)),
                Err(e) if defer(unsaved, &e) => return Ok(()),
                Err(e) => {
                    return Err(RatchetSessionError::Registry(format!(
                        "mls_state_load: {e}"
                    )))
                }
            },
        };
        let fp = session.state_fingerprint();
        let blob = session.snapshot().map_err(RatchetSessionError::from)?;
        match store.mls_state_save_cas(
            peer_dest,
            &blob,
            expected,
            Some(min_store::mls_state::MlsStateIndex {
                epoch: fp.epoch,
                fingerprint: fp.fingerprint,
            }),
        ) {
            Ok(new_version) => {
                *persisted_version = Some(new_version);
                *unsaved = false;
                Ok(())
            }
            Err(e) if defer(unsaved, &e) => Ok(()),
            Err(e) => Err(RatchetSessionError::Registry(format!(
                "mls_state_save_cas: {e}"
            ))),
        }
    }

    /// TASK-261: writes every session a locked store refused. The node
    /// calls this on `DekUnlock`. Returns how many sessions reached the
    /// disk; one the store still refuses stays unsaved for the next try.
    pub fn persist_unsaved(&mut self, store: &mut min_store::Store) -> usize {
        let unsaved: Vec<[u8; ADDRESS_LEN]> = self
            .entries
            .iter()
            .filter(|(_, e)| matches!(e, Entry::Established { unsaved: true, .. }))
            .map(|(dest, _)| *dest)
            .collect();
        let mut saved = 0usize;
        for dest in unsaved {
            match self.persist_after_op(&dest, store, OnLocked::Fail) {
                Ok(()) => saved += 1,
                Err(e) => tracing::warn!(peer = %hex::encode(dest), error = %e,
                    "RATCHET unlock: unsaved session not written"),
            }
        }
        saved
    }

    fn dispatch_handshake(
        &mut self,
        link_id: [u8; 16],
        plain: &[u8],
        link_peer: Option<[u8; ADDRESS_LEN]>,
        me: &PrivateIdentity,
        peer_pub_lookup: &impl Fn(&[u8; ADDRESS_LEN]) -> Option<[u8; 32]>,
        store: &mut min_store::Store,
    ) -> Result<Vec<RatchetAction>, RatchetSessionError> {
        let subtype = plain[0];
        match subtype {
            HS_TYPE_BUNDLE_REQUEST => {
                if plain.len() < 1 + INITIATOR_DEST_HASH_LEN {
                    return Err(RatchetSessionError::Wrap("BUNDLE_REQUEST: усечён".into()));
                }
                let mut peer_dest = [0u8; ADDRESS_LEN];
                peer_dest.copy_from_slice(&plain[1..1 + INITIATOR_DEST_HASH_LEN]);
                // `BUNDLE-REQUEST-PEER-DEST-UNBOUND`: every slot below is
                // keyed by `peer_dest`, so a Link peer naming someone else
                // would replace that peer's pending handshake or rekey. The
                // claim must be the address the Link's upgrade proved.
                if link_peer != Some(peer_dest) {
                    return Err(RatchetSessionError::Wrap(format!(
                        "BUNDLE_REQUEST: peer_dest {} is not the Link's proven peer",
                        hex::encode(peer_dest)
                    )));
                }
                // SIM-FIND-4 (ratchet-слой): дубль того же BUNDLE_REQUEST
                // (flood в петлевой топологии: прямая копия + relay) НЕ должен
                // пересоздавать HandshakeResponder — второй RESPONSE с новыми
                // ключами перманентно расходится с WELCOME'ом инициатора
                // (он матчит первый RESPONSE). Идемпотентно ре-шлём
                // сохранённый RESPONSE.
                let bundle_hash = min_identity::full_hash(plain);
                match self.entries.get(&peer_dest) {
                    Some(Entry::PendingResponder {
                        bundle_hash: bh,
                        response_plain,
                        link_id: pending_lid,
                        ..
                    }) if *bh == bundle_hash => {
                        return Ok(vec![RatchetAction::SendOnLink {
                            link_id: *pending_lid,
                            wrapper_flags: F_MLS_HANDSHAKE,
                            plain: response_plain.clone(),
                        }]);
                    }
                    Some(Entry::Established {
                        rekey: Some(rk), ..
                    }) if rk.bundle_hash == bundle_hash => {
                        return Ok(vec![RatchetAction::SendOnLink {
                            link_id: rk.link_id,
                            wrapper_flags: F_MLS_HANDSHAKE,
                            plain: rk.response_plain.clone(),
                        }]);
                    }
                    _ => {}
                }
                // Concurrent-init tiebreak: lower-dest_hash-wins.
                if matches!(
                    self.entries.get(&peer_dest),
                    Some(Entry::PendingInitiator { .. })
                ) {
                    if self.my_dest_hash < peer_dest {
                        // Мой Initiator выигрывает — игнорить чужой bundle.
                        return Ok(vec![]);
                    }
                    // Иначе — drop свой PendingInitiator, transition в Responder.
                    if let Some(Entry::PendingInitiator {
                        link_id: Some(lid), ..
                    }) = self.entries.remove(&peer_dest)
                    {
                        self.link_to_dest.remove(&lid);
                    }
                }
                // Rotate: Established +
                // новый BUNDLE_REQUEST ⇒ peer потерял MLS-state (при живом
                // snapshot'е он шёл бы restore-LR fast-path'ом). Открываем
                // rekey-слот; старая сессия работает до валидного WELCOME
                // (anti-DoS: спуф-bundle не сносит рабочую сессию).
                if let Some(Entry::Established {
                    rekey,
                    link_id: est_lid,
                    ..
                }) = self.entries.get_mut(&peer_dest)
                {
                    let identity = Identity::from_min_identity(me)?;
                    let mut responder = HandshakeResponder::new(identity);
                    let (got_peer_dest, response_plain) = responder.on_bundle_request(plain)?;
                    if got_peer_dest != peer_dest {
                        return Err(RatchetSessionError::Wrap(
                            "BUNDLE_REQUEST peer_dest mismatch (внутренний инвариант)".into(),
                        ));
                    }
                    // Last-writer-wins (mirror re-bundle rebind в Pending-
                    // Responder-пути): незавершённый прежний rekey заменяем,
                    // его link-mapping чистим (если не делит link с сессией).
                    let est_lid = *est_lid;
                    if let Some(old) = rekey.take() {
                        if old.link_id != link_id && old.link_id != est_lid {
                            self.link_to_dest.remove(&old.link_id);
                        }
                    }
                    *rekey = Some(Box::new(PendingRekey {
                        handshake: responder,
                        link_id,
                        started_at: self.clock.now(),
                        bundle_hash,
                        response_plain: response_plain.clone(),
                    }));
                    self.link_to_dest.insert(link_id, peer_dest);
                    return Ok(vec![RatchetAction::SendOnLink {
                        link_id,
                        wrapper_flags: F_MLS_HANDSHAKE,
                        plain: response_plain,
                    }]);
                }
                let identity = Identity::from_min_identity(me)?;
                let mut responder = HandshakeResponder::new(identity);
                let (got_peer_dest, response_plain) = responder.on_bundle_request(plain)?;
                if got_peer_dest != peer_dest {
                    return Err(RatchetSessionError::Wrap(
                        "BUNDLE_REQUEST peer_dest mismatch (внутренний инвариант)".into(),
                    ));
                }
                self.entries.insert(
                    peer_dest,
                    Entry::PendingResponder {
                        handshake: responder,
                        link_id,
                        started_at: self.clock.now(),
                        bundle_hash,
                        response_plain: response_plain.clone(),
                        last_hs_sent: self.clock.now(),
                        hs_attempts: 0,
                    },
                );
                self.link_to_dest.insert(link_id, peer_dest);
                Ok(vec![RatchetAction::SendOnLink {
                    link_id,
                    wrapper_flags: F_MLS_HANDSHAKE,
                    plain: response_plain,
                }])
            }
            HS_TYPE_RESPONSE_AND_KP => {
                let peer_dest = *self.link_to_dest.get(&link_id).ok_or_else(|| {
                    RatchetSessionError::Registry(format!(
                        "RESPONSE_AND_KP по неизвестному link_id {}",
                        hex::encode(link_id)
                    ))
                })?;
                // SIM-FIND-6: дубль RESPONSE при Established-initiator'е с
                // неподтверждённым WELCOME = прямое свидетельство «peer не
                // получил WELCOME» (responder ретрансмитит RESPONSE, пока
                // ждёт) — немедленный ре-send WELCOME вместо stray-Err.
                if let Some(Entry::Established {
                    welcome_retx: Some(w),
                    ..
                }) = self.entries.get_mut(&peer_dest)
                {
                    if w.link_id == link_id && w.attempts < HS_RETRANSMIT_MAX_ATTEMPTS {
                        w.attempts += 1;
                        w.last_sent = self.clock.now();
                        return Ok(vec![RatchetAction::SendOnLink {
                            link_id,
                            wrapper_flags: F_MLS_HANDSHAKE,
                            plain: w.plain.clone(),
                        }]);
                    }
                }
                let entry = self.entries.remove(&peer_dest).ok_or_else(|| {
                    RatchetSessionError::Registry("RESPONSE_AND_KP: no entry".into())
                })?;
                let Entry::PendingInitiator { mut handshake, .. } = entry else {
                    // Stray-сообщение: вернуть entry на место, НЕ дропать
                    // (для Established молчаливый drop = потеря сессии).
                    self.entries.insert(peer_dest, entry);
                    return Err(RatchetSessionError::Registry(
                        "RESPONSE_AND_KP: ожидался PendingInitiator".into(),
                    ));
                };
                let welcome_plain = handshake.on_response(plain)?;
                let session = handshake.into_session().ok_or_else(|| {
                    RatchetSessionError::Ratchet("session not Established after on_response".into())
                })?;
                match check_identity_binding(&session, &peer_dest, peer_pub_lookup) {
                    Ok(peer_cred) => {
                        self.entries.insert(
                            peer_dest,
                            Entry::Established {
                                session,
                                link_id,
                                peer_credential: peer_cred,
                                role: LinkRole::Initiator,
                                // Существующая row (напр. битый snapshot →
                                // vanilla-handshake) легитимно заменяется —
                                // CAS-цепочка продолжается от её версии.
                                persisted_version: None,
                                unsaved: false,
                                rekey: None,
                                // SIM-FIND-6: WELCOME без ack — держим для
                                // backoff-ретрансмита до первого app-сообщения
                                // peer'а (implicit ack).
                                welcome_retx: Some(Box::new(WelcomeRetx {
                                    plain: welcome_plain.clone(),
                                    link_id,
                                    last_sent: self.clock.now(),
                                    attempts: 0,
                                })),
                                decrypt_failures: 0,
                                opened: VecDeque::new(),
                            },
                        );
                        // A-S1-persist S3: save-before-emit. Сначала snapshot
                        // в store, потом возвращаем actions caller'у (только
                        // тогда WELCOME уйдёт на wire).
                        self.persist_after_op(&peer_dest, store, OnLocked::Defer)?;
                        Ok(vec![
                            RatchetAction::SendOnLink {
                                link_id,
                                wrapper_flags: F_MLS_HANDSHAKE,
                                plain: welcome_plain,
                            },
                            RatchetAction::Established {
                                dest_hash: peer_dest,
                                role: LinkRole::Initiator,
                            },
                        ])
                    }
                    Err(reason) => {
                        self.link_to_dest.remove(&link_id);
                        Ok(vec![RatchetAction::Failed {
                            dest_hash: peer_dest,
                            reason,
                        }])
                    }
                }
            }
            HS_TYPE_WELCOME => {
                let peer_dest = *self.link_to_dest.get(&link_id).ok_or_else(|| {
                    RatchetSessionError::Registry(format!(
                        "WELCOME по неизвестному link_id {}",
                        hex::encode(link_id)
                    ))
                })?;
                // WELCOME завершает rotate,
                // если на этом link'е ждёт rekey-слот Established-entry.
                if matches!(
                    self.entries.get(&peer_dest),
                    Some(Entry::Established { rekey: Some(rk), .. }) if rk.link_id == link_id
                ) {
                    return self.complete_rekey(peer_dest, plain, peer_pub_lookup, store);
                }
                let entry = self
                    .entries
                    .remove(&peer_dest)
                    .ok_or_else(|| RatchetSessionError::Registry("WELCOME: no entry".into()))?;
                let Entry::PendingResponder {
                    mut handshake,
                    link_id: lid,
                    ..
                } = entry
                else {
                    // Stray-WELCOME (напр. rekey-слот уже gc-снят): вернуть
                    // entry на место, НЕ дропать живую Established-сессию.
                    self.entries.insert(peer_dest, entry);
                    return Err(RatchetSessionError::Registry(
                        "WELCOME: ожидался PendingResponder".into(),
                    ));
                };
                handshake.on_welcome(plain)?;
                let session = handshake.into_session().ok_or_else(|| {
                    RatchetSessionError::Ratchet("session not Established after on_welcome".into())
                })?;
                match check_identity_binding(&session, &peer_dest, peer_pub_lookup) {
                    Ok(peer_cred) => {
                        self.entries.insert(
                            peer_dest,
                            Entry::Established {
                                session,
                                link_id: lid,
                                peer_credential: peer_cred,
                                role: LinkRole::Responder,
                                // Существующая row (наш рестарт + peer-re-
                                // bundle до restore) легитимно заменяется —
                                // CAS-цепочка продолжается от её версии.
                                persisted_version: None,
                                unsaved: false,
                                rekey: None,
                                welcome_retx: None,
                                decrypt_failures: 0,
                                opened: VecDeque::new(),
                            },
                        );
                        self.persist_after_op(&peer_dest, store, OnLocked::Defer)?;
                        Ok(vec![RatchetAction::Established {
                            dest_hash: peer_dest,
                            role: LinkRole::Responder,
                        }])
                    }
                    Err(reason) => {
                        self.link_to_dest.remove(&link_id);
                        Ok(vec![RatchetAction::Failed {
                            dest_hash: peer_dest,
                            reason,
                        }])
                    }
                }
            }
            other => Err(RatchetSessionError::Wrap(format!(
                "неизвестный handshake subtype 0x{:02X}",
                other
            ))),
        }
    }

    /// Завершение rotate — WELCOME пришёл
    /// на link rekey-слота. Identity-binding прошёл ⇒ Established заменяется
    /// новой сессией (version-цепочка продолжается от store-row); не прошёл ⇒
    /// rekey-слот снят, СТАРАЯ сессия нетронута, `Err` (MITM-сигнал уходит в
    /// tracing caller'а; `Failed`-event был бы ложным для UI — сессия жива).
    fn complete_rekey(
        &mut self,
        peer_dest: [u8; ADDRESS_LEN],
        plain: &[u8],
        peer_pub_lookup: &impl Fn(&[u8; ADDRESS_LEN]) -> Option<[u8; 32]>,
        store: &mut min_store::Store,
    ) -> Result<Vec<RatchetAction>, RatchetSessionError> {
        let Some(Entry::Established {
            rekey,
            link_id: est_lid,
            ..
        }) = self.entries.get_mut(&peer_dest)
        else {
            return Err(RatchetSessionError::Registry(
                "complete_rekey: ожидался Established c rekey-слотом".into(),
            ));
        };
        let est_lid = *est_lid;
        let Some(rk) = rekey.take() else {
            return Err(RatchetSessionError::Registry(
                "complete_rekey: rekey-слот пуст".into(),
            ));
        };
        let PendingRekey {
            mut handshake,
            link_id: rk_lid,
            ..
        } = *rk;
        // Ошибки ниже (on_welcome/into_session) ⇒ слот уже снят, старая
        // сессия не тронута; peer ре-инициирует свежим BUNDLE_REQUEST.
        handshake.on_welcome(plain)?;
        let session = handshake.into_session().ok_or_else(|| {
            RatchetSessionError::Ratchet("session not Established after on_welcome".into())
        })?;
        match check_identity_binding(&session, &peer_dest, peer_pub_lookup) {
            Ok(peer_cred) => {
                self.entries.insert(
                    peer_dest,
                    Entry::Established {
                        session,
                        link_id: rk_lid,
                        peer_credential: peer_cred,
                        role: LinkRole::Responder,
                        persisted_version: None,
                        unsaved: false,
                        rekey: None,
                        welcome_retx: None,
                        decrypt_failures: 0,
                        opened: VecDeque::new(),
                    },
                );
                self.persist_after_op(&peer_dest, store, OnLocked::Defer)?;
                // MSGR-DELIVERY: сброс устаревших retry-кадров делает caller на
                // `RatchetAction::Established` — единая точка для rotate и для
                // обычного (пере)установления сессии.
                Ok(vec![RatchetAction::Established {
                    dest_hash: peer_dest,
                    role: LinkRole::Responder,
                }])
            }
            Err(reason) => {
                if rk_lid != est_lid {
                    self.link_to_dest.remove(&rk_lid);
                }
                Err(RatchetSessionError::Registry(format!(
                    "rekey identity-binding: {reason} (существующая сессия сохранена)"
                )))
            }
        }
    }

    fn dispatch_app(
        &mut self,
        link_id: [u8; 16],
        plain: &[u8],
        store: &mut min_store::Store,
    ) -> Result<Vec<RatchetAction>, RatchetSessionError> {
        let peer_dest = *self.link_to_dest.get(&link_id).ok_or_else(|| {
            RatchetSessionError::Registry(format!(
                "app msg по неизвестному link_id {}",
                hex::encode(link_id)
            ))
        })?;
        let entry = self
            .entries
            .get_mut(&peer_dest)
            .ok_or_else(|| RatchetSessionError::Registry("app msg: no entry".into()))?;
        let Entry::Established {
            session,
            link_id: est_link_id,
            welcome_retx,
            peer_credential,
            decrypt_failures,
            opened,
            ..
        } = entry
        else {
            return Err(RatchetSessionError::Registry(
                "app msg на не-Established session".into(),
            ));
        };
        // `RATCHET-LINK-BINDS-TO-CLAIMED-DEST`: в `link_to_dest` привязку
        // заводит и BUNDLE_REQUEST, а он несёт адрес собеседника открытым
        // текстом и ничем не подписан — то есть чужой link может указывать
        // на запись Алисы. Сессия же живёт на ОДНОМ link'е (`est_link_id`),
        // и её собеседник по определению говорит по нему. Кадр с любого
        // другого link'а — не расхождение и не сообщение Алисы; считать его
        // тем или другим значит отдать чужаку право на ложную MITM-тревогу
        // про невиновного. Тот же различитель `est_lid != link_id` уже стоит
        // в `on_link_closed`.
        if *est_link_id != link_id {
            return Err(RatchetSessionError::Registry(format!(
                "app msg по link_id {}, к которому сессия не привязана",
                hex::encode(link_id)
            )));
        }
        let pt = match session.decrypt(plain) {
            Ok(pt) => pt,
            // TASK-177: a spent generation. A copy of an opened message is
            // neither a desync nor a rollback; another message is a rollback.
            Err(e @ RatchetError::Decrypt(min_ratchet::DecryptFailure::Reused)) => {
                if opened.contains(&min_identity::full_hash(plain)) {
                    return Err(e.into());
                }
                self.remove(&peer_dest);
                return Ok(vec![RatchetAction::StaleSender {
                    dest_hash: peer_dest,
                }]);
            }
            Err(e) => {
                // `A-S1-DRIFT-AUTHENTICATED-PATH`. Считаем только РАЗБОРНЫЕ
                // MLS-сообщения: мусор на link'е — это не расхождение, и
                // раздувать им счётчик значило бы выводить диалог из-за
                // битого кадра. Эпоху отправителя берём из публичной шапки —
                // расшифровать её нечем, а без неё диагноз «разъехались
                // эпохи» неотличим от «эпоха та же, состояние другое».
                let Ok(peer_epoch) = min_ratchet::peek_epoch(plain) else {
                    return Err(e.into());
                };
                *decrypt_failures = decrypt_failures.saturating_add(1);
                // One desync, one event: the count stops at the threshold
                // and only a successful decrypt starts it over, so a stream
                // of undecryptable messages after it raises nothing more on
                // the reliable lane (`RELIABLE-LANE-REMOTE-SITES-REST`).
                if *decrypt_failures != DESYNC_DECRYPT_FAILURES {
                    return Err(e.into());
                }
                return Ok(vec![RatchetAction::DesyncDetected {
                    dest_hash: peer_dest,
                    peer_credential_pk: peer_credential.clone(),
                    own_epoch: session.current_epoch(),
                    peer_epoch,
                }]);
            }
        };
        // SIM-FIND-6: успешный decrypt = у peer'а есть сессия ⇒ WELCOME
        // доставлен (implicit ack) — ретрансмит больше не нужен.
        *welcome_retx = None;
        // Удача снимает подозрение целиком: расхождение — это когда НИ ОДНО
        // сообщение не открывается, а не «иногда промахивались».
        *decrypt_failures = 0;
        if opened.len() == OPENED_HASHES_KEPT {
            opened.pop_front();
        }
        opened.push_back(min_identity::full_hash(plain));
        // A-S1-persist S3: ratchet продвинут — persist ДО возврата plaintext
        // caller'у (caller'ы пишут в inbox/UI; если crash после decrypt+UI
        // но до persist, restart перепрожуёт ratchet старой эпохой → fail).
        self.persist_after_op(&peer_dest, store, OnLocked::Defer)?;
        Ok(vec![RatchetAction::DecryptedApp {
            dest_hash: peer_dest,
            plaintext: pt,
        }])
    }

    /// `SendLxmfSecure` entry: MLS encrypt `plaintext`, возвращает action
    /// для caller-broadcast'а. `Err` если нет Established.
    pub fn encrypt_app(
        &mut self,
        peer_dest: &[u8; ADDRESS_LEN],
        plaintext: &[u8],
        store: &mut min_store::Store,
    ) -> Result<RatchetAction, RatchetSessionError> {
        let entry = self.entries.get_mut(peer_dest).ok_or_else(|| {
            RatchetSessionError::Registry(format!(
                "encrypt_app: no entry for {}",
                hex::encode(peer_dest)
            ))
        })?;
        let Entry::Established {
            session, link_id, ..
        } = entry
        else {
            return Err(RatchetSessionError::Registry(
                "encrypt_app: session не Established".into(),
            ));
        };
        let ct = session.encrypt(plaintext)?;
        let link_id_copy = *link_id;
        // A-S1-persist S3: save-before-send. Если store отвергает (rollback
        // detected либо locked), ciphertext не уйдёт на wire — caller-fail-
        // close, retransmit покроет (LXMF stamps / Resource retry).
        self.persist_after_op(peer_dest, store, OnLocked::Fail)?;
        Ok(RatchetAction::SendOnLink {
            link_id: link_id_copy,
            wrapper_flags: F_MLS_APP_MESSAGE,
            plain: ct,
        })
    }

    /// A-S1-persist S4: восстанавливает Established-сессию из ранее
    /// persisted snapshot'а. Caller передаёт НОВЫЙ `link_id` (старый Link
    /// мёртв после рестарта). На успех — `Entry::Established` готова
    /// encrypt/decrypt с продолжением ratchet state.
    ///
    /// **P0-A инвариант (WIRE-CRYPTO-2 S4, defence-in-depth):** транспортный
    /// link-ключ восстановлению не подлежит — MLS-ratchet (`snapshot_blob`)
    /// восстанавливается, ключ Link'а нет. `SESSION-STRUCTS-HOLD-UNREAD-KEY-
    /// MATERIAL`: реестр этот ключ больше и не получает — единственный его
    /// держатель `LinkRegistry` (`link_state::LinkSession::derived_key`,
    /// `Zeroizing`), и он же выводится свежим ECDH на каждом Link'е. То есть
    /// «reattach старого link_key» здесь невозможен не по договорённости, а
    /// потому что реестру нечего было бы переприкрепить.
    ///
    /// `persisted_version` — версия, прочитанная из store (caller передаёт
    /// `row.version`). Дальнейшие persist'ы инкрементятся от неё.
    pub fn restore_established(
        &mut self,
        peer_dest: [u8; ADDRESS_LEN],
        snapshot_blob: &[u8],
        link_id: [u8; 16],
        role: LinkRole,
        persisted_version: u64,
    ) -> Result<(), RatchetSessionError> {
        let session = Session::from_snapshot(snapshot_blob).map_err(RatchetSessionError::from)?;
        let peer_credential = session
            .other_member_credential()
            .map_err(RatchetSessionError::from)?;
        self.entries.insert(
            peer_dest,
            Entry::Established {
                session,
                link_id,
                peer_credential,
                role,
                persisted_version: Some(persisted_version),
                unsaved: false,
                rekey: None,
                welcome_retx: None,
                decrypt_failures: 0,
                opened: VecDeque::new(),
            },
        );
        self.link_to_dest.insert(link_id, peer_dest);
        Ok(())
    }

    /// GC: возвращает `Vec<dest_hash>` Pending-сессий, чей `started_at`
    /// старше [`RATCHET_PENDING_TTL`]. Caller emit'ит `SecureSessionFailed`
    /// для каждого.
    /// SIM-FIND-6: backoff-ретрансмит незавершённых handshake-стадий
    /// (BUNDLE post-LP / RESPONSE до WELCOME / WELCOME до первого app-msg).
    /// Caller (node_loop, ~500ms-тик) оборачивает SendOnLink-actions в
    /// link-wrap и шлёт. Дубли на приёме безопасны: BUNDLE идемпотентен
    /// (SIM-FIND-4), stray RESPONSE/WELCOME → put-back.
    pub fn tick_retransmits(&mut self, now: Instant) -> Vec<RatchetAction> {
        let mut acts = Vec::new();
        for entry in self.entries.values_mut() {
            match entry {
                Entry::PendingInitiator {
                    link_id: Some(lid),
                    bundle_plain: Some(bp),
                    last_hs_sent,
                    hs_attempts,
                    ..
                } if hs_retransmit_due(now, *last_hs_sent, *hs_attempts) => {
                    acts.push(RatchetAction::SendOnLink {
                        link_id: *lid,
                        wrapper_flags: F_MLS_HANDSHAKE,
                        plain: bp.clone(),
                    });
                    *hs_attempts += 1;
                    *last_hs_sent = now;
                }
                Entry::PendingResponder {
                    link_id,
                    response_plain,
                    last_hs_sent,
                    hs_attempts,
                    ..
                } if hs_retransmit_due(now, *last_hs_sent, *hs_attempts) => {
                    acts.push(RatchetAction::SendOnLink {
                        link_id: *link_id,
                        wrapper_flags: F_MLS_HANDSHAKE,
                        plain: response_plain.clone(),
                    });
                    *hs_attempts += 1;
                    *last_hs_sent = now;
                }
                Entry::Established {
                    welcome_retx: retx @ Some(_),
                    ..
                } => {
                    let w = retx.as_mut().expect("guard @ Some");
                    if hs_retransmit_due(now, w.last_sent, w.attempts) {
                        acts.push(RatchetAction::SendOnLink {
                            link_id: w.link_id,
                            wrapper_flags: F_MLS_HANDSHAKE,
                            plain: w.plain.clone(),
                        });
                        w.attempts += 1;
                        w.last_sent = now;
                    }
                    // Исчерпали попытки — прекращаем держать plain (peer
                    // восстановится re-bundle/rotate-путём при следующем
                    // своём send'е).
                    if w.attempts >= HS_RETRANSMIT_MAX_ATTEMPTS
                        && now.saturating_duration_since(w.last_sent)
                            >= HS_RETRANSMIT_BASE * (1u32 << (HS_RETRANSMIT_MAX_ATTEMPTS - 1))
                    {
                        *retx = None;
                    }
                }
                _ => {}
            }
        }
        acts
    }

    pub fn gc_expired(&mut self, now: Instant) -> Vec<([u8; ADDRESS_LEN], ExpiredBy)> {
        // Rekey-слоты (rotate при живой Established): expired → ТИХИЙ clear,
        // БЕЗ Failed-эвента и БЕЗ попадания в возвращаемый Vec — сессия
        // работает, ошибка для UI была бы ложной. Peer ре-инициирует сам.
        let mut stale_rekey_links: Vec<([u8; ADDRESS_LEN], [u8; LINK_ID_LEN])> = Vec::new();
        for (dest, entry) in self.entries.iter_mut() {
            if let Entry::Established {
                rekey,
                link_id: est_lid,
                ..
            } = entry
            {
                let expired_slot = rekey
                    .as_ref()
                    .is_some_and(|r| now.duration_since(r.started_at) > RATCHET_PENDING_TTL);
                if expired_slot {
                    let old = rekey.take().expect("checked is_some_and");
                    if old.link_id != *est_lid {
                        stale_rekey_links.push((*dest, old.link_id));
                    }
                }
            }
        }
        for (dest, lid) in stale_rekey_links {
            if self.link_to_dest.get(&lid) == Some(&dest) {
                self.link_to_dest.remove(&lid);
            }
        }
        // `COLD-START-STALL-UNDER-LOSS`: стадия, исчерпавшая ретрансмиты, мертва
        // ЗАДОЛГО до TTL. Арифметика окна: последний ретрансмит уходит на ~7-й
        // секунде (1+2+4), мёртвой стадия объявляется ещё через окно 4 с, то
        // есть на ~11-й, а запись жила до 30 с — и все эти ~19 с каждый новый
        // send получал `AlreadyInFlight` и молча оставался в очереди. Это и был
        // «холодный старт в молчание»: не отказ, а окно без единой попытки.
        // Правило зеркалит уже существующее для `welcome_retx` (см. выше).
        let fail_fast = self.handshake_fail_fast;
        let grace = self.hs_stage_grace;
        let mut exhausted_now = 0u64;
        let expired: Vec<([u8; ADDRESS_LEN], ExpiredBy)> = self
            .entries
            .iter()
            .filter_map(|(dest, entry)| {
                let (started_at, stage_dead) = match entry {
                    // Pre-LP initiator стадии не имеет: его окно — `lp_wait`
                    // в node_loop, а не ретрансмиты стадии.
                    Entry::PendingInitiator {
                        started_at,
                        bundle_plain: Some(_),
                        last_hs_sent,
                        hs_attempts,
                        ..
                    } => (
                        *started_at,
                        hs_stage_exhausted(now, *last_hs_sent, *hs_attempts, grace),
                    ),
                    Entry::PendingInitiator { started_at, .. } => (*started_at, false),
                    Entry::PendingResponder {
                        started_at,
                        last_hs_sent,
                        hs_attempts,
                        ..
                    } => (
                        *started_at,
                        hs_stage_exhausted(now, *last_hs_sent, *hs_attempts, grace),
                    ),
                    _ => return None,
                };
                let by_ttl = now.duration_since(started_at) > RATCHET_PENDING_TTL;
                let by_stage = fail_fast && stage_dead;
                if by_stage && !by_ttl {
                    exhausted_now += 1;
                    return Some((*dest, ExpiredBy::StageExhausted));
                }
                by_ttl.then_some((*dest, ExpiredBy::Ttl))
            })
            .collect();
        self.hs_exhausted += exhausted_now;
        for (dest, _) in &expired {
            if let Some(e) = self.entries.remove(dest) {
                match e {
                    Entry::PendingInitiator {
                        link_id: Some(lid), ..
                    } => {
                        self.link_to_dest.remove(&lid);
                    }
                    Entry::PendingResponder { link_id: lid, .. } => {
                        self.link_to_dest.remove(&lid);
                    }
                    _ => {}
                }
            }
        }
        expired
    }

    /// A-S4c2-link-reuse (lifetime-sync): Link умер (локальный STALE-teardown
    /// или входящий LINKCLOSE) — синхронизировать привязанную сессию.
    ///
    /// - `Pending*` на этом Link'е → entry снимается; caller эмитит
    ///   `SecureSessionFailed` (mirror `gc_expired`-контракта): handshake по
    ///   мёртвому Link'у не завершится, честный fail вместо TTL-ожидания.
    /// - `Established` на этом Link'е → in-memory entry демонтируется.
    ///   Persisted snapshot (A-S1 per-op CAS-save) остаётся в store ⇒
    ///   следующий send увидит `!is_established` и пере-establish'ится через
    ///   restore-LR fast-path (resume без BUNDLE, epoch сохранён). Без этого
    ///   сессия навсегда привязана к мёртвому `link_id`: каждый secure-send
    ///   падает «link session не активна», а `encrypt_app` продвигает ratchet
    ///   на неотправленном сообщении.
    /// - Entry привязан к ДРУГОМУ (более новому) Link'у → чистится только
    ///   stale `link_to_dest`-mapping, entry не трогаем → `None`.
    ///
    /// Идемпотентно: повторный вызов для того же link_id → `None`.
    pub fn on_link_closed(&mut self, link_id: &[u8; 16]) -> Option<LinkClosedOutcome> {
        // `RELAY-DOES-NOT-CHECK-MTU` (R): маркер может существовать для
        // link_id БЕЗ `link_to_dest`-записи (Link умер до того, как
        // Resource-доставленный BUNDLE_REQUEST вообще пришёл) — снимаем
        // безусловно, до раннего возврата ниже.
        self.expected_bundle_via_resource.remove(link_id);
        let dest = self.link_to_dest.remove(link_id)?;
        // Rekey-Link умер при живой Established на ДРУГОМ Link'е → тихий
        // clear слота (сессия работает; peer ре-инициирует rotate сам).
        if let Some(Entry::Established {
            link_id: est_lid,
            rekey,
            ..
        }) = self.entries.get_mut(&dest)
        {
            if est_lid != link_id {
                if rekey.as_ref().is_some_and(|r| r.link_id == *link_id) {
                    *rekey = None;
                }
                return None;
            }
        }
        let bound = match self.entries.get(&dest) {
            Some(Entry::PendingInitiator {
                link_id: Some(lid), ..
            }) if lid == link_id => Some(false),
            Some(Entry::PendingResponder { link_id: lid, .. }) if lid == link_id => Some(false),
            Some(Entry::Established { link_id: lid, .. }) if lid == link_id => Some(true),
            _ => None,
        };
        let was_established = bound?;
        let removed = self.entries.remove(&dest);
        // Незавершённый rekey уходит вместе с entry (peer ре-инициирует,
        // TTL на его стороне); mapping его link'а чистим.
        if let Some(Entry::Established {
            rekey: Some(rk), ..
        }) = &removed
        {
            if rk.link_id != *link_id && self.link_to_dest.get(&rk.link_id) == Some(&dest) {
                self.link_to_dest.remove(&rk.link_id);
            }
        }
        Some(if was_established {
            LinkClosedOutcome::EstablishedDetached { dest_hash: dest }
        } else {
            LinkClosedOutcome::PendingAborted { dest_hash: dest }
        })
    }
}

/// Исход [`RatchetRegistry::on_link_closed`] для node_loop.
#[derive(Debug, PartialEq, Eq)]
pub enum LinkClosedOutcome {
    /// Handshake ехал по умершему Link — caller эмитит `SecureSessionFailed`.
    PendingAborted { dest_hash: [u8; ADDRESS_LEN] },
    /// Established-сессия отвязана от умершего Link'а; state persisted ⇒
    /// resumable (restore-LR на следующем establish). Caller логирует, БЕЗ
    /// `SecureSessionFailed` (сессия не потеряна, UI-ошибка была бы ложной).
    EstablishedDetached { dest_hash: [u8; ADDRESS_LEN] },
}

/// Identity-binding check после Established: peer_credential ==
/// `path_table[peer_dest].ed25519`. Возвращает `Ok(peer_credential)` либо
/// `Err(reason)` для `RatchetAction::Failed`.
fn check_identity_binding(
    session: &Session,
    peer_dest: &[u8; ADDRESS_LEN],
    peer_pub_lookup: &impl Fn(&[u8; ADDRESS_LEN]) -> Option<[u8; 32]>,
) -> Result<Vec<u8>, String> {
    let peer_cred = session
        .other_member_credential()
        .map_err(|e| e.to_string())?;
    let expected = match peer_pub_lookup(peer_dest) {
        Some(p) => p,
        None => {
            return Err(format!(
                "identity-binding: нет path_table entry для {} (peer не анонсил identity)",
                hex::encode(peer_dest)
            ))
        }
    };
    if peer_cred != expected.as_slice() {
        return Err("identity-binding mismatch (MITM-reject)".into());
    }
    Ok(peer_cred)
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::{Destination, PrivateIdentity};

    fn make(name: &str) -> (PrivateIdentity, [u8; ADDRESS_LEN], [u8; 32]) {
        let pid = PrivateIdentity::generate();
        let dest = Destination::single_input(&pid.public(), name, &["delivery"])
            .expect("dest")
            .hash;
        let pub32 = pid.public().sign_pub_bytes();
        (pid, dest, pub32)
    }

    /// `PKT-F12-mtu-policy`: обёртка переживает round-trip и не путается с
    /// соседями по байтовому неймспейсу.
    #[test]
    fn secure_resource_wrapper_roundtrips_and_rejects_neighbours() {
        let ct = vec![0x5Au8; 700];
        let wrapped = wrap_secure_resource(&ct);
        assert_eq!(wrapped.len(), ct.len() + 2);
        assert_eq!(unwrap_secure_resource(&wrapped), Some(&ct[..]));

        // Соседи по неймспейсу и вырожденные случаи.
        assert_eq!(unwrap_secure_resource(&[]), None);
        assert_eq!(unwrap_secure_resource(&[SECURE_RESOURCE_PREFIX]), None);
        // Пустое тело: MLS-шифротекст пустым не бывает.
        assert_eq!(
            unwrap_secure_resource(&[SECURE_RESOURCE_PREFIX, SECURE_RESOURCE_VER]),
            None
        );
        // Чужая версия — не «разобрать наполовину», а не опознать.
        assert_eq!(
            unwrap_secure_resource(&[SECURE_RESOURCE_PREFIX, SECURE_RESOURCE_VER + 1, 0xAA]),
            None
        );
        // 0xC0 — офлайн-конверт, 0xC3/0xC4 — части PQ-бандла.
        for foreign in [0xC0u8, 0xC3, 0xC4] {
            assert_eq!(
                unwrap_secure_resource(&[foreign, SECURE_RESOURCE_VER, 0xAA]),
                None,
                "префикс {foreign:#04X} принадлежит другому грузу"
            );
        }
    }

    /// Фиксирует ГРАНИЦУ обёртки, а не её силу: тега мало, различает контекст.
    ///
    /// Подписанный LXMF начинается со случайного байта `destination_hash`,
    /// поэтому раз в 65536 сообщений его первые два байта совпадут с нашими
    /// `0xC5 0x01` — и `unwrap_secure_resource` честно скажет `Some`. Это не
    /// баг обёртки, а причина, по которой демукс на приёме ОБЯЗАН сперва
    /// смотреть контекст (established MLS-сессия на этом Link'е) и только
    /// потом форму. Ровно на сниффинге по первому байту прогорел
    /// `BUG-ENVELOPE-PREFIX-COLLISION` (1/256).
    #[test]
    fn tag_alone_is_not_a_discriminator_context_is() {
        let alice = PrivateIdentity::generate();
        let bob_dest =
            Destination::single_input(&PrivateIdentity::generate().public(), "lxmf", &["delivery"])
                .expect("dest")
                .hash;
        let mut lxmf = min_lxmf::build(&alice, bob_dest, 1.0, b"an ordinary message");
        // Тот самый случай «повезло с байтами»: подменяем ровно два первых.
        lxmf[0] = SECURE_RESOURCE_PREFIX;
        lxmf[1] = SECURE_RESOURCE_VER;
        assert!(
            unwrap_secure_resource(&lxmf).is_some(),
            "тег сам по себе не отличает открытый LXMF от MLS-груза — \
             демукс держится на контексте Link'а"
        );
    }

    /// `RELAY-DOES-NOT-CHECK-MTU` (R): та же форма, что у
    /// `secure_resource_wrapper_roundtrips_and_rejects_neighbours`, для
    /// handshake-обёртки (`0xC6`, не `0xC5`).
    #[test]
    fn handshake_resource_wrapper_roundtrips_and_rejects_neighbours() {
        let plain = vec![HS_TYPE_BUNDLE_REQUEST; 1626];
        let wrapped = wrap_handshake_resource(&plain);
        assert_eq!(wrapped.len(), plain.len() + 2);
        assert_eq!(unwrap_handshake_resource(&wrapped), Some(&plain[..]));

        assert_eq!(unwrap_handshake_resource(&[]), None);
        assert_eq!(
            unwrap_handshake_resource(&[HANDSHAKE_RESOURCE_PREFIX]),
            None
        );
        assert_eq!(
            unwrap_handshake_resource(&[HANDSHAKE_RESOURCE_PREFIX, HANDSHAKE_RESOURCE_VER]),
            None
        );
        assert_eq!(
            unwrap_handshake_resource(&[
                HANDSHAKE_RESOURCE_PREFIX,
                HANDSHAKE_RESOURCE_VER + 1,
                0xAA
            ]),
            None
        );
        // Соседи по неймспейсу, включая `0xC5` (app-тело).
        for foreign in [0xC0u8, 0xC3, 0xC4, SECURE_RESOURCE_PREFIX] {
            assert_eq!(
                unwrap_handshake_resource(&[foreign, HANDSHAKE_RESOURCE_VER, 0xAA]),
                None,
                "префикс {foreign:#04X} принадлежит другому грузу"
            );
        }
    }

    /// Только BUNDLE_REQUEST просит raw-маркер перед ADV — RESPONSE_AND_KP и
    /// WELCOME отвечают на что-то, уже знающее `dest_for_link`.
    #[test]
    fn handshake_stage_needs_announce_only_for_bundle_request() {
        assert!(handshake_stage_needs_announce(&[
            HS_TYPE_BUNDLE_REQUEST,
            0xAA
        ]));
        assert!(!handshake_stage_needs_announce(&[
            HS_TYPE_RESPONSE_AND_KP,
            0xAA
        ]));
        assert!(!handshake_stage_needs_announce(&[HS_TYPE_WELCOME, 0xAA]));
        assert!(!handshake_stage_needs_announce(&[]));
    }

    /// `RELAY-DOES-NOT-CHECK-MTU` (R): гейт демукса до и после маркера, и
    /// снятие маркера при закрытии Link'а, даже когда `dest_for_link` для
    /// него так и не появился (BUNDLE_REQUEST не доехал вовсе).
    #[test]
    fn accepts_resource_handshake_gates_on_marker_or_dest() {
        let (_bob_pid, bob_dest, _bob_pub) = make("lxmf");
        let mut bob = RatchetRegistry::new(bob_dest);
        let link_id = [0x33u8; 16];
        let link_key = [0x44u8; 64];

        assert!(!bob.accepts_resource_handshake(&link_id));

        let marker = wrap_for_ratchet(
            &[],
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE,
            &link_key,
        );
        let mut store_b = min_store::Store::open_in_memory().expect("store-b");
        let acts = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &marker,
                None,
                &_bob_pid,
                |_| None,
                &mut store_b,
            )
            .expect("маркер: пустой plain не отвергается");
        assert!(acts.is_empty(), "маркер не порождает действий");
        assert!(bob.accepts_resource_handshake(&link_id));

        // Link умер раньше, чем Resource-BUNDLE_REQUEST доехал: маркер
        // снимается, хотя `link_to_dest` для этого link_id никогда не
        // существовал (ранний возврат `on_link_closed` его не видит).
        assert!(bob.on_link_closed(&link_id).is_none());
        assert!(!bob.accepts_resource_handshake(&link_id));
    }

    /// `RELAY-DOES-NOT-CHECK-MTU` (R): полный handshake, но все три стадии —
    /// Resource'ом (`wrap_handshake_resource`/`on_resource_handshake_message`),
    /// не одним сырым кадром. BUNDLE_REQUEST'у предшествует raw-маркер, как
    /// того требует `accepts_resource_handshake` на стороне Bob'а.
    #[test]
    fn full_handshake_via_resource_round_trip() {
        let (alice_pid, alice_dest, alice_pub) = make("lxmf");
        let (bob_pid, bob_dest, bob_pub) = make("lxmf");
        let link_id = [0xEFu8; 16];
        let link_key = [0x99u8; 64];

        let mut alice = RatchetRegistry::new(alice_dest);
        let mut bob = RatchetRegistry::new(bob_dest);
        let mut store_a = min_store::Store::open_in_memory().expect("store-a");
        let mut store_b = min_store::Store::open_in_memory().expect("store-b");

        let alice_lookup = |dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> {
            (*dh == alice_dest).then_some(alice_pub)
        };
        let bob_lookup =
            |dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> { (*dh == bob_dest).then_some(bob_pub) };

        // Alice: start + on_link_established → BUNDLE_REQUEST.
        alice.start_initiator(bob_dest, &alice_pid).expect("start");
        let acts = alice
            .on_link_established_as_initiator(bob_dest, link_id)
            .expect("on_link_established");
        let RatchetAction::SendOnLink {
            plain: bundle_req, ..
        } = &acts[0]
        else {
            panic!("expected SendOnLink")
        };
        assert!(handshake_stage_needs_announce(bundle_req));

        // Маркер перед ADV: без него Bob не признал бы Resource-груз своим.
        let marker = wrap_for_ratchet(
            &[],
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE,
            &link_key,
        );
        bob.on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &marker,
            Some(alice_dest),
            &bob_pid,
            alice_lookup,
            &mut store_b,
        )
        .expect("маркер");
        assert!(bob.accepts_resource_handshake(&link_id));

        let bob_acts = bob
            .on_resource_handshake_message(
                link_id,
                bundle_req,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .expect("bob resource BUNDLE_REQUEST");
        // Маркер одноразовый: снят внутри on_resource_handshake_message.
        assert_eq!(bob.dest_for_link(&link_id), Some(alice_dest));
        let RatchetAction::SendOnLink {
            plain: response_kp, ..
        } = &bob_acts[0]
        else {
            panic!("expected SendOnLink (RESPONSE_AND_KP)")
        };
        assert!(!handshake_stage_needs_announce(response_kp));

        // RESPONSE_AND_KP: Alice уже знает dest_for_link (сама завела link_id
        // в on_link_established_as_initiator) — маркер не нужен.
        assert!(alice.accepts_resource_handshake(&link_id));
        let alice_acts = alice
            .on_resource_handshake_message(
                link_id,
                response_kp,
                Some(bob_dest),
                &alice_pid,
                bob_lookup,
                &mut store_a,
            )
            .expect("alice resource RESPONSE_AND_KP");
        assert!(matches!(alice_acts[0], RatchetAction::SendOnLink { .. }));
        assert!(matches!(
            alice_acts[1],
            RatchetAction::Established {
                role: LinkRole::Initiator,
                ..
            }
        ));
        let RatchetAction::SendOnLink {
            plain: welcome_plain,
            ..
        } = &alice_acts[0]
        else {
            unreachable!()
        };
        assert!(!handshake_stage_needs_announce(welcome_plain));

        // WELCOME: Bob уже знает dest_for_link (заведён при BUNDLE_REQUEST).
        let bob_acts2 = bob
            .on_resource_handshake_message(
                link_id,
                welcome_plain,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .expect("bob resource WELCOME");
        assert!(matches!(
            bob_acts2[0],
            RatchetAction::Established {
                role: LinkRole::Responder,
                ..
            }
        ));

        assert!(alice.is_established(&bob_dest));
        assert!(bob.is_established(&alice_dest));
    }

    /// ANNOUNCE-A4 (сторона отвечающего): снятие `PendingResponder` не ломает
    /// повтор — второй BUNDLE_REQUEST обслуживается как свежий.
    ///
    /// Это несущее свойство гейта: узел не отвечает непроверенной личности, но
    /// и не отказывает ей навсегда — он просто ждёт повтора (SIM-FIND-6),
    /// который к тому моменту застаёт бандл уже подтянутым.
    #[test]
    fn dropped_pending_responder_lets_the_repeat_start_over() {
        let (alice_pid, alice_dest, alice_pub) = make("lxmf");
        let (bob_pid, bob_dest, _bob_pub) = make("lxmf");
        let link_id = [0x11u8; 16];
        let link_key = [0x22u8; 64];

        let mut alice = RatchetRegistry::new(alice_dest);
        let mut bob = RatchetRegistry::new(bob_dest);
        let mut store_b = min_store::Store::open_in_memory().expect("store-b");

        alice.start_initiator(bob_dest, &alice_pid).expect("start");
        let acts = alice
            .on_link_established_as_initiator(bob_dest, link_id)
            .expect("on_link_established");
        let RatchetAction::SendOnLink {
            wrapper_flags,
            plain: bundle_req,
            ..
        } = &acts[0]
        else {
            panic!("expected SendOnLink")
        };
        let wire = wrap_for_ratchet(
            bundle_req,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            *wrapper_flags,
            &link_key,
        );
        let lookup = |dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> {
            (*dh == alice_dest).then_some(alice_pub)
        };

        bob.on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire,
            Some(alice_dest),
            &bob_pid,
            lookup,
            &mut store_b,
        )
        .expect("первый BUNDLE_REQUEST");
        // Адрес инициатора стал известен — на этом и стоит триггер подтяжки.
        assert_eq!(bob.dest_for_link(&link_id), Some(alice_dest));
        assert!(bob.drop_pending_responder(&alice_dest));
        assert_eq!(bob.dest_for_link(&link_id), None, "link-мэппинг тоже снят");
        assert!(
            !bob.drop_pending_responder(&alice_dest),
            "идемпотентно: снимать больше нечего"
        );

        // Повтор того же запроса (ретрансмит инициатора) обслуживается заново.
        let again = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire,
                Some(alice_dest),
                &bob_pid,
                lookup,
                &mut store_b,
            )
            .expect("повтор BUNDLE_REQUEST после снятия pending");
        assert!(matches!(again[0], RatchetAction::SendOnLink { .. }));
        assert_eq!(bob.dest_for_link(&link_id), Some(alice_dest));
    }

    /// …и живую сессию гейт не трогает: отсутствие бандла не повод рвать то,
    /// что уже установлено и проверено.
    #[test]
    fn drop_pending_responder_leaves_established_alone() {
        let (_alice_pid, alice_dest, _alice_pub) = make("lxmf");
        let (_bob_pid, bob_dest, _bob_pub) = make("lxmf");
        let mut bob = RatchetRegistry::new(bob_dest);
        assert!(
            !bob.drop_pending_responder(&alice_dest),
            "пустой registry — no-op"
        );
    }

    /// Полный handshake в одном тесте без транспорта: проверяем, что
    /// registry собирает обе стороны в Established и encrypt/decrypt
    /// app round-trip работает.
    #[test]
    fn full_handshake_via_registry_and_app_round_trip() {
        let (alice_pid, alice_dest, alice_pub) = make("lxmf");
        let (bob_pid, bob_dest, bob_pub) = make("lxmf");
        let link_id = [0xABu8; 16];
        let link_key = [0xCDu8; 64];

        let mut alice = RatchetRegistry::new(alice_dest);
        let mut bob = RatchetRegistry::new(bob_dest);
        let mut store_a = min_store::Store::open_in_memory().expect("store-a");
        let mut store_b = min_store::Store::open_in_memory().expect("store-b");

        // Alice: start + on_link_established.
        alice.start_initiator(bob_dest, &alice_pid).expect("start");
        let acts = alice
            .on_link_established_as_initiator(bob_dest, link_id)
            .expect("on_link_established");
        let RatchetAction::SendOnLink {
            wrapper_flags,
            plain: bundle_req,
            ..
        } = &acts[0]
        else {
            panic!("expected SendOnLink")
        };
        assert_eq!(*wrapper_flags, F_MLS_HANDSHAKE);

        // wrap для wire-проверки (используется в integ-test caller'ом).
        let wire_bundle = wrap_for_ratchet(
            bundle_req,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            *wrapper_flags,
            &link_key,
        );

        // Bob (peer_pub_lookup возвращает alice_pub под alice_dest):
        let alice_lookup = |dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> {
            if *dh == alice_dest {
                Some(alice_pub)
            } else {
                None
            }
        };
        let bob_acts = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_bundle,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .expect("bob on_link_message");
        let RatchetAction::SendOnLink {
            plain: response_kp, ..
        } = &bob_acts[0]
        else {
            panic!("expected SendOnLink (RESPONSE_AND_KP)")
        };
        let wire_response = wrap_for_ratchet(
            response_kp,
            &link_id,
            min_crypto::LINK_DIR_RESPONDER,
            F_MLS_HANDSHAKE,
            &link_key,
        );

        // Alice:
        let bob_lookup = |dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> {
            if *dh == bob_dest {
                Some(bob_pub)
            } else {
                None
            }
        };
        let alice_acts = alice
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_RESPONDER,
                &wire_response,
                Some(bob_dest),
                &alice_pid,
                bob_lookup,
                &mut store_a,
            )
            .expect("alice on_link_message");
        // Должны быть 2 action: SendOnLink(WELCOME) + Established.
        assert!(matches!(alice_acts[0], RatchetAction::SendOnLink { .. }));
        assert!(matches!(
            alice_acts[1],
            RatchetAction::Established {
                role: LinkRole::Initiator,
                ..
            }
        ));
        let RatchetAction::SendOnLink {
            plain: welcome_plain,
            ..
        } = &alice_acts[0]
        else {
            unreachable!()
        };
        let wire_welcome = wrap_for_ratchet(
            welcome_plain,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );

        // Bob:
        let bob_acts2 = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_welcome,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .expect("bob on_welcome");
        assert!(matches!(
            bob_acts2[0],
            RatchetAction::Established {
                role: LinkRole::Responder,
                ..
            }
        ));

        // Обе стороны Established.
        assert!(alice.is_established(&bob_dest));
        assert!(bob.is_established(&alice_dest));

        // App round-trip.
        let RatchetAction::SendOnLink {
            plain: app_ct,
            wrapper_flags: app_flags,
            ..
        } = alice
            .encrypt_app(&bob_dest, b"hello", &mut store_a)
            .expect("alice encrypt")
        else {
            panic!()
        };
        assert_eq!(app_flags, F_MLS_APP_MESSAGE);
        let wire_app = wrap_for_ratchet(
            &app_ct,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            app_flags,
            &link_key,
        );
        let bob_app = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_app,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .expect("bob app");
        let RatchetAction::DecryptedApp {
            dest_hash,
            plaintext,
        } = &bob_app[0]
        else {
            panic!()
        };
        assert_eq!(*dest_hash, alice_dest);
        assert_eq!(plaintext, b"hello");
    }

    /// SIM-FIND-4 (ratchet-слой): дубликат BUNDLE_REQUEST (flood-копия:
    /// прямая + relay) НЕ пересоздаёт HandshakeResponder. Ожидание: второй
    /// вызов возвращает байт-идентичный RESPONSE, и handshake, завершённый
    /// по ПЕРВОМУ RESPONSE, всё ещё сходится (Established у обеих сторон).
    #[test]
    fn duplicate_bundle_request_is_idempotent_and_handshake_completes() {
        let (alice_pid, alice_dest, alice_pub) = make("lxmf");
        let (bob_pid, bob_dest, bob_pub) = make("lxmf");
        let link_id = [0xABu8; 16];
        let link_key = [0xCDu8; 64];

        let mut alice = RatchetRegistry::new(alice_dest);
        let mut bob = RatchetRegistry::new(bob_dest);
        let mut store_a = min_store::Store::open_in_memory().expect("store-a");
        let mut store_b = min_store::Store::open_in_memory().expect("store-b");

        alice.start_initiator(bob_dest, &alice_pid).expect("start");
        let acts = alice
            .on_link_established_as_initiator(bob_dest, link_id)
            .expect("on_link_established");
        let RatchetAction::SendOnLink {
            plain: bundle_req, ..
        } = &acts[0]
        else {
            panic!("expected SendOnLink")
        };
        let wire_bundle = wrap_for_ratchet(
            bundle_req,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );

        let alice_lookup = |dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> {
            (*dh == alice_dest).then_some(alice_pub)
        };
        let bob_lookup =
            |dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> { (*dh == bob_dest).then_some(bob_pub) };

        // Bob получает BUNDLE_REQUEST дважды (flood-дубль).
        let resp1 = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_bundle,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .expect("bob first bundle");
        let resp2 = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_bundle,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .expect("bob dup bundle");
        let RatchetAction::SendOnLink { plain: r1, .. } = &resp1[0] else {
            panic!("expected RESPONSE #1")
        };
        let RatchetAction::SendOnLink { plain: r2, .. } = &resp2[0] else {
            panic!("expected RESPONSE #2 (idempotent re-send)")
        };
        assert_eq!(
            r1, r2,
            "дубль BUNDLE_REQUEST обязан дать идентичный RESPONSE"
        );

        // Alice завершает по ПЕРВОМУ RESPONSE (реальный порядок прибытия).
        let wire_response = wrap_for_ratchet(
            r1,
            &link_id,
            min_crypto::LINK_DIR_RESPONDER,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        let alice_acts = alice
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_RESPONDER,
                &wire_response,
                Some(bob_dest),
                &alice_pid,
                bob_lookup,
                &mut store_a,
            )
            .expect("alice on RESPONSE");
        let RatchetAction::SendOnLink {
            plain: welcome_plain,
            ..
        } = &alice_acts[0]
        else {
            panic!("expected WELCOME")
        };
        let wire_welcome = wrap_for_ratchet(
            welcome_plain,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        let bob_acts = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_welcome,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .expect("bob on WELCOME — до фикса здесь дивергенция состояний");
        assert!(matches!(
            bob_acts[0],
            RatchetAction::Established {
                role: LinkRole::Responder,
                ..
            }
        ));
        assert!(alice.is_established(&bob_dest));
        assert!(bob.is_established(&alice_dest));
    }

    /// SIM-FIND-6: потерян RESPONSE — tick_retransmits responder'а ре-шлёт
    /// его по backoff'у; alice завершает по ретрансмиту; потерян WELCOME —
    /// tick_retransmits alice ре-шлёт; bob завершает. Оба хвоста сходятся.
    #[test]
    fn tick_retransmits_recovers_lost_response_and_welcome() {
        let (alice_pid, alice_dest, alice_pub) = make("lxmf");
        let (bob_pid, bob_dest, bob_pub) = make("lxmf");
        let link_id = [0xABu8; 16];
        let link_key = [0xCDu8; 64];

        let mut alice = RatchetRegistry::new(alice_dest);
        let mut bob = RatchetRegistry::new(bob_dest);
        let mut store_a = min_store::Store::open_in_memory().unwrap();
        let mut store_b = min_store::Store::open_in_memory().unwrap();

        let alice_lookup = move |dh: &[u8; ADDRESS_LEN]| (*dh == alice_dest).then_some(alice_pub);
        let bob_lookup = move |dh: &[u8; ADDRESS_LEN]| (*dh == bob_dest).then_some(bob_pub);

        alice.start_initiator(bob_dest, &alice_pid).unwrap();
        let acts = alice
            .on_link_established_as_initiator(bob_dest, link_id)
            .unwrap();
        let RatchetAction::SendOnLink {
            plain: bundle_req, ..
        } = &acts[0]
        else {
            unreachable!()
        };
        let wire_bundle = wrap_for_ratchet(
            bundle_req,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        // Bob обработал BUNDLE; его RESPONSE «потерян» (не доставляем).
        let _lost = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_bundle,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .unwrap();

        // До backoff-дедлайна тик молчит; после — ре-шлёт RESPONSE.
        let now = Instant::now();
        assert!(bob.tick_retransmits(now).is_empty());
        let retx = bob.tick_retransmits(now + HS_RETRANSMIT_BASE);
        assert_eq!(retx.len(), 1, "RESPONSE обязан ретранслироваться");
        let RatchetAction::SendOnLink {
            plain: response_kp, ..
        } = &retx[0]
        else {
            unreachable!()
        };

        // Alice завершает по ретрансмиту; её WELCOME «потерян».
        let wire_response = wrap_for_ratchet(
            response_kp,
            &link_id,
            min_crypto::LINK_DIR_RESPONDER,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        let alice_acts = alice
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_RESPONDER,
                &wire_response,
                Some(bob_dest),
                &alice_pid,
                bob_lookup,
                &mut store_a,
            )
            .unwrap();
        assert!(matches!(alice_acts[0], RatchetAction::SendOnLink { .. }));
        assert!(alice.is_established(&bob_dest));

        // WELCOME-ретрансмит от alice — bob завершает по нему.
        let wretx = alice.tick_retransmits(now + HS_RETRANSMIT_BASE * 2);
        assert_eq!(wretx.len(), 1, "WELCOME обязан ретранслироваться");
        let RatchetAction::SendOnLink {
            plain: welcome_plain,
            ..
        } = &wretx[0]
        else {
            unreachable!()
        };
        let wire_welcome = wrap_for_ratchet(
            welcome_plain,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        let bob_acts = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_welcome,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .unwrap();
        assert!(matches!(bob_acts[0], RatchetAction::Established { .. }));
        assert!(bob.is_established(&alice_dest));
    }

    /// SIM-FIND-6: дубль RESPONSE при Established-initiator'е с
    /// неподтверждённым WELCOME → немедленный ре-send WELCOME (не stray-Err).
    #[test]
    fn dup_response_triggers_welcome_resend() {
        let (alice_pid, alice_dest, alice_pub) = make("lxmf");
        let (bob_pid, bob_dest, bob_pub) = make("lxmf");
        let link_id = [0xABu8; 16];
        let link_key = [0xCDu8; 64];

        let mut alice = RatchetRegistry::new(alice_dest);
        let mut bob = RatchetRegistry::new(bob_dest);
        let mut store_a = min_store::Store::open_in_memory().unwrap();
        let mut store_b = min_store::Store::open_in_memory().unwrap();

        let alice_lookup = move |dh: &[u8; ADDRESS_LEN]| (*dh == alice_dest).then_some(alice_pub);
        let bob_lookup = move |dh: &[u8; ADDRESS_LEN]| (*dh == bob_dest).then_some(bob_pub);

        alice.start_initiator(bob_dest, &alice_pid).unwrap();
        let acts = alice
            .on_link_established_as_initiator(bob_dest, link_id)
            .unwrap();
        let RatchetAction::SendOnLink {
            plain: bundle_req, ..
        } = &acts[0]
        else {
            unreachable!()
        };
        let wire_bundle = wrap_for_ratchet(
            bundle_req,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        let bob_acts = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_bundle,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .unwrap();
        let RatchetAction::SendOnLink {
            plain: response_kp, ..
        } = &bob_acts[0]
        else {
            unreachable!()
        };
        let wire_response = wrap_for_ratchet(
            response_kp,
            &link_id,
            min_crypto::LINK_DIR_RESPONDER,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        let first = alice
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_RESPONDER,
                &wire_response,
                Some(bob_dest),
                &alice_pid,
                bob_lookup,
                &mut store_a,
            )
            .unwrap();
        let RatchetAction::SendOnLink {
            plain: welcome1, ..
        } = &first[0]
        else {
            unreachable!()
        };
        let welcome1 = welcome1.clone();

        // Дубль RESPONSE (bob ретранслирует, WELCOME не дошёл) → alice
        // ре-шлёт байт-идентичный WELCOME вместо Err.
        let dup = alice
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_RESPONDER,
                &wire_response,
                Some(bob_dest),
                &alice_pid,
                bob_lookup,
                &mut store_a,
            )
            .expect("дубль RESPONSE не должен быть ошибкой");
        let RatchetAction::SendOnLink {
            plain: welcome2, ..
        } = &dup[0]
        else {
            panic!("ожидался ре-send WELCOME")
        };
        assert_eq!(&welcome1, welcome2, "WELCOME ре-send байт-идентичен");
        assert!(alice.is_established(&bob_dest), "сессия alice цела");
    }

    /// Identity-binding MITM-reject: peer_pub_lookup даёт ДРУГОЙ Ed25519
    /// (не тот, что peer заявил в MLS-credential) ⇒ Failed вместо Established.
    #[test]
    fn identity_binding_mismatch_rejects() {
        let (alice_pid, alice_dest, _alice_pub_true) = make("lxmf");
        let (bob_pid, bob_dest, bob_pub) = make("lxmf");
        let link_id = [0x11u8; 16];
        let link_key = [0x22u8; 64];

        let mut alice = RatchetRegistry::new(alice_dest);
        let mut bob = RatchetRegistry::new(bob_dest);
        let mut store_a = min_store::Store::open_in_memory().expect("store-a");
        let mut store_b = min_store::Store::open_in_memory().expect("store-b");
        alice.start_initiator(bob_dest, &alice_pid).expect("start");
        let acts = alice
            .on_link_established_as_initiator(bob_dest, link_id)
            .expect("link");
        let RatchetAction::SendOnLink { plain: bundle, .. } = &acts[0] else {
            unreachable!()
        };
        let wire_bundle = wrap_for_ratchet(
            bundle,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );

        // Bob's lookup для alice = ПРАВИЛЬНЫЙ (alice_pub_true) — bob
        // отдаст RESPONSE_AND_KP без identity-объекта-проверки на своей
        // стороне (identity-binding делается ПОСЛЕ Established).
        // Alice's lookup для bob — мокаем АТАКУЮЩИЙ Ed25519 (≠ bob_cred);
        // alice ждёт bob_pub_true, видит attacker ⇒ Failed.
        let attacker = [0xFFu8; 32];
        let _alice_pub_used = _alice_pub_true;
        let alice_lookup_true = move |dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> {
            if *dh == alice_dest {
                Some(_alice_pub_used)
            } else {
                None
            }
        };
        let alice_lookup_attacker =
            |_dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> { Some(attacker) };
        let _ = bob_pub; // bob_pub неиспользован в этом тесте (mock-attacker сценарий)
        let bob_acts = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_bundle,
                Some(alice_dest),
                &bob_pid,
                alice_lookup_true,
                &mut store_b,
            )
            .expect("bob");
        let RatchetAction::SendOnLink {
            plain: response_kp, ..
        } = &bob_acts[0]
        else {
            unreachable!()
        };
        let wire_response = wrap_for_ratchet(
            response_kp,
            &link_id,
            min_crypto::LINK_DIR_RESPONDER,
            F_MLS_HANDSHAKE,
            &link_key,
        );

        let alice_acts = alice
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_RESPONDER,
                &wire_response,
                Some(bob_dest),
                &alice_pid,
                alice_lookup_attacker,
                &mut store_a,
            )
            .expect("alice");
        // Должен быть Failed, не Established.
        assert!(
            alice_acts.iter().any(|a| matches!(
                a,
                RatchetAction::Failed { reason, .. } if reason.contains("identity-binding")
            )),
            "ожидался Failed(identity-binding), получили {alice_acts:?}"
        );
        assert!(
            !alice_acts
                .iter()
                .any(|a| matches!(a, RatchetAction::Established { .. })),
            "Established НЕ должен возникнуть при mismatch"
        );
    }

    /// Concurrent-init tiebreak: lower-dest_hash-wins. Симметричный
    /// scenario — оба EstablishSecureSession одновременно к друг другу,
    /// потом каждая сторона получает чужой BUNDLE_REQUEST.
    #[test]
    fn concurrent_init_lower_dest_hash_wins() {
        let pid_a = PrivateIdentity::generate();
        let dest_a_full = Destination::single_input(&pid_a.public(), "lxmf", &["delivery"])
            .expect("a")
            .hash;
        let pid_b = PrivateIdentity::generate();
        let dest_b_full = Destination::single_input(&pid_b.public(), "lxmf", &["delivery"])
            .expect("b")
            .hash;
        // Принудительно делаем dest_a < dest_b чтобы tiebreak был детерминирован.
        let (mut dest_a, mut dest_b) = (dest_a_full, dest_b_full);
        if dest_a > dest_b {
            std::mem::swap(&mut dest_a, &mut dest_b);
        }
        let mut low = RatchetRegistry::new(dest_a);
        let mut high = RatchetRegistry::new(dest_b);
        let mut store_low = min_store::Store::open_in_memory().expect("store-low");
        let mut store_high = min_store::Store::open_in_memory().expect("store-high");
        low.start_initiator(dest_b, &pid_a).expect("low start");
        high.start_initiator(dest_a, &pid_b).expect("high start");

        // Имитируем bundle от high-стороны к low-стороне.
        let link_id = [0xAAu8; 16];
        let link_key = [0xBBu8; 64];
        let _ = high
            .on_link_established_as_initiator(dest_a, link_id)
            .expect("high link");
        // High построил свой BUNDLE_REQUEST с initiator_dest_hash=dest_b.
        // Low получит — peer=high, my_dest=dest_a, dest_a < dest_b ⇒ keep my,
        // игнор чужого bundle. Симулируем плеймой high's bundle к low'у.
        // Сначала достанем сам bundle из low.entries[dest_b].handshake'а? Нет —
        // нам нужен СВОЙ объект handshake, мы не имеем доступ. Симулируем
        // отдельной парой: high строит свой Initiator + start вручную, low
        // имитирует приём.
        let mut high_init_only =
            HandshakeInitiator::new(Identity::from_min_identity(&pid_b).expect("hi"), dest_b);
        let high_bundle_plain = high_init_only.start().expect("hb start");
        let wire = wrap_for_ratchet(
            &high_bundle_plain,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        let acts = low
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire,
                Some(dest_b),
                &pid_a,
                |_| Some([0u8; 32]),
                &mut store_low,
            )
            .expect("low recv");
        assert!(
            acts.is_empty(),
            "low (my < peer) должен игнорить чужой bundle при concurrent init, получили {acts:?}"
        );

        // Симметрично: low-bundle → high должен принять (drop свой Initiator,
        // стать Responder).
        let mut low_init_only =
            HandshakeInitiator::new(Identity::from_min_identity(&pid_a).expect("lo"), dest_a);
        let low_bundle_plain = low_init_only.start().expect("lb start");
        let link_id_b = [0xCCu8; 16];
        let wire2 = wrap_for_ratchet(
            &low_bundle_plain,
            &link_id_b,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        let acts2 = high
            .on_link_message(
                link_id_b,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire2,
                Some(dest_a),
                &pid_b,
                |_| Some([0u8; 32]),
                &mut store_high,
            )
            .expect("high recv");
        assert!(
            acts2.iter().any(
                |a| matches!(a, RatchetAction::SendOnLink { wrapper_flags, .. }
                                  if *wrapper_flags == F_MLS_HANDSHAKE)
            ),
            "high (my > peer) должен ответить RESPONSE_AND_KP (transition в Responder)"
        );
    }

    /// `gc_expired` снимает Pending старше TTL.
    /// A-S1-persist S3: после каждой MLS state-mutating операции store
    /// содержит обновлённую (sealed) snapshot row с инкрементированной
    /// version. Save-before-send гарантирует: action возвращается caller'у
    /// ТОЛЬКО когда blob записан.
    #[test]
    fn persist_after_each_state_mutation() {
        let (alice_pid, alice_dest, alice_pub) = make("lxmf");
        let (bob_pid, bob_dest, bob_pub) = make("lxmf");
        let link_id = [0xABu8; 16];
        let link_key = [0xCDu8; 64];

        let mut alice = RatchetRegistry::new(alice_dest);
        let mut bob = RatchetRegistry::new(bob_dest);
        let mut store_a = min_store::Store::open_in_memory().expect("store-a");
        let mut store_b = min_store::Store::open_in_memory().expect("store-b");

        // Polnyy handshake.
        alice.start_initiator(bob_dest, &alice_pid).unwrap();
        let acts = alice
            .on_link_established_as_initiator(bob_dest, link_id)
            .unwrap();
        let RatchetAction::SendOnLink {
            plain: bundle_req, ..
        } = &acts[0]
        else {
            unreachable!()
        };
        let wire_bundle = wrap_for_ratchet(
            bundle_req,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );

        let alice_lookup = move |dh: &[u8; ADDRESS_LEN]| {
            if *dh == alice_dest {
                Some(alice_pub)
            } else {
                None
            }
        };
        let bob_lookup =
            move |dh: &[u8; ADDRESS_LEN]| if *dh == bob_dest { Some(bob_pub) } else { None };

        // До handshake — store пуст.
        assert!(store_a.mls_state_load(&bob_dest).unwrap().is_none());
        assert!(store_b.mls_state_load(&alice_dest).unwrap().is_none());

        let bob_acts = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_bundle,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .unwrap();
        // Bob ещё PendingResponder — store пуст у bob'а.
        assert!(
            store_b.mls_state_load(&alice_dest).unwrap().is_none(),
            "bob persist должен случиться ТОЛЬКО при transition в Established"
        );

        let RatchetAction::SendOnLink {
            plain: response_kp, ..
        } = &bob_acts[0]
        else {
            unreachable!()
        };
        let wire_response = wrap_for_ratchet(
            response_kp,
            &link_id,
            min_crypto::LINK_DIR_RESPONDER,
            F_MLS_HANDSHAKE,
            &link_key,
        );

        let alice_acts = alice
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_RESPONDER,
                &wire_response,
                Some(bob_dest),
                &alice_pid,
                bob_lookup,
                &mut store_a,
            )
            .unwrap();
        // Alice → Established. Persist должен случиться.
        let row_a = store_a
            .mls_state_load(&bob_dest)
            .unwrap()
            .expect("alice persist after Established");
        assert_eq!(row_a.version, 1);
        assert!(!row_a.blob.is_empty());

        let RatchetAction::SendOnLink {
            plain: welcome_plain,
            ..
        } = &alice_acts[0]
        else {
            unreachable!()
        };
        let wire_welcome = wrap_for_ratchet(
            welcome_plain,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );

        bob.on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire_welcome,
            Some(alice_dest),
            &bob_pid,
            alice_lookup,
            &mut store_b,
        )
        .unwrap();
        // Bob → Established. Persist.
        let row_b = store_b
            .mls_state_load(&alice_dest)
            .unwrap()
            .expect("bob persist after Established");
        assert_eq!(row_b.version, 1);

        // encrypt_app → version++. Store ГАРАНТИРОВАННО ОБНОВЛЁН ДО действия —
        // если бы persist не случился, action не вернулся бы caller'у.
        let _ = alice.encrypt_app(&bob_dest, b"hi", &mut store_a).unwrap();
        let row_a2 = store_a.mls_state_load(&bob_dest).unwrap().unwrap();
        assert_eq!(row_a2.version, 2, "encrypt должен инкрементить версию");
        assert_ne!(row_a2.blob, row_a.blob, "blob изменился после encrypt");
    }

    /// A-S1-persist S4: e2e restart-восстановление.
    /// Alice/Bob handshake → exchange → snapshot Alice'а в store → drop
    /// Alice's registry → restore из store → Alice продолжает encrypt/decrypt
    /// с Bob'ом байт-в-байт.
    #[test]
    fn restart_recovery_continues_exchange() {
        let (alice_pid, alice_dest, alice_pub) = make("lxmf");
        let (bob_pid, bob_dest, bob_pub) = make("lxmf");
        let link_id = [0xABu8; 16];
        let link_key = [0xCDu8; 64];

        let mut alice = RatchetRegistry::new(alice_dest);
        let mut bob = RatchetRegistry::new(bob_dest);
        let mut store_a = min_store::Store::open_in_memory().unwrap();
        let mut store_b = min_store::Store::open_in_memory().unwrap();

        alice.start_initiator(bob_dest, &alice_pid).unwrap();
        let acts = alice
            .on_link_established_as_initiator(bob_dest, link_id)
            .unwrap();
        let RatchetAction::SendOnLink { plain: bundle, .. } = &acts[0] else {
            unreachable!()
        };
        let wire_bundle = wrap_for_ratchet(
            bundle,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );

        let alice_lookup = move |dh: &[u8; ADDRESS_LEN]| {
            if *dh == alice_dest {
                Some(alice_pub)
            } else {
                None
            }
        };
        let bob_lookup =
            move |dh: &[u8; ADDRESS_LEN]| if *dh == bob_dest { Some(bob_pub) } else { None };

        let bob_acts = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_bundle,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .unwrap();
        let RatchetAction::SendOnLink { plain: rkp, .. } = &bob_acts[0] else {
            unreachable!()
        };
        let wire_response = wrap_for_ratchet(
            rkp,
            &link_id,
            min_crypto::LINK_DIR_RESPONDER,
            F_MLS_HANDSHAKE,
            &link_key,
        );

        let alice_acts = alice
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_RESPONDER,
                &wire_response,
                Some(bob_dest),
                &alice_pid,
                bob_lookup,
                &mut store_a,
            )
            .unwrap();
        let RatchetAction::SendOnLink { plain: welcome, .. } = &alice_acts[0] else {
            unreachable!()
        };
        let wire_welcome = wrap_for_ratchet(
            welcome,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        bob.on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire_welcome,
            Some(alice_dest),
            &bob_pid,
            alice_lookup,
            &mut store_b,
        )
        .unwrap();

        // Pre-restart exchange.
        let RatchetAction::SendOnLink { plain: ct1, .. } =
            alice.encrypt_app(&bob_dest, b"pre", &mut store_a).unwrap()
        else {
            unreachable!()
        };
        let wire_a1 = wrap_for_ratchet(
            &ct1,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_APP_MESSAGE,
            &link_key,
        );
        let bob_app = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_a1,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .unwrap();
        let RatchetAction::DecryptedApp { plaintext, .. } = &bob_app[0] else {
            unreachable!()
        };
        assert_eq!(plaintext, b"pre");

        // === RESTART Alice ===
        let row = store_a
            .mls_state_load(&bob_dest)
            .unwrap()
            .expect("alice persisted");
        drop(alice); // Эмулирует cold-start: registry уничтожена.

        let mut alice_resumed = RatchetRegistry::new(alice_dest);
        alice_resumed
            .restore_established(
                bob_dest,
                &row.blob,
                link_id,
                LinkRole::Initiator,
                row.version,
            )
            .expect("restore");

        // Post-restart: Alice encrypt → Bob decrypts.
        let RatchetAction::SendOnLink { plain: ct2, .. } = alice_resumed
            .encrypt_app(&bob_dest, b"post-restart", &mut store_a)
            .unwrap()
        else {
            unreachable!()
        };
        let wire_a2 = wrap_for_ratchet(
            &ct2,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_APP_MESSAGE,
            &link_key,
        );
        let bob_app2 = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire_a2,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .unwrap();
        let RatchetAction::DecryptedApp { plaintext, .. } = &bob_app2[0] else {
            unreachable!()
        };
        assert_eq!(plaintext, b"post-restart");

        // Bob → Alice также работает (decrypt restored session).
        let RatchetAction::SendOnLink { plain: ct3, .. } = bob
            .encrypt_app(&alice_dest, b"bob-msg", &mut store_b)
            .unwrap()
        else {
            unreachable!()
        };
        let wire_b1 = wrap_for_ratchet(
            &ct3,
            &link_id,
            min_crypto::LINK_DIR_RESPONDER,
            F_MLS_APP_MESSAGE,
            &link_key,
        );
        let alice_app = alice_resumed
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_RESPONDER,
                &wire_b1,
                Some(bob_dest),
                &alice_pid,
                bob_lookup,
                &mut store_a,
            )
            .unwrap();
        let RatchetAction::DecryptedApp { plaintext, .. } = &alice_app[0] else {
            unreachable!()
        };
        assert_eq!(plaintext, b"bob-msg");

        // Версия в store монотонно растёт.
        let row_final = store_a.mls_state_load(&bob_dest).unwrap().unwrap();
        assert!(
            row_final.version > row.version,
            "version should grow after post-restart ops"
        );
    }

    /// Contact-delete S2: remove очищает entry+link_to_dest для peer'а,
    /// idempotent, не трогает соседей.
    #[test]
    fn remove_drops_pending_and_links_for_peer() {
        let (alice_pid, alice_dest, _) = make("lxmf");
        let (_, bob_dest, _) = make("lxmf");
        let (_, eve_dest, _) = make("lxmf");
        let mut alice = RatchetRegistry::new(alice_dest);
        alice
            .start_initiator(bob_dest, &alice_pid)
            .expect("bob-start");
        alice
            .start_initiator(eve_dest, &alice_pid)
            .expect("eve-start");
        // Симулируем link_to_dest mapping (без полного handshake).
        alice.link_to_dest.insert([0x10; LINK_ID_LEN], bob_dest);
        alice.link_to_dest.insert([0x11; LINK_ID_LEN], bob_dest);
        alice.link_to_dest.insert([0x22; LINK_ID_LEN], eve_dest);

        assert!(alice.remove(&bob_dest));
        assert!(!alice.entries.contains_key(&bob_dest));
        assert_eq!(alice.link_to_dest.len(), 1, "оба bob-link'а удалены");
        assert!(alice.link_to_dest.contains_key(&[0x22; 16]));
        assert!(alice.entries.contains_key(&eve_dest), "eve нетронут");
        // Idempotent.
        assert!(!alice.remove(&bob_dest));
    }

    #[test]
    fn gc_expired_removes_old_pending() {
        let (alice_pid, alice_dest, _) = make("lxmf");
        let (_, bob_dest, _) = make("lxmf");
        let mut alice = RatchetRegistry::new(alice_dest);
        alice.start_initiator(bob_dest, &alice_pid).expect("start");
        // С Instant::now() (fresh) GC не зачистит.
        assert!(alice.gc_expired(Instant::now()).is_empty());
        // Подменим started_at вручную: имитируем «давно».
        if let Some(Entry::PendingInitiator { started_at, .. }) = alice.entries.get_mut(&bob_dest) {
            *started_at = Instant::now() - Duration::from_secs(120);
        }
        let expired = alice.gc_expired(Instant::now());
        assert_eq!(expired, vec![(bob_dest, ExpiredBy::Ttl)]);
        assert!(!alice.is_established(&bob_dest));
    }

    /// §16.5 D5: the pending TTL measures one phase at a time — LR, then the
    /// handshake (restarted by the BUNDLE); the upgrade between them has a
    /// deadline of its own and the TTL sits it out. An LR phase and an upgrade
    /// that each fit their window no longer sum past it, and the sweep does
    /// not overtake the upgrade's own failure.
    #[test]
    fn the_pending_ttl_restarts_on_the_proved_link_and_on_the_bundle() {
        let (alice_pid, alice_dest, _) = make("lxmf");
        let (_, bob_dest, _) = make("lxmf");
        let mut alice = RatchetRegistry::new(alice_dest);
        alice.start_initiator(bob_dest, &alice_pid).expect("start");
        let age = |alice: &mut RatchetRegistry, secs: u64| {
            if let Some(Entry::PendingInitiator { started_at, .. }) =
                alice.entries.get_mut(&bob_dest)
            {
                *started_at = Instant::now() - Duration::from_secs(secs);
            }
        };
        // LR phase took 25 s, the upgrade 25 s more.
        age(&mut alice, 25);
        alice.note_link_proved(&bob_dest);
        let later = Instant::now() + Duration::from_secs(25);
        assert!(
            alice.gc_expired(later).is_empty(),
            "the upgrade was counted into the LR phase's window"
        );
        let deadline = min_ratchet::link_upgrade::LINK_PQ_UPGRADE_DEADLINE;
        assert!(
            alice
                .gc_expired(Instant::now() + deadline + Duration::from_secs(1))
                .is_empty(),
            "the sweep raced the upgrade's own deadline"
        );
        // The upgrade took its whole deadline; the BUNDLE opens a fresh window.
        age(&mut alice, 29);
        alice
            .on_link_established_as_initiator(bob_dest, [0x61; 16])
            .expect("BUNDLE");
        let later = Instant::now() + Duration::from_secs(5);
        assert!(
            alice.gc_expired(later).is_empty(),
            "the handshake inherited what the upgrade left of the window"
        );
    }

    /// `COLD-START-STALL-UNDER-LOSS`: стадия, исчерпавшая ретрансмиты, мертва —
    /// и снимается сразу, а не досиживает `RATCHET_PENDING_TTL`.
    ///
    /// Тест двурукий намеренно: с выключенным fail-fast запись обязана
    /// остаться. Именно эти 23 с между «стадия сдалась» (7 с) и «TTL истёк»
    /// (30 с) и были окном, в котором каждый send получал `AlreadyInFlight`,
    /// а прогон уходил в молчание.
    #[test]
    fn exhausted_handshake_stage_expires_before_ttl() {
        let (alice_pid, alice_dest, _) = make("lxmf");
        let (_, bob_dest, _) = make("lxmf");
        let link_id = [0xE1u8; LINK_ID_LEN];

        let arm = |fail_fast: bool| {
            let mut alice = RatchetRegistry::new(alice_dest);
            alice.set_handshake_fail_fast(fail_fast);
            alice.start_initiator(bob_dest, &alice_pid).expect("start");
            // Пост-LP initiator: Link поднят, BUNDLE ушёл, ретрансмиты
            // исчерпаны, последнее окно вышло. `started_at` СВЕЖИЙ — TTL тут
            // ни при чём, и это ровно то, что различает руки.
            let now = Instant::now();
            if let Some(Entry::PendingInitiator {
                link_id: lid,
                bundle_plain,
                last_hs_sent,
                hs_attempts,
                started_at,
                ..
            }) = alice.entries.get_mut(&bob_dest)
            {
                *lid = Some(link_id);
                *bundle_plain = Some(vec![0xAA; 8]);
                *hs_attempts = HS_RETRANSMIT_MAX_ATTEMPTS;
                *last_hs_sent = now
                    - HS_RETRANSMIT_BASE * (1u32 << (HS_RETRANSMIT_MAX_ATTEMPTS - 1))
                    - Duration::from_millis(1);
                *started_at = now;
            }
            alice.link_to_dest.insert(link_id, bob_dest);
            let expired = alice.gc_expired(now);
            (expired, alice.hs_exhausted(), alice)
        };

        let (expired_on, counted_on, reg_on) = arm(true);
        assert_eq!(
            expired_on,
            vec![(bob_dest, ExpiredBy::StageExhausted)],
            "исчерпавшая ретрансмиты стадия обязана сниматься до TTL, и причина \
             обязана отличаться от TTL — по ней UI решает, показывать ли ошибку"
        );
        assert_eq!(counted_on, 1, "счётчик обязан различать причину снятия");
        assert!(
            !reg_on.link_to_dest.contains_key(&link_id),
            "mapping снятого link'а не должен пережить запись"
        );

        let (expired_off, counted_off, _) = arm(false);
        assert!(
            expired_off.is_empty(),
            "с выключенным fail-fast запись обязана досидеть до TTL — это контрфактная рука"
        );
        assert_eq!(counted_off, 0);

        // Третья рука — отсрочка. Она же фиктивная рука замера (снос примерно
        // тогда же, когда его сделал бы TTL) и запас для медленных каналов, где
        // ответ пира физически не успевает в окно стадии.
        let mut with_grace = RatchetRegistry::new(alice_dest);
        with_grace.set_handshake_stage_grace(Duration::from_secs(18));
        with_grace
            .start_initiator(bob_dest, &alice_pid)
            .expect("start");
        let now = Instant::now();
        if let Some(Entry::PendingInitiator {
            link_id: lid,
            bundle_plain,
            last_hs_sent,
            hs_attempts,
            started_at,
            ..
        }) = with_grace.entries.get_mut(&bob_dest)
        {
            *lid = Some(link_id);
            *bundle_plain = Some(vec![0xAA; 8]);
            *hs_attempts = HS_RETRANSMIT_MAX_ATTEMPTS;
            *last_hs_sent = now
                - HS_RETRANSMIT_BASE * (1u32 << (HS_RETRANSMIT_MAX_ATTEMPTS - 1))
                - Duration::from_millis(1);
            *started_at = now;
        }
        assert!(
            with_grace.gc_expired(now).is_empty(),
            "с отсрочкой запись обязана дожить: окно стадии ещё не закрыто"
        );
    }

    /// A-S4c2-link-reuse: Link умер во время handshake → PendingAborted,
    /// entry снят (повторный establish возможен сразу, без TTL-ожидания).
    #[test]
    fn on_link_closed_pending_aborts_and_allows_restart() {
        let (alice_pid, alice_dest, _) = make("lxmf");
        let (_, bob_dest, _) = make("lxmf");
        let link_id = [0xA1u8; 16];
        let mut alice = RatchetRegistry::new(alice_dest);
        alice.start_initiator(bob_dest, &alice_pid).expect("start");
        alice
            .on_link_established_as_initiator(bob_dest, link_id)
            .expect("link established");

        assert_eq!(
            alice.on_link_closed(&link_id),
            Some(LinkClosedOutcome::PendingAborted {
                dest_hash: bob_dest
            })
        );
        assert!(alice.dest_for_link(&link_id).is_none());
        // Идемпотентность.
        assert_eq!(alice.on_link_closed(&link_id), None);
        // Entry снят → повторный start_initiator НЕ падает «уже в Pending».
        alice
            .start_initiator(bob_dest, &alice_pid)
            .expect("restart after abort");
    }

    /// SIM-FIND-9: pre-LP PendingInitiator (link_id: None) — сирота после
    /// смерти LR по TTL — снимается clear_orphaned_initiator, и повторный
    /// start_initiator работает сразу (не ждёт 30s-gc). Post-LP (link_id:
    /// Some) НЕ снимается (BUNDLE в полёте).
    #[test]
    fn clear_orphaned_initiator_pre_lp_only() {
        let (alice_pid, alice_dest, _) = make("lxmf");
        let (_, bob_dest, _) = make("lxmf");
        let mut alice = RatchetRegistry::new(alice_dest);

        // Pre-LP: снимается, re-init работает.
        assert_eq!(
            alice.start_initiator(bob_dest, &alice_pid).unwrap(),
            StartInitiator::Started
        );
        // ANNOUNCE-A5: повторная попытка при живом handshake'е — no-op, а не
        // отказ. После слима announce-driven resume штатно попадает в окно
        // первого контакта (подтяжка бандла + handshake), и «уже в полёте»
        // означает «уже делается», а не «сломалось».
        assert_eq!(
            alice.start_initiator(bob_dest, &alice_pid).unwrap(),
            StartInitiator::AlreadyInFlight
        );
        assert!(alice.clear_orphaned_initiator(&bob_dest));
        alice
            .start_initiator(bob_dest, &alice_pid)
            .expect("после clear сирота снят — init проходит");

        // Post-LP (link_id проставлен, BUNDLE в полёте): НЕ снимается.
        alice
            .on_link_established_as_initiator(bob_dest, [0x77; 16])
            .unwrap();
        assert!(!alice.clear_orphaned_initiator(&bob_dest));
        assert!(alice.dest_for_link(&[0x77; 16]).is_some());
    }

    /// A-S4c2-link-reuse: Link умер под Established → EstablishedDetached,
    /// in-memory entry снят, но persisted snapshot остаётся ⇒ restore на
    /// НОВЫЙ Link продолжает exchange (mirror production restore-LR пути).
    #[test]
    fn on_link_closed_established_detaches_then_restores_on_new_link() {
        let (alice_pid, alice_dest, alice_pub) = make("lxmf");
        let (bob_pid, bob_dest, bob_pub) = make("lxmf");
        let link_id = [0xABu8; 16];
        let link_key = [0xCDu8; 64];

        let mut alice = RatchetRegistry::new(alice_dest);
        let mut bob = RatchetRegistry::new(bob_dest);
        let mut store_a = min_store::Store::open_in_memory().unwrap();
        let mut store_b = min_store::Store::open_in_memory().unwrap();

        let alice_lookup = move |dh: &[u8; ADDRESS_LEN]| {
            if *dh == alice_dest {
                Some(alice_pub)
            } else {
                None
            }
        };
        let bob_lookup =
            move |dh: &[u8; ADDRESS_LEN]| if *dh == bob_dest { Some(bob_pub) } else { None };

        // Полный handshake (pattern persist_after_each_state_mutation).
        alice.start_initiator(bob_dest, &alice_pid).unwrap();
        let acts = alice
            .on_link_established_as_initiator(bob_dest, link_id)
            .unwrap();
        let RatchetAction::SendOnLink {
            plain: bundle_req, ..
        } = &acts[0]
        else {
            unreachable!()
        };
        let wire = wrap_for_ratchet(
            bundle_req,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        let bob_acts = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .unwrap();
        let RatchetAction::SendOnLink {
            plain: response_kp, ..
        } = &bob_acts[0]
        else {
            unreachable!()
        };
        let wire = wrap_for_ratchet(
            response_kp,
            &link_id,
            min_crypto::LINK_DIR_RESPONDER,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        let alice_acts = alice
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_RESPONDER,
                &wire,
                Some(bob_dest),
                &alice_pid,
                bob_lookup,
                &mut store_a,
            )
            .unwrap();
        let RatchetAction::SendOnLink {
            plain: welcome_plain,
            ..
        } = &alice_acts[0]
        else {
            unreachable!()
        };
        let wire = wrap_for_ratchet(
            welcome_plain,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        bob.on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire,
            Some(alice_dest),
            &bob_pid,
            alice_lookup,
            &mut store_b,
        )
        .unwrap();
        assert!(alice.is_established(&bob_dest));
        assert!(bob.is_established(&alice_dest));

        // Link умирает (STALE / LINKCLOSE) — обе стороны detach'ат.
        assert_eq!(
            alice.on_link_closed(&link_id),
            Some(LinkClosedOutcome::EstablishedDetached {
                dest_hash: bob_dest
            })
        );
        assert_eq!(
            bob.on_link_closed(&link_id),
            Some(LinkClosedOutcome::EstablishedDetached {
                dest_hash: alice_dest
            })
        );
        assert!(!alice.is_established(&bob_dest));
        assert!(!bob.is_established(&alice_dest));
        assert!(alice.dest_for_link(&link_id).is_none());
        assert_eq!(alice.on_link_closed(&link_id), None, "идемпотентно");

        // Persisted snapshot пережил detach → restore на НОВЫЙ Link
        // (production: restore-LR fast-path) и exchange продолжается.
        let new_link_id = [0xEEu8; 16];
        let new_link_key = [0x42u8; 64];
        let row_a = store_a.mls_state_load(&bob_dest).unwrap().expect("snap-a");
        alice
            .restore_established(
                bob_dest,
                &row_a.blob,
                new_link_id,
                LinkRole::Initiator,
                row_a.version,
            )
            .expect("alice restore");
        let row_b = store_b
            .mls_state_load(&alice_dest)
            .unwrap()
            .expect("snap-b");
        bob.restore_established(
            alice_dest,
            &row_b.blob,
            new_link_id,
            LinkRole::Responder,
            row_b.version,
        )
        .expect("bob restore");

        let RatchetAction::SendOnLink { plain: app_ct, .. } = alice
            .encrypt_app(&bob_dest, b"after-detach", &mut store_a)
            .expect("encrypt after restore")
        else {
            panic!()
        };
        let wire = wrap_for_ratchet(
            &app_ct,
            &new_link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_APP_MESSAGE,
            &new_link_key,
        );
        let bob_app = bob
            .on_link_message(
                new_link_id,
                new_link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire,
                Some(alice_dest),
                &bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .expect("bob decrypt after restore");
        let RatchetAction::DecryptedApp { plaintext, .. } = &bob_app[0] else {
            panic!()
        };
        assert_eq!(plaintext, b"after-detach");
    }

    /// A-S4c2-link-reuse: смерть СТАРОГО Link'а не убивает entry, уже
    /// перепривязанный к более новому Link'у (responder re-bundle rebind);
    /// чистится только stale link_to_dest-mapping.
    #[test]
    fn on_link_closed_stale_link_does_not_kill_rebound_entry() {
        let (alice_pid, alice_dest, _) = make("lxmf");
        let (bob_pid, bob_dest, _) = make("lxmf");
        let link1 = [0x01u8; 16];
        let key1 = [0x11u8; 64];
        let link2 = [0x02u8; 16];
        let key2 = [0x22u8; 64];
        let mut bob = RatchetRegistry::new(bob_dest);
        let mut store_b = min_store::Store::open_in_memory().unwrap();
        let no_lookup = |_: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> { None };

        // BUNDLE_REQUEST на link1 (alice-попытка №1, умрёт).
        let mut alice1 = RatchetRegistry::new(alice_dest);
        alice1.start_initiator(bob_dest, &alice_pid).unwrap();
        let acts = alice1
            .on_link_established_as_initiator(bob_dest, link1)
            .unwrap();
        let RatchetAction::SendOnLink { plain, .. } = &acts[0] else {
            unreachable!()
        };
        let wire1 = wrap_for_ratchet(
            plain,
            &link1,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &key1,
        );
        bob.on_link_message(
            link1,
            key1,
            min_crypto::LINK_DIR_INITIATOR,
            &wire1,
            Some(alice_dest),
            &bob_pid,
            no_lookup,
            &mut store_b,
        )
        .unwrap();

        // Re-bundle на link2 (alice после рестарта) — entry rebind к link2.
        let mut alice2 = RatchetRegistry::new(alice_dest);
        alice2.start_initiator(bob_dest, &alice_pid).unwrap();
        let acts = alice2
            .on_link_established_as_initiator(bob_dest, link2)
            .unwrap();
        let RatchetAction::SendOnLink { plain, .. } = &acts[0] else {
            unreachable!()
        };
        let wire2 = wrap_for_ratchet(
            plain,
            &link2,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &key2,
        );
        bob.on_link_message(
            link2,
            key2,
            min_crypto::LINK_DIR_INITIATOR,
            &wire2,
            Some(alice_dest),
            &bob_pid,
            no_lookup,
            &mut store_b,
        )
        .unwrap();

        // Старый link1 умирает: entry (rebound к link2) НЕ трогаем.
        assert_eq!(bob.on_link_closed(&link1), None);
        assert!(bob.dest_for_link(&link1).is_none(), "stale mapping почищен");
        assert_eq!(
            bob.dest_for_link(&link2),
            Some(alice_dest),
            "актуальный mapping жив"
        );
        // Живой link2 умирает → PendingResponder честно abort'ится.
        assert_eq!(
            bob.on_link_closed(&link2),
            Some(LinkClosedOutcome::PendingAborted {
                dest_hash: alice_dest
            })
        );
    }

    // ---- rotate (несколько сессий на пира): хелперы + тесты ----

    /// Сторона rotate-тестов: registry + identity + store.
    struct Side {
        reg: RatchetRegistry,
        pid: PrivateIdentity,
        dest: [u8; ADDRESS_LEN],
        pub32: [u8; 32],
        store: min_store::Store,
    }

    fn side() -> Side {
        let (pid, dest, pub32) = make("lxmf");
        Side {
            reg: RatchetRegistry::new(dest),
            pid,
            dest,
            pub32,
            store: min_store::Store::open_in_memory().expect("store"),
        }
    }

    fn lookup_for(s: &Side) -> impl Fn(&[u8; ADDRESS_LEN]) -> Option<[u8; 32]> {
        let (d, p) = (s.dest, s.pub32);
        move |dh: &[u8; ADDRESS_LEN]| if *dh == d { Some(p) } else { None }
    }

    /// Полный handshake init→resp поверх (link_id, link_key). Wire-поток
    /// идентичен для vanilla и rotate (resp уже Established) — различие
    /// только во внутреннем пути (PendingResponder vs rekey-слот).
    fn run_handshake(init: &mut Side, resp: &mut Side, link_id: [u8; 16], link_key: [u8; 64]) {
        let racts = run_handshake_to_welcome(init, resp, link_id, link_key).expect("resp welcome");
        assert!(matches!(
            racts[0],
            RatchetAction::Established {
                role: LinkRole::Responder,
                ..
            }
        ));
    }

    /// [`run_handshake`] up to the responder's WELCOME, whose result is
    /// returned instead of asserted (TASK-261: it can fail on a locked store).
    fn run_handshake_to_welcome(
        init: &mut Side,
        resp: &mut Side,
        link_id: [u8; 16],
        link_key: [u8; 64],
    ) -> Result<Vec<RatchetAction>, RatchetSessionError> {
        init.reg
            .start_initiator(resp.dest, &init.pid)
            .expect("start");
        let acts = init
            .reg
            .on_link_established_as_initiator(resp.dest, link_id)
            .expect("lp");
        let RatchetAction::SendOnLink { plain: bundle, .. } = &acts[0] else {
            panic!()
        };
        let wire = wrap_for_ratchet(
            bundle,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        let racts = resp
            .reg
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire,
                Some(init.dest),
                &resp.pid,
                lookup_for(init),
                &mut resp.store,
            )
            .expect("resp bundle");
        let RatchetAction::SendOnLink {
            plain: response, ..
        } = &racts[0]
        else {
            panic!()
        };
        let wire = wrap_for_ratchet(
            response,
            &link_id,
            min_crypto::LINK_DIR_RESPONDER,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        let iacts = init
            .reg
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_RESPONDER,
                &wire,
                Some(resp.dest),
                &init.pid,
                lookup_for(resp),
                &mut init.store,
            )
            .expect("init response");
        let RatchetAction::SendOnLink { plain: welcome, .. } = &iacts[0] else {
            panic!()
        };
        assert!(matches!(
            iacts[1],
            RatchetAction::Established {
                role: LinkRole::Initiator,
                ..
            }
        ));
        let wire = wrap_for_ratchet(
            welcome,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &link_key,
        );
        resp.reg.on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire,
            Some(init.dest),
            &resp.pid,
            lookup_for(init),
            &mut resp.store,
        )
    }

    /// App-сообщение sender→receiver: encrypt → wire → decrypt, byte-assert.
    fn exchange(
        sender: &mut Side,
        receiver: &mut Side,
        link_id: [u8; 16],
        link_key: [u8; 64],
        sender_dir: u8,
        msg: &[u8],
    ) {
        let RatchetAction::SendOnLink {
            plain: ct,
            link_id: lid,
            ..
        } = sender
            .reg
            .encrypt_app(&receiver.dest, msg, &mut sender.store)
            .expect("encrypt")
        else {
            panic!()
        };
        assert_eq!(lid, link_id, "encrypt должен идти по ожидаемому link'у");
        let wire = wrap_for_ratchet(&ct, &link_id, sender_dir, F_MLS_APP_MESSAGE, &link_key);
        let acts = receiver
            .reg
            .on_link_message(
                link_id,
                link_key,
                sender_dir,
                &wire,
                Some(sender.dest),
                &receiver.pid,
                lookup_for(sender),
                &mut receiver.store,
            )
            .expect("decrypt");
        let RatchetAction::DecryptedApp {
            plaintext,
            dest_hash,
        } = &acts[0]
        else {
            panic!()
        };
        assert_eq!(*dest_hash, sender.dest);
        assert_eq!(plaintext, msg);
    }

    /// Открывает rekey-слот на `a`: «переустановленный» B (fresh registry,
    /// тот же identity) шлёт BUNDLE_REQUEST на (link2, key2), rotate НЕ
    /// завершается.
    fn open_rekey_slot(a: &mut Side, b: &Side, link2: [u8; LINK_ID_LEN], key2: [u8; 64]) {
        let mut b2 = RatchetRegistry::new(b.dest);
        b2.start_initiator(a.dest, &b.pid).unwrap();
        let acts = b2.on_link_established_as_initiator(a.dest, link2).unwrap();
        let RatchetAction::SendOnLink { plain: bundle, .. } = &acts[0] else {
            panic!()
        };
        let wire = wrap_for_ratchet(
            bundle,
            &link2,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &key2,
        );
        let racts = a
            .reg
            .on_link_message(
                link2,
                key2,
                min_crypto::LINK_DIR_INITIATOR,
                &wire,
                Some(b.dest),
                &a.pid,
                lookup_for(b),
                &mut a.store,
            )
            .expect("bundle → rekey slot");
        assert!(
            matches!(racts[0], RatchetAction::SendOnLink { .. }),
            "ожидался RESPONSE_AND_KP"
        );
    }

    /// `PKT-F12`, замер вместо вывода. Накладные secure-пакета фиксированы и
    /// НЕ помещаются в бюджет `min_packet::mtu`: даже пустое тело даёт 206 Б,
    /// а гейт `sender::SECURE_BODY_LXMF_MAX` (440 Б тела) — 647 Б своего wire
    /// и 671 Б отрелеенного при MTU 500.
    ///
    /// Тест не «проверяет формулу», он держит число: пока оно тут, утверждение
    /// «MTU-guard'а нет, потому что стек в MTU не влезает» проверяемо, а не
    /// является отговоркой. Сдвинется MLS-версия или Link-сюита — тест упадёт
    /// и заставит пересчитать вывод, а не унаследовать его.
    #[test]
    fn secure_path_overhead_is_measured() {
        use min_packet::mtu;

        let mut a = side();
        let mut b = side();
        let (link1, key1) = ([0x01u8; 16], [0x11u8; 64]);
        run_handshake(&mut a, &mut b, link1, key1);

        let mut overheads = Vec::new();
        for body in [0usize, 1, 100, crate::sender::SECURE_BODY_LXMF_MAX] {
            let msg = vec![0x5Au8; body];
            let RatchetAction::SendOnLink { plain: ct, .. } = a
                .reg
                .encrypt_app(&b.dest, &msg, &mut a.store)
                .expect("encrypt")
            else {
                panic!()
            };
            let wire = crate::sender::build_ratchet_datapacket(
                &ct,
                &link1,
                min_crypto::LINK_DIR_INITIATOR,
                F_MLS_APP_MESSAGE,
                &key1,
            );
            overheads.push(wire.len() - body);
        }
        // Накладные не зависят от размера тела (±1 Б — varint длины в MLS).
        let min_ovh = *overheads.iter().min().unwrap();
        let max_ovh = *overheads.iter().max().unwrap();
        assert_eq!((min_ovh, max_ovh), (206, 207), "накладные secure-пути");

        // Из чего они складываются — не гадаем, а раскладываем.
        let non_mls = mtu::HEADER_MINSIZE_LINK + mtu::LINK_ENVELOPE_OVERHEAD;
        assert_eq!((min_ovh - non_mls, max_ovh - non_mls), (145, 146), "MLS");
        // `PKT-F21`: константа, по которой повтор отличает «кадр ещё мог уехать
        // одним пакетом» от «этот кадр везли Resource'ом», — это ВЕРХНЯЯ граница
        // того же замера, а не отдельное число.
        assert_eq!(max_ovh - non_mls, MLS_APP_OVERHEAD_MAX);

        // Приговор: гейт тела в 440 Б выводит отрелеенный пакет за MTU.
        let relayed_at_gate = crate::sender::SECURE_BODY_LXMF_MAX + max_ovh + mtu::RELAY_GROWTH;
        assert_eq!(relayed_at_gate, 671);
        assert!(relayed_at_gate > mtu::MTU);

        // Сколько тела реально влезает по MTU — то, чем гейт СТАЛ БЫ, если бы
        // размер решался бюджетом, а не удобством. 268 Б тела при 127-байтовом
        // пустом LXMF — это ≈141 байт пользовательского текста.
        let honest_body_max = mtu::LINK_MDU - (max_ovh - non_mls);
        assert_eq!(honest_body_max, 268);
        assert!(honest_body_max < crate::sender::SECURE_BODY_LXMF_MAX);
    }

    /// Rotate happy-path: B теряет state (reinstall, тот же identity) и
    /// ре-инициирует; A (Established) открывает rekey-слот, rotate
    /// завершается — обе стороны на новой сессии, version-цепочка A
    /// продолжена (не сброшена).
    #[test]
    fn rebundle_while_established_rotates_session() {
        let mut a = side();
        let mut b = side();
        let (link1, key1) = ([0x01u8; 16], [0x11u8; 64]);
        run_handshake(&mut a, &mut b, link1, key1);
        exchange(
            &mut a,
            &mut b,
            link1,
            key1,
            min_crypto::LINK_DIR_INITIATOR,
            b"old-session",
        );
        let ver_before = a.store.mls_state_load(&b.dest).unwrap().unwrap().version;

        // B «переустановился»: same identity, свежие registry + store.
        b.reg = RatchetRegistry::new(b.dest);
        b.store = min_store::Store::open_in_memory().unwrap();

        let (link2, key2) = ([0x02u8; 16], [0x22u8; 64]);
        run_handshake(&mut b, &mut a, link2, key2);
        assert!(a.reg.is_established(&b.dest));
        assert!(b.reg.is_established(&a.dest));

        // Новая сессия работает в обе стороны (B = Initiator на link2).
        exchange(
            &mut b,
            &mut a,
            link2,
            key2,
            min_crypto::LINK_DIR_INITIATOR,
            b"fresh-b-to-a",
        );
        exchange(
            &mut a,
            &mut b,
            link2,
            key2,
            min_crypto::LINK_DIR_RESPONDER,
            b"fresh-a-to-b",
        );

        let ver_after = a.store.mls_state_load(&b.dest).unwrap().unwrap().version;
        assert!(
            ver_after > ver_before,
            "CAS-цепочка продолжена: {ver_after} > {ver_before}"
        );
    }

    /// Anti-DoS: rekey-слот открыт (bundle принят), rotate НЕ завершён —
    /// старая сессия продолжает работать в обе стороны.
    #[test]
    fn pending_rekey_does_not_disturb_established_session() {
        let mut a = side();
        let mut b = side();
        let (link1, key1) = ([0x01u8; 16], [0x11u8; 64]);
        run_handshake(&mut a, &mut b, link1, key1);
        open_rekey_slot(&mut a, &b, [0x02u8; 16], [0x22u8; 64]);

        assert!(a.reg.is_established(&b.dest), "сессия жива при rekey");
        exchange(
            &mut a,
            &mut b,
            link1,
            key1,
            min_crypto::LINK_DIR_INITIATOR,
            b"still-alive",
        );
        exchange(
            &mut b,
            &mut a,
            link1,
            key1,
            min_crypto::LINK_DIR_RESPONDER,
            b"reverse-ok",
        );
    }

    /// MITM-reject на rotate: атакующий с ЧУЖИМ identity claim'ит b.dest и
    /// доводит handshake до WELCOME → identity-binding режет, `Err`
    /// (НЕ Failed-event), rekey-слот снят, старая сессия нетронута.
    #[test]
    fn rekey_identity_binding_mismatch_keeps_old_session() {
        let mut a = side();
        let mut b = side();
        let (link1, key1) = ([0x01u8; 16], [0x11u8; 64]);
        run_handshake(&mut a, &mut b, link1, key1);

        let attacker_pid = PrivateIdentity::generate();
        let mut attacker_hs =
            HandshakeInitiator::new(Identity::from_min_identity(&attacker_pid).unwrap(), b.dest);
        let bundle = attacker_hs.start().unwrap();
        let (link2, key2) = ([0x02u8; 16], [0x22u8; 64]);
        let wire = wrap_for_ratchet(
            &bundle,
            &link2,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &key2,
        );
        let racts = a
            .reg
            .on_link_message(
                link2,
                key2,
                min_crypto::LINK_DIR_INITIATOR,
                &wire,
                Some(b.dest),
                &a.pid,
                lookup_for(&b),
                &mut a.store,
            )
            .expect("bundle открывает rekey-слот");
        let RatchetAction::SendOnLink {
            plain: response, ..
        } = &racts[0]
        else {
            panic!()
        };
        let welcome = attacker_hs.on_response(response).unwrap();
        let wire = wrap_for_ratchet(
            &welcome,
            &link2,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &key2,
        );
        let err = a
            .reg
            .on_link_message(
                link2,
                key2,
                min_crypto::LINK_DIR_INITIATOR,
                &wire,
                Some(b.dest),
                &a.pid,
                lookup_for(&b),
                &mut a.store,
            )
            .unwrap_err();
        assert!(
            err.to_string().contains("identity-binding"),
            "ожидался MITM-reject, получили: {err}"
        );
        assert!(a.reg.dest_for_link(&link2).is_none(), "rekey-mapping снят");
        assert!(a.reg.is_established(&b.dest), "старая сессия нетронута");
        exchange(
            &mut a,
            &mut b,
            link1,
            key1,
            min_crypto::LINK_DIR_INITIATOR,
            b"survived-mitm",
        );
    }

    /// Протухший rekey-слот gc-чистится ТИХО: не попадает в возвращаемый
    /// Vec (нет ложного Failed), сессия остаётся рабочей.
    #[test]
    fn gc_clears_expired_rekey_silently() {
        let mut a = side();
        let mut b = side();
        let (link1, key1) = ([0x01u8; 16], [0x11u8; 64]);
        run_handshake(&mut a, &mut b, link1, key1);
        let (link2, key2) = ([0x02u8; 16], [0x22u8; 64]);
        open_rekey_slot(&mut a, &b, link2, key2);

        let Some(Entry::Established { rekey, .. }) = a.reg.entries.get_mut(&b.dest) else {
            panic!("ожидался Established с rekey")
        };
        rekey.as_mut().expect("slot").started_at = Instant::now() - Duration::from_secs(120);

        let expired = a.reg.gc_expired(Instant::now());
        assert!(expired.is_empty(), "тихий clear, без Failed: {expired:?}");
        assert!(matches!(
            a.reg.entries.get(&b.dest),
            Some(Entry::Established { rekey: None, .. })
        ));
        assert!(a.reg.dest_for_link(&link2).is_none(), "mapping почищен");
        exchange(
            &mut a,
            &mut b,
            link1,
            key1,
            min_crypto::LINK_DIR_INITIATOR,
            b"after-gc",
        );
    }

    /// Смерть rekey-Link'а чистит ТОЛЬКО слот (тихо, `None`); смерть
    /// Established-Link'а сносит entry вместе с незавершённым rekey и его
    /// mapping'ом.
    #[test]
    fn on_link_closed_rekey_aware() {
        // 1) rekey-link умирает → слот снят, сессия жива.
        let mut a = side();
        let mut b = side();
        let (link1, key1) = ([0x01u8; 16], [0x11u8; 64]);
        run_handshake(&mut a, &mut b, link1, key1);
        let (link2, key2) = ([0x02u8; 16], [0x22u8; 64]);
        open_rekey_slot(&mut a, &b, link2, key2);

        assert_eq!(a.reg.on_link_closed(&link2), None);
        assert!(a.reg.dest_for_link(&link2).is_none());
        assert!(matches!(
            a.reg.entries.get(&b.dest),
            Some(Entry::Established { rekey: None, .. })
        ));
        exchange(
            &mut a,
            &mut b,
            link1,
            key1,
            min_crypto::LINK_DIR_INITIATOR,
            b"rekey-link-died",
        );

        // 2) established-link умирает при pending rekey → detach, оба
        // mapping'а почищены.
        open_rekey_slot(&mut a, &b, link2, key2);
        assert_eq!(
            a.reg.on_link_closed(&link1),
            Some(LinkClosedOutcome::EstablishedDetached { dest_hash: b.dest })
        );
        assert!(!a.reg.is_established(&b.dest));
        assert!(a.reg.dest_for_link(&link1).is_none());
        assert!(
            a.reg.dest_for_link(&link2).is_none(),
            "rekey-mapping почищен вместе с entry"
        );
    }

    /// Vanilla responder-путь при УЖЕ существующей store-row (наш рестарт
    /// до restore + peer-reinstall): persist продолжает version-цепочку
    /// вместо RollbackDetected(expected=0 vs stored=N).
    #[test]
    fn responder_with_preexisting_row_continues_version_chain() {
        let mut a = side();
        let mut b = side();
        let (link1, key1) = ([0x01u8; 16], [0x11u8; 64]);
        run_handshake(&mut a, &mut b, link1, key1);
        let ver_before = a.store.mls_state_load(&b.dest).unwrap().unwrap().version;

        // A рестартует (registry пуст, store с row); B переустановлен.
        a.reg = RatchetRegistry::new(a.dest);
        b.reg = RatchetRegistry::new(b.dest);
        b.store = min_store::Store::open_in_memory().unwrap();

        let (link2, key2) = ([0x02u8; 16], [0x22u8; 64]);
        // До фикса: A падал RollbackDetected на persist WELCOME-Established.
        run_handshake(&mut b, &mut a, link2, key2);
        assert!(a.reg.is_established(&b.dest));
        assert!(b.reg.is_established(&a.dest));
        let ver_after = a.store.mls_state_load(&b.dest).unwrap().unwrap().version;
        assert!(ver_after > ver_before);
        exchange(
            &mut b,
            &mut a,
            link2,
            key2,
            min_crypto::LINK_DIR_INITIATOR,
            b"post-restart-rotate",
        );
    }

    /// Разборный MLS-шифротекст из ЧУЖОЙ группы — та самая форма, в которой
    /// приезжает расхождение: пир пересоздал сессию с нуля и пишет из неё, а
    /// BUNDLE_REQUEST не шлёт, потому что считает себя исправным.
    fn ciphertext_from_a_foreign_session() -> Vec<u8> {
        let (mut ghost, mut phantom) = (side(), side());
        let (lid, key) = ([0x77u8; 16], [0x88u8; 64]);
        run_handshake(&mut ghost, &mut phantom, lid, key);
        let RatchetAction::SendOnLink { plain: ct, .. } = ghost
            .reg
            .encrypt_app(&phantom.dest, b"from another session", &mut ghost.store)
            .expect("encrypt")
        else {
            panic!("encrypt_app обязан отдать SendOnLink")
        };
        ct
    }

    /// Скормить `ct` Бобу так, будто он приехал по link'у Алисы.
    fn feed_as_if_from(
        bob: &mut Side,
        alice: &Side,
        link_id: [u8; 16],
        link_key: [u8; 64],
        ct: &[u8],
    ) -> Result<Vec<RatchetAction>, RatchetSessionError> {
        let wire = wrap_for_ratchet(
            ct,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_APP_MESSAGE,
            &link_key,
        );
        bob.reg.on_link_message(
            link_id,
            link_key,
            min_crypto::LINK_DIR_INITIATOR,
            &wire,
            Some(alice.dest),
            &bob.pid,
            lookup_for(alice),
            &mut bob.store,
        )
    }

    /// `A-S1-DRIFT-AUTHENTICATED-PATH`: расхождение на установленной сессии
    /// перестало быть молчанием.
    ///
    /// До этой правки `SessionDesyncDetected` не эмитил НИКТО: сигнал по
    /// restore-LR сняли осознанно (привязать его к личности пира нечем), а
    /// замены не появилось. Пользователь видел ровно одно — сообщения от
    /// собеседника перестали приходить, без единого слова почему.
    #[test]
    fn three_undecryptable_messages_report_desync_with_both_epochs() {
        let (mut alice, mut bob) = (side(), side());
        let (lid, key) = ([0x11u8; 16], [0x22u8; 64]);
        run_handshake(&mut alice, &mut bob, lid, key);
        let ct = ciphertext_from_a_foreign_session();

        // Первые два промаха — ещё не диагноз: одиночный бывает штатным.
        for i in 0..(DESYNC_DECRYPT_FAILURES - 1) {
            let r = feed_as_if_from(&mut bob, &alice, lid, key, &ct);
            assert!(r.is_err(), "промах #{i} не должен ничего эмитить");
        }

        let acts = feed_as_if_from(&mut bob, &alice, lid, key, &ct)
            .expect("на пороге промах перестаёт быть ошибкой и становится диагнозом");
        match &acts[..] {
            [RatchetAction::DesyncDetected {
                dest_hash,
                peer_credential_pk,
                own_epoch,
                peer_epoch,
            }] => {
                assert_eq!(*dest_hash, alice.dest, "расхождение именно с этим пиром");
                assert!(
                    !peer_credential_pk.is_empty(),
                    "UI адресует сброс credential'ом — пустой бесполезен"
                );
                // Обе стороны сразу после handshake стоят на epoch 1 (MLS
                // после add_member), поэтому здесь именно 1/1: расхождение
                // тут не по эпохам, а по состоянию на одной эпохе — и
                // событие обязано уметь сказать это, а не только «плохо».
                assert_eq!(*own_epoch, 1, "наша эпоха");
                assert_eq!(*peer_epoch, 1, "эпоха отправителя из публичной шапки");
            }
            other => panic!("ожидали ровно DesyncDetected, получили {other:?}"),
        }
    }

    /// Контрольная рука: удача обнуляет подозрение. Иначе счётчик копил бы
    /// редкие промахи месяцами и однажды выдал диалог на исправной сессии.
    #[test]
    fn a_single_success_clears_the_suspicion() {
        let (mut alice, mut bob) = (side(), side());
        let (lid, key) = ([0x11u8; 16], [0x22u8; 64]);
        run_handshake(&mut alice, &mut bob, lid, key);
        let ct = ciphertext_from_a_foreign_session();

        for _ in 0..(DESYNC_DECRYPT_FAILURES - 1) {
            assert!(feed_as_if_from(&mut bob, &alice, lid, key, &ct).is_err());
        }
        exchange(
            &mut alice,
            &mut bob,
            lid,
            key,
            min_crypto::LINK_DIR_INITIATOR,
            b"alice is right here and audible",
        );
        for _ in 0..(DESYNC_DECRYPT_FAILURES - 1) {
            assert!(feed_as_if_from(&mut bob, &alice, lid, key, &ct).is_err());
        }
        // Суммарно промахов уже больше порога — но подряд ни разу не было.
    }

    /// `RELIABLE-LANE-REMOTE-SITES-REST`: one desync is one event however
    /// many undecryptable messages follow it. The event rides the reliable
    /// lane, so a peer sending a stream of them would otherwise raise one
    /// per [`DESYNC_DECRYPT_FAILURES`] frames.
    #[test]
    fn a_stream_of_undecryptable_messages_reports_desync_once() {
        let (mut alice, mut bob) = (side(), side());
        let (lid, key) = ([0x11u8; 16], [0x22u8; 64]);
        run_handshake(&mut alice, &mut bob, lid, key);
        let ct = ciphertext_from_a_foreign_session();
        let frames = DESYNC_DECRYPT_FAILURES * 10;
        let reported = (0..frames)
            .filter_map(|_| feed_as_if_from(&mut bob, &alice, lid, key, &ct).ok())
            .filter(|acts| {
                acts.iter()
                    .any(|a| matches!(a, RatchetAction::DesyncDetected { .. }))
            })
            .count();
        assert_eq!(reported, 1, "{frames} undecryptable frames");
    }

    /// Мусор на link'е — не расхождение. Считаются только РАЗБОРНЫЕ
    /// MLS-сообщения, иначе битый кадр выводил бы диалог о сбросе сессии.
    #[test]
    fn garbage_never_counts_as_drift() {
        let (mut alice, mut bob) = (side(), side());
        let (lid, key) = ([0x11u8; 16], [0x22u8; 64]);
        run_handshake(&mut alice, &mut bob, lid, key);
        for _ in 0..(DESYNC_DECRYPT_FAILURES * 3) {
            assert!(feed_as_if_from(&mut bob, &alice, lid, key, &[0xABu8; 64]).is_err());
        }
        // Живая сессия после мусора обязана продолжать работать.
        exchange(
            &mut alice,
            &mut bob,
            lid,
            key,
            min_crypto::LINK_DIR_INITIATOR,
            b"session still intact",
        );
    }

    /// `RATCHET-LINK-BINDS-TO-CLAIMED-DEST`: адрес собеседника едет в
    /// BUNDLE_REQUEST открытым текстом и ничем не подписан, поэтому третий
    /// узел, поднявший СВОЙ классический Link (в Reticulum он не
    /// аутентифицирован), может назвать себя Алисой. Спорной была не эта
    /// половина, а сквозная: устанавливает ли спуф привязку так, что кадры
    /// чужака разбираются как кадры Алисы.
    ///
    /// Красная рука на дереве ДО правки: третий `feed` по link'у Мэллори
    /// возвращал `Ok([DesyncDetected { dest_hash: alice.dest, .. }])` —
    /// ложная MITM-тревога про **невиновного** собеседника, ровно та, что
    /// подталкивает пользователя снести рабочую сессию.
    #[test]
    fn a_spoofed_bundle_request_does_not_let_a_stranger_speak_as_alice() {
        let (mut alice, mut bob) = (side(), side());
        let (lid, key) = ([0x11u8; 16], [0x22u8; 64]);
        run_handshake(&mut alice, &mut bob, lid, key);

        // Мэллори: свой Link, свой честный PQXDH-bundle — и адрес Алисы в
        // теле кадра.
        let mut mallory = side();
        let (mlid, mkey) = ([0x99u8; 16], [0xAAu8; 64]);
        mallory
            .reg
            .start_initiator(bob.dest, &mallory.pid)
            .expect("start");
        let acts = mallory
            .reg
            .on_link_established_as_initiator(bob.dest, mlid)
            .expect("lp");
        let RatchetAction::SendOnLink { plain: bundle, .. } = &acts[0] else {
            panic!("ожидали BUNDLE_REQUEST")
        };
        let mut spoofed = bundle.clone();
        spoofed[1..1 + INITIATOR_DEST_HASH_LEN].copy_from_slice(&alice.dest);
        let wire = wrap_for_ratchet(
            &spoofed,
            &mlid,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &mkey,
        );
        // `BUNDLE-REQUEST-PEER-DEST-UNBOUND`: Mallory's Link proved Mallory,
        // so a bundle naming Alice is refused before any slot is touched.
        let refused = bob.reg.on_link_message(
            mlid,
            mkey,
            min_crypto::LINK_DIR_INITIATOR,
            &wire,
            Some(mallory.dest),
            &bob.pid,
            lookup_for(&alice),
            &mut bob.store,
        );
        assert!(refused.is_err(), "bundle naming Alice over Mallory's Link");

        // Приговор: кадры по link'у Мэллори не попадают в сессию Алисы,
        // сколько бы их ни было — порог DESYNC_DECRYPT_FAILURES перейдён
        // дважды.
        let ct = ciphertext_from_a_foreign_session();
        for i in 0..(DESYNC_DECRYPT_FAILURES * 2) {
            let r = feed_as_if_from(&mut bob, &alice, mlid, mkey, &ct);
            assert!(
                r.is_err(),
                "кадр #{i} с чужого link'а разобран как кадр Алисы: {:?}",
                r.ok()
            );
        }

        // Контрольная половина: настоящая сессия от правки не пострадала.
        exchange(
            &mut alice,
            &mut bob,
            lid,
            key,
            min_crypto::LINK_DIR_INITIATOR,
            b"alice is still audible",
        );
    }

    /// `BUNDLE-REQUEST-PEER-DEST-UNBOUND`: a Link peer naming Alice in its
    /// BUNDLE_REQUEST used to replace the PendingResponder of Alice's own
    /// handshake, and Alice's WELCOME then failed on Bob. The Link's proven
    /// peer is Mallory, so the claim is refused and Alice's handshake ends.
    #[test]
    fn a_link_peer_cannot_replace_anothers_pending_handshake() {
        let (mut alice, mut bob, mut mallory) = (side(), side(), side());
        let (lid, key) = ([0x11u8; 16], [0x22u8; 64]);
        let (mlid, mkey) = ([0x99u8; 16], [0xAAu8; 64]);
        let bundle_of = |s: &mut Side, link: [u8; 16], to: [u8; ADDRESS_LEN]| {
            s.reg.start_initiator(to, &s.pid).expect("start");
            let acts = s
                .reg
                .on_link_established_as_initiator(to, link)
                .expect("lp");
            let RatchetAction::SendOnLink { plain, .. } = &acts[0] else {
                panic!("expected BUNDLE_REQUEST")
            };
            plain.clone()
        };
        let hs = |plain: &[u8], link: &[u8; 16], dir: u8, k: &[u8; 64]| {
            wrap_for_ratchet(plain, link, dir, F_MLS_HANDSHAKE, k)
        };

        let bundle = bundle_of(&mut alice, lid, bob.dest);
        let racts = bob
            .reg
            .on_link_message(
                lid,
                key,
                min_crypto::LINK_DIR_INITIATOR,
                &hs(&bundle, &lid, min_crypto::LINK_DIR_INITIATOR, &key),
                Some(alice.dest),
                &bob.pid,
                lookup_for(&alice),
                &mut bob.store,
            )
            .expect("bob takes Alice's bundle");
        let RatchetAction::SendOnLink {
            plain: response, ..
        } = &racts[0]
        else {
            panic!("expected RESPONSE")
        };

        // Mallory, on her own Link, names Alice while Alice's handshake is
        // still pending on Bob.
        let mut spoofed = bundle_of(&mut mallory, mlid, bob.dest);
        spoofed[1..1 + INITIATOR_DEST_HASH_LEN].copy_from_slice(&alice.dest);
        let _ = bob.reg.on_link_message(
            mlid,
            mkey,
            min_crypto::LINK_DIR_INITIATOR,
            &hs(&spoofed, &mlid, min_crypto::LINK_DIR_INITIATOR, &mkey),
            Some(mallory.dest),
            &bob.pid,
            lookup_for(&alice),
            &mut bob.store,
        );

        let iacts = alice
            .reg
            .on_link_message(
                lid,
                key,
                min_crypto::LINK_DIR_RESPONDER,
                &hs(response, &lid, min_crypto::LINK_DIR_RESPONDER, &key),
                Some(bob.dest),
                &alice.pid,
                lookup_for(&bob),
                &mut alice.store,
            )
            .expect("alice takes the response");
        let RatchetAction::SendOnLink { plain: welcome, .. } = &iacts[0] else {
            panic!("expected WELCOME")
        };
        let wacts = bob
            .reg
            .on_link_message(
                lid,
                key,
                min_crypto::LINK_DIR_INITIATOR,
                &hs(welcome, &lid, min_crypto::LINK_DIR_INITIATOR, &key),
                Some(alice.dest),
                &bob.pid,
                lookup_for(&alice),
                &mut bob.store,
            )
            .expect("Alice's WELCOME lands on her own pending handshake");
        assert!(matches!(
            wacts[0],
            RatchetAction::Established {
                role: LinkRole::Responder,
                ..
            }
        ));
    }

    /// One app message sender→receiver; the receiver's result is returned
    /// as is (TASK-261: it can fail on a locked store).
    fn try_exchange(
        sender: &mut Side,
        receiver: &mut Side,
        link_id: [u8; 16],
        link_key: [u8; 64],
        msg: &[u8],
    ) -> Result<Vec<RatchetAction>, RatchetSessionError> {
        let RatchetAction::SendOnLink { plain: ct, .. } = sender
            .reg
            .encrypt_app(&receiver.dest, msg, &mut sender.store)
            .expect("encrypt")
        else {
            panic!()
        };
        let dir = min_crypto::LINK_DIR_INITIATOR;
        let wire = wrap_for_ratchet(&ct, &link_id, dir, F_MLS_APP_MESSAGE, &link_key);
        receiver.reg.on_link_message(
            link_id,
            link_key,
            dir,
            &wire,
            Some(sender.dest),
            &receiver.pid,
            lookup_for(sender),
            &mut receiver.store,
        )
    }

    fn opened(acts: &Result<Vec<RatchetAction>, RatchetSessionError>, msg: &[u8]) -> bool {
        matches!(acts.as_deref(), Ok([RatchetAction::DecryptedApp { plaintext, .. }]) if plaintext == msg)
    }

    /// TASK-177: `sender`'s MLS ciphertext of `msg` to `receiver`.
    fn app_ct(sender: &mut Side, receiver: &Side, msg: &[u8]) -> Vec<u8> {
        let RatchetAction::SendOnLink { plain, .. } = sender
            .reg
            .encrypt_app(&receiver.dest, msg, &mut sender.store)
            .expect("encrypt")
        else {
            panic!("encrypt_app gives SendOnLink")
        };
        plain
    }

    /// TASK-177: `side`'s session with `peer`, as the disk would hold it.
    fn session_snapshot(side: &Side, peer: &[u8; ADDRESS_LEN]) -> Vec<u8> {
        let Some(Entry::Established { session, .. }) = side.reg.entries.get(peer) else {
            panic!("established")
        };
        session.snapshot().expect("snapshot")
    }

    /// TASK-177: put `side`'s session with `peer` back to `snapshot`, as a
    /// restored old copy of the store would.
    fn roll_back(side: &mut Side, peer: &[u8; ADDRESS_LEN], snapshot: &[u8]) {
        let Some(Entry::Established { session, .. }) = side.reg.entries.get_mut(peer) else {
            panic!("established")
        };
        *session = Session::from_snapshot(snapshot).expect("from snapshot");
    }

    /// TASK-177: a copy of a message Bob opened (a retransmit after a lost
    /// ACK) is refused as before, and the session stays.
    #[test]
    fn a_copy_of_an_opened_message_is_no_rollback() {
        let (mut alice, mut bob) = (side(), side());
        let (lid, key) = ([0x11u8; 16], [0x22u8; 64]);
        run_handshake(&mut alice, &mut bob, lid, key);
        let ct = app_ct(&mut alice, &bob, b"once");
        assert!(opened(
            &feed_as_if_from(&mut bob, &alice, lid, key, &ct),
            b"once"
        ));
        for _ in 0..DESYNC_DECRYPT_FAILURES {
            assert!(
                feed_as_if_from(&mut bob, &alice, lid, key, &ct).is_err(),
                "a copy is refused and reports nothing"
            );
        }
        assert!(bob.reg.is_established(&alice.dest));
    }

    /// TASK-177: Alice's session is rolled back two messages; her next one
    /// reuses a spent message key. Bob drops the session at once rather
    /// than after `DESYNC_DECRYPT_FAILURES`, and his new handshake rotates
    /// Alice onto fresh keys both ways.
    #[test]
    fn a_rolled_back_peer_is_dropped_and_a_new_session_heals() {
        let (mut alice, mut bob) = (side(), side());
        let (link1, key1) = ([0x11u8; 16], [0x22u8; 64]);
        run_handshake(&mut alice, &mut bob, link1, key1);
        let before = session_snapshot(&alice, &bob.dest);
        for msg in [&b"one"[..], b"two"] {
            let ct = app_ct(&mut alice, &bob, msg);
            assert!(opened(
                &feed_as_if_from(&mut bob, &alice, link1, key1, &ct),
                msg
            ));
        }
        roll_back(&mut alice, &bob.dest, &before);
        let ct = app_ct(&mut alice, &bob, b"after the rollback");
        let acts = feed_as_if_from(&mut bob, &alice, link1, key1, &ct);
        assert!(
            matches!(acts.as_deref(), Ok([RatchetAction::StaleSender { dest_hash }]) if *dest_hash == alice.dest),
            "a new message under a spent generation is a stale sender: {acts:?}"
        );
        assert!(!bob.reg.is_established(&alice.dest), "dropped at once");

        let (link2, key2) = ([0x33u8; 16], [0x44u8; 64]);
        run_handshake(&mut bob, &mut alice, link2, key2);
        exchange(
            &mut bob,
            &mut alice,
            link2,
            key2,
            min_crypto::LINK_DIR_INITIATOR,
            b"fresh from bob",
        );
        exchange(
            &mut alice,
            &mut bob,
            link2,
            key2,
            min_crypto::LINK_DIR_RESPONDER,
            b"fresh from alice",
        );
    }

    /// TASK-261, the field run of TASK-246: Bob's app restarted, so his
    /// store holds the row of an earlier session with Alice (version 1)
    /// and his registry is empty. Alice handshakes again while Bob's store
    /// is locked, then sends one message while locked and one after the
    /// unlock. Every step must succeed, and the state Bob reached while
    /// locked must reach the disk.
    #[test]
    fn handshake_while_locked_survives_unlock() {
        const DEK: [u8; 32] = [0x61; 32];
        let mut alice = side();
        let mut bob = side();
        bob.store.unlock(DEK);
        let (link1, key1) = ([0x11; 16], [0x22; 64]);
        run_handshake(&mut alice, &mut bob, link1, key1);
        exchange(
            &mut alice,
            &mut bob,
            link1,
            key1,
            min_crypto::LINK_DIR_INITIATOR,
            b"before",
        );
        let prior = bob.store.mls_state_load(&alice.dest).unwrap().unwrap();

        // Both apps restart: registries are empty, Bob's row stays.
        alice.reg = RatchetRegistry::new(alice.dest);
        bob.reg = RatchetRegistry::new(bob.dest);
        bob.store.lock();

        let (link2, key2) = ([0x33; 16], [0x44; 64]);
        let welcome = run_handshake_to_welcome(&mut alice, &mut bob, link2, key2);
        let locked = try_exchange(&mut alice, &mut bob, link2, key2, b"locked");
        // Sending keeps save-before-send: no ciphertext leaves while locked.
        assert!(bob
            .reg
            .encrypt_app(&alice.dest, b"x", &mut bob.store)
            .is_err());
        bob.store.unlock(DEK);
        let saved = bob.reg.persist_unsaved(&mut bob.store);
        let row = bob.store.mls_state_load(&alice.dest).unwrap().unwrap();
        let after = try_exchange(&mut alice, &mut bob, link2, key2, b"after");

        let welcome_ok = matches!(
            welcome.as_deref(),
            Ok([RatchetAction::Established {
                role: LinkRole::Responder,
                ..
            }])
        );
        assert!(
            welcome_ok && opened(&locked, b"locked") && opened(&after, b"after"),
            "welcome {welcome:?}\nlocked {locked:?}\nafter {after:?}"
        );
        assert_eq!(
            saved, 1,
            "the session Bob reached while locked is written at unlock"
        );
        assert!(
            row.version > prior.version,
            "the disk moved past the earlier session"
        );
    }
}
