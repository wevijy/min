// SPDX-License-Identifier: Apache-2.0
//! IFAC — Interface Authentication Codes (Reticulum Шаг 4).
//!
//! Чистый byte-exact порт reference-реализации python-rns 1.2.5:
//! - KDF-цепочка — `RNS/Reticulum.py:898-915` (+ `IFAC_SALT` :149).
//! - TX wrap   — `RNS/Transport.py:1042-1069`.
//! - RX unwrap — `RNS/Transport.py:1390-1420`.
//!
//! Self-contained: модуль не трогает packet-parse / HDLC / node-loop. Cross-
//! тестируется byte-exact против `tests/interop/ifac_vectors.json` (golden из
//! РЕАЛЬНОГО python-rns; проектный wire red-line — self-consistent тестов мало).
//!
//! Девиация от reference (hardening, wire-идентично, стек неизменён): сравнение
//! IFAC-токена — constant-time (`subtle::ConstantTimeEq`) вместо обычного `==`
//! в RNS. Решение accept/reject и формат на проводе байт-в-байт те же; убран
//! timing-side-channel на проверке MAC. См. NOTE-IFAC-CT в `docs/protocol-stack.md`.

use min_crypto::hkdf_kdf;
use std::borrow::Cow;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use min_identity::full_hash;
use min_identity::PrivateIdentity;
use subtle::ConstantTimeEq;

/// Соль IFAC-KDF. Протокол-константа Reticulum (`Reticulum.py:149`,
/// `IFAC_SALT = bytes.fromhex("adf54d88...e55cff8")`).
pub const IFAC_SALT: [u8; 32] = [
    0xad, 0xf5, 0x4d, 0x88, 0x2c, 0x9a, 0x9b, 0x80, 0x77, 0x1e, 0xb4, 0x99, 0x5d, 0x70, 0x2d, 0x4a,
    0x3e, 0x73, 0x33, 0x91, 0xb2, 0xa0, 0xf5, 0x3f, 0x41, 0x6d, 0x9f, 0x90, 0x7e, 0x55, 0xcf, 0xf8,
];

/// Бит, которым кадр IFAC-сегмента опознаётся на проводе.
///
/// `wrap_outbound_with` форсирует его в старшем байте КАЖДОГО исходящего
/// кадра, причём ПОСЛЕ маскирования (`(byte ^ mask[i]) | 0x80`), то есть он
/// стоит безусловно и от ключа сегмента не зависит. Законный байт `flags`
/// его не несёт никогда: `PacketFlags::pack` кладёт `header_type` (0 или 1)
/// сдвигом на 6, поэтому старший бит у всех 128 законных комбинаций нулевой.
///
/// Исключений больше нет. `PREAUTH_FRAG_MARKER` был единственным, пока
/// равнялся `0xFF`: бит стоял у него по построению, и гейт в
/// [`crate::tcp_client::try_parse_packet`] вынужденно стоял ПОСЛЕ ветки
/// маркера — то есть чужой кадр, чей замаскированный байт совпал с `0xFF`,
/// проходил мимо гейта. После `IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7` маркер —
/// `0x0A`, бита обёртки не несёт, и порядок обратный: **гейт первым**.
pub const IFAC_WRAPPED_BIT: u8 = 0x80;

/// Потолок кадра, который IFAC вообще способен обработать, в байтах.
///
/// Обе стороны обёртки заказывают HKDF-поток длиной **с сам кадр**
/// (`hkdf_kdf::derive(..., raw.len() + ifac_size)` на TX,
/// `..., wrapped.len()` на RX). HKDF-SHA256 по RFC 5869 §2.3 отдаёт не больше
/// `255 * HashLen` за один `expand`, то есть `255 * 32 = 8160` байт; сверх
/// этого `hkdf` 0.12 возвращает `Err(InvalidLength)`, а `hkdf_kdf::derive`
/// закрывает ошибку `.expect` ⇒ паника.
///
/// `IFAC-OVERSIZE-FRAME-PANICS-HKDF`: до этой константы стражей перед
/// `derive` было ровно два и оба **только снизу** (`len > 2 + ifac_size` и
/// старший бит байта 0). Одна датаграмма в 8161 Б на приёмный путь —
/// удалённая паника ДО аутентификации. Порог замерен: 8160 — чистый `None`,
/// 8161 — паника.
///
/// ⚠️ Следствие переписано 2026-09-01 вместе с флипом `[profile.release]` на
/// `panic = "unwind"`: процесс больше не умирает, но паника здесь уходит в
/// фоновый таск приёмного пути, а барьер UniFFI стоит на вызове через
/// границу, а не на `spawn`. То есть таск умирает молча, и узел выглядит
/// живым — отслеживается внутри как `PANIC-IN-BACKGROUND-TASK-IS-SILENT`.
/// Для удалённого триггера ДО аутентификации это не смягчение, а смена вида
/// отказа: было «упало заметно», стало «замолчало незаметно».
pub const IFAC_MAX_FRAME_LEN: usize = 255 * 32;

/// Минимальный размер IFAC-токена в байтах — RNS `IFAC_MIN_SIZE`
/// (`Reticulum.py:148`).
pub const IFAC_MIN_SIZE_BYTES: usize = 1;

/// Максимальный размер IFAC-токена в байтах — длина Ed25519-подписи, из
/// хвоста которой токен и вырезается (`signature[64 - ifac_size..]`).
///
/// `IFAC-SIZE-CONFIG-UNDERFLOW`: границы сверху не было ни одной. Размер
/// приезжает из `config.toml` в БИТАХ и делится на 8 без потолка
/// (`min-node/src/config.rs`, `InterfaceConfig::ifac_size_bytes`:
/// `Some(bits) if bits >= IFAC_MIN_BITS => (bits / 8)`), поэтому
/// `ifac_size = 1000` давало 125 байт и `64 - 125` уходило в underflow.
/// Замер на дереве: debug — `debug_assert` «ifac_size out of range», release
/// — `range start index 18446744073709551555 out of range for slice of
/// length 64`, то есть паника на ПЕРВОМ пакете в любую сторону. Величина не с
/// провода, а из конфига ⇒ это отсутствующая валидация, а не атака.
/// (Профиль release с 2026-09-01 — `panic = "unwind"`; здесь это меняет вид
/// отказа, а не факт: интерфейс замолкает вместо гибели процесса.)
pub const IFAC_MAX_SIZE_BYTES: usize = 64;

/// Зажать размер IFAC-токена в допустимый диапазон.
///
/// Единственный владелец правила: и [`IfacContext`], и свободные
/// `wrap_outbound` / `unwrap_inbound` зовут его на входе, поэтому граница
/// держится не на одном входе, а на всех. Внутри диапазона значение не
/// трогается — байты на проводе для законных конфигов те же.
///
/// Зажатие, а не отказ: сигнатуры обёртки исхода «нельзя» не несут
/// (`wrap_outbound` отдаёт `Vec`), а отказ обёртки на TX означал бы тихую
/// отправку кадра БЕЗ IFAC — то есть fail-open там, где конфиг просил
/// сегментацию. Отказ конфигу — дело загрузчика конфига, и он живёт в
/// `min-node` (`Config::validate_ifac`).
pub fn clamp_ifac_size(size_bytes: usize) -> usize {
    size_bytes.clamp(IFAC_MIN_SIZE_BYTES, IFAC_MAX_SIZE_BYTES)
}

/// Сколько кадров чужого IFAC-сегмента погашено гейтом за жизнь процесса.
static FOREIGN_SEGMENT_FRAMES: AtomicU64 = AtomicU64::new(0);
/// Сколько РАЗ об этом сказано вслух (ровно один, дальше молча).
static FOREIGN_SEGMENT_SPOKEN: AtomicU64 = AtomicU64::new(0);

/// Несёт ли кадр [`IFAC_WRAPPED_BIT`].
///
/// Предикат намеренно НЕ знает про `PREAUTH_FRAG_MARKER` — и теперь ему и
/// нечего знать: маркер бита не несёт, так что исключать нечего. Имя
/// нейтральное: вызов «есть ли бит» не должен читаться как «кадр чужой».
pub fn has_ifac_wrapped_bit(raw: &[u8]) -> bool {
    raw.first().is_some_and(|b| b & IFAC_WRAPPED_BIT != 0)
}

/// Учесть погашенный кадр чужого сегмента и решить, говорить ли вслух.
///
/// `Some(текст)` — сказать (первый случай за процесс), `None` — молчать.
/// Решение живёт здесь и больше нигде — по той же причине, что и у
/// `auto_iface::data::DataDropCounts`: «сказал на первом» и
/// «промолчал на втором» различаются только тем, что решение можно позвать
/// напрямую и посчитать `Some`'ы.
///
/// Счётчик процессный, а не на интерфейс, намеренно: гейт стоит в
/// `try_parse_packet`, через который проходит ЕДИНСТВЕННОЕ место, где
/// `IncomingPacket` вообще конструируется, — а состояния интерфейса там нет.
pub fn note_foreign_segment_frame() -> Option<&'static str> {
    if FOREIGN_SEGMENT_FRAMES.fetch_add(1, Ordering::Relaxed) != 0 {
        return None;
    }
    FOREIGN_SEGMENT_SPOKEN.fetch_add(1, Ordering::Relaxed);
    Some(
        "transport: кадр несёт бит IFAC-обёртки, но дошёл до разбора \
         необёрнутым — он принадлежит ЧУЖОМУ IFAC-сегменту. Кадр погашен \
         целиком. Раньше такой кадр шёл в разбор с замаскированным байтом \
         flags, примерно каждый четырнадцатый разбирался мусорным пакетом, и \
         при transport.mode=on узел рассылал его дальше в свою сеть. Если \
         сосед должен быть слышен — настройте у себя тот же IFAC-сегмент, что \
         у него, либо снимите сегмент у обоих",
    )
}

/// Сколько кадров чужого сегмента погашено гейтом (за жизнь процесса).
pub fn foreign_segment_frames_dropped() -> u64 {
    FOREIGN_SEGMENT_FRAMES.load(Ordering::Relaxed)
}

/// Сколько раз о гашении сказано вслух. Пара к
/// [`foreign_segment_frames_dropped`]: расхождение между ними и есть
/// «предупредили один раз, а случилось N».
pub fn foreign_segment_frames_spoken() -> u64 {
    FOREIGN_SEGMENT_SPOKEN.load(Ordering::Relaxed)
}

/// Вывести 64-байтовый IFAC-ключ из имени сети и/или passphrase сегмента.
///
/// `ifac_origin = full_hash(network_name)? || full_hash(passphrase)?`,
/// затем `HKDF(ikm=full_hash(ifac_origin), salt=IFAC_SALT, info=∅, len=64)`.
/// Оба параметра опциональны (как в RNS: задаётся хотя бы один).
pub fn derive_ifac_key(network_name: Option<&str>, passphrase: Option<&str>) -> [u8; 64] {
    let mut ifac_origin: Vec<u8> = Vec::new();
    if let Some(name) = network_name {
        ifac_origin.extend_from_slice(&full_hash(name.as_bytes()));
    }
    if let Some(pass) = passphrase {
        ifac_origin.extend_from_slice(&full_hash(pass.as_bytes()));
    }
    let ifac_origin_hash = full_hash(&ifac_origin);
    let key = hkdf_kdf::derive(&ifac_origin_hash, Some(&IFAC_SALT), &[], 64);
    let mut out = [0u8; 64];
    out.copy_from_slice(&key);
    out
}

/// Обернуть исходящий кадр IFAC-аутентификацией (`Transport.py:1042-1069`).
///
/// `raw` — сериализованный пакет (≥2 байта заголовка). Возвращает кадр
/// длиной `raw.len() + ifac_size`: токен встраивается открытым (позиции
/// `2..2+ifac_size`), заголовок и payload XOR-маскируются HKDF-потоком.
pub fn wrap_outbound(raw: &[u8], ifac_key: &[u8; 64], ifac_size: usize) -> Vec<u8> {
    wrap_outbound_with(
        raw,
        &PrivateIdentity::from_private_bytes(ifac_key),
        ifac_key,
        ifac_size,
    )
}

/// То же, но с уже развёрнутой identity — горячий путь через [`IfacContext`].
///
/// Разворачивание Ed25519-ключа из 64 байт делалось НА КАЖДЫЙ пакет в обе
/// стороны, хотя док `IfacContext` прямо обещает «деривится ОДИН раз при
/// setup'е интерфейса (не на пакет)». Байты на проводе те же — `sign`
/// детерминирован.
fn wrap_outbound_with(
    raw: &[u8],
    ident: &PrivateIdentity,
    ifac_key: &[u8; 64],
    ifac_size: usize,
) -> Vec<u8> {
    debug_assert!(raw.len() >= 2, "packet must carry >= 2 header bytes");
    // `IFAC-SIZE-CONFIG-UNDERFLOW`: прежде здесь стоял `debug_assert`, то есть
    // в release границы не было вовсе.
    let ifac_size = clamp_ifac_size(ifac_size);
    // Верхняя граница — предусловие вызывающего: кадр строим мы сами и он
    // ограничен MTU интерфейса, тогда как на RX длину выбирает чужой. Поэтому
    // здесь `debug_assert` рядом с двумя другими предусловиями, а на RX —
    // безусловный отказ.
    debug_assert!(
        raw.len() + ifac_size <= IFAC_MAX_FRAME_LEN,
        "frame too long for IFAC HKDF stream"
    );

    let signature = ident.sign(raw);
    let ifac = &signature[64 - ifac_size..];
    let mask = hkdf_kdf::derive(ifac, Some(ifac_key), &[], raw.len() + ifac_size);

    let mut new_raw = Vec::with_capacity(raw.len() + ifac_size);
    new_raw.push(raw[0] | 0x80);
    new_raw.push(raw[1]);
    new_raw.extend_from_slice(ifac);
    new_raw.extend_from_slice(&raw[2..]);

    let mut masked = Vec::with_capacity(new_raw.len());
    for (i, &byte) in new_raw.iter().enumerate() {
        if i == 0 {
            masked.push((byte ^ mask[i]) | 0x80);
        } else if i == 1 || i > ifac_size + 1 {
            masked.push(byte ^ mask[i]);
        } else {
            masked.push(byte);
        }
    }
    masked
}

/// Снять IFAC-обёртку и проверить токен (`Transport.py:1390-1420`).
///
/// `None` — кадр не принадлежит этому IFAC-сегменту: нет high-bit флага,
/// слишком короткий, либо токен не сошёлся (forged / чужая сеть). Reticulum
/// в этих случаях молча отбрасывает пакет — единый исход без причины.
pub fn unwrap_inbound(wrapped: &[u8], ifac_key: &[u8; 64], ifac_size: usize) -> Option<Vec<u8>> {
    unwrap_inbound_with(
        wrapped,
        &PrivateIdentity::from_private_bytes(ifac_key),
        ifac_key,
        ifac_size,
    )
}

/// То же, но с уже развёрнутой identity — горячий путь через [`IfacContext`].
fn unwrap_inbound_with(
    wrapped: &[u8],
    ident: &PrivateIdentity,
    ifac_key: &[u8; 64],
    ifac_size: usize,
) -> Option<Vec<u8>> {
    // `IFAC-SIZE-CONFIG-UNDERFLOW`: та же граница, что на TX, — иначе она
    // держалась бы только на одном входе.
    let ifac_size = clamp_ifac_size(ifac_size);
    if wrapped.len() <= 2 + ifac_size {
        return None;
    }
    // Единственный страж сверху. Длину здесь выбирает отправитель, а
    // `hkdf_kdf::derive` ниже заказывает поток ровно этой длины и паникует
    // при `> IFAC_MAX_FRAME_LEN` (`IFAC-OVERSIZE-FRAME-PANICS-HKDF`).
    if wrapped.len() > IFAC_MAX_FRAME_LEN {
        return None;
    }
    if wrapped[0] & 0x80 != 0x80 {
        return None;
    }

    let ifac = &wrapped[2..2 + ifac_size];
    let mask = hkdf_kdf::derive(ifac, Some(ifac_key), &[], wrapped.len());

    let mut unmasked = Vec::with_capacity(wrapped.len());
    for (i, &byte) in wrapped.iter().enumerate() {
        if i <= 1 || i > ifac_size + 1 {
            unmasked.push(byte ^ mask[i]);
        } else {
            unmasked.push(byte);
        }
    }

    let mut new_raw = Vec::with_capacity(wrapped.len() - ifac_size);
    new_raw.push(unmasked[0] & 0x7F);
    new_raw.push(unmasked[1]);
    new_raw.extend_from_slice(&unmasked[2 + ifac_size..]);

    let expected = ident.sign(&new_raw);
    let expected_ifac = &expected[64 - ifac_size..];

    if bool::from(ifac.ct_eq(expected_ifac)) {
        Some(new_raw)
    } else {
        None
    }
}

/// IFAC-контекст интерфейса: производный 64-байтовый ключ + размер токена
/// в БАЙТАХ. Деривится ОДИН раз при setup'е интерфейса (не на пакет).
///
/// Без `Debug` намеренно — ключ секретный (паттерн `PrivateIdentity`),
/// чтобы не утёк в логи (goal п.7).
#[derive(Clone)]
pub struct IfacContext {
    key: [u8; 64],
    size: usize,
    /// Развёрнутая один раз Ed25519-identity. `Arc`, а не поле: сам
    /// `PrivateIdentity` намеренно не `Clone` (защита от silent-copy
    /// ключевого материала), а `IfacContext` клонируется — `Arc` разделяет,
    /// а не копирует, что этот инвариант и имеет в виду.
    ident: Arc<PrivateIdentity>,
}

impl IfacContext {
    /// Собрать из имени сети и/или passphrase IFAC-сегмента. `size_bytes`
    /// резолвит вызывающий из `InterfaceConfig::ifac_size_bytes()`.
    pub fn new(network_name: Option<&str>, passphrase: Option<&str>, size_bytes: usize) -> Self {
        let key = derive_ifac_key(network_name, passphrase);
        let size = clamp_ifac_size(size_bytes);
        if size != size_bytes {
            tracing::warn!(
                requested = size_bytes,
                used = size,
                min = IFAC_MIN_SIZE_BYTES,
                max = IFAC_MAX_SIZE_BYTES,
                "IFAC: размер токена вне диапазона, зажат до потолка \
                 (проверьте `ifac_size` в config.toml — он в БИТАХ)"
            );
        }
        Self {
            ident: Arc::new(PrivateIdentity::from_private_bytes(&key)),
            key,
            size,
        }
    }
}

/// TX-водопровод (DRY client+server): `Some` — обернуть IFAC; `None` — байты
/// как есть (backward-compat, wire-идентично текущему поведению).
pub fn apply_outbound<'a>(ctx: Option<&IfacContext>, raw: &'a [u8]) -> Cow<'a, [u8]> {
    match ctx {
        Some(c) => Cow::Owned(wrap_outbound_with(raw, &c.ident, &c.key, c.size)),
        // `Cow`, а не `to_vec()`: при выключенном IFAC (конфигурация по
        // умолчанию) полная копия пакета делалась на КАЖДУЮ отправку, и
        // следом `hdlc_encode` копировал второй раз.
        None => Cow::Borrowed(raw),
    }
}

/// RX-водопровод (DRY client+server): `Some` — снять обёртку (`None` ⇒
/// отбросить пакет: чужой сегмент / forged / non-IFAC); `None` ctx — кадр
/// как есть (отсев мусора — дальше, в panic-safe `try_parse_packet`).
pub fn apply_inbound(ctx: Option<&IfacContext>, frame: Vec<u8>) -> Option<Vec<u8>> {
    match ctx {
        Some(c) => unwrap_inbound_with(&frame, &c.ident, &c.key, c.size),
        None => Some(frame),
    }
}

// ───────────────────────────────────────────────────────────────────────────
// `IFAC-AMPLIFIER`: per-interface budget on unverified-frame `apply_inbound`
// admission, checked BEFORE the HKDF+Ed25519 cost, not instead of the
// existing cheap guards.
// ───────────────────────────────────────────────────────────────────────────

/// How many unverified frames one IFAC-configured interface may run through
/// the expensive path ([`apply_inbound`] with `Some(ctx)`) per
/// [`IFAC_VERIFY_BUDGET_WINDOW`].
///
/// **Sized from a measurement, not a guess** (`crates/min-transport/tests/
/// ifac_cost_probe.rs`, `--release`, current `IFAC_MAX_FRAME_LEN` ceiling):
/// worst-case verify cost is ~57.1 µs/frame at the 8160 B ceiling (median of
/// 20 000 calls), giving an uncapped attacker up to ~17 500 forced
/// verifies/s/core — ~1 050 000 in one `IFAC_VERIFY_BUDGET_WINDOW`. At 1000
/// this budget bounds that to **≤ 57 ms of CPU per window** (≈0.1% of one
/// core), a >1000× cut, regardless of how fast the attacker floods.
///
/// **Headroom for honest traffic**, so the same budget does not cost real
/// messages: `min_resource::consts::WINDOW_MAX_FAST` (75) bounds one ARQ
/// transfer's in-flight chunks, so 1000 comfortably covers several
/// concurrent transfers on a busy segment plus announce/path-request/data
/// background — all of which sit at a few frames/s even under the project's
/// own crowd-stress scenes (`min-node/src/announce_rate.rs:122,153`: ~1.1–1.8
/// rx/s/node). No existing test sends more than 4 legitimate IFAC frames
/// through one interface inside a window, so this never engages honest
/// traffic in the test suite either.
pub const IFAC_VERIFY_BUDGET_CAPACITY: u32 = 1000;

/// Window for [`IFAC_VERIFY_BUDGET_CAPACITY`] — same fixed-window shape and
/// duration as `min_node::announce_rate::AnnounceVerifyBudget`, the accepted
/// precedent for a node/interface-wide budget in front of an expensive
/// pre-authentication verify.
pub const IFAC_VERIFY_BUDGET_WINDOW: Duration = Duration::from_secs(60);

/// Fixed-window counter gating admission into the expensive IFAC-verify path.
///
/// Same shape as `min_node::announce_rate::AnnounceVerifyBudget` (duplicated
/// rather than shared: `min-transport` does not and should not depend on
/// `min-node` — the dependency runs the other way). Owned by the caller (one
/// instance per interface, e.g. `auto_iface::data::recv_loop`'s local state);
/// not exported as shared/`Arc` state because nothing outside that loop reads
/// it.
pub struct IfacVerifyBudget {
    capacity: u32,
    window: Duration,
    count: u32,
    window_start: Option<Instant>,
}

impl IfacVerifyBudget {
    pub fn new(capacity: u32, window: Duration) -> Self {
        Self {
            capacity,
            window,
            count: 0,
            window_start: None,
        }
    }

    /// `true` and charges the budget if the current window still has room;
    /// `false` and leaves the budget untouched otherwise. Call ONLY when
    /// about to run the expensive path (`ctx.is_some()`): charging on a
    /// cheap-guard rejection would spend real budget on work that never
    /// reaches HKDF/sign.
    pub fn try_consume(&mut self, now: Instant) -> bool {
        match self.window_start {
            Some(start) if now.saturating_duration_since(start) <= self.window => {}
            _ => {
                self.window_start = Some(now);
                self.count = 0;
            }
        }
        if self.count >= self.capacity {
            return false;
        }
        self.count += 1;
        true
    }
}

impl Default for IfacVerifyBudget {
    /// Production default: [`IFAC_VERIFY_BUDGET_CAPACITY`] /
    /// [`IFAC_VERIFY_BUDGET_WINDOW`].
    fn default() -> Self {
        Self::new(IFAC_VERIFY_BUDGET_CAPACITY, IFAC_VERIFY_BUDGET_WINDOW)
    }
}

#[cfg(test)]
mod budget_tests {
    use super::*;

    #[test]
    fn allows_up_to_capacity_then_refuses() {
        let mut b = IfacVerifyBudget::new(2, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(b.try_consume(t0));
        assert!(b.try_consume(t0));
        assert!(!b.try_consume(t0), "третий заявленный сверх ёмкости");
    }

    #[test]
    fn resets_after_the_window() {
        let mut b = IfacVerifyBudget::new(1, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(b.try_consume(t0));
        assert!(!b.try_consume(t0));
        assert!(
            b.try_consume(t0 + Duration::from_secs(61)),
            "окно истекло — счётчик обязан сброситься"
        );
    }

    #[test]
    fn production_default_matches_the_measured_constants() {
        let mut b = IfacVerifyBudget::default();
        let t0 = Instant::now();
        for i in 0..IFAC_VERIFY_BUDGET_CAPACITY {
            assert!(b.try_consume(t0), "допуск {i} обязан пройти под ёмкостью");
        }
        assert!(
            !b.try_consume(t0),
            "допуск сверх IFAC_VERIFY_BUDGET_CAPACITY обязан быть отказан"
        );
    }
}
