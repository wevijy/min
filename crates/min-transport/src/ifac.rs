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
//! timing-side-channel на проверке MAC. См. `IMPROVEMENTS` NOTE-IFAC-CT.

use min_crypto::hkdf_kdf;
use min_identity::PrivateIdentity;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Соль IFAC-KDF. Протокол-константа Reticulum (`Reticulum.py:149`,
/// `IFAC_SALT = bytes.fromhex("adf54d88...e55cff8")`).
pub const IFAC_SALT: [u8; 32] = [
    0xad, 0xf5, 0x4d, 0x88, 0x2c, 0x9a, 0x9b, 0x80, 0x77, 0x1e, 0xb4, 0x99, 0x5d, 0x70, 0x2d, 0x4a,
    0x3e, 0x73, 0x33, 0x91, 0xb2, 0xa0, 0xf5, 0x3f, 0x41, 0x6d, 0x9f, 0x90, 0x7e, 0x55, 0xcf, 0xf8,
];

/// `RNS.Identity.full_hash` — полный SHA-256 (`Identity.py:350`).
fn full_hash(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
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
    debug_assert!(raw.len() >= 2, "packet must carry >= 2 header bytes");
    debug_assert!((1..=64).contains(&ifac_size), "ifac_size out of range");

    let ident = PrivateIdentity::from_private_bytes(ifac_key);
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
    if wrapped.len() <= 2 + ifac_size {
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

    let ident = PrivateIdentity::from_private_bytes(ifac_key);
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
}

impl IfacContext {
    /// Собрать из имени сети и/или passphrase IFAC-сегмента. `size_bytes`
    /// резолвит вызывающий из `InterfaceConfig::ifac_size_bytes()`.
    pub fn new(network_name: Option<&str>, passphrase: Option<&str>, size_bytes: usize) -> Self {
        Self {
            key: derive_ifac_key(network_name, passphrase),
            size: size_bytes,
        }
    }
}

/// TX-водопровод (DRY client+server): `Some` — обернуть IFAC; `None` — байты
/// как есть (backward-compat, wire-идентично текущему поведению).
pub fn apply_outbound(ctx: Option<&IfacContext>, raw: &[u8]) -> Vec<u8> {
    match ctx {
        Some(c) => wrap_outbound(raw, &c.key, c.size),
        None => raw.to_vec(),
    }
}

/// RX-водопровод (DRY client+server): `Some` — снять обёртку (`None` ⇒
/// отбросить пакет: чужой сегмент / forged / non-IFAC); `None` ctx — кадр
/// как есть (отсев мусора — дальше, в panic-safe `try_parse_packet`).
pub fn apply_inbound(ctx: Option<&IfacContext>, frame: Vec<u8>) -> Option<Vec<u8>> {
    match ctx {
        Some(c) => unwrap_inbound(&frame, &c.key, c.size),
        None => Some(frame),
    }
}
