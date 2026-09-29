// SPDX-License-Identifier: Apache-2.0
//! Stateless anti-amplification cookie для pre-auth PQ Link-handshake
//! (S6-A, слайс A2).
//!
//! Угроза: ML-KEM-1024 EK/CT (1568B) фрагментируется на транспорте и
//! собирается ДО аутентификации ⇒ amplification/reflection: атакующий
//! шлёт мелкий первый фрагмент со spoofed source, responder аллоцирует
//! reassembly-буфер и/или отвечает большим LinkProof «жертве».
//!
//! Защита (advisor-checkpoint S6-A, R2): responder при первом контакте
//! НЕ аллоцирует буфер, а возвращает **stateless cookie** = усечённый
//! HMAC(secret, src ‖ ts) к **transport-observed source** (значению, по
//! которому реально пойдёт ответ — НЕ к заявленному в payload addr).
//! Инициатор эхо-ит cookie; только при валидном эхо responder коммитит
//! память. Stateless: responder не держит состояния между mint и verify,
//! `secret` — его ротируемый ключ.
//!
//! На mesh (RNS) cookie режет ТОЛЬКО blind-spoofed amplification (атакующий
//! не на reply-пути cookie не получит). Прямой DoS от directly-connected
//! пира режется per-source cap + TTL (см. `min-transport::preauth_guard`),
//! НЕ cookie — это эксплицитная модель угроз R2.
//!
//! Wire-формат cookie: `ts(8, u64 BE secs) ‖ mac(16)` = [`COOKIE_LEN`] байт.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Длина ротируемого секрета responder'а.
pub const COOKIE_SECRET_LEN: usize = 32;
/// Длина временной метки в cookie (u64 BE, секунды эпохи).
pub const COOKIE_TS_LEN: usize = 8;
/// Длина усечённого HMAC-тега в cookie.
pub const COOKIE_MAC_LEN: usize = 16;
/// Полная длина cookie на wire: `ts(8) ‖ mac(16)`.
pub const COOKIE_LEN: usize = COOKIE_TS_LEN + COOKIE_MAC_LEN;

fn mac_over(secret: &[u8; COOKIE_SECRET_LEN], src: &[u8], ts_secs: u64) -> HmacSha256 {
    // expect: HMAC принимает ключ любой длины (PRF-расширение) — не падает.
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC ключ любой длины");
    mac.update(src);
    mac.update(&ts_secs.to_be_bytes());
    mac
}

/// Сминтить cookie для `src` (transport-observed source bytes) на момент
/// `ts_secs` (wall-clock секунды responder'а).
pub fn mint(secret: &[u8; COOKIE_SECRET_LEN], src: &[u8], ts_secs: u64) -> [u8; COOKIE_LEN] {
    let tag = mac_over(secret, src, ts_secs).finalize().into_bytes();
    let mut out = [0u8; COOKIE_LEN];
    out[..COOKIE_TS_LEN].copy_from_slice(&ts_secs.to_be_bytes());
    out[COOKIE_TS_LEN..].copy_from_slice(&tag[..COOKIE_MAC_LEN]);
    out
}

/// Проверить эхо-нутый `cookie` против `src`. Валиден, если:
/// тег совпадает (const-time) И `ts` не в будущем И `now − ts ≤ window`.
///
/// `now_secs` — текущее wall-clock responder'а; `window_secs` — окно
/// свежести (≥ RTT handshake'а, обычно несколько секунд).
pub fn verify(
    secret: &[u8; COOKIE_SECRET_LEN],
    src: &[u8],
    cookie: &[u8],
    now_secs: u64,
    window_secs: u64,
) -> bool {
    if cookie.len() != COOKIE_LEN {
        return false;
    }
    let mut ts_bytes = [0u8; COOKIE_TS_LEN];
    ts_bytes.copy_from_slice(&cookie[..COOKIE_TS_LEN]);
    let ts_secs = u64::from_be_bytes(ts_bytes);

    // Свежесть: не из будущего, не старше окна.
    if ts_secs > now_secs || now_secs - ts_secs > window_secs {
        return false;
    }
    // Const-time проверка усечённого тега.
    mac_over(secret, src, ts_secs)
        .verify_truncated_left(&cookie[COOKIE_TS_LEN..])
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: [u8; COOKIE_SECRET_LEN] = [0x5A; COOKIE_SECRET_LEN];
    const SRC: &[u8] = b"transport-observed-source";

    #[test]
    fn mint_verify_roundtrip() {
        let c = mint(&SECRET, SRC, 1000);
        assert_eq!(c.len(), COOKIE_LEN);
        assert!(verify(&SECRET, SRC, &c, 1003, 5)); // 3с спустя, окно 5
    }

    #[test]
    fn rejects_wrong_source() {
        let c = mint(&SECRET, SRC, 1000);
        assert!(!verify(&SECRET, b"other-source", &c, 1001, 5));
    }

    #[test]
    fn rejects_wrong_secret() {
        let c = mint(&SECRET, SRC, 1000);
        let other = [0xA5; COOKIE_SECRET_LEN];
        assert!(!verify(&other, SRC, &c, 1001, 5));
    }

    #[test]
    fn rejects_expired() {
        let c = mint(&SECRET, SRC, 1000);
        assert!(!verify(&SECRET, SRC, &c, 1006, 5)); // 6с > окно 5
    }

    #[test]
    fn rejects_future_ts() {
        let c = mint(&SECRET, SRC, 2000);
        assert!(!verify(&SECRET, SRC, &c, 1000, 5)); // ts в будущем
    }

    #[test]
    fn rejects_tampered_tag() {
        let mut c = mint(&SECRET, SRC, 1000);
        let last = c.len() - 1;
        c[last] ^= 0x01;
        assert!(!verify(&SECRET, SRC, &c, 1001, 5));
    }

    #[test]
    fn rejects_tampered_ts() {
        let mut c = mint(&SECRET, SRC, 1000);
        c[0] ^= 0x01; // двигаем ts → mac не сойдётся
        assert!(!verify(&SECRET, SRC, &c, 1001, 5));
    }

    #[test]
    fn rejects_wrong_length() {
        assert!(!verify(&SECRET, SRC, &[0u8; COOKIE_LEN - 1], 1000, 5));
        assert!(!verify(&SECRET, SRC, &[0u8; COOKIE_LEN + 1], 1000, 5));
    }
}
