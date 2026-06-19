//! Link layer session key derivation.
//!
//! Reference: `RNS/Link.py::handshake` (строки 353-368).
//!
//! После X25519 ECDH между ephemeral X25519 ключами обеих сторон Link'а,
//! shared_key (32 байта) пропускается через HKDF-SHA256 с
//! `salt = link_id` (16 байт) и пустым `info`. Длина derived key —
//! 64 байта для `MODE_AES256_CBC` (32 байта HMAC + 32 байта AES-256).
//!
//! Полученный `derived_key` совместим с `min_crypto::Token::new` —
//! см. `RNS/Link.py::encrypt` (`Token(self.derived_key).encrypt`).

use zeroize::Zeroize;

use crate::hkdf_kdf::derive;

/// Длина derived session key для `MODE_AES256_CBC` (наш default).
pub const SESSION_KEY_LEN_AES256: usize = 64;

/// Derive Link session key из X25519 shared secret и link_id (HKDF salt).
///
/// ```text
/// derived_key = HKDF-SHA256(
///     ikm    = shared_x25519 (32 bytes),
///     salt   = link_id (16 bytes),
///     info   = b"",
///     length = 64,
/// )
/// ```
///
/// `link_id` вычисляется из LinkRequest (`min_packet::link::compute_link_id`),
/// одинаково обеими сторонами. Возвращаемые 64 байта — `signing_key (32) || encryption_key (32)`
/// в порядке, ожидаемом `Token::new` для 64-байтового ключа.
pub fn derive_session_key(shared_x25519: &[u8; 32], link_id: &[u8; 16]) -> [u8; SESSION_KEY_LEN_AES256] {
    let mut bytes = derive(shared_x25519, Some(link_id), b"", SESSION_KEY_LEN_AES256);
    let mut out = [0u8; SESSION_KEY_LEN_AES256];
    out.copy_from_slice(&bytes);
    // SEC-zeroize: занулить intermediate HKDF-выход после копии в out.
    // out (legitimate output) не меняется.
    bytes.zeroize();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic() {
        let shared = [0x42u8; 32];
        let link_id = [0xAAu8; 16];
        let a = derive_session_key(&shared, &link_id);
        let b = derive_session_key(&shared, &link_id);
        assert_eq!(a, b);
    }

    #[test]
    fn different_link_id_changes_key() {
        let shared = [0x11u8; 32];
        let a = derive_session_key(&shared, &[0x01u8; 16]);
        let b = derive_session_key(&shared, &[0x02u8; 16]);
        assert_ne!(a, b);
    }

    #[test]
    fn different_shared_changes_key() {
        let link_id = [0xFFu8; 16];
        let a = derive_session_key(&[0x01u8; 32], &link_id);
        let b = derive_session_key(&[0x02u8; 32], &link_id);
        assert_ne!(a, b);
    }

    #[test]
    fn length_is_64_for_aes256_mode() {
        let key = derive_session_key(&[0u8; 32], &[0u8; 16]);
        assert_eq!(key.len(), 64);
    }
}
