//! SEC-3 propagation envelope (C-S2, см. `plans/long-investment-design.md` §C C4).
//!
//! Wire-формат:
//! ```text
//! 0xC0 || ver(1) || dest_hash(16) || eph_pub(32) || Token_bytes
//! ```
//! Где `Token_bytes = Token::from_derived_key_256(derived).encrypt(inner)` —
//! `iv(16) ‖ ct ‖ hmac(32)` под per-recipient ephemeral-derived key.
//!
//! KDF: `derived = HKDF-SHA256(ikm=X25519(eph_priv, recipient_pub), salt=dest_hash,
//! info="min-prop-envelope-v1", L=64)`. Salt=dest_hash блокирует cross-dest
//! re-derivation; info-string изолирует домен от identity_crypto и at_rest.
//!
//! **Privacy инвариант (advisor-discriminator):** propagation-нода без
//! recipient-priv физически НЕ может decrypt — это закрывает SEC-3 (раньше
//! Min ARCH-2 переоборачивал plaintext на ноде).

use min_identity::{PrivateIdentity, PublicIdentity};
use rand::rngs::OsRng;
use rand::RngCore;
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519Pub, StaticSecret};
use zeroize::Zeroize;

use crate::hkdf_kdf::derive;
use crate::token::{Token, TokenError};

/// Wire-prefix всех propagation-envelope'ов. Совпадает с историческим
/// «`0xC0`-batch» marker (см. `handlers.rs::handle_propagation_data`) — старый
/// и новый форматы разводим по `ver`-байту: legacy не имел `ver`, новый = 1.
pub const PROPAGATION_ENVELOPE_PREFIX: u8 = 0xC0;
/// Текущая версия propagation-envelope wire-формата.
pub const PROPAGATION_ENVELOPE_VER: u8 = 1;
/// Domain-separation info для HKDF derived-key.
const KDF_INFO: &[u8] = b"min-prop-envelope-v1";

const DEST_HASH_LEN: usize = 16;
const EPH_PUB_LEN: usize = 32;
/// Минимальная длина wire-заголовка: prefix(1) + ver(1) + dest_hash(16) +
/// eph_pub(32). Token-bytes (iv+ct+hmac) идут следом — минимум 48B для
/// нулевого plaintext (block-padding всегда добавляет ≥16).
pub const PROPAGATION_ENVELOPE_HEADER_LEN: usize = 1 + 1 + DEST_HASH_LEN + EPH_PUB_LEN;

#[derive(Debug, Error)]
pub enum PropagationEnvelopeError {
    #[error("envelope короче минимума: {got} < {min}")]
    TooShort { got: usize, min: usize },
    #[error("неизвестный prefix-байт: 0x{got:02X}")]
    WrongPrefix { got: u8 },
    #[error("неподдерживаемая version: {got} (ожидаем {expected})")]
    WrongVersion { got: u8, expected: u8 },
    #[error("token decrypt failed: {0}")]
    TokenError(#[from] TokenError),
}

/// Decoded outer layer (node-side: всё что нужно для роутинга, БЕЗ доступа к inner).
#[derive(Debug, Clone, Copy)]
pub struct PropagationEnvelopeOuter<'a> {
    pub version: u8,
    pub dest_hash: [u8; DEST_HASH_LEN],
    pub eph_pub: [u8; EPH_PUB_LEN],
    /// Token-bytes: `iv ‖ ct ‖ hmac`. Node-side хранит opaque, recipient-side
    /// decrypt'ит. Borrow от исходных wire-байт.
    pub token_bytes: &'a [u8],
}

/// Запечатать `batch` для recipient'а: ephemeral X25519 → derived → AES-256-CBC+HMAC.
pub fn seal_envelope(
    recipient_pub: &PublicIdentity,
    dest_hash: [u8; DEST_HASH_LEN],
    batch: &[u8],
) -> Vec<u8> {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    // SEC-zeroize: StaticSecret::from копирует Copy-массив; local seed-копия
    // зануляется после consume. Output не меняется.
    let eph_priv = StaticSecret::from(seed);
    seed.zeroize();
    let eph_pub = X25519Pub::from(&eph_priv);

    let recipient_pub_bytes = recipient_pub.encryption_pub_bytes();
    let peer_pub = X25519Pub::from(recipient_pub_bytes);
    let shared = eph_priv.diffie_hellman(&peer_pub);

    let derived = derive(shared.as_bytes(), Some(&dest_hash), KDF_INFO, 64);
    let derived_arr: &[u8; 64] = derived
        .as_slice()
        .try_into()
        .expect("derive(...,64) → 64 байта");
    let token = Token::from_derived_key_256(derived_arr);
    let token_bytes = token.encrypt(batch);

    let mut out = Vec::with_capacity(PROPAGATION_ENVELOPE_HEADER_LEN + token_bytes.len());
    out.push(PROPAGATION_ENVELOPE_PREFIX);
    out.push(PROPAGATION_ENVELOPE_VER);
    out.extend_from_slice(&dest_hash);
    out.extend_from_slice(eph_pub.as_bytes());
    out.extend_from_slice(&token_bytes);
    out
}

/// Распарсить outer-слой БЕЗ криптографии. Node-side: всё что нужно для
/// `propagation_queue` routing. Privacy: node физически не имеет ключа,
/// чтобы decrypt'ить `token_bytes`.
pub fn parse_envelope_outer(bytes: &[u8]) -> Result<PropagationEnvelopeOuter<'_>, PropagationEnvelopeError> {
    if bytes.len() < PROPAGATION_ENVELOPE_HEADER_LEN {
        return Err(PropagationEnvelopeError::TooShort {
            got: bytes.len(),
            min: PROPAGATION_ENVELOPE_HEADER_LEN,
        });
    }
    if bytes[0] != PROPAGATION_ENVELOPE_PREFIX {
        return Err(PropagationEnvelopeError::WrongPrefix { got: bytes[0] });
    }
    let version = bytes[1];
    if version != PROPAGATION_ENVELOPE_VER {
        return Err(PropagationEnvelopeError::WrongVersion {
            got: version,
            expected: PROPAGATION_ENVELOPE_VER,
        });
    }
    let mut dest_hash = [0u8; DEST_HASH_LEN];
    dest_hash.copy_from_slice(&bytes[2..2 + DEST_HASH_LEN]);
    let mut eph_pub = [0u8; EPH_PUB_LEN];
    eph_pub.copy_from_slice(&bytes[2 + DEST_HASH_LEN..2 + DEST_HASH_LEN + EPH_PUB_LEN]);
    let token_bytes = &bytes[PROPAGATION_ENVELOPE_HEADER_LEN..];
    Ok(PropagationEnvelopeOuter {
        version,
        dest_hash,
        eph_pub,
        token_bytes,
    })
}

/// Recipient-side decrypt. Возвращает (dest_hash, plaintext-batch).
/// `nonce_id_out` записывается trailing HMAC inner Token'а — caller хукует
/// в replay-cache (SEC-8 mirror C-S3d).
pub fn open_envelope(
    me: &PrivateIdentity,
    bytes: &[u8],
    nonce_id_out: Option<&mut [u8; 32]>,
) -> Result<([u8; DEST_HASH_LEN], Vec<u8>), PropagationEnvelopeError> {
    let outer = parse_envelope_outer(bytes)?;
    let shared = me.diffie_hellman(&outer.eph_pub);
    let derived = derive(&shared, Some(&outer.dest_hash), KDF_INFO, 64);
    let derived_arr: &[u8; 64] = derived
        .as_slice()
        .try_into()
        .expect("derive(...,64) → 64 байта");

    if outer.token_bytes.len() >= 32 {
        if let Some(slot) = nonce_id_out {
            slot.copy_from_slice(&outer.token_bytes[outer.token_bytes.len() - 32..]);
        }
    }

    let token = Token::from_derived_key_256(derived_arr);
    let plaintext = token.decrypt(outer.token_bytes)?;
    Ok((outer.dest_hash, plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dest_hash(b: u8) -> [u8; 16] {
        [b; 16]
    }

    #[test]
    fn roundtrip_recipient_can_open() {
        let recipient = PrivateIdentity::generate();
        let dh = dest_hash(0xAA);
        let batch = b"hello propagation".to_vec();
        let envelope = seal_envelope(&recipient.public(), dh, &batch);
        let (got_dh, plain) = open_envelope(&recipient, &envelope, None).unwrap();
        assert_eq!(got_dh, dh);
        assert_eq!(plain, batch);
    }

    #[test]
    fn parse_outer_exposes_routing_only() {
        let recipient = PrivateIdentity::generate();
        let dh = dest_hash(0xBB);
        let envelope = seal_envelope(&recipient.public(), dh, b"opaque");
        let outer = parse_envelope_outer(&envelope).unwrap();
        assert_eq!(outer.version, PROPAGATION_ENVELOPE_VER);
        assert_eq!(outer.dest_hash, dh);
        assert_eq!(outer.eph_pub.len(), 32);
        // Token-bytes остаются opaque — outer-парсер их не интерпретирует.
        assert!(!outer.token_bytes.is_empty());
    }

    #[test]
    fn node_without_recipient_priv_cannot_decrypt() {
        // SEC-3 acceptance criterion (advisor): чужой identity (включая
        // propagation-ноду) НЕ должен open'ить envelope.
        let recipient = PrivateIdentity::generate();
        let node = PrivateIdentity::generate();
        let dh = dest_hash(0xCC);
        let envelope = seal_envelope(&recipient.public(), dh, b"private payload");
        let err = open_envelope(&node, &envelope, None).unwrap_err();
        assert!(matches!(
            err,
            PropagationEnvelopeError::TokenError(TokenError::BadHmac)
        ));
    }

    #[test]
    fn tampered_dest_hash_breaks_decrypt() {
        // salt=dest_hash → mod dest_hash в wire даёт другой derived → HMAC fail.
        let recipient = PrivateIdentity::generate();
        let dh = dest_hash(0xDD);
        let mut envelope = seal_envelope(&recipient.public(), dh, b"binding test");
        envelope[2] ^= 0x01;
        let err = open_envelope(&recipient, &envelope, None).unwrap_err();
        assert!(matches!(
            err,
            PropagationEnvelopeError::TokenError(TokenError::BadHmac)
        ));
    }

    #[test]
    fn tampered_eph_pub_breaks_decrypt() {
        let recipient = PrivateIdentity::generate();
        let dh = dest_hash(0xEE);
        let mut envelope = seal_envelope(&recipient.public(), dh, b"ephemeral binding");
        envelope[2 + DEST_HASH_LEN] ^= 0x01;
        let err = open_envelope(&recipient, &envelope, None).unwrap_err();
        assert!(matches!(
            err,
            PropagationEnvelopeError::TokenError(TokenError::BadHmac)
        ));
    }

    #[test]
    fn tampered_token_bytes_break_decrypt() {
        let recipient = PrivateIdentity::generate();
        let dh = dest_hash(0xFF);
        let mut envelope = seal_envelope(&recipient.public(), dh, b"mac covers ct");
        let n = envelope.len();
        envelope[n - 1] ^= 0x01;
        let err = open_envelope(&recipient, &envelope, None).unwrap_err();
        assert!(matches!(
            err,
            PropagationEnvelopeError::TokenError(TokenError::BadHmac)
        ));
    }

    #[test]
    fn wrong_prefix_rejected() {
        let mut bytes = vec![0u8; PROPAGATION_ENVELOPE_HEADER_LEN + 48];
        bytes[0] = 0xAA;
        let err = parse_envelope_outer(&bytes).unwrap_err();
        assert!(matches!(err, PropagationEnvelopeError::WrongPrefix { got: 0xAA }));
    }

    #[test]
    fn wrong_version_rejected() {
        let mut bytes = vec![0u8; PROPAGATION_ENVELOPE_HEADER_LEN + 48];
        bytes[0] = PROPAGATION_ENVELOPE_PREFIX;
        bytes[1] = 9;
        let err = parse_envelope_outer(&bytes).unwrap_err();
        assert!(matches!(
            err,
            PropagationEnvelopeError::WrongVersion { got: 9, expected: 1 }
        ));
    }

    #[test]
    fn too_short_rejected() {
        let err = parse_envelope_outer(&[0xC0, 1]).unwrap_err();
        assert!(matches!(err, PropagationEnvelopeError::TooShort { .. }));
    }

    #[test]
    fn nonce_id_out_is_trailing_hmac() {
        let recipient = PrivateIdentity::generate();
        let dh = dest_hash(0x42);
        let envelope = seal_envelope(&recipient.public(), dh, b"nonce-id test");
        let outer = parse_envelope_outer(&envelope).unwrap();
        let expected_nonce = &outer.token_bytes[outer.token_bytes.len() - 32..];

        let mut got_nonce = [0u8; 32];
        let _ = open_envelope(&recipient, &envelope, Some(&mut got_nonce)).unwrap();
        assert_eq!(&got_nonce[..], expected_nonce);
    }
}
