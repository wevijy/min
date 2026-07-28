//! SEC-3 propagation envelope (C-S2, см. `plans/long-investment-design.md` §C C4).
//!
//! Wire-формат (WIRE-CRYPTO-2 S3 cutover):
//! ```text
//! 0xC0 || ver(2) || dest_hash(DEST_HASH_LEN) || eph_pub(32) || aead_wire
//! ```
//! Где `aead_wire = aead::seal(XChaChaPqHybrid, key32, aad=eph_pub, batch)` =
//! `suite_tag(1) ‖ nonce(24) ‖ ct ‖ poly1305_tag(16)` под per-recipient
//! ephemeral-derived key. Прежний AES-256-CBC+HMAC Token УДАЛЁН (hard cutover).
//!
//! KDF: `key32 = HKDF-SHA256(ikm=X25519(eph_priv, recipient_pub), salt=dest_hash,
//! info="min-prop-envelope-aead-v2", L=32)`. Salt=dest_hash блокирует cross-dest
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
use zeroize::{Zeroize, Zeroizing};

use crate::aead::{self, AeadError};
use crate::hkdf_kdf::derive;
use crate::suite::CryptoSuite;

/// Wire-prefix всех propagation-envelope'ов. Совпадает с историческим
/// «`0xC0`-batch» marker (см. `handlers.rs::handle_propagation_data`) — старый
/// и новый форматы разводим по `ver`-байту: legacy не имел `ver`, новый = 1.
pub const PROPAGATION_ENVELOPE_PREFIX: u8 = 0xC0;
/// Текущая версия propagation-envelope wire-формата (v2 = AEAD cutover, S3).
pub const PROPAGATION_ENVELOPE_VER: u8 = 2;
/// PQ-BODY-1 ver=3: офлайн PQ-конверт (X25519∧ML-KEM гибрид, тело в
/// `min_ratchet::offline_envelope`). Node роутит его по тому же `dest_hash`
/// (`0xC0|ver|dest_hash|eph_pub|...`); внутренний layout (mlkem_ct) — recipient-
/// side, узлу непрозрачен. `open_envelope` (X25519-only) его НЕ открывает.
pub const PROPAGATION_ENVELOPE_VER_PQ: u8 = 3;
/// Domain-separation info для HKDF derived-key (v2 = отделён от прежнего CBC).
const KDF_INFO: &[u8] = b"min-prop-envelope-aead-v2";
/// suite этого конверта (max-security cutover).
const SUITE: CryptoSuite = CryptoSuite::XChaChaPqHybrid;

/// Ширина `dest_hash` в propagation-конверте = ширина адреса
/// ([`min_identity::ADDRESS_LEN`]); держится локальной константой, чтобы
/// wire-layout читался без прыжка в другой крейт.
const DEST_HASH_LEN: usize = min_identity::ADDRESS_LEN;
const EPH_PUB_LEN: usize = 32;
/// Минимальная длина wire-заголовка: prefix(1) + ver(1) + dest_hash(DEST_HASH_LEN) +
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
    #[error("aead open failed: {0}")]
    Aead(#[from] AeadError),
}

/// Decoded outer layer (node-side: всё что нужно для роутинга, БЕЗ доступа к inner).
#[derive(Debug, Clone, Copy)]
pub struct PropagationEnvelopeOuter<'a> {
    pub version: u8,
    pub dest_hash: [u8; DEST_HASH_LEN],
    pub eph_pub: [u8; EPH_PUB_LEN],
    /// AEAD-wire: `suite_tag ‖ nonce ‖ ct ‖ tag`. Node-side хранит opaque,
    /// recipient-side decrypt'ит. Borrow от исходных wire-байт.
    pub token_bytes: &'a [u8],
}

/// Запечатать `batch` для recipient'а: ephemeral X25519 → derived32 → XChaCha20-Poly1305.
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
    let mut shared_bytes = Zeroizing::new(*shared.as_bytes());

    let key = derive_key32(shared_bytes.as_slice(), &dest_hash);
    shared_bytes.zeroize();
    let eph = *eph_pub.as_bytes();
    // AAD=`suite‖eph_pub‖nonce` (P0-B). dest_hash связан через KDF-salt.
    let aead_wire = aead::seal(SUITE, &key, &eph, batch);

    let mut out = Vec::with_capacity(PROPAGATION_ENVELOPE_HEADER_LEN + aead_wire.len());
    out.push(PROPAGATION_ENVELOPE_PREFIX);
    out.push(PROPAGATION_ENVELOPE_VER);
    out.extend_from_slice(&dest_hash);
    out.extend_from_slice(&eph);
    out.extend_from_slice(&aead_wire);
    out
}

/// HKDF-SHA256 → 32-байтный AEAD-ключ (salt=dest_hash, см. модульный KDF-dok).
fn derive_key32(shared: &[u8], dest_hash: &[u8; DEST_HASH_LEN]) -> Zeroizing<[u8; 32]> {
    let d = Zeroizing::new(derive(shared, Some(dest_hash), KDF_INFO, 32));
    let arr: [u8; 32] = d.as_slice().try_into().expect("derive(...,32) → 32 байта");
    Zeroizing::new(arr)
}

/// Распарсить outer-слой БЕЗ криптографии. Node-side: всё что нужно для
/// `propagation_queue` routing. Privacy: node физически не имеет ключа,
/// чтобы decrypt'ить `token_bytes`.
pub fn parse_envelope_outer(
    bytes: &[u8],
) -> Result<PropagationEnvelopeOuter<'_>, PropagationEnvelopeError> {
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
    // PQ-BODY-1: node роутит и ver=2 (X25519), и ver=3 (PQ-гибрид) по общему
    // header'у (prefix|ver|dest_hash|eph_pub одинаково). Внутренний layout ver=3
    // (mlkem_ct) — recipient-side; `token_bytes` для узла opaque в обоих ver.
    if version != PROPAGATION_ENVELOPE_VER && version != PROPAGATION_ENVELOPE_VER_PQ {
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
/// `nonce_id_out` записывается 24-байтным AEAD-nonce'ом (в первых 24 байтах,
/// хвост обнулён) — caller хукует в replay-cache (SEC-8 mirror C-S3d). После
/// AEAD-cutover'а источник nonce_id = уникальный per-msg nonce, не trailing HMAC.
pub fn open_envelope(
    me: &PrivateIdentity,
    bytes: &[u8],
    nonce_id_out: Option<&mut [u8; 32]>,
) -> Result<([u8; DEST_HASH_LEN], Vec<u8>), PropagationEnvelopeError> {
    let outer = parse_envelope_outer(bytes)?;
    // X25519-only opener строго ver=2: ver=3 (PQ-гибрид) открывает
    // `min_ratchet::offline_envelope::open_offline_envelope` (P3-D), не этот путь.
    if outer.version != PROPAGATION_ENVELOPE_VER {
        return Err(PropagationEnvelopeError::WrongVersion {
            got: outer.version,
            expected: PROPAGATION_ENVELOPE_VER,
        });
    }
    let mut shared = Zeroizing::new(me.diffie_hellman(&outer.eph_pub));
    let key = derive_key32(shared.as_slice(), &outer.dest_hash);
    shared.zeroize();

    if let Some(slot) = nonce_id_out {
        if let Some(nonce) = aead::nonce_of(outer.token_bytes) {
            slot.fill(0);
            slot[..nonce.len()].copy_from_slice(&nonce);
        }
    }

    let plaintext = aead::open(&key, &outer.eph_pub, outer.token_bytes)?;
    Ok((outer.dest_hash, plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::ADDRESS_LEN;

    fn dest_hash(b: u8) -> [u8; ADDRESS_LEN] {
        [b; ADDRESS_LEN]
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
            PropagationEnvelopeError::Aead(AeadError::Decrypt)
        ));
    }

    #[test]
    fn tampered_dest_hash_breaks_decrypt() {
        // salt=dest_hash → mod dest_hash в wire даёт другой derived → AEAD fail.
        let recipient = PrivateIdentity::generate();
        let dh = dest_hash(0xDD);
        let mut envelope = seal_envelope(&recipient.public(), dh, b"binding test");
        envelope[2] ^= 0x01;
        let err = open_envelope(&recipient, &envelope, None).unwrap_err();
        assert!(matches!(
            err,
            PropagationEnvelopeError::Aead(AeadError::Decrypt)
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
            PropagationEnvelopeError::Aead(AeadError::Decrypt)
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
            PropagationEnvelopeError::Aead(AeadError::Decrypt)
        ));
    }

    #[test]
    fn wrong_prefix_rejected() {
        let mut bytes = vec![0u8; PROPAGATION_ENVELOPE_HEADER_LEN + 48];
        bytes[0] = 0xAA;
        let err = parse_envelope_outer(&bytes).unwrap_err();
        assert!(matches!(
            err,
            PropagationEnvelopeError::WrongPrefix { got: 0xAA }
        ));
    }

    #[test]
    fn wrong_version_rejected() {
        let mut bytes = vec![0u8; PROPAGATION_ENVELOPE_HEADER_LEN + 48];
        bytes[0] = PROPAGATION_ENVELOPE_PREFIX;
        bytes[1] = 9;
        let err = parse_envelope_outer(&bytes).unwrap_err();
        assert!(matches!(
            err,
            PropagationEnvelopeError::WrongVersion {
                got: 9,
                expected: 2
            }
        ));
    }

    #[test]
    fn too_short_rejected() {
        let err = parse_envelope_outer(&[0xC0, 1]).unwrap_err();
        assert!(matches!(err, PropagationEnvelopeError::TooShort { .. }));
    }

    /// PQ-BODY-1: ver=3 (PQ-конверт) роутится `parse_envelope_outer` — узел
    /// извлекает dest_hash/eph_pub одинаково с ver=2; token opaque.
    #[test]
    fn parse_accepts_pq_version() {
        let mut bytes = vec![0u8; PROPAGATION_ENVELOPE_HEADER_LEN + 48];
        bytes[0] = PROPAGATION_ENVELOPE_PREFIX;
        bytes[1] = PROPAGATION_ENVELOPE_VER_PQ;
        bytes[2..2 + DEST_HASH_LEN].copy_from_slice(&dest_hash(0x37));
        let outer = parse_envelope_outer(&bytes).expect("ver=3 роутится");
        assert_eq!(outer.version, PROPAGATION_ENVELOPE_VER_PQ);
        assert_eq!(outer.dest_hash, dest_hash(0x37));
    }

    /// PQ-BODY-1: X25519-only `open_envelope` НЕ открывает ver=3 (это делает
    /// `min_ratchet::offline_envelope`) — fail-closed по версии до крипто-работы.
    #[test]
    fn open_envelope_rejects_pq_version() {
        let mut bytes = vec![0u8; PROPAGATION_ENVELOPE_HEADER_LEN + 48];
        bytes[0] = PROPAGATION_ENVELOPE_PREFIX;
        bytes[1] = PROPAGATION_ENVELOPE_VER_PQ;
        let me = PrivateIdentity::generate();
        let err = open_envelope(&me, &bytes, None).unwrap_err();
        assert!(matches!(
            err,
            PropagationEnvelopeError::WrongVersion {
                got: 3,
                expected: 2
            }
        ));
    }

    #[test]
    fn nonce_id_out_is_aead_nonce() {
        let recipient = PrivateIdentity::generate();
        let dh = dest_hash(0x42);
        let envelope = seal_envelope(&recipient.public(), dh, b"nonce-id test");
        let outer = parse_envelope_outer(&envelope).unwrap();
        let expected = aead::nonce_of(outer.token_bytes).unwrap();

        let mut got_nonce = [0u8; 32];
        let _ = open_envelope(&recipient, &envelope, Some(&mut got_nonce)).unwrap();
        // Первые 24 байта = AEAD-nonce, хвост обнулён.
        assert_eq!(&got_nonce[..24], &expected[..]);
        assert_eq!(&got_nonce[24..], &[0u8; 8]);
    }
}
