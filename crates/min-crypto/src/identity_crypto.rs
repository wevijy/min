// SPDX-License-Identifier: Apache-2.0
//! Identity-уровень encrypt/decrypt: ephemeral X25519 ECDH + XChaCha20-Poly1305
//! AEAD (WIRE-CRYPTO-2 S3, hard cutover — RNS-compat НЕ держим).
//!
//! Output layout (cutover):
//! ```text
//! ephemeral_pub_x25519 (32) || suite_tag(1) || nonce(24) || ciphertext || poly1305_tag(16)
//! ```
//! где хвост (от `suite_tag`) — выход [`crate::aead::seal`]. AAD связывает
//! `suite_tag || eph_pub || nonce` (anti-downgrade + binding эфемерного ключа).
//!
//! Эфемерный X25519 per-msg ⇒ derived-key уникален per-msg ⇒ random 192-бит
//! nonce безопасен by construction. Прежний AES-256-CBC+HMAC и AES-128
//! decrypt-fallback УДАЛЕНЫ — oracle-окно закрыто жёстким cutover'ом (P2-b).

use min_identity::{PrivateIdentity, PublicIdentity};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::Rng;
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519Pub, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::aead::{self, AeadError, AEAD_MIN_WIRE_LEN};
use crate::hkdf_kdf::derive_array;
use crate::suite::CryptoSuite;

const EPHEMERAL_PUB_LEN: usize = min_identity::X25519_PUB_LEN;
const MIN_ENVELOPE_LEN: usize = EPHEMERAL_PUB_LEN + AEAD_MIN_WIRE_LEN;
/// Domain-separation info для HKDF: отделяет AEAD-ключ от прежнего CBC-ключа
/// (был `info=b""`, L=64) и от propagation/at_rest доменов.
const KDF_INFO: &[u8] = b"min-identity-envelope-aead-v2";
/// suite этого конверта (max-security cutover).
const SUITE: CryptoSuite = CryptoSuite::XChaChaPqHybrid;

#[derive(Debug, Error)]
pub enum IdentityCryptoError {
    #[error("envelope слишком короткий: {got} байт (минимум {min})")]
    EnvelopeTooShort { got: usize, min: usize },
    #[error("aead open failed: {0}")]
    Aead(#[from] AeadError),
    /// `X25519-LOW-ORDER-UNCHECKED`: эфемерная точка отправителя пришла с
    /// провода и оказалась малопорядковой ⇒ DH дал нулевой «общий секрет»,
    /// который вычисляет любой наблюдатель по одним публичным данным.
    /// Отвергаем, не выводя из него ключ.
    #[error("X25519-DH вырожден: эфемерная точка отправителя малопорядковая")]
    NonContributoryDh,
}

/// Зашифровать `plaintext` для получателя `recipient`. Возвращает
/// `eph_pub(32) || aead::seal(...)`. XChaCha20-Poly1305 под per-msg ephemeral
/// derived-key (random nonce безопасен — ключ уникален).
pub fn encrypt(recipient: &PublicIdentity, plaintext: &[u8]) -> Vec<u8> {
    let mut seed = [0u8; 32];
    UnwrapErr(SysRng).fill_bytes(&mut seed);
    // SEC-zeroize: StaticSecret::from копирует Copy-массив; local seed-копия
    // зануляется после consume.
    let ephemeral_priv = StaticSecret::from(seed);
    seed.zeroize();
    let ephemeral_pub = X25519Pub::from(&ephemeral_priv);

    let recipient_pub_bytes = recipient.encryption_pub_bytes();
    let peer_pub = X25519Pub::from(recipient_pub_bytes);
    let shared = ephemeral_priv.diffie_hellman(&peer_pub);
    let mut shared_bytes = Zeroizing::new(*shared.as_bytes());

    let salt = recipient.hash();
    let key = derive_key32(shared_bytes.as_slice(), &salt);
    shared_bytes.zeroize();

    let eph = *ephemeral_pub.as_bytes();
    let wire = aead::seal(SUITE, &key, &eph, plaintext);

    let mut out = Vec::with_capacity(EPHEMERAL_PUB_LEN + wire.len());
    out.extend_from_slice(&eph);
    out.extend_from_slice(&wire);
    out
}

/// Расшифровать envelope `my_identity`'ом. Fail-closed по suite_tag и AEAD-тегу
/// (без legacy-fallback'а).
pub fn decrypt(
    my_identity: &PrivateIdentity,
    envelope: &[u8],
) -> Result<Vec<u8>, IdentityCryptoError> {
    if envelope.len() < MIN_ENVELOPE_LEN {
        return Err(IdentityCryptoError::EnvelopeTooShort {
            got: envelope.len(),
            min: MIN_ENVELOPE_LEN,
        });
    }
    let mut peer_pub = [0u8; 32];
    peer_pub.copy_from_slice(&envelope[..EPHEMERAL_PUB_LEN]);
    let wire = &envelope[EPHEMERAL_PUB_LEN..];

    let mut shared = Zeroizing::new(my_identity.diffie_hellman(&peer_pub));
    // `X25519-LOW-ORDER-UNCHECKED`: `peer_pub` целиком с провода. Предикат
    // берём у `min-identity` (единственный владелец), а не
    // `SharedSecret::was_contributory` — `diffie_hellman` отдаёт байты, а не
    // `SharedSecret`.
    if !min_identity::x25519_shared_is_contributory(&shared) {
        return Err(IdentityCryptoError::NonContributoryDh);
    }
    let salt = my_identity.hash();
    let key = derive_key32(shared.as_slice(), &salt);
    shared.zeroize();

    Ok(aead::open(&key, &peer_pub, wire)?)
}

/// Извлечь 24B AEAD-nonce из single-конверта
/// (`eph_pub(32) ‖ suite_tag ‖ nonce ‖ ct ‖ tag`) без расшифровки — источник
/// replay-cache nonce_id для opportunistic-пути. Зеркало
/// [`crate::link_nonce_of`], который снимает `flags(1)`; здесь снимается
/// `eph_pub(32)`. `None`, если буфер короче `eph_pub + suite_tag + nonce`.
pub fn single_nonce_of(envelope: &[u8]) -> Option<[u8; aead::AEAD_NONCE_LEN]> {
    if envelope.len() < EPHEMERAL_PUB_LEN {
        return None;
    }
    aead::nonce_of(&envelope[EPHEMERAL_PUB_LEN..])
}

/// HKDF-SHA256 → 32-байтный AEAD-ключ. 32 (не 64 как в прежнем CBC+HMAC):
/// AEAD не нуждается в отдельном HMAC-ключе.
fn derive_key32(shared: &[u8], salt: &[u8]) -> Zeroizing<[u8; 32]> {
    derive_array::<32>(shared, Some(salt), KDF_INFO)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let recipient = PrivateIdentity::generate();
        for plain in [
            b"".as_ref(),
            b"a".as_ref(),
            b"Hello, mesh!".as_ref(),
            &[0xABu8; 200],
        ] {
            let envelope = encrypt(&recipient.public(), plain);
            let out = decrypt(&recipient, &envelope).unwrap();
            assert_eq!(out, plain);
        }
    }

    #[test]
    fn envelope_layout_and_suite_tag() {
        let recipient = PrivateIdentity::generate();
        let envelope = encrypt(&recipient.public(), b"layout");
        assert!(envelope.len() >= MIN_ENVELOPE_LEN);
        // suite_tag-байт идёт сразу после eph_pub(32).
        assert_eq!(envelope[EPHEMERAL_PUB_LEN], SUITE.tag());
    }

    #[test]
    fn decrypt_wrong_recipient_fails() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let envelope = encrypt(&alice.public(), b"hello alice");
        let err = decrypt(&bob, &envelope).unwrap_err();
        assert!(matches!(err, IdentityCryptoError::Aead(AeadError::Decrypt)));
    }

    #[test]
    fn tampered_envelope_fails() {
        let alice = PrivateIdentity::generate();
        let mut envelope = encrypt(&alice.public(), b"original");
        // Offset 40 попадает в nonce-регион (входит в AAD) ⇒ тег не сойдётся.
        envelope[40] ^= 0x01;
        let err = decrypt(&alice, &envelope).unwrap_err();
        assert!(matches!(err, IdentityCryptoError::Aead(AeadError::Decrypt)));
    }

    /// Офсет nonce подтверждается ПОВЕДЕНИЕМ на реальном конверте, а не
    /// арифметикой: тот же конверт даёт тот же nonce (replay опознаваем),
    /// а свежий конверт того же текста тому же адресату — другой (случайный
    /// per-msg nonce). Это ровно то свойство, на котором стоит replay-кэш.
    #[test]
    fn single_nonce_is_stable_per_envelope_and_unique_per_encrypt() {
        let alice = PrivateIdentity::generate();
        let envelope = encrypt(&alice.public(), b"same text");
        let again = encrypt(&alice.public(), b"same text");

        let n1 = single_nonce_of(&envelope).expect("nonce есть");
        let n1_repeat = single_nonce_of(&envelope).expect("nonce есть");
        let n2 = single_nonce_of(&again).expect("nonce есть");

        assert_eq!(n1, n1_repeat, "тот же конверт — тот же nonce");
        assert_ne!(n1, n2, "разные конверты — разные nonce");
        // Чтение nonce не портит конверт.
        assert_eq!(decrypt(&alice, &envelope).unwrap(), b"same text");
    }

    /// Не-циркулярная проверка, что вернулся именно nonce-регион: порча
    /// байтов ПО ВОЗВРАЩЁННОМУ смещению обязана ломать decrypt (nonce входит
    /// в AAD), а сам возвращённый срез обязан совпасть с тем, что лежит в
    /// конверте после `eph_pub ‖ suite_tag`.
    #[test]
    fn single_nonce_points_at_the_real_nonce_region() {
        let alice = PrivateIdentity::generate();
        let mut envelope = encrypt(&alice.public(), b"payload");
        let nonce = single_nonce_of(&envelope).expect("nonce есть");

        let start = EPHEMERAL_PUB_LEN + 1;
        assert_eq!(&envelope[start..start + nonce.len()], &nonce[..]);

        envelope[start] ^= 0x01;
        assert!(
            decrypt(&alice, &envelope).is_err(),
            "порча nonce ломает AEAD"
        );
        assert_ne!(single_nonce_of(&envelope).unwrap(), nonce);
    }

    #[test]
    fn single_nonce_of_too_short_is_none() {
        assert!(single_nonce_of(&[]).is_none());
        assert!(single_nonce_of(&[0u8; EPHEMERAL_PUB_LEN]).is_none());
        assert!(single_nonce_of(&[0u8; EPHEMERAL_PUB_LEN + 24]).is_none());
        assert!(single_nonce_of(&[0u8; EPHEMERAL_PUB_LEN + 25]).is_some());
    }

    #[test]
    fn short_envelope_rejected() {
        let alice = PrivateIdentity::generate();
        let err = decrypt(&alice, &[0u8; 30]).unwrap_err();
        assert!(matches!(err, IdentityCryptoError::EnvelopeTooShort { .. }));
    }

    /// `X25519-LOW-ORDER-UNCHECKED`: конверт, который наблюдатель собирает
    /// ИЗ ОДНИХ ПУБЛИЧНЫХ ДАННЫХ, обязан не открываться.
    ///
    /// Механизм: эфемерная точка отправителя — малопорядковая, поэтому DH у
    /// получателя даёт 32 нуля независимо от его приватного ключа, а соль
    /// HKDF — это его адрес, публичный по определению. Значит AEAD-ключ
    /// вычислим третьей стороной, и без гейта получатель принял бы такой
    /// конверт как честно зашифрованный ему.
    #[test]
    fn observer_forged_envelope_on_a_low_order_point_is_refused() {
        // Порядок 8, каноническая точка (тот же список, что у libsodium).
        const LOW_ORDER: [u8; 32] = [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ];
        let recipient = PrivateIdentity::generate();

        // Справка об исполнении: путь действительно вырожденный — DH
        // получателя даёт нули, то есть у «атакующего» и у него один секрет.
        let recipient_shared = recipient.diffie_hellman(&LOW_ORDER);
        assert_eq!(
            recipient_shared, [0u8; 32],
            "сцена не та: точка не вырождает DH"
        );

        // Сборка атакующего: он знает только адрес получателя.
        let observer_key = derive_key32(&[0u8; 32], &recipient.hash());
        let forged_tail = aead::seal(SUITE, &observer_key, &LOW_ORDER, b"forged");
        let mut forged = Vec::with_capacity(EPHEMERAL_PUB_LEN + forged_tail.len());
        forged.extend_from_slice(&LOW_ORDER);
        forged.extend_from_slice(&forged_tail);

        // Контроль сцены: ключ атакующего = ключ, который вывел бы получатель.
        assert_eq!(
            *observer_key,
            *derive_key32(&recipient_shared, &recipient.hash()),
            "без гейта получатель вывел бы РОВНО этот ключ"
        );
        // Тот же контроль на уровне AEAD: конверт вскрывается ключом
        // атакующего, то есть он валиден и не отвергается разбором.
        assert_eq!(
            aead::open(&observer_key, &LOW_ORDER, &forged[EPHEMERAL_PUB_LEN..]).unwrap(),
            b"forged",
        );

        let err = decrypt(&recipient, &forged).unwrap_err();
        assert!(
            matches!(err, IdentityCryptoError::NonContributoryDh),
            "вырожденный DH обязан отвергаться отдельной ошибкой, получено {err:?}"
        );
    }

    /// Контрольная рука: честный конверт по тому же пути открывается — гейт
    /// отвергает вырожденный DH, а не всё подряд.
    #[test]
    fn honest_envelope_still_opens_after_the_gate() {
        let recipient = PrivateIdentity::generate();
        let envelope = encrypt(&recipient.public(), b"honest");
        assert_eq!(decrypt(&recipient, &envelope).unwrap(), b"honest");
    }
}
