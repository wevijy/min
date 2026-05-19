//! GROUP/канал симметричный секрет (PSK) — ключ Token для GROUP-destination.
//!
//! RNS GROUP шифрует payload **чистым `Token(psk)`** (без HKDF/ratchet),
//! PSK = сырой 64-байтовый ключ AES-256
//! (`Token.generate_key(AES_256_CBC)=os.urandom(64)`, проектный red-line).
//! Подтверждено byte-exact против РЕАЛЬНОГО python-rns GROUP-destination
//! (`tests/interop/group_vectors.json`, slice S-CH1).
//!
//! Reference: `RNS/Destination.py:601-653`, `RNS/Cryptography/Token.py:52-72`.

use min_identity::{PrivateIdentity, PublicIdentity};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::token::{Token, TokenError};

/// Длина PSK канала/группы — 64 байта (AES-256, red-line проекта).
pub const GROUP_SECRET_LEN: usize = 64;

/// Симметричный секрет канала/группы (RNS GROUP PSK).
///
/// Сырьё зануляется при `Drop` (`Zeroizing`) — secret-at-rest hygiene
/// (IMPROVEMENTS §5 SEC-4: «нет zeroize» — рек. №1 арх-ревью). К адресу
/// destination НЕ относится: GROUP-адрес считается как SINGLE
/// (`min-identity::Destination::group_input`); PSK только шифрует payload.
pub struct GroupSecret(Zeroizing<[u8; GROUP_SECRET_LEN]>);

impl GroupSecret {
    /// Принимает ровно 64 байта (AES-256). Иная длина → ошибка
    /// (зеркало `Token::from_derived_key` для невалидной длины).
    pub fn from_bytes(psk: &[u8]) -> Result<Self, TokenError> {
        if psk.len() != GROUP_SECRET_LEN {
            return Err(TokenError::InvalidKeyLength(psk.len()));
        }
        let mut buf = Zeroizing::new([0u8; GROUP_SECRET_LEN]);
        buf.copy_from_slice(psk);
        Ok(Self(buf))
    }

    /// Token для encrypt/decrypt payload'а GROUP-destination. Длина уже
    /// провалидирована в [`GroupSecret::from_bytes`], поэтому `expect`
    /// здесь недостижим.
    pub fn token(&self) -> Token {
        Token::from_derived_key(&self.0[..]).expect("64-байтовый PSK валиден по конструкции")
    }
}

impl core::fmt::Debug for GroupSecret {
    /// Секрет не печатается (как `PrivateIdentity` в `min-identity`).
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("GroupSecret(<redacted 64B>)")
    }
}

/// Доменный сепаратор подписи автора канала. Байт-строка (`&[u8]`, без
/// whitespace) — memory `feedback_byte_constants_not_string_literals`:
/// сепаратор НЕ обычная `&str`, и проверяется non-circular в тестах.
const CHANNEL_AUTHOR_SIG_DOMAIN: &[u8] = b"min:chan:authsig:v1";

/// Длина Ed25519-подписи автора (префикс inner-blob'а).
const AUTHOR_SIG_LEN: usize = 64;

/// Ошибка открытия авторского сообщения канала.
#[derive(Debug, Error)]
pub enum ChannelMsgError {
    /// Token-слой (HMAC/padding/длина) — чужой/битый шифртекст или PSK.
    #[error("token: {0}")]
    Token(#[from] TokenError),
    /// Расшифровка прошла, но inner короче 64-байтового sig-префикса.
    #[error("inner короче подписи: {0} < {AUTHOR_SIG_LEN}")]
    TooShort(usize),
    /// Подпись не сходится: отправитель не владеет приватным ключом
    /// канала (знания PSK НЕдостаточно для авторства), либо сообщение
    /// подменено / реплейнуто из другого канала (dest_hash binding).
    #[error("подпись автора невалидна")]
    BadAuthorSignature,
}

/// Материал, который подписывает автор: `domain ‖ channel_dest_hash ‖
/// payload`. Привязка к `dest_hash` блокирует cross-channel replay.
fn author_signed_material(channel_dest_hash: &[u8; 16], payload: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(CHANNEL_AUTHOR_SIG_DOMAIN.len() + 16 + payload.len());
    m.extend_from_slice(CHANNEL_AUTHOR_SIG_DOMAIN);
    m.extend_from_slice(channel_dest_hash);
    m.extend_from_slice(payload);
    m
}

/// Запечатать авторское broadcast-сообщение канала (Вариант B, app-level,
/// НЕ wire): автор подписывает `domain‖dest_hash‖payload`, затем
/// `Token(psk)`-шифруется `sig(64)‖payload`. Подпись — внутри уже
/// golden-проверенного Token-payload'а ⇒ нулевая новая wire-поверхность.
pub fn seal_channel_message(
    secret: &GroupSecret,
    author: &PrivateIdentity,
    channel_dest_hash: &[u8; 16],
    payload: &[u8],
) -> Vec<u8> {
    let sig = author.sign(&author_signed_material(channel_dest_hash, payload));
    let mut inner = Vec::with_capacity(AUTHOR_SIG_LEN + payload.len());
    inner.extend_from_slice(&sig);
    inner.extend_from_slice(payload);
    secret.token().encrypt(&inner)
}

/// Открыть и проверить авторское сообщение канала: `Token(psk)`-decrypt,
/// затем verify подписи против известного `PublicIdentity` канала
/// (подписчик знает pubkey из destination/announce out-of-band).
///
/// Ошибка, если: PSK/HMAC/padding не сходятся (`Token`), inner короче
/// подписи, ИЛИ подпись невалидна (чужой автор без приватного ключа
/// канала / подмена / cross-channel replay).
pub fn open_channel_message(
    secret: &GroupSecret,
    author_pub: &PublicIdentity,
    channel_dest_hash: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Vec<u8>, ChannelMsgError> {
    let inner = secret.token().decrypt(ciphertext)?;
    if inner.len() < AUTHOR_SIG_LEN {
        return Err(ChannelMsgError::TooShort(inner.len()));
    }
    let (sig_slice, payload) = inner.split_at(AUTHOR_SIG_LEN);
    let mut sig = [0u8; AUTHOR_SIG_LEN];
    sig.copy_from_slice(sig_slice);
    if !author_pub.verify(&author_signed_material(channel_dest_hash, payload), &sig) {
        return Err(ChannelMsgError::BadAuthorSignature);
    }
    Ok(payload.to_vec())
}

#[cfg(test)]
mod domain_tests {
    use super::CHANNEL_AUTHOR_SIG_DOMAIN;

    /// Non-circular: точные байты сепаратора (memory
    /// `feedback_byte_constants_not_string_literals` — ловит
    /// whitespace/NUL-искажение Write-инструментом).
    #[test]
    fn author_sig_domain_exact_bytes() {
        assert_eq!(
            CHANNEL_AUTHOR_SIG_DOMAIN,
            &[
                0x6d, 0x69, 0x6e, 0x3a, 0x63, 0x68, 0x61, 0x6e, 0x3a, 0x61, 0x75, 0x74, 0x68,
                0x73, 0x69, 0x67, 0x3a, 0x76, 0x31,
            ]
        );
        assert_eq!(CHANNEL_AUTHOR_SIG_DOMAIN.len(), 19);
    }
}
