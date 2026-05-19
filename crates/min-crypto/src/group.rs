//! GROUP/канал симметричный секрет (PSK) — ключ Token для GROUP-destination.
//!
//! RNS GROUP шифрует payload **чистым `Token(psk)`** (без HKDF/ratchet),
//! PSK = сырой 64-байтовый ключ AES-256
//! (`Token.generate_key(AES_256_CBC)=os.urandom(64)`, проектный red-line).
//! Подтверждено byte-exact против РЕАЛЬНОГО python-rns GROUP-destination
//! (`tests/interop/group_vectors.json`, slice S-CH1).
//!
//! Reference: `RNS/Destination.py:601-653`, `RNS/Cryptography/Token.py:52-72`.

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
