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
    /// провалидирована в [`GroupSecret::from_bytes`].
    pub fn token(&self) -> Token {
        // SEC-11: `self.0: Zeroizing<[u8;64]>` ⇒ deref-форма `&*self.0`
        // даёт `&[u8;64]` — type-enforced AES-256, без runtime-проверки длины.
        Token::from_derived_key_256(&self.0)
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
    /// Встроенный `sender_pub` группового сообщения не парсится в
    /// валидный `PublicIdentity` (битый/подменённый блоб).
    #[error("sender identity невалидна")]
    BadSenderIdentity,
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

/// Доменный сепаратор подписи отправителя в МНОГОАВТОРСКОЙ группе.
/// Отличен от канального (`CHANNEL_AUTHOR_SIG_DOMAIN`): другая
/// конструкция (sender_pub встроен) ⇒ доменная изоляция против
/// cross-construction confusion. `&[u8]`, non-circular в тестах.
const GROUP_MSG_SIG_DOMAIN: &[u8] = b"min:group:authsig:v1";

/// Длина встроенного `PublicIdentity` отправителя (X25519‖Ed25519).
const SENDER_PUB_LEN: usize = 64;

/// Открытое групповое сообщение: проверенный отправитель + payload.
/// RORO — получатель не знает отправителя заранее, получает его на
/// выходе (для контакт-бука / метки «незнакомец» — поздний UX-слайс).
#[derive(Debug)]
pub struct GroupMessage {
    /// Чей Ed25519 проверил подпись (identity-hash → резолв контакта).
    pub sender: PublicIdentity,
    pub payload: Vec<u8>,
}

/// Материал подписи групп-сообщения: `domain ‖ dest_hash ‖
/// sender_pub ‖ payload`. sender_pub в подписи ⇒ нельзя пере-навесить
/// чужое сообщение на другого участника; dest_hash ⇒ нет cross-group
/// replay.
fn group_signed_material(
    group_dest_hash: &[u8; 16],
    sender_pub: &[u8; SENDER_PUB_LEN],
    payload: &[u8],
) -> Vec<u8> {
    let mut m = Vec::with_capacity(
        GROUP_MSG_SIG_DOMAIN.len() + 16 + SENDER_PUB_LEN + payload.len(),
    );
    m.extend_from_slice(GROUP_MSG_SIG_DOMAIN);
    m.extend_from_slice(group_dest_hash);
    m.extend_from_slice(sender_pub);
    m.extend_from_slice(payload);
    m
}

/// Запечатать сообщение МНОГОАВТОРСКОЙ группы (дешёвый путь: статический
/// PSK + per-sender подпись, БЕЗ forward secrecy — FS = `[RATCHET-1]`,
/// отдельный милстоун). Любой участник (знающий PSK) шлёт; каждое
/// сообщение криптографически атрибутировано его identity. App-level,
/// НЕ wire (внутри уже golden-проверенного `Token(psk)`). Обобщение
/// одноавторского `seal_channel_message` (там автор = владелец канала,
/// pubkey известен; тут — встроен).
pub fn seal_group_message(
    secret: &GroupSecret,
    sender: &PrivateIdentity,
    group_dest_hash: &[u8; 16],
    payload: &[u8],
) -> Vec<u8> {
    let sender_pub = sender.public().to_bytes();
    let sig = sender.sign(&group_signed_material(group_dest_hash, &sender_pub, payload));
    let mut inner = Vec::with_capacity(SENDER_PUB_LEN + AUTHOR_SIG_LEN + payload.len());
    inner.extend_from_slice(&sender_pub);
    inner.extend_from_slice(&sig);
    inner.extend_from_slice(payload);
    secret.token().encrypt(&inner)
}

/// Открыть и проверить сообщение группы: `Token(psk)`-decrypt →
/// разобрать `sender_pub ‖ sig ‖ payload` → восстановить identity
/// отправителя → verify его подписи. Возвращает проверенного
/// отправителя (для резолва «кто это» / метки «незнакомец»).
///
/// Ошибка: PSK/HMAC (`Token`); короче 128-байт префикса (`TooShort`);
/// `sender_pub` не парсится (`BadSenderIdentity`); подпись не сходится
/// (`BadAuthorSignature`) — подмена / cross-group replay.
pub fn open_group_message(
    secret: &GroupSecret,
    group_dest_hash: &[u8; 16],
    ciphertext: &[u8],
) -> Result<GroupMessage, ChannelMsgError> {
    let inner = secret.token().decrypt(ciphertext)?;
    if inner.len() < SENDER_PUB_LEN + AUTHOR_SIG_LEN {
        return Err(ChannelMsgError::TooShort(inner.len()));
    }
    let (sender_slice, rest) = inner.split_at(SENDER_PUB_LEN);
    let (sig_slice, payload) = rest.split_at(AUTHOR_SIG_LEN);

    let mut sender_pub = [0u8; SENDER_PUB_LEN];
    sender_pub.copy_from_slice(sender_slice);
    let sender = PublicIdentity::from_bytes(&sender_pub)
        .map_err(|_| ChannelMsgError::BadSenderIdentity)?;

    let mut sig = [0u8; AUTHOR_SIG_LEN];
    sig.copy_from_slice(sig_slice);
    if !sender.verify(
        &group_signed_material(group_dest_hash, &sender_pub, payload),
        &sig,
    ) {
        return Err(ChannelMsgError::BadAuthorSignature);
    }
    Ok(GroupMessage {
        sender,
        payload: payload.to_vec(),
    })
}

#[cfg(test)]
mod domain_tests {
    use super::{CHANNEL_AUTHOR_SIG_DOMAIN, GROUP_MSG_SIG_DOMAIN};

    /// Non-circular: точные байты сепараторов (memory
    /// `feedback_byte_constants_not_string_literals` — ловит
    /// whitespace/NUL-искажение Write-инструментом). Плюс инвариант:
    /// каналный и групповой домены РАЗЛИЧНЫ (доменная изоляция).
    #[test]
    fn sig_domains_exact_bytes_and_distinct() {
        assert_eq!(
            CHANNEL_AUTHOR_SIG_DOMAIN,
            &[
                0x6d, 0x69, 0x6e, 0x3a, 0x63, 0x68, 0x61, 0x6e, 0x3a, 0x61, 0x75, 0x74, 0x68,
                0x73, 0x69, 0x67, 0x3a, 0x76, 0x31,
            ]
        );
        assert_eq!(CHANNEL_AUTHOR_SIG_DOMAIN.len(), 19);
        assert_eq!(
            GROUP_MSG_SIG_DOMAIN,
            &[
                0x6d, 0x69, 0x6e, 0x3a, 0x67, 0x72, 0x6f, 0x75, 0x70, 0x3a, 0x61, 0x75, 0x74,
                0x68, 0x73, 0x69, 0x67, 0x3a, 0x76, 0x31,
            ]
        );
        assert_eq!(GROUP_MSG_SIG_DOMAIN.len(), 20);
        assert_ne!(CHANNEL_AUTHOR_SIG_DOMAIN, GROUP_MSG_SIG_DOMAIN);
    }
}
