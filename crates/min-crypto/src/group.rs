// SPDX-License-Identifier: Apache-2.0
//! GROUP/канал симметричный секрет (PSK) — AEAD-ключ для GROUP-destination.
//!
//! WIRE-CRYPTO-2 S5 (2026-06-23): payload канала/группы шифруется
//! **XChaCha20-Poly1305 AEAD** ([`crate::aead`]) ключом, выведенным HKDF из 64B
//! PSK. Hard cutover с прежнего `Token(psk)` (AES-256-CBC+HMAC, byte-exact
//! python-rns GROUP) — крипто-стойкость > RNS-совместимость
//! (размен сознательный: сеть пока мала). Random-192-бит nonce безопасен под
//! переиспользуемым PSK при МНОГИХ независимых отправителях (коллизия ~2^96,
//! без координации) — это и есть мотив XChaCha для GROUP. AAD биндит
//! `suite_tag‖group_dest_hash‖nonce`: anti-downgrade + анти-cross-channel
//! replay на самом AEAD-слое. Sender-привязка обеспечена встроенной Ed25519-
//! подписью (недоступна до расшифровки ⇒ в AAD не входит, там избыточна).

use min_identity::{PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::aead::{self, AeadError};
use crate::hkdf_kdf::derive_array;
use crate::suite::CryptoSuite;
use crate::token::TokenError;

/// Длина PSK канала/группы — 64 байта (red-line хранения проекта).
pub const GROUP_SECRET_LEN: usize = 64;

/// Domain-sep для вывода 32B XChaCha-ключа GROUP-слоя из 64B PSK.
const GROUP_AEAD_INFO: &[u8] = b"min-group-aead-v2";

/// Симметричный секрет канала/группы (RNS GROUP PSK).
///
/// Сырьё зануляется при `Drop` (`Zeroizing`) — secret-at-rest hygiene
/// (SEC-4: раньше сырьё не занулялось — рек. №1 арх-ревью). К адресу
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

    /// WIRE-CRYPTO-2 S5: вывести 32B XChaCha20-ключ из 64B PSK (HKDF,
    /// domain-sep [`GROUP_AEAD_INFO`]). salt не нужен — PSK уже общий секрет.
    /// Зануление — свойство типа ([`Zeroizing`]), caller ничего не должен.
    fn aead_key(&self) -> Zeroizing<[u8; 32]> {
        derive_array::<32>(&self.0[..], None, GROUP_AEAD_INFO)
    }
}

impl core::fmt::Debug for GroupSecret {
    /// Секрет не печатается (как `PrivateIdentity` в `min-identity`).
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("GroupSecret(<redacted 64B>)")
    }
}

/// Доменный сепаратор подписи автора канала. Байт-строка (`&[u8]`, без
/// whitespace: хвостовой пробел строкового литерала искажался при записи) —
/// сепаратор НЕ обычная `&str`, и проверяется non-circular в тестах.
const CHANNEL_AUTHOR_SIG_DOMAIN: &[u8] = b"min:chan:authsig:v1";

/// Длина Ed25519-подписи автора (префикс inner-blob'а).
const AUTHOR_SIG_LEN: usize = min_identity::ED25519_SIG_LEN;

/// Ошибка открытия авторского сообщения канала.
#[derive(Debug, Error)]
pub enum ChannelMsgError {
    /// AEAD-слой: чужой/битый шифртекст, неверный PSK, подмена AAD/suite/nonce.
    #[error("aead: {0}")]
    Aead(#[from] AeadError),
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
fn author_signed_material(channel_dest_hash: &[u8; ADDRESS_LEN], payload: &[u8]) -> Vec<u8> {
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
    channel_dest_hash: &[u8; ADDRESS_LEN],
    payload: &[u8],
) -> Vec<u8> {
    let sig = author.sign(&author_signed_material(channel_dest_hash, payload));
    let mut inner = Vec::with_capacity(AUTHOR_SIG_LEN + payload.len());
    inner.extend_from_slice(&sig);
    inner.extend_from_slice(payload);
    let key = secret.aead_key();
    aead::seal(
        CryptoSuite::XChaChaPqHybrid,
        &key,
        channel_dest_hash,
        &inner,
    )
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
    channel_dest_hash: &[u8; ADDRESS_LEN],
    ciphertext: &[u8],
) -> Result<Vec<u8>, ChannelMsgError> {
    let key = secret.aead_key();
    let res = aead::open(&key, channel_dest_hash, ciphertext);
    let inner = res?;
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
const SENDER_PUB_LEN: usize = min_identity::CORE_PUBLIC_LEN;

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
    group_dest_hash: &[u8; ADDRESS_LEN],
    sender_pub: &[u8; SENDER_PUB_LEN],
    payload: &[u8],
) -> Vec<u8> {
    let mut m =
        Vec::with_capacity(GROUP_MSG_SIG_DOMAIN.len() + 16 + SENDER_PUB_LEN + payload.len());
    m.extend_from_slice(GROUP_MSG_SIG_DOMAIN);
    m.extend_from_slice(group_dest_hash);
    m.extend_from_slice(sender_pub);
    m.extend_from_slice(payload);
    m
}

/// Запечатать сообщение МНОГОАВТОРСКОЙ группы (дешёвый путь: статический
/// PSK + per-sender подпись, БЕЗ forward secrecy).
///
/// **Продакшн этим не пользуется**: реальные группы идут через MLS
/// (`min-ratchet`), у которого FS есть; вне `min-crypto` вызовов нет,
/// живые — только собственные тесты крейта. Прежняя пометка «FS = отдельный
/// милстоун» устарела: милстоун закрыт другим механизмом, а не здесь.
///
/// Любой участник (знающий PSK) шлёт; каждое
/// сообщение криптографически атрибутировано его identity. App-level,
/// НЕ wire (внутри уже golden-проверенного `Token(psk)`). Обобщение
/// одноавторского `seal_channel_message` (там автор = владелец канала,
/// pubkey известен; тут — встроен).
pub fn seal_group_message(
    secret: &GroupSecret,
    sender: &PrivateIdentity,
    group_dest_hash: &[u8; ADDRESS_LEN],
    payload: &[u8],
) -> Vec<u8> {
    let sender_pub = sender.public().to_bytes();
    let sig = sender.sign(&group_signed_material(
        group_dest_hash,
        &sender_pub,
        payload,
    ));
    let mut inner = Vec::with_capacity(SENDER_PUB_LEN + AUTHOR_SIG_LEN + payload.len());
    inner.extend_from_slice(&sender_pub);
    inner.extend_from_slice(&sig);
    inner.extend_from_slice(payload);
    let key = secret.aead_key();
    aead::seal(CryptoSuite::XChaChaPqHybrid, &key, group_dest_hash, &inner)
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
    group_dest_hash: &[u8; ADDRESS_LEN],
    ciphertext: &[u8],
) -> Result<GroupMessage, ChannelMsgError> {
    let key = secret.aead_key();
    let res = aead::open(&key, group_dest_hash, ciphertext);
    let inner = res?;
    if inner.len() < SENDER_PUB_LEN + AUTHOR_SIG_LEN {
        return Err(ChannelMsgError::TooShort(inner.len()));
    }
    let (sender_slice, rest) = inner.split_at(SENDER_PUB_LEN);
    let (sig_slice, payload) = rest.split_at(AUTHOR_SIG_LEN);

    let mut sender_pub = [0u8; SENDER_PUB_LEN];
    sender_pub.copy_from_slice(sender_slice);
    let sender =
        PublicIdentity::from_bytes(&sender_pub).map_err(|_| ChannelMsgError::BadSenderIdentity)?;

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

    /// Non-circular: точные байты сепараторов (ловит
    /// whitespace/NUL-искажение Write-инструментом). Плюс инвариант:
    /// каналный и групповой домены РАЗЛИЧНЫ (доменная изоляция).
    #[test]
    fn sig_domains_exact_bytes_and_distinct() {
        assert_eq!(
            CHANNEL_AUTHOR_SIG_DOMAIN,
            &[
                0x6d, 0x69, 0x6e, 0x3a, 0x63, 0x68, 0x61, 0x6e, 0x3a, 0x61, 0x75, 0x74, 0x68, 0x73,
                0x69, 0x67, 0x3a, 0x76, 0x31,
            ]
        );
        assert_eq!(CHANNEL_AUTHOR_SIG_DOMAIN.len(), 19);
        assert_eq!(
            GROUP_MSG_SIG_DOMAIN,
            &[
                0x6d, 0x69, 0x6e, 0x3a, 0x67, 0x72, 0x6f, 0x75, 0x70, 0x3a, 0x61, 0x75, 0x74, 0x68,
                0x73, 0x69, 0x67, 0x3a, 0x76, 0x31,
            ]
        );
        assert_eq!(GROUP_MSG_SIG_DOMAIN.len(), 20);
        assert_ne!(CHANNEL_AUTHOR_SIG_DOMAIN, GROUP_MSG_SIG_DOMAIN);
    }
}

#[cfg(test)]
mod aead_forge_tests {
    //! White-box форджи: требуют сырого AEAD-seal под групповым ключом (через
    //! приватный `aead_key`), недоступного integration-тестам после S4/S5
    //! схлопывания публичного `token()`. Проверяют, что валидный AEAD-конверт
    //! всё равно отвергается на auth-слое (подпись / длина).
    use super::*;

    const PSK: [u8; GROUP_SECRET_LEN] = [0x7C; GROUP_SECRET_LEN];
    const DH: [u8; ADDRESS_LEN] = [0x11; ADDRESS_LEN];

    /// `GroupSecret::from_bytes` takes exactly 64 bytes; any other length is an
    /// error, not a silent truncation or a panic, and `Debug` hides the secret.
    #[test]
    fn group_secret_rejects_wrong_length() {
        assert!(GroupSecret::from_bytes(&PSK).is_ok());
        assert!(matches!(
            GroupSecret::from_bytes(&[0u8; 32]),
            Err(TokenError::InvalidKeyLength(32))
        ));
        assert!(matches!(
            GroupSecret::from_bytes(&[0u8; 63]),
            Err(TokenError::InvalidKeyLength(63))
        ));
        let secret = GroupSecret::from_bytes(&[0xABu8; GROUP_SECRET_LEN]).unwrap();
        assert_eq!(format!("{secret:?}"), "GroupSecret(<redacted 64B>)");
    }

    /// Знание PSK НЕ даёт авторства: валидный AEAD-конверт с pubkey Боба и
    /// мусорной подписью → `BadAuthorSignature` (Боб не давал подписи).
    #[test]
    fn cannot_impersonate_another_member() {
        let secret = GroupSecret::from_bytes(&PSK).unwrap();
        let bob = PrivateIdentity::generate();
        let mut inner = Vec::new();
        inner.extend_from_slice(&bob.public().to_bytes()); // sender_pub = Bob
        inner.extend_from_slice(&[0u8; AUTHOR_SIG_LEN]); // подпись, которой Боб не давал
        inner.extend_from_slice(b"i am totally bob");
        let key = secret.aead_key();
        let forged = aead::seal(CryptoSuite::XChaChaPqHybrid, &key, &DH, &inner);
        assert!(matches!(
            open_group_message(&secret, &DH, &forged),
            Err(ChannelMsgError::BadAuthorSignature)
        ));
    }

    /// Внутренний блоб короче 128-байт префикса (`sender_pub64 ‖ sig64`) →
    /// `TooShort` после успешной AEAD-расшифровки.
    #[test]
    fn truncated_inner_rejected() {
        let secret = GroupSecret::from_bytes(&PSK).unwrap();
        let key = secret.aead_key();
        let short = aead::seal(CryptoSuite::XChaChaPqHybrid, &key, &DH, &[0u8; 100]);
        assert!(matches!(
            open_group_message(&secret, &DH, &short),
            Err(ChannelMsgError::TooShort(100))
        ));
    }
}
