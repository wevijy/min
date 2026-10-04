// SPDX-License-Identifier: Apache-2.0
//! Path-request: PLAIN-data пакет (без шифрования) для запроса пути до destination.
//!
//! Wire-format (HEADER_1, BROADCAST, PLAIN, DATA, без context_flag):
//!
//! ```text
//! flags (1)         = 0x08
//! hops (1)
//! destination_hash (24)   = PATH_REQUEST_DESTINATION_HASH (фиксированный)
//! context (1)             = 0x00 (NONE)
//! payload:
//!   target_hash (24)
//!   [transport_id (24)]   // только если transport_enabled у отправителя
//!   tag (16)              // не адрес, а random nonce — остаётся 16
//! ```
//!
//! Destination hash детерминированный для всей сети:
//! `SHA-256( SHA-256("rnstransport.path.request")[:10] )[:24]` (у RNS — `[:16]`,
//! и наши первые 16 байт с ним совпадают) — все RNS-ноды
//! шлют path-request на один и тот же адрес (PLAIN destination, `Transport.APP_NAME="rnstransport"`,
//! aspects=`["path","request"]`).
//!
//! Reference: `python-rns/RNS/Transport.py::request_path`, `Destination.hash`.

use min_identity::ADDRESS_LEN;
use std::sync::LazyLock;

use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::header::{DestinationType, HeaderType, PacketFlags, PacketType, TransportType};

/// `Identity.NAME_HASH_LENGTH // 8 = 10`. RNS обрезает name_hash до 10 байт.
const NAME_HASH_LEN: usize = 10;
/// Anti-loop tag (16 байт), генерируется отправителем.
// `tag` — случайный nonce path-request'а, не хеш и не адрес; при
// расширении адреса остаётся 16-байтовым (RNS `get_random_hash`).
pub const TAG_LEN: usize = 16;
/// Context для path-request — NONE (0x00). PATH_RESPONSE context (0x0B) ставится на announce-response.
pub const PATH_REQUEST_CONTEXT: u8 = 0x00;
const HEADER1_OVERHEAD: usize = crate::mtu::HEADER_MINSIZE_SINGLE; // 27

/// Полное имя PLAIN destination для path-request (`Transport.APP_NAME + ".path.request"`).
pub const PATH_REQUEST_FULL_NAME: &str = "rnstransport.path.request";

/// Значение [`path_request_destination_hash`] — функция от строковой
/// константы, поэтому считается один раз за процесс.
///
/// До этого два SHA-256 считались на каждый вызов, а `from_bytes` зовёт её на
/// КАЖДОМ входящем PLAIN+DATA-пакете (`tcp_client.rs:278`), включая мусорные,
/// до всякой валидации.
static PATH_REQUEST_DEST: LazyLock<[u8; ADDRESS_LEN]> = LazyLock::new(|| {
    let name_hash_full = Sha256::digest(PATH_REQUEST_FULL_NAME.as_bytes());
    let addr = Sha256::digest(&name_hash_full[..NAME_HASH_LEN]);
    let mut out = [0u8; ADDRESS_LEN];
    out.copy_from_slice(&addr[..ADDRESS_LEN]);
    out
});

/// Получить **фиксированный** destination_hash для path-request.
/// Формула: `SHA-256( SHA-256("rnstransport.path.request")[:10] )[:ADDRESS_LEN]`.
pub fn path_request_destination_hash() -> [u8; ADDRESS_LEN] {
    *PATH_REQUEST_DEST
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathRequest {
    pub target_hash: [u8; ADDRESS_LEN],
    pub tag: [u8; TAG_LEN],
    /// `transport_id` запрашивающего узла. Мы как клиент (не-transport) **не шлём**
    /// (Transport.py:2771-2772 — только если `transport_enabled`). При парсинге
    /// принимаем оба варианта — payload без него и с ним; конкретные длины не
    /// пишем числом, они выведены из `ADDRESS_LEN`/`TAG_LEN` (см.
    /// [`PathParseError::BadPayloadLen`]).
    pub transport_id: Option<[u8; ADDRESS_LEN]>,
    pub hops: u8,
}

#[derive(Debug, Error)]
pub enum PathParseError {
    #[error("слишком короткий буфер: {got} байт, минимум {min}")]
    TooShort { got: usize, min: usize },
    #[error("неподдерживаемые flags 0x{0:02x}: ожидался PLAIN+DATA path-request")]
    UnsupportedFlags(u8),
    #[error("неожиданный context 0x{0:02x}, ожидался 0x00 для path-request")]
    UnexpectedContext(u8),
    /// Длины СЧИТАЮТСЯ от констант, а не вписаны числом: при cutover'е 16→24
    /// литералы «32 / 48» пережили смену ширины и врали (`PATH-REQ-ERRSTR-STALE-WIDTH`),
    /// потому что формат-строку компилятор не проверяет.
    #[error(
        "неверная длина payload: {got} байт, ожидается {} (target+tag) или {} (target+transport_id+tag)",
        ADDRESS_LEN + TAG_LEN,
        ADDRESS_LEN + ADDRESS_LEN + TAG_LEN
    )]
    BadPayloadLen { got: usize },
    #[error("destination_hash в заголовке не равен константному PATH_REQUEST hash")]
    WrongDestinationHash,
}

impl PathRequest {
    /// Создать path-request без transport_id (мы — обычный клиент).
    pub fn new(target_hash: [u8; ADDRESS_LEN], tag: [u8; TAG_LEN]) -> Self {
        Self {
            target_hash,
            tag,
            transport_id: None,
            hops: 0,
        }
    }

    /// Сериализовать в wire-байты (HEADER_1, PLAIN, DATA).
    pub fn to_bytes(&self) -> Vec<u8> {
        let flags = PacketFlags {
            header_type: HeaderType::Header1,
            context_flag: false,
            transport_type: TransportType::Broadcast,
            destination_type: DestinationType::Plain,
            packet_type: PacketType::Data,
        };
        let payload_len = ADDRESS_LEN + self.transport_id.map_or(0, |_| ADDRESS_LEN) + TAG_LEN;

        let mut out = Vec::with_capacity(HEADER1_OVERHEAD + payload_len);
        out.push(flags.pack());
        out.push(self.hops);
        out.extend_from_slice(&path_request_destination_hash());
        out.push(PATH_REQUEST_CONTEXT);
        out.extend_from_slice(&self.target_hash);
        if let Some(tid) = self.transport_id {
            out.extend_from_slice(&tid);
        }
        out.extend_from_slice(&self.tag);
        out
    }

    /// Парсить wire-байты. Принимает payload `target+tag` либо
    /// `target+transport_id+tag` (длины считаются от [`ADDRESS_LEN`]/[`TAG_LEN`]).
    pub fn from_bytes(buf: &[u8]) -> Result<Self, PathParseError> {
        let min_total = HEADER1_OVERHEAD + ADDRESS_LEN + TAG_LEN; // 27 + 24 + 16 = 67
        if buf.len() < min_total {
            return Err(PathParseError::TooShort {
                got: buf.len(),
                min: min_total,
            });
        }

        let flags_byte = buf[0];
        let flags = PacketFlags::unpack(flags_byte);
        let supported = !flags.context_flag
            && flags.destination_type == DestinationType::Plain
            && flags.packet_type == PacketType::Data
            // HEADER_2 (transport-relayed) добавляет transport_id перед dest_hash; вне scope 3c.
            && flags.header_type == HeaderType::Header1;
        if !supported {
            return Err(PathParseError::UnsupportedFlags(flags_byte));
        }

        let hops = buf[1];
        let mut cursor = 2usize;

        let mut dest_hash = [0u8; ADDRESS_LEN];
        dest_hash.copy_from_slice(&buf[cursor..cursor + ADDRESS_LEN]);
        cursor += ADDRESS_LEN;
        if dest_hash != path_request_destination_hash() {
            return Err(PathParseError::WrongDestinationHash);
        }

        let context = buf[cursor];
        if context != PATH_REQUEST_CONTEXT {
            return Err(PathParseError::UnexpectedContext(context));
        }
        cursor += 1;

        let payload = &buf[cursor..];
        // Литералы 32/48 были бы молчаливой ошибкой при смене ширины адреса —
        // держим длины выражениями от констант.
        const PAYLOAD_PLAIN: usize = ADDRESS_LEN + TAG_LEN;
        const PAYLOAD_WITH_TID: usize = 2 * ADDRESS_LEN + TAG_LEN;
        match payload.len() {
            PAYLOAD_PLAIN => {
                let mut target_hash = [0u8; ADDRESS_LEN];
                target_hash.copy_from_slice(&payload[..ADDRESS_LEN]);
                let mut tag = [0u8; TAG_LEN];
                tag.copy_from_slice(&payload[ADDRESS_LEN..]);
                Ok(Self {
                    target_hash,
                    tag,
                    transport_id: None,
                    hops,
                })
            }
            PAYLOAD_WITH_TID => {
                let mut target_hash = [0u8; ADDRESS_LEN];
                target_hash.copy_from_slice(&payload[..ADDRESS_LEN]);
                let mut tid = [0u8; ADDRESS_LEN];
                tid.copy_from_slice(&payload[ADDRESS_LEN..2 * ADDRESS_LEN]);
                let mut tag = [0u8; TAG_LEN];
                tag.copy_from_slice(&payload[2 * ADDRESS_LEN..]);
                Ok(Self {
                    target_hash,
                    tag,
                    transport_id: Some(tid),
                    hops,
                })
            }
            n => Err(PathParseError::BadPayloadLen { got: n }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Деривация совпадает с RNS, ширина — нет: мы усекаем тот же SHA-256
    /// до [`ADDRESS_LEN`], RNS — до 16. Поэтому байт-в-байт сверять можно
    /// только префикс, и именно он остаётся якорем к reference-реализации.
    /// Полный byte-exact был бы неверным тестом: расхождение ширины —
    /// осознанное решение (см. doc `min_identity::ADDRESS_LEN`).
    #[test]
    fn path_request_destination_hash_prefix_matches_reference_rns() {
        // Сверено с `python-rns` 1.2.5:
        //   RNS.Destination(None, OUT, PLAIN, "rnstransport", "path", "request").hash
        //   = 6b9f66014d9853faab220fba47d02761
        let h = path_request_destination_hash();
        assert_eq!(
            hex::encode(&h[..16]),
            "6b9f66014d9853faab220fba47d02761",
            "первые 16 байт path-request dest_hash должны совпадать с RNS reference",
        );
        assert_eq!(h.len(), ADDRESS_LEN);
    }

    #[test]
    fn build_without_transport_id_roundtrip() {
        let pr = PathRequest::new([0xAA; ADDRESS_LEN], [0x55; TAG_LEN]);
        let bytes = pr.to_bytes();
        assert_eq!(bytes.len(), HEADER1_OVERHEAD + ADDRESS_LEN + TAG_LEN);
        assert_eq!(bytes[0], 0x08);
        assert_eq!(bytes[1], 0); // hops
        let parsed = PathRequest::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, pr);
        assert_eq!(parsed.transport_id, None);
    }

    #[test]
    fn parses_payload_with_transport_id() {
        let pr = PathRequest {
            target_hash: [0xAA; ADDRESS_LEN],
            tag: [0x55; TAG_LEN],
            transport_id: Some([0xBB; ADDRESS_LEN]),
            hops: 0,
        };
        let bytes = pr.to_bytes();
        assert_eq!(bytes.len(), HEADER1_OVERHEAD + 2 * ADDRESS_LEN + TAG_LEN);
        let parsed = PathRequest::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, pr);
    }

    #[test]
    fn rejects_non_plain_flags() {
        let pr = PathRequest::new([0xAA; ADDRESS_LEN], [0x55; TAG_LEN]);
        let mut bytes = pr.to_bytes();
        bytes[0] = 0x00; // SINGLE+DATA
        assert!(matches!(
            PathRequest::from_bytes(&bytes),
            Err(PathParseError::UnsupportedFlags(0x00))
        ));
    }

    #[test]
    fn rejects_wrong_destination_hash() {
        let pr = PathRequest::new([0xAA; ADDRESS_LEN], [0x55; TAG_LEN]);
        let mut bytes = pr.to_bytes();
        bytes[2] ^= 0xFF; // ломаем dest_hash
        assert!(matches!(
            PathRequest::from_bytes(&bytes),
            Err(PathParseError::WrongDestinationHash)
        ));
    }

    #[test]
    fn rejects_bad_payload_len() {
        let pr = PathRequest::new([0xAA; ADDRESS_LEN], [0x55; TAG_LEN]);
        let mut bytes = pr.to_bytes();
        bytes.push(0x00); // на байт больше валидного payload'а
        let expected_bad = ADDRESS_LEN + TAG_LEN + 1;
        assert!(matches!(
            PathRequest::from_bytes(&bytes),
            Err(PathParseError::BadPayloadLen { got }) if got == expected_bad
        ));
    }
}
