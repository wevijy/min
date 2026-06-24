//! Data-пакет Reticulum к SINGLE destination.
//!
//! Wire-format (HEADER_1, BROADCAST, SINGLE, DATA, без ratchet):
//! ```text
//! flags (1)         = 0x00
//! hops (1)
//! destination_hash (16)
//! context (1)       = 0x00 (NONE)
//! encrypted_token   = ephemeral_pub(32) || iv(16) || ciphertext(N*16) || hmac(32)
//! ```
//!
//! HEADER_2 (transport-relay) добавляет `transport_id (16)` между `hops` и `destination_hash`.
//! Мы как originator всегда шлём HEADER_1; принимаем оба.

use min_identity::TRUNCATED_HASH_LEN;
use thiserror::Error;

use crate::header::{DestinationType, HeaderType, PacketFlags, PacketType, TransportType};

pub const CONTEXT_NONE: u8 = 0x00;
/// A-S4c2 (Min-extension, НЕ RNS): DataPacket-over-Link с этим context
/// несёт PQXDH→MLS handshake/app-сообщение, обёрнутое в WireToken
/// (см. `min_crypto::wrapper::flags::F_MLS_HANDSHAKE / F_MLS_APP_MESSAGE`).
/// Зарезервирован вне диапазона Resource 0x01–0x07 / Channel 0x0E /
/// RNS 0xFA–0xFE; dispatch-peek в `min-node::handlers::handle_incoming_link_data`.
pub const CONTEXT_RATCHET: u8 = 0x10;
/// Link keepalive: DataPacket-over-Link с этим context и payload = `encrypt([0xFF])`.
/// Reference: `RNS/Packet.py: KEEPALIVE = 0xFA`.
pub const CONTEXT_KEEPALIVE: u8 = 0xFA;
/// Link teardown: DataPacket-over-Link с этим context и payload = `encrypt(link_id)`.
/// Reference: `RNS/Packet.py: LINKCLOSE = 0xFC`. Получатель проверяет `plaintext == link_id`
/// — proof владения session key.
pub const CONTEXT_LINKCLOSE: u8 = 0xFC;
/// Минимальный валидный AEAD-envelope на wire (WIRE-CRYPTO-2 cutover):
/// `suite_tag(1) + nonce(24) + Poly1305-tag(16) = 41` (= `min_crypto::aead::
/// AEAD_MIN_WIRE_LEN`; литерал, т.к. min-crypto — лишь dev-dep здесь). Меньший
/// буфер не несёт даже пустой AEAD-конверт. Link-seal добавляет flags-байт (≥42),
/// SINGLE — eph_pub (≥73); общий пол принимает оба. Было 96 (AES-256-CBC
/// IV+block+HMAC+wrapper) — устарело после hard-cutover'а на AEAD (резало
/// Link-REQ/keepalive < 115B → тихий drop на `from_bytes`).
const MIN_TOKEN_LEN: usize = 1 + 24 + 16;
const HEADER1_OVERHEAD: usize = 1 + 1 + TRUNCATED_HASH_LEN + 1; // 19
const HEADER2_OVERHEAD: usize = HEADER1_OVERHEAD + TRUNCATED_HASH_LEN; // 35

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataPacket {
    pub destination_hash: [u8; TRUNCATED_HASH_LEN],
    /// `Single` — обычный DataPacket с identity_crypto envelope (ephemeral X25519 + XChaCha20-Poly1305 AEAD).
    /// `Link` — DataPacket-over-Link: `destination_hash` = link_id, encrypted_token —
    /// чистый `Token(derived_key).encrypt(plain)` без X25519-префикса.
    pub destination_type: DestinationType,
    pub context: u8,
    pub hops: u8,
    pub transport_id: Option<[u8; TRUNCATED_HASH_LEN]>,
    pub encrypted_token: Vec<u8>,
}

#[derive(Debug, Error)]
pub enum DataParseError {
    #[error("слишком короткий буфер: {got} байт, минимум {min}")]
    TooShort { got: usize, min: usize },
    #[error("неподдерживаемые flags 0x{0:02x}: ожидался базовый DATA-пакет к SINGLE")]
    UnsupportedFlags(u8),
}

impl DataPacket {
    /// Собрать SINGLE-data пакет (`min-crypto::identity_crypto::encrypt` envelope внутри).
    pub fn new(
        destination_hash: [u8; TRUNCATED_HASH_LEN],
        encrypted_token: Vec<u8>,
        context: u8,
    ) -> Self {
        Self {
            destination_hash,
            destination_type: DestinationType::Single,
            context,
            hops: 0,
            transport_id: None,
            encrypted_token,
        }
    }

    /// Собрать LINK-data пакет (Token-encrypted через session key, dest_hash=link_id).
    pub fn new_for_link(
        link_id: [u8; TRUNCATED_HASH_LEN],
        encrypted_token: Vec<u8>,
        context: u8,
    ) -> Self {
        Self {
            destination_hash: link_id,
            destination_type: DestinationType::Link,
            context,
            hops: 0,
            transport_id: None,
            encrypted_token,
        }
    }

    /// Сериализовать в wire-байты.
    ///
    /// `transport_id = None` → HEADER_1 BROADCAST (originator).
    /// `transport_id = Some(_)` → HEADER_2 TRANSPORT (relay): между `hops` и
    /// `destination_hash` пишется 16-байтовый transport_id промежуточного узла.
    pub fn to_bytes(&self) -> Vec<u8> {
        let (header_type, transport_type, extra) = match self.transport_id {
            None => (HeaderType::Header1, TransportType::Broadcast, 0),
            Some(_) => (
                HeaderType::Header2,
                TransportType::Transport,
                TRUNCATED_HASH_LEN,
            ),
        };
        let flags = PacketFlags {
            header_type,
            context_flag: false,
            transport_type,
            destination_type: self.destination_type,
            packet_type: PacketType::Data,
        };
        let mut out = Vec::with_capacity(HEADER1_OVERHEAD + extra + self.encrypted_token.len());
        out.push(flags.pack());
        out.push(self.hops);
        if let Some(tid) = &self.transport_id {
            out.extend_from_slice(tid);
        }
        out.extend_from_slice(&self.destination_hash);
        out.push(self.context);
        out.extend_from_slice(&self.encrypted_token);
        out
    }

    /// Парсить wire-байты. Принимаются HEADER_1 и HEADER_2 (без ratchet).
    pub fn from_bytes(buf: &[u8]) -> Result<Self, DataParseError> {
        if buf.len() < HEADER1_OVERHEAD + MIN_TOKEN_LEN {
            return Err(DataParseError::TooShort {
                got: buf.len(),
                min: HEADER1_OVERHEAD + MIN_TOKEN_LEN,
            });
        }
        let flags_byte = buf[0];
        let flags = PacketFlags::unpack(flags_byte);
        let supported = !flags.context_flag
            && (flags.destination_type == DestinationType::Single
                || flags.destination_type == DestinationType::Link)
            && flags.packet_type == PacketType::Data;
        if !supported {
            return Err(DataParseError::UnsupportedFlags(flags_byte));
        }

        let hops = buf[1];
        let (transport_id, mut cursor) = match flags.header_type {
            HeaderType::Header1 => (None, 2usize),
            HeaderType::Header2 => {
                if buf.len() < HEADER2_OVERHEAD + MIN_TOKEN_LEN {
                    return Err(DataParseError::TooShort {
                        got: buf.len(),
                        min: HEADER2_OVERHEAD + MIN_TOKEN_LEN,
                    });
                }
                let mut tid = [0u8; TRUNCATED_HASH_LEN];
                tid.copy_from_slice(&buf[2..2 + TRUNCATED_HASH_LEN]);
                (Some(tid), 2 + TRUNCATED_HASH_LEN)
            }
        };

        let mut destination_hash = [0u8; TRUNCATED_HASH_LEN];
        destination_hash.copy_from_slice(&buf[cursor..cursor + TRUNCATED_HASH_LEN]);
        cursor += TRUNCATED_HASH_LEN;

        let context = buf[cursor];
        cursor += 1;

        let encrypted_token = buf[cursor..].to_vec();

        Ok(Self {
            destination_hash,
            destination_type: flags.destination_type,
            context,
            hops,
            transport_id,
            encrypted_token,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_token(len: usize) -> Vec<u8> {
        // Имитация envelope с минимальным валидным размером, заполнен 0xAB.
        vec![0xABu8; len.max(MIN_TOKEN_LEN)]
    }

    #[test]
    fn header1_to_from_bytes_roundtrip() {
        let pkt = DataPacket::new([0x11; TRUNCATED_HASH_LEN], dummy_token(120), CONTEXT_NONE);
        let bytes = pkt.to_bytes();
        let parsed = DataPacket::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, pkt);
        assert_eq!(parsed.transport_id, None);
        assert_eq!(parsed.destination_type, DestinationType::Single);
    }

    #[test]
    fn link_data_packet_roundtrip_and_flag_byte() {
        let pkt =
            DataPacket::new_for_link([0xCC; TRUNCATED_HASH_LEN], dummy_token(120), CONTEXT_NONE);
        let bytes = pkt.to_bytes();
        // HEADER_1, BROADCAST, LINK(3)<<2, DATA = 0b00001100 = 0x0C
        assert_eq!(bytes[0], 0x0C);
        let parsed = DataPacket::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, pkt);
        assert_eq!(parsed.destination_type, DestinationType::Link);
    }

    #[test]
    fn data_packet_flags_byte_is_zero() {
        // HEADER_1, BROADCAST, SINGLE, DATA, без context_flag → 0x00
        let pkt = DataPacket::new([0u8; 16], dummy_token(96), CONTEXT_NONE);
        let bytes = pkt.to_bytes();
        assert_eq!(bytes[0], 0x00);
        assert_eq!(bytes[1], 0); // hops
        assert_eq!(bytes[2 + TRUNCATED_HASH_LEN], CONTEXT_NONE);
    }

    #[test]
    fn from_bytes_rejects_non_data_flags() {
        let mut buf = vec![0u8; HEADER1_OVERHEAD + MIN_TOKEN_LEN];
        buf[0] = 0x01; // ANNOUNCE flags
        assert!(matches!(
            DataPacket::from_bytes(&buf),
            Err(DataParseError::UnsupportedFlags(0x01))
        ));
    }

    #[test]
    fn from_bytes_rejects_short_buffer() {
        let short = vec![0u8; 30];
        assert!(matches!(
            DataPacket::from_bytes(&short),
            Err(DataParseError::TooShort { .. })
        ));
    }

    #[test]
    fn header2_parsing_extracts_transport_id() {
        // Construct HEADER_2 DATA packet by hand.
        // flags = HEADER_2 (1<<6) | SINGLE (0<<2) | DATA (0) = 0x40, плюс transport bit для relay
        // RNS использует transport_type=TRANSPORT (1<<4) при HEADER_2 → 0x50.
        let mut buf = Vec::new();
        buf.push(0x50); // header2 + transport + single + data
        buf.push(1); // hops = 1
        let transport_id = [0x55u8; TRUNCATED_HASH_LEN];
        buf.extend_from_slice(&transport_id);
        let dest_hash = [0x77u8; TRUNCATED_HASH_LEN];
        buf.extend_from_slice(&dest_hash);
        buf.push(CONTEXT_NONE);
        buf.extend_from_slice(&dummy_token(100));

        let parsed = DataPacket::from_bytes(&buf).unwrap();
        assert_eq!(parsed.transport_id, Some(transport_id));
        assert_eq!(parsed.destination_hash, dest_hash);
        assert_eq!(parsed.hops, 1);
    }
}
