//! Link layer packets: `LINK_REQUEST` (initiator → responder) и `LINK_PROOF` /
//! `LRPROOF` (responder → initiator). Подробный wire-format и crypto-derivation
//! — см. `plans/step-3.md` (раздел 3b).
//!
//! Reference: `python-rns/RNS/Link.py` (читается как описание формата).

use min_identity::TRUNCATED_HASH_LEN;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::header::{DestinationType, HeaderType, PacketFlags, PacketType, TransportType};

/// Reticulum MTU (`RNS.Reticulum.MTU`). Идёт в signalling_bytes.
pub const RNS_MTU: u32 = 500;
/// Link mode `AES_256_CBC` (`Link.MODE_AES256_CBC = 0x01`). Наш default — wire-compat с RNS 1.2.5.
pub const MODE_AES256_CBC: u8 = 0x01;
/// Context-байт LR-пакета: NONE.
pub const LR_CONTEXT_NONE: u8 = 0x00;
/// Context-байт LP-пакета: LRPROOF (`Packet.LRPROOF = 0xFF`).
pub const LRPROOF_CONTEXT: u8 = 0xFF;

const ECPUB_LEN: usize = 32;
/// `signalling_bytes` всегда 3 байта.
pub const SIGNALLING_LEN: usize = 3;
const SIG_LEN: usize = 64;

const LR_HEADER_LEN: usize = 1 + 1 + TRUNCATED_HASH_LEN + 1; // 19
const LR_PAYLOAD_MIN: usize = ECPUB_LEN * 2; // 64
const LR_PAYLOAD_MAX: usize = ECPUB_LEN * 2 + SIGNALLING_LEN; // 67

const LP_HEADER_LEN: usize = 1 + 1 + TRUNCATED_HASH_LEN + 1; // 19
const LP_PAYLOAD_MIN: usize = SIG_LEN + ECPUB_LEN; // 96
const LP_PAYLOAD_MAX: usize = SIG_LEN + ECPUB_LEN + SIGNALLING_LEN; // 99

/// Закодировать `signalling_bytes` для MTU и mode (`Link.signalling_bytes`).
/// `struct.pack(">I", value)[1:]` — 3 байта big-endian, value занимает 21+3 битов.
pub fn signalling_bytes(mtu: u32, mode: u8) -> [u8; SIGNALLING_LEN] {
    let value = (mtu & 0x1F_FFFF) | (((mode as u32) << 5) << 16);
    let be = value.to_be_bytes(); // 4 байта
    [be[1], be[2], be[3]]
}

/// Декодировать `signalling_bytes` обратно в `(mtu, mode)`.
pub fn parse_signalling(bytes: [u8; SIGNALLING_LEN]) -> (u32, u8) {
    let value =
        ((bytes[0] as u32) << 16) | ((bytes[1] as u32) << 8) | (bytes[2] as u32);
    let mtu = value & 0x1F_FFFF;
    let mode = ((value >> 16) & 0xE0) >> 5;
    (mtu, mode as u8)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkRequest {
    pub destination_hash: [u8; TRUNCATED_HASH_LEN],
    pub hops: u8,
    pub initiator_x25519_pub: [u8; ECPUB_LEN],
    pub initiator_ed25519_pub: [u8; ECPUB_LEN],
    /// `signalling_bytes` (MTU+mode hint). Наш отправитель **всегда** включает их;
    /// парсер принимает оба варианта (присутствуют / отсутствуют).
    pub signalling: Option<[u8; SIGNALLING_LEN]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkProof {
    pub link_id: [u8; TRUNCATED_HASH_LEN],
    pub hops: u8,
    pub signature: [u8; SIG_LEN],
    pub responder_x25519_pub: [u8; ECPUB_LEN],
    pub signalling: Option<[u8; SIGNALLING_LEN]>,
}

#[derive(Debug, Error)]
pub enum LinkParseError {
    #[error("слишком короткий буфер: {got} байт, минимум {min}")]
    TooShort { got: usize, min: usize },
    #[error("неподдерживаемые flags 0x{0:02x}: ожидался LINK_REQUEST (SINGLE+LR) или LRPROOF (LINK+PROOF)")]
    UnsupportedFlags(u8),
    #[error("неожиданный context 0x{got:02x}, ожидался 0x{expected:02x}")]
    BadContext { expected: u8, got: u8 },
    #[error("неожиданная длина payload: {got} байт, ожидалось {expected_min} или {expected_max}")]
    BadPayloadLen {
        expected_min: usize,
        expected_max: usize,
        got: usize,
    },
}

impl LinkRequest {
    /// Сериализовать LR в wire-байты (HEADER_1).
    pub fn to_bytes(&self) -> Vec<u8> {
        let flags = PacketFlags {
            header_type: HeaderType::Header1,
            context_flag: false,
            transport_type: TransportType::Broadcast,
            destination_type: DestinationType::Single,
            packet_type: PacketType::LinkRequest,
        };
        let payload_len = ECPUB_LEN * 2 + self.signalling.map_or(0, |_| SIGNALLING_LEN);
        let mut out = Vec::with_capacity(LR_HEADER_LEN + payload_len);
        out.push(flags.pack());
        out.push(self.hops);
        out.extend_from_slice(&self.destination_hash);
        out.push(LR_CONTEXT_NONE);
        out.extend_from_slice(&self.initiator_x25519_pub);
        out.extend_from_slice(&self.initiator_ed25519_pub);
        if let Some(s) = self.signalling {
            out.extend_from_slice(&s);
        }
        out
    }

    /// Распарсить wire-байты в `LinkRequest`. Принимает оба варианта payload (64 или 67 байт).
    pub fn from_bytes(buf: &[u8]) -> Result<Self, LinkParseError> {
        if buf.len() < LR_HEADER_LEN + LR_PAYLOAD_MIN {
            return Err(LinkParseError::TooShort {
                got: buf.len(),
                min: LR_HEADER_LEN + LR_PAYLOAD_MIN,
            });
        }
        let flags_byte = buf[0];
        let flags = PacketFlags::unpack(flags_byte);
        let ok = !flags.context_flag
            && flags.header_type == HeaderType::Header1
            && flags.destination_type == DestinationType::Single
            && flags.packet_type == PacketType::LinkRequest;
        if !ok {
            return Err(LinkParseError::UnsupportedFlags(flags_byte));
        }
        let hops = buf[1];
        let mut destination_hash = [0u8; TRUNCATED_HASH_LEN];
        destination_hash.copy_from_slice(&buf[2..2 + TRUNCATED_HASH_LEN]);
        let ctx_pos = 2 + TRUNCATED_HASH_LEN;
        if buf[ctx_pos] != LR_CONTEXT_NONE {
            return Err(LinkParseError::BadContext {
                expected: LR_CONTEXT_NONE,
                got: buf[ctx_pos],
            });
        }
        let payload = &buf[ctx_pos + 1..];
        if payload.len() != LR_PAYLOAD_MIN && payload.len() != LR_PAYLOAD_MAX {
            return Err(LinkParseError::BadPayloadLen {
                expected_min: LR_PAYLOAD_MIN,
                expected_max: LR_PAYLOAD_MAX,
                got: payload.len(),
            });
        }
        let mut initiator_x25519_pub = [0u8; ECPUB_LEN];
        initiator_x25519_pub.copy_from_slice(&payload[..ECPUB_LEN]);
        let mut initiator_ed25519_pub = [0u8; ECPUB_LEN];
        initiator_ed25519_pub.copy_from_slice(&payload[ECPUB_LEN..ECPUB_LEN * 2]);
        let signalling = if payload.len() == LR_PAYLOAD_MAX {
            let mut s = [0u8; SIGNALLING_LEN];
            s.copy_from_slice(&payload[ECPUB_LEN * 2..]);
            Some(s)
        } else {
            None
        };
        Ok(Self {
            destination_hash,
            hops,
            initiator_x25519_pub,
            initiator_ed25519_pub,
            signalling,
        })
    }
}

impl LinkProof {
    pub fn to_bytes(&self) -> Vec<u8> {
        // Особый flags-byte: при context==LRPROOF Packet.get_packed_flags принудительно
        // ставит destination_type=LINK (Packet.py:171). Здесь же он LINK, и packet_type=PROOF.
        let flags = PacketFlags {
            header_type: HeaderType::Header1,
            context_flag: false,
            transport_type: TransportType::Broadcast,
            destination_type: DestinationType::Link,
            packet_type: PacketType::Proof,
        };
        let payload_len = SIG_LEN + ECPUB_LEN + self.signalling.map_or(0, |_| SIGNALLING_LEN);
        let mut out = Vec::with_capacity(LP_HEADER_LEN + payload_len);
        out.push(flags.pack());
        out.push(self.hops);
        out.extend_from_slice(&self.link_id); // вместо destination_hash
        out.push(LRPROOF_CONTEXT);
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&self.responder_x25519_pub);
        if let Some(s) = self.signalling {
            out.extend_from_slice(&s);
        }
        out
    }

    pub fn from_bytes(buf: &[u8]) -> Result<Self, LinkParseError> {
        if buf.len() < LP_HEADER_LEN + LP_PAYLOAD_MIN {
            return Err(LinkParseError::TooShort {
                got: buf.len(),
                min: LP_HEADER_LEN + LP_PAYLOAD_MIN,
            });
        }
        let flags_byte = buf[0];
        let flags = PacketFlags::unpack(flags_byte);
        let ok = !flags.context_flag
            && flags.header_type == HeaderType::Header1
            && flags.destination_type == DestinationType::Link
            && flags.packet_type == PacketType::Proof;
        if !ok {
            return Err(LinkParseError::UnsupportedFlags(flags_byte));
        }
        let hops = buf[1];
        let mut link_id = [0u8; TRUNCATED_HASH_LEN];
        link_id.copy_from_slice(&buf[2..2 + TRUNCATED_HASH_LEN]);
        let ctx_pos = 2 + TRUNCATED_HASH_LEN;
        if buf[ctx_pos] != LRPROOF_CONTEXT {
            return Err(LinkParseError::BadContext {
                expected: LRPROOF_CONTEXT,
                got: buf[ctx_pos],
            });
        }
        let payload = &buf[ctx_pos + 1..];
        if payload.len() != LP_PAYLOAD_MIN && payload.len() != LP_PAYLOAD_MAX {
            return Err(LinkParseError::BadPayloadLen {
                expected_min: LP_PAYLOAD_MIN,
                expected_max: LP_PAYLOAD_MAX,
                got: payload.len(),
            });
        }
        let mut signature = [0u8; SIG_LEN];
        signature.copy_from_slice(&payload[..SIG_LEN]);
        let mut responder_x25519_pub = [0u8; ECPUB_LEN];
        responder_x25519_pub.copy_from_slice(&payload[SIG_LEN..SIG_LEN + ECPUB_LEN]);
        let signalling = if payload.len() == LP_PAYLOAD_MAX {
            let mut s = [0u8; SIGNALLING_LEN];
            s.copy_from_slice(&payload[SIG_LEN + ECPUB_LEN..]);
            Some(s)
        } else {
            None
        };
        Ok(Self {
            link_id,
            hops,
            signature,
            responder_x25519_pub,
            signalling,
        })
    }
}

/// Вычислить `link_id` из LinkRequest (`Link.link_id_from_lr_packet`).
///
/// `link_id = SHA-256( masked_flags(1) || destination_hash(16) || context(1) || x25519_pub(32) || ed25519_pub(32) )[:16]`.
///
/// **Без** signalling_bytes — даже если LR их включает, в hashable_part они отрезаются
/// (`Link.py:344-345`). Обе стороны (initiator и responder) получают идентичный link_id.
pub fn compute_link_id(lr: &LinkRequest) -> [u8; TRUNCATED_HASH_LEN] {
    let flags_byte = PacketFlags {
        header_type: HeaderType::Header1,
        context_flag: false,
        transport_type: TransportType::Broadcast,
        destination_type: DestinationType::Single,
        packet_type: PacketType::LinkRequest,
    }
    .pack();
    let masked = flags_byte & 0x0F;

    let mut hasher = Sha256::new();
    hasher.update([masked]);
    hasher.update(lr.destination_hash);
    hasher.update([LR_CONTEXT_NONE]);
    hasher.update(lr.initiator_x25519_pub);
    hasher.update(lr.initiator_ed25519_pub);
    let digest = hasher.finalize();
    let mut out = [0u8; TRUNCATED_HASH_LEN];
    out.copy_from_slice(&digest[..TRUNCATED_HASH_LEN]);
    out
}

/// Собрать `signed_data` для LRPROOF (`Link.prove`).
///
/// `signed_data = link_id(16) || responder_x25519_pub(32) || responder_ed25519_pub_LONG_TERM(32) [|| signalling_bytes(3)]`.
///
/// `responder_ed25519_pub_long_term` — постоянный sig pub key Bob'а из destination identity
/// (НЕ ephemeral, в отличие от Alice).
pub fn signed_data_for_proof(
    link_id: &[u8; TRUNCATED_HASH_LEN],
    responder_x25519_pub: &[u8; ECPUB_LEN],
    responder_ed25519_pub_long_term: &[u8; ECPUB_LEN],
    signalling: Option<&[u8; SIGNALLING_LEN]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(TRUNCATED_HASH_LEN + ECPUB_LEN * 2 + SIGNALLING_LEN);
    out.extend_from_slice(link_id);
    out.extend_from_slice(responder_x25519_pub);
    out.extend_from_slice(responder_ed25519_pub_long_term);
    if let Some(s) = signalling {
        out.extend_from_slice(s);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_lr() -> LinkRequest {
        let mut dest = [0u8; TRUNCATED_HASH_LEN];
        for (i, b) in dest.iter_mut().enumerate() {
            *b = i as u8;
        }
        let mut x25519 = [0u8; ECPUB_LEN];
        for (i, b) in x25519.iter_mut().enumerate() {
            *b = (0x40 + i) as u8;
        }
        let mut ed25519 = [0u8; ECPUB_LEN];
        for (i, b) in ed25519.iter_mut().enumerate() {
            *b = (0x80 + i) as u8;
        }
        LinkRequest {
            destination_hash: dest,
            hops: 0,
            initiator_x25519_pub: x25519,
            initiator_ed25519_pub: ed25519,
            signalling: Some(signalling_bytes(RNS_MTU, MODE_AES256_CBC)),
        }
    }

    #[test]
    fn signalling_encode_decode_roundtrip() {
        let s = signalling_bytes(RNS_MTU, MODE_AES256_CBC);
        let (mtu, mode) = parse_signalling(s);
        assert_eq!(mtu, RNS_MTU);
        assert_eq!(mode, MODE_AES256_CBC);
    }

    #[test]
    fn link_request_roundtrip_with_signalling() {
        let lr = fixed_lr();
        let bytes = lr.to_bytes();
        assert_eq!(bytes.len(), LR_HEADER_LEN + LR_PAYLOAD_MAX);
        assert_eq!(bytes[0], 0x02); // flags: SINGLE+LINKREQUEST
        assert_eq!(bytes[1], 0); // hops
        assert_eq!(bytes[18], LR_CONTEXT_NONE);
        let parsed = LinkRequest::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, lr);
    }

    #[test]
    fn link_request_roundtrip_without_signalling() {
        let mut lr = fixed_lr();
        lr.signalling = None;
        let bytes = lr.to_bytes();
        assert_eq!(bytes.len(), LR_HEADER_LEN + LR_PAYLOAD_MIN);
        let parsed = LinkRequest::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, lr);
    }

    #[test]
    fn link_proof_roundtrip_with_signalling() {
        let mut signature = [0u8; SIG_LEN];
        for (i, b) in signature.iter_mut().enumerate() {
            *b = (0xC0 + (i % 64)) as u8;
        }
        let mut x25519 = [0u8; ECPUB_LEN];
        for (i, b) in x25519.iter_mut().enumerate() {
            *b = (0x20 + i) as u8;
        }
        let lp = LinkProof {
            link_id: [0xAB; TRUNCATED_HASH_LEN],
            hops: 0,
            signature,
            responder_x25519_pub: x25519,
            signalling: Some(signalling_bytes(RNS_MTU, MODE_AES256_CBC)),
        };
        let bytes = lp.to_bytes();
        assert_eq!(bytes.len(), LP_HEADER_LEN + LP_PAYLOAD_MAX);
        assert_eq!(bytes[0], 0x0F); // flags: LINK(3)<<2 | PROOF(3) = 0x0F
        assert_eq!(bytes[18], LRPROOF_CONTEXT);
        let parsed = LinkProof::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, lp);
    }

    #[test]
    fn link_id_is_deterministic_and_independent_of_signalling() {
        let lr = fixed_lr();
        let id_with = compute_link_id(&lr);
        let mut lr_without = lr.clone();
        lr_without.signalling = None;
        let id_without = compute_link_id(&lr_without);
        assert_eq!(
            id_with, id_without,
            "link_id должен игнорировать signalling_bytes"
        );
    }

    #[test]
    fn signed_data_for_proof_layout() {
        let link_id = [0x11; TRUNCATED_HASH_LEN];
        let xpub = [0x22; ECPUB_LEN];
        let edpub = [0x33; ECPUB_LEN];
        let s = signalling_bytes(RNS_MTU, MODE_AES256_CBC);
        let signed = signed_data_for_proof(&link_id, &xpub, &edpub, Some(&s));
        assert_eq!(signed.len(), 16 + 32 + 32 + 3);
        assert_eq!(&signed[..16], &link_id);
        assert_eq!(&signed[16..48], &xpub);
        assert_eq!(&signed[48..80], &edpub);
        assert_eq!(&signed[80..], &s);
    }

    #[test]
    fn reject_wrong_flags() {
        // 0x01 = ANNOUNCE
        let mut bytes = fixed_lr().to_bytes();
        bytes[0] = 0x01;
        assert!(matches!(
            LinkRequest::from_bytes(&bytes),
            Err(LinkParseError::UnsupportedFlags(0x01))
        ));
    }
}
