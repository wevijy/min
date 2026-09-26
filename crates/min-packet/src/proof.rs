// SPDX-License-Identifier: Apache-2.0
//! PROOF-пакет (packet_type = 3) — receipt о доставке для ранее отправленного
//! DATA-пакета. Шаг 3f, Task #41a.
//!
//! Wire-format (HEADER_1, SINGLE, PROOF, без context_flag):
//!
//! ```text
//! flags (1)        = 0x03
//! hops (1)
//! packet_hash (16)        — слот destination_hash; идентифицирует оригинал
//! context (1)             = 0x00 (Packet-PROOF) | 0xFE (LXMF-PROOF)
//! payload:
//!   signature (64)        — Ed25519 от identity получателя над `packet_hash`
//! ```
//!
//! Итого: **83 байта**.
//!
//! `packet_hash` оригинала вычисляется по правилу RNS `Packet.get_hashable_part`:
//!   `flags_low_nibble || (transport_id если HEADER_2) || dest_hash || ciphertext`
//! где ciphertext — body после dest_hash (включая context-байт и payload).
//! Маска младших 4 бит делает hash инвариантным к header_type, transport, cflag —
//! relay не меняет hash, и подпись остаётся валидной.
//!
//! **Сопоставление со стороны отправителя:** при отправке DATA-пакета пишем
//! `packet_hash → outbox_id` в `proof_index` (min-store). Входящий PROOF c
//! `dest_hash == packet_hash` → lookup → mark_delivered.
//!
//! **Контекст-байт** различает два уровня доставки:
//! - `0x00` (Packet) — Layer-3, отправляется автоматически после receive+verify.
//! - `0xFE` (LXMF)  — Application-level, после успешного LXMF-parse+sig-check.
//!
//! Reference: `python-rns/RNS/Packet.py::prove` и `get_hashable_part`. Наша реализация —
//! EXPLICIT-PROOF (dest_hash = packet_hash). IMPLICIT-mode (dest_hash = original
//! dest_hash) отложен — Min↔Min для 3f покрывается EXPLICIT.

use min_identity::{PrivateIdentity, PublicIdentity, ADDRESS_LEN, TRUNCATED_HASH_LEN};

use crate::link::LINK_ID_LEN;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::header::{DestinationType, HeaderType, PacketFlags, PacketType, TransportType};

/// Context-byte для Layer-3 PROOF (packet получен и подпись валидна).
pub const PROOF_CONTEXT_PACKET: u8 = 0x00;
/// Context-byte для application-level PROOF (LXMF parsed и валидно).
pub const PROOF_CONTEXT_LXMF: u8 = 0xFE;

pub const SIGNATURE_LEN: usize = min_identity::ED25519_SIG_LEN;
pub const PROOF_PACKET_LEN: usize = 1 + 1 + TRUNCATED_HASH_LEN + 1 + SIGNATURE_LEN; // 83

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofKind {
    Packet,
    Lxmf,
}

impl ProofKind {
    pub fn context_byte(self) -> u8 {
        match self {
            Self::Packet => PROOF_CONTEXT_PACKET,
            Self::Lxmf => PROOF_CONTEXT_LXMF,
        }
    }

    pub fn from_context_byte(b: u8) -> Option<Self> {
        match b {
            PROOF_CONTEXT_PACKET => Some(Self::Packet),
            PROOF_CONTEXT_LXMF => Some(Self::Lxmf),
            _ => None,
        }
    }
}

#[derive(Debug, Error)]
pub enum ProofParseError {
    #[error("неверная длина: {got} байт, ожидается {expected}")]
    WrongLen { got: usize, expected: usize },
    #[error("неподдерживаемые flags 0x{0:02x}: ожидался SINGLE+PROOF (HEADER_1)")]
    UnsupportedFlags(u8),
    #[error("неизвестный PROOF context 0x{0:02x}")]
    UnknownContext(u8),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofPacket {
    pub hops: u8,
    pub packet_hash: [u8; TRUNCATED_HASH_LEN],
    pub kind: ProofKind,
    pub signature: [u8; SIGNATURE_LEN],
}

impl ProofPacket {
    /// Построить PROOF, подписав `packet_hash` приватным ключом получателя.
    pub fn build(
        packet_hash: [u8; TRUNCATED_HASH_LEN],
        kind: ProofKind,
        signer: &PrivateIdentity,
    ) -> Self {
        let signature = signer.sign(&packet_hash);
        Self {
            hops: 0,
            packet_hash,
            kind,
            signature,
        }
    }

    /// Проверить подпись PROOF против известного публичного ключа предполагаемого подписанта.
    /// Возвращает `true` если подпись валидна над `self.packet_hash`.
    pub fn verify(&self, signer_pub: &PublicIdentity) -> bool {
        signer_pub.verify(&self.packet_hash, &self.signature)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let flags = PacketFlags {
            header_type: HeaderType::Header1,
            context_flag: false,
            transport_type: TransportType::Broadcast,
            destination_type: DestinationType::Single,
            packet_type: PacketType::Proof,
        };
        let mut out = Vec::with_capacity(PROOF_PACKET_LEN);
        out.push(flags.pack());
        out.push(self.hops);
        out.extend_from_slice(&self.packet_hash);
        out.push(self.kind.context_byte());
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn from_bytes(buf: &[u8]) -> Result<Self, ProofParseError> {
        if buf.len() != PROOF_PACKET_LEN {
            return Err(ProofParseError::WrongLen {
                got: buf.len(),
                expected: PROOF_PACKET_LEN,
            });
        }
        let flags_byte = buf[0];
        let flags = PacketFlags::unpack(flags_byte);
        if flags.packet_type != PacketType::Proof
            || flags.destination_type != DestinationType::Single
            || flags.header_type != HeaderType::Header1
            || flags.context_flag
        {
            return Err(ProofParseError::UnsupportedFlags(flags_byte));
        }
        let hops = buf[1];
        let mut packet_hash = [0u8; TRUNCATED_HASH_LEN];
        packet_hash.copy_from_slice(&buf[2..2 + TRUNCATED_HASH_LEN]);
        let context = buf[2 + TRUNCATED_HASH_LEN];
        let kind = ProofKind::from_context_byte(context)
            .ok_or(ProofParseError::UnknownContext(context))?;
        let mut signature = [0u8; SIGNATURE_LEN];
        signature.copy_from_slice(&buf[3 + TRUNCATED_HASH_LEN..]);
        Ok(Self {
            hops,
            packet_hash,
            kind,
            signature,
        })
    }
}

/// Вычислить `packet_hash` уже сериализованного DATA/ANNOUNCE-пакета по правилу
/// RNS `Packet.get_hashable_part`:
///   `flags_low_nibble || адресное поле || tail`
/// где `tail` — байты после адресного поля (context + payload).
///
/// **Инвариант к релею** (SIM-FIND-12): ни `hops` (маскируется тем, что байт
/// просто не хешируется), ни `transport_id` HEADER_2 (пропускается) в хеш не
/// входят. Поэтому отправитель, хеширующий свой HEADER_1-кадр, и получатель
/// за N хопов получают ОДИН И ТОТ ЖЕ `packet_hash` — иначе PROOF по multi-hop
/// не сматчился бы с ожиданием отправителя. Ровно так же поступает RNS
/// (`hashable_part += raw[TRUNCATED_HASHLENGTH//8+2:]` для HEADER_2 —
/// срез начинается с адреса, `transport_id` остаётся снаружи).
///
/// **Ширина адресного поля здесь не нужна.** Хешируется непрерывный хвост от
/// начала поля, поэтому функция одинаково работает и для SINGLE-пакета
/// ([`min_identity::ADDRESS_LEN`]), и для link-адресованного
/// ([`crate::link::LINK_ID_LEN`]), и для PROOF (`packet_hash`). Единственное
/// место, где ширина важна, — пропуск `transport_id` в HEADER_2: он **всегда**
/// адрес, отсюда `ADDRESS_LEN`.
///
/// Возвращает `None` если буфер слишком короткий для своего header_type.
pub fn compute_packet_hash(packet_bytes: &[u8]) -> Option<[u8; TRUNCATED_HASH_LEN]> {
    let flags = *packet_bytes.first()?;
    let flags_low = flags & 0x0F;
    let header_type = (flags >> 6) & 0b11;

    let dest_start = if header_type == 1 {
        // HEADER_2: между flags+hops и адресным полем лежит transport_id —
        // он меняется на каждом релее и в identity пакета не входит.
        2 + ADDRESS_LEN
    } else {
        2
    };
    // Минимально возможное адресное поле — link_id; плюс байт context.
    if packet_bytes.len() < dest_start + LINK_ID_LEN + 1 {
        return None;
    }

    let mut hasher = Sha256::new();
    hasher.update([flags_low]);
    hasher.update(&packet_bytes[dest_start..]);

    let digest = hasher.finalize();
    let mut out = [0u8; TRUNCATED_HASH_LEN];
    out.copy_from_slice(&digest[..TRUNCATED_HASH_LEN]);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_byte_is_0x03_for_single_proof_h1() {
        let id = PrivateIdentity::generate();
        let p = ProofPacket::build([0xAB; 16], ProofKind::Packet, &id);
        let bytes = p.to_bytes();
        assert_eq!(bytes[0], 0x03);
        assert_eq!(bytes.len(), PROOF_PACKET_LEN);
    }

    #[test]
    fn packet_proof_roundtrip() {
        let id = PrivateIdentity::generate();
        let p = ProofPacket::build([0x42; 16], ProofKind::Packet, &id);
        let bytes = p.to_bytes();
        let parsed = ProofPacket::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, p);
        assert_eq!(parsed.kind, ProofKind::Packet);
    }

    #[test]
    fn lxmf_proof_roundtrip() {
        let id = PrivateIdentity::generate();
        let p = ProofPacket::build([0x77; 16], ProofKind::Lxmf, &id);
        let bytes = p.to_bytes();
        assert_eq!(bytes[2 + TRUNCATED_HASH_LEN], PROOF_CONTEXT_LXMF);
        let parsed = ProofPacket::from_bytes(&bytes).unwrap();
        assert_eq!(parsed.kind, ProofKind::Lxmf);
    }

    #[test]
    fn signature_verifies_with_correct_pub_key() {
        let id = PrivateIdentity::generate();
        let p = ProofPacket::build([0x33; 16], ProofKind::Packet, &id);
        assert!(p.verify(&id.public()));
    }

    #[test]
    fn signature_fails_with_wrong_pub_key() {
        let id = PrivateIdentity::generate();
        let other = PrivateIdentity::generate();
        let p = ProofPacket::build([0x33; 16], ProofKind::Packet, &id);
        assert!(!p.verify(&other.public()));
    }

    #[test]
    fn signature_fails_if_hash_tampered() {
        let id = PrivateIdentity::generate();
        let mut p = ProofPacket::build([0x33; 16], ProofKind::Packet, &id);
        p.packet_hash[0] ^= 0x01;
        assert!(!p.verify(&id.public()));
    }

    #[test]
    fn rejects_non_proof_flags() {
        // flags=0x01 → ANNOUNCE, не PROOF.
        let mut bytes = vec![0u8; PROOF_PACKET_LEN];
        bytes[0] = 0x01;
        assert!(matches!(
            ProofPacket::from_bytes(&bytes),
            Err(ProofParseError::UnsupportedFlags(0x01))
        ));
    }

    #[test]
    fn rejects_unknown_context() {
        let id = PrivateIdentity::generate();
        let p = ProofPacket::build([0x42; 16], ProofKind::Packet, &id);
        let mut bytes = p.to_bytes();
        bytes[2 + TRUNCATED_HASH_LEN] = 0xAA;
        assert!(matches!(
            ProofPacket::from_bytes(&bytes),
            Err(ProofParseError::UnknownContext(0xAA))
        ));
    }

    #[test]
    fn rejects_wrong_length() {
        let r = ProofPacket::from_bytes(&[0u8; 50]);
        assert!(matches!(
            r,
            Err(ProofParseError::WrongLen {
                got: 50,
                expected: PROOF_PACKET_LEN
            })
        ));
    }

    #[test]
    fn compute_packet_hash_header1_invariant_to_hops_byte() {
        // hops меняется на relay'е, но hash должен оставаться тем же.
        // Сделаем минимальный синтетический "DATA-пакет" длиной 19+1 = 20 байт.
        let mut packet = vec![0x00u8, 0u8]; // flags=DATA, hops=0
        packet.extend_from_slice(&[0xAA; ADDRESS_LEN]); // dest_hash
        packet.push(0x00); // context
        let h0 = compute_packet_hash(&packet).unwrap();

        packet[1] = 5; // только hops изменился
        let h1 = compute_packet_hash(&packet).unwrap();
        assert_eq!(h0, h1, "hops не должен влиять на packet_hash");
    }

    #[test]
    fn compute_packet_hash_header1_invariant_to_header_type_bit() {
        // bit 6 (header_type) и bit 5 (context_flag) маскируются в
        // hashable_part — их смена не меняет hash.
        let mut packet = vec![0x00u8, 0u8];
        packet.extend_from_slice(&[0xAA; ADDRESS_LEN]);
        packet.push(0x00);
        let h0 = compute_packet_hash(&packet).unwrap();

        packet[0] |= 0b0010_0000; // context_flag=1
        let h1 = compute_packet_hash(&packet).unwrap();
        assert_eq!(h0, h1, "context_flag не должен влиять на packet_hash");
    }

    /// SIM-FIND-12: `packet_hash` обязан быть ИНВАРИАНТЕН к релею. Отправитель
    /// хеширует свой HEADER_1-кадр, получатель за ≥1 хопом — HEADER_2 (relay
    /// вписал `transport_id`). Если `transport_id` попадает в хеш, PROOF
    /// ссылается на хеш, которого отправитель никогда не регистрировал ⇒
    /// delivery-ACK по multi-hop не сходится НИКОГДА. RNS
    /// `Packet.get_hashable_part` пропускает `transport_id` именно поэтому.
    #[test]
    fn compute_packet_hash_is_invariant_across_relay() {
        let h1_wire = {
            let mut p = vec![0x00u8, 0u8]; // flags: HEADER_1/DATA, hops=0
            p.extend_from_slice(&[0xAA; ADDRESS_LEN]); // dest_hash
            p.extend_from_slice(&[0x00, 0xDE, 0xAD, 0xBE, 0xEF]); // context + payload
            p
        };
        let h2_wire = {
            // Тот же пакет после релея: HEADER_2, hops=1, transport_id релея.
            let mut p = vec![0b0100_0000u8, 1u8];
            p.extend_from_slice(&[0x77; ADDRESS_LEN]); // transport_id — НЕ часть identity
            p.extend_from_slice(&[0xAA; ADDRESS_LEN]); // dest_hash
            p.extend_from_slice(&[0x00, 0xDE, 0xAD, 0xBE, 0xEF]);
            p
        };
        assert_eq!(
            compute_packet_hash(&h1_wire).unwrap(),
            compute_packet_hash(&h2_wire).unwrap(),
            "transport_id релея не должен входить в packet_hash"
        );
    }

    /// Второй релей вписывает СВОЙ `transport_id` — identity пакета не меняется.
    #[test]
    fn compute_packet_hash_same_for_two_different_relays() {
        let relayed_by = |tid: u8| {
            let mut p = vec![0b0100_0000u8, 2u8];
            p.extend_from_slice(&[tid; ADDRESS_LEN]);
            p.extend_from_slice(&[0xAA; ADDRESS_LEN]);
            p.extend_from_slice(&[0x00, 0x01]);
            p
        };
        assert_eq!(
            compute_packet_hash(&relayed_by(0x11)).unwrap(),
            compute_packet_hash(&relayed_by(0x22)).unwrap(),
        );
    }

    #[test]
    fn compute_packet_hash_changes_on_payload_change() {
        let mut packet = vec![0x00u8, 0u8];
        packet.extend_from_slice(&[0xAA; ADDRESS_LEN]);
        packet.extend_from_slice(&[0x00, 0xDE, 0xAD]);
        let h0 = compute_packet_hash(&packet).unwrap();
        packet[20] ^= 0x01;
        let h1 = compute_packet_hash(&packet).unwrap();
        assert_ne!(h0, h1);
    }
}
