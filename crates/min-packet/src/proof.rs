// SPDX-License-Identifier: Apache-2.0
//! PROOF packet (packet_type = 3) — a delivery receipt for a previously sent
//! DATA packet. Step 3f, Task #41a.
//!
//! Wire format (HEADER_1, SINGLE, PROOF, without context_flag):
//!
//! ```text
//! flags (1)        = 0x03
//! hops (1)
//! packet_hash (16)        — the destination_hash slot; identifies the original
//! context (1)             = 0x00 (Packet-PROOF) | 0xFE (LXMF-PROOF)
//! payload:
//!   signature (64)        — Ed25519 from the recipient's identity over `packet_hash`
//! ```
//!
//! Total: **83 bytes**.
//!
//! The original's `packet_hash` is computed by the RNS rule `Packet.get_hashable_part`:
//!   `flags_low_nibble || (transport_id if HEADER_2) || dest_hash || ciphertext`
//! where ciphertext is the body after dest_hash (including the context byte and payload).
//! Masking the low 4 bits makes the hash invariant to header_type, transport and cflag —
//! a relay does not change the hash, and the signature stays valid.
//!
//! **Sender-side mapping:** when a DATA packet is sent, we write
//! `packet_hash → outbox_id` into `proof_index` (min-store). An incoming PROOF with
//! `dest_hash == packet_hash` → lookup → mark_delivered.
//!
//! **The context byte** distinguishes two delivery levels:
//! - `0x00` (Packet) — Layer 3, sent automatically after receive+verify.
//! - `0xFE` (LXMF)  — application level, after a successful LXMF parse+signature check.
//!
//! Reference: `python-rns/RNS/Packet.py::prove` and `get_hashable_part`. Our implementation is
//! EXPLICIT-PROOF (dest_hash = packet_hash). IMPLICIT mode (dest_hash = original
//! dest_hash) is deferred — Min↔Min for 3f is covered by EXPLICIT.

use min_identity::{PrivateIdentity, PublicIdentity, ADDRESS_LEN, TRUNCATED_HASH_LEN};

use crate::link::LINK_ID_LEN;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::header::{DestinationType, HeaderType, PacketFlags, PacketType, TransportType};

/// Context byte for Layer-3 PROOF (packet received and signature valid).
pub const PROOF_CONTEXT_PACKET: u8 = 0x00;
/// Context byte for application-level PROOF (LXMF parsed and valid).
pub const PROOF_CONTEXT_LXMF: u8 = 0xFE;

/// Length of the Ed25519 signature over `packet_hash`.
pub const SIGNATURE_LEN: usize = min_identity::ED25519_SIG_LEN;
/// Length of a whole PROOF packet; a PROOF has no other length.
pub const PROOF_PACKET_LEN: usize = 1 + 1 + TRUNCATED_HASH_LEN + 1 + SIGNATURE_LEN; // 83

/// The delivery level a PROOF confirms, carried in its context byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofKind {
    /// The packet was received and its signature checked
    /// ([`PROOF_CONTEXT_PACKET`]).
    Packet,
    /// The LXMF message was parsed and its signature checked
    /// ([`PROOF_CONTEXT_LXMF`]).
    Lxmf,
}

impl ProofKind {
    /// The context byte that carries this kind on the wire.
    pub fn context_byte(self) -> u8 {
        match self {
            Self::Packet => PROOF_CONTEXT_PACKET,
            Self::Lxmf => PROOF_CONTEXT_LXMF,
        }
    }

    /// The kind a context byte names; `None` for any other byte.
    pub fn from_context_byte(b: u8) -> Option<Self> {
        match b {
            PROOF_CONTEXT_PACKET => Some(Self::Packet),
            PROOF_CONTEXT_LXMF => Some(Self::Lxmf),
            _ => None,
        }
    }
}

/// Why [`ProofPacket::from_bytes`] rejected a buffer.
#[derive(Debug, Error)]
pub enum ProofParseError {
    /// The buffer is not exactly [`PROOF_PACKET_LEN`] bytes.
    #[error("invalid length: {got} bytes, expected {expected}")]
    WrongLen {
        /// Length of the buffer received, in bytes.
        got: usize,
        /// [`PROOF_PACKET_LEN`].
        expected: usize,
    },
    /// The flags byte is not a HEADER_1 PROOF to SINGLE with the context flag
    /// clear; carries the byte.
    #[error("unsupported flags 0x{0:02x}: expected SINGLE+PROOF (HEADER_1)")]
    UnsupportedFlags(u8),
    /// The context byte names no [`ProofKind`]; carries the byte.
    #[error("unknown PROOF context 0x{0:02x}")]
    UnknownContext(u8),
}

/// An explicit PROOF: a delivery receipt for one sent packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofPacket {
    /// Hop count from the header; 0 in a proof built here.
    pub hops: u8,
    /// Hash of the packet being proved; sent in the destination slot.
    pub packet_hash: [u8; TRUNCATED_HASH_LEN],
    /// The delivery level the proof confirms.
    pub kind: ProofKind,
    /// The recipient's Ed25519 signature over `packet_hash`.
    pub signature: [u8; SIGNATURE_LEN],
}

impl ProofPacket {
    /// Build a PROOF by signing `packet_hash` with the recipient's private key.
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

    /// Verify the PROOF signature against the known public key of the presumed signer.
    /// Returns `true` if the signature is valid over `self.packet_hash`.
    pub fn verify(&self, signer_pub: &PublicIdentity) -> bool {
        signer_pub.verify(&self.packet_hash, &self.signature)
    }

    /// Serialize into the 83-byte wire packet (HEADER_1, SINGLE, PROOF).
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

    /// Parse wire bytes. Does not verify the signature; see
    /// [`ProofPacket::verify`].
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

/// Compute the `packet_hash` of an already serialized DATA/ANNOUNCE packet by the
/// RNS rule `Packet.get_hashable_part`:
///   `flags_low_nibble || address field || tail`
/// where `tail` is the bytes after the address field (context + payload).
///
/// **Relay invariance** (SIM-FIND-12): neither `hops` (masked, since that byte is
/// simply not hashed) nor the HEADER_2 `transport_id` (skipped) enters the hash.
/// So the sender, hashing its own HEADER_1 frame, and a receiver N hops away get
/// the SAME `packet_hash` — otherwise a multi-hop PROOF would never match the
/// sender's expectation. RNS does exactly the same (`hashable_part +=
/// raw[TRUNCATED_HASHLENGTH//8+2:]` for HEADER_2 — the slice starts at the address,
/// `transport_id` stays outside).
///
/// **The width of the address field is not needed here.** The contiguous tail from
/// the start of the field is hashed, so the function works the same for a SINGLE
/// packet ([`min_identity::ADDRESS_LEN`]), a link-addressed one
/// ([`crate::link::LINK_ID_LEN`]) and PROOF (`packet_hash`). The only place where
/// the width matters — skipping `transport_id` in HEADER_2 — is **always** an
/// address, hence `ADDRESS_LEN`.
///
/// Returns `None` if the buffer is too short for its header_type.
pub fn compute_packet_hash(packet_bytes: &[u8]) -> Option<[u8; TRUNCATED_HASH_LEN]> {
    let flags = *packet_bytes.first()?;
    let flags_low = flags & 0x0F;
    let header_type = (flags >> 6) & 0b11;

    let dest_start = if header_type == 1 {
        // HEADER_2: between flags+hops and the address field lies transport_id —
        // it changes at every relay and is not part of the packet's identity.
        2 + ADDRESS_LEN
    } else {
        2
    };
    // The minimal possible address field is link_id; plus the context byte.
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
        // flags=0x01 → ANNOUNCE, not PROOF.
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
        // hops changes at a relay, but the hash must stay the same.
        // Build a minimal synthetic "DATA packet" of 19+1 = 20 bytes.
        let mut packet = vec![0x00u8, 0u8]; // flags=DATA, hops=0
        packet.extend_from_slice(&[0xAA; ADDRESS_LEN]); // dest_hash
        packet.push(0x00); // context
        let h0 = compute_packet_hash(&packet).unwrap();

        packet[1] = 5; // only hops changed
        let h1 = compute_packet_hash(&packet).unwrap();
        assert_eq!(h0, h1, "hops must not affect packet_hash");
    }

    #[test]
    fn compute_packet_hash_header1_invariant_to_header_type_bit() {
        // bit 6 (header_type) and bit 5 (context_flag) are masked in
        // hashable_part — changing them does not change the hash.
        let mut packet = vec![0x00u8, 0u8];
        packet.extend_from_slice(&[0xAA; ADDRESS_LEN]);
        packet.push(0x00);
        let h0 = compute_packet_hash(&packet).unwrap();

        packet[0] |= 0b0010_0000; // context_flag=1
        let h1 = compute_packet_hash(&packet).unwrap();
        assert_eq!(h0, h1, "context_flag must not affect packet_hash");
    }

    /// SIM-FIND-12: `packet_hash` MUST be INVARIANT to a relay. The sender hashes its
    /// own HEADER_1 frame, and the receiver behind ≥1 hop gets HEADER_2 (the relay
    /// inserted `transport_id`). If `transport_id` entered the hash, the PROOF would
    /// reference a hash the sender never registered ⇒ a delivery ACK over multi-hop
    /// never matches. RNS `Packet.get_hashable_part` skips `transport_id` for exactly
    /// this reason.
    #[test]
    fn compute_packet_hash_is_invariant_across_relay() {
        let h1_wire = {
            let mut p = vec![0x00u8, 0u8]; // flags: HEADER_1/DATA, hops=0
            p.extend_from_slice(&[0xAA; ADDRESS_LEN]); // dest_hash
            p.extend_from_slice(&[0x00, 0xDE, 0xAD, 0xBE, 0xEF]); // context + payload
            p
        };
        let h2_wire = {
            // The same packet after a relay: HEADER_2, hops=1, transport_id of the relay.
            let mut p = vec![0b0100_0000u8, 1u8];
            p.extend_from_slice(&[0x77; ADDRESS_LEN]); // transport_id — NOT part of identity
            p.extend_from_slice(&[0xAA; ADDRESS_LEN]); // dest_hash
            p.extend_from_slice(&[0x00, 0xDE, 0xAD, 0xBE, 0xEF]);
            p
        };
        assert_eq!(
            compute_packet_hash(&h1_wire).unwrap(),
            compute_packet_hash(&h2_wire).unwrap(),
            "relay's transport_id must not enter packet_hash"
        );
    }

    /// A second relay inserts ITS OWN `transport_id` — the packet's identity does not change.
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
