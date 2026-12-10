// SPDX-License-Identifier: Apache-2.0
//! Link layer packets: `LINK_REQUEST` (initiator → responder) and `LINK_PROOF` /
//! `LRPROOF` (responder → initiator). For the detailed wire format and crypto derivation
//! see `docs/rns-diff/link.md`.
//!
//! Reference: `python-rns/RNS/Link.py` (read as a description of the format).

use min_identity::{ADDRESS_LEN, ML_DSA_65_SIG_LEN};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::header::{DestinationType, HeaderType, PacketFlags, PacketType, TransportType};

/// Reticulum MTU (`RNS.Reticulum.MTU`): the floor of every Link MTU.
///
/// TASK-354: a Link's MTU is negotiated, not this number. The initiator
/// offers the largest an interface carries, every node the `LinkRequest`
/// reaches clamps it to the hop it heard it on (`clamp_mtu`), and the
/// responder signs the result into its `LinkProof`. A request without
/// signalling, and every packet that is not on a Link, stays at this floor.
pub const RNS_MTU: u32 = 500;

/// TASK-354: the MTU a Link settles on when `offered` meets a hop of
/// `ceiling`: the smaller, and never under [`RNS_MTU`], so a narrow hop keeps
/// the Link at what it was before negotiation.
pub const fn negotiate_mtu(offered: u32, ceiling: u32) -> u32 {
    let mtu = if offered < ceiling { offered } else { ceiling };
    if mtu < RNS_MTU {
        RNS_MTU
    } else {
        mtu
    }
}

/// TASK-354: the MTU a signalling field carries; none is [`RNS_MTU`].
pub fn signalled_mtu(signalling: Option<[u8; SIGNALLING_LEN]>) -> u32 {
    signalling.map_or(RNS_MTU, |s| parse_signalling(s).0)
}
/// The mode field of `signalling_bytes`: RNS's `Link.MODE_AES256_CBC` value,
/// sent only to fill the field. No receiver reads it (`docs/rns-diff/link.md`
/// G7); the Link is sealed with XChaCha20-Poly1305 under suite `0x02`
/// whatever the field says.
pub const SIGNALLING_MODE: u8 = 0x01;
/// Context byte of the LR packet: NONE.
pub const LR_CONTEXT_NONE: u8 = 0x00;
/// Context byte of the LP packet: LRPROOF (`Packet.LRPROOF = 0xFF`).
pub const LRPROOF_CONTEXT: u8 = 0xFF;

const ECPUB_LEN: usize = min_identity::X25519_PUB_LEN;
/// `signalling_bytes` is always 3 bytes.
pub const SIGNALLING_LEN: usize = 3;
const SIG_LEN: usize = min_identity::ED25519_SIG_LEN;
/// S6-A4: length of the ML-KEM-1024 encapsulation key in the PQ LinkRequest.
pub const MLKEM_EK_LEN: usize = 1568;
/// S6-A4: length of the ML-KEM-1024 ciphertext in the PQ LinkProof.
pub const MLKEM_CT_LEN: usize = 1568;
/// S8c-6: length of the ML-DSA-65 signature in the PQ LinkProof (hybrid Ed25519+ML-DSA).
pub const MLDSA_SIG_LEN: usize = ML_DSA_65_SIG_LEN; // 3309

/// The `link_id` width is 16 bytes, and this is **not** the width of the address.
///
/// `link_id` lives exactly as long as the link does, and is unique only among
/// the links open at the same time on the node; the substitution of someone else's link is
/// protected by the session key, not by it (a packet with a foreign link_id fails AEAD). Therefore
/// when the address is widened (A1), `link_id` stays 16 bytes — otherwise every
/// link-addressed data packet, the most frequent packet in a conversation, would grow
/// by 8 bytes without any gain in strength.
///
/// It is kept as a separate constant precisely so that `link_id` does not drift
/// with the address at the next width change.
pub const LINK_ID_LEN: usize = 16;

const LR_HEADER_LEN: usize = crate::mtu::HEADER_MINSIZE_SINGLE; // 27
const LR_PAYLOAD_MIN: usize = ECPUB_LEN * 2; // 64
const LR_PAYLOAD_MAX: usize = ECPUB_LEN * 2 + SIGNALLING_LEN; // 67
/// A-S1-persist-startup-wiring S2 + RESTORE-MARKER-UNLINKABLE (wave 4, arm
/// N): the size of the restore marker in the LR payload = 8B epoch (u64 BE) + 16B salt +
/// 16B blinded fingerprint = 40B. Before the fix the marker carried a bare 16B
/// `fingerprint` (mirror of `min_ratchet::StateFingerprint`), unchanged between
/// reconnects of one pair — a passive observer correlated sessions by
/// it (wave-3 measurement). `salt` is fresh on each attempt ⇒ `blinded =
/// SHA-256(fingerprint‖salt)[:16]` changes on every reconnect.
pub const RESTORE_MARKER_LEN: usize = 8 + 16 + 16; // 40
/// LR payload without signalling + with the restore marker.
const LR_PAYLOAD_RESTORE_MIN: usize = LR_PAYLOAD_MIN + RESTORE_MARKER_LEN; // 104
/// LR payload with signalling + with the restore marker.
const LR_PAYLOAD_RESTORE_MAX: usize = LR_PAYLOAD_MAX + RESTORE_MARKER_LEN; // 107

// S6-A4: the greedy decoder no longer matches fixed sizes, but the size consts
// remain documentation of the wire ladder; a compile-time connectivity check
// (it also consumes LR_PAYLOAD_RESTORE_MIN in the lib build).
const _: () = assert!(
    LR_PAYLOAD_RESTORE_MIN == LR_PAYLOAD_MIN + RESTORE_MARKER_LEN
        && LR_PAYLOAD_RESTORE_MAX == LR_PAYLOAD_MAX + RESTORE_MARKER_LEN,
);

const LP_HEADER_LEN: usize = crate::mtu::HEADER_MINSIZE_LINK; // 19
const LP_PAYLOAD_MIN: usize = SIG_LEN + ECPUB_LEN; // 96
const LP_PAYLOAD_MAX: usize = SIG_LEN + ECPUB_LEN + SIGNALLING_LEN; // 99

/// Encode `signalling_bytes` for the MTU and mode (`Link.signalling_bytes`).
/// `struct.pack(">I", value)[1:]` — 3 bytes big-endian, value takes 21+3 bits.
pub fn signalling_bytes(mtu: u32, mode: u8) -> [u8; SIGNALLING_LEN] {
    let value = (mtu & 0x1F_FFFF) | (((mode as u32) << 5) << 16);
    let be = value.to_be_bytes(); // 4 bytes
    [be[1], be[2], be[3]]
}

/// Decode `signalling_bytes` back into `(mtu, mode)`.
pub fn parse_signalling(bytes: [u8; SIGNALLING_LEN]) -> (u32, u8) {
    let value = ((bytes[0] as u32) << 16) | ((bytes[1] as u32) << 8) | (bytes[2] as u32);
    let mtu = value & 0x1F_FFFF;
    let mode = ((value >> 16) & 0xE0) >> 5;
    (mtu, mode as u8)
}

/// A-S1-persist-startup-wiring S2: the marker that the initiator puts into the LR
/// if it has persisted MLS state for the target `destination_hash`.
/// The responder compares it with its own `min_ratchet::Session::state_fingerprint` —
/// match → resume without handshake; mismatch (epoch OR blinded value) →
/// reject → the initiator falls back to a regular LR (without the marker).
///
/// Wire layout (40 bytes): `epoch [u8; 8] BE ‖ salt [u8; 16] ‖ blinded [u8;
/// 16]`. **Min extension** (does not exist in python-RNS) — a vanilla RNS peer
/// will reject the LR because of `BadPayloadLen` (104/107 are not in its table). This is
/// the expected fallback behaviour.
///
/// ## RESTORE-MARKER-UNLINKABLE (wave 4, arm N)
///
/// Before this fix the marker carried a bare `fingerprint` — 16 bytes, unchanged on
/// each reconnect of the same pair at the same MLS epoch.
/// The LR goes out as a `broadcast` and is not encrypted (the parser reads the raw pubkeys
/// from offset zero), and the initiator generates a fresh ephemeral identity each time
/// (`link/initiator.rs`) — that is, EVERYTHING in the LR is not linkable between
/// reconnects, EXCEPT these 16 bytes. A passive observer on any hop correlated reconnects
/// of one pair by the unchanged value (wave-3 measurement: `LR len=118 marker_at=Some(94)
/// needle_len=24`: of 118 bytes, between reconnects 64 change (both pubkeys); the marker does not.
///
/// The cure: `salt` — 16 fresh bytes on EACH attempt, `blinded =
/// SHA-256(fingerprint ‖ salt)[:16]` — [`blind_restore_fingerprint`].
/// `epoch` stays in plaintext deliberately (the leak of an "activity counter" is accepted —
/// it is the leading column of the index `idx_mls_state_marker` on the responder side,
/// `min-store/src/mls_state.rs`); only the correlator is removed, not the fact of restoration.
/// The responder, instead of the exact `WHERE epoch = ? AND fingerprint = ?`, iterates over
/// the candidates at this `epoch` (usually 0-1-N foreign 1:1 sessions at one epoch on a node,
/// not the whole table size) and compares the blinded values — WITHOUT unsealing any blob on
/// this path (unseal — only on a hit, exactly as before).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestoreMarker {
    /// MLS epoch of the persisted state; sent in plaintext.
    pub epoch: u64,
    /// Fresh 16 bytes on each attempt — what prevents `blinded`
    /// from repeating between reconnects.
    pub salt: [u8; 16],
    /// `SHA-256(fingerprint ‖ salt)[:16]` — see [`blind_restore_fingerprint`].
    pub blinded: [u8; 16],
}

impl RestoreMarker {
    fn pack(&self) -> [u8; RESTORE_MARKER_LEN] {
        let mut out = [0u8; RESTORE_MARKER_LEN];
        out[..8].copy_from_slice(&self.epoch.to_be_bytes());
        out[8..24].copy_from_slice(&self.salt);
        out[24..RESTORE_MARKER_LEN].copy_from_slice(&self.blinded);
        out
    }

    fn unpack(buf: &[u8]) -> Self {
        let mut epoch_b = [0u8; 8];
        epoch_b.copy_from_slice(&buf[..8]);
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&buf[8..24]);
        let mut blinded = [0u8; 16];
        blinded.copy_from_slice(&buf[24..RESTORE_MARKER_LEN]);
        Self {
            epoch: u64::from_be_bytes(epoch_b),
            salt,
            blinded,
        }
    }
}

/// Compute the blinded value of the restore marker: `SHA-256(fingerprint ‖
/// salt)[:16]`. The secret is `fingerprint` (a derivative of the pair's shared MLS
/// secret); a fresh `salt` on each attempt keeps the value from repeating
/// between reconnects (see the doc block of [`RestoreMarker`]).
///
/// **Invariant:** this is the single definition of the formula for the initiator side
/// (`min-node/src/link/initiator.rs`, `pq_link.rs`). The responder side
/// (`min-store/src/mls_state.rs`) cannot depend on `min-packet` (layering: min-store is a
/// low layer) and keeps a byte-identical copy of the formula under the same justification
/// as `MLS_FINGERPRINT_LEN` there — a change on one side without the other breaks matching
/// silently, not at compile time.
pub fn blind_restore_fingerprint(fingerprint: &[u8; 16], salt: &[u8; 16]) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(fingerprint);
    hasher.update(salt);
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// A `LINK_REQUEST` packet (initiator to responder).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkRequest {
    /// The responder's destination the Link is requested to.
    pub destination_hash: [u8; ADDRESS_LEN],
    /// Hop count from the header.
    pub hops: u8,
    /// The initiator's ephemeral X25519 public key for this Link.
    pub initiator_x25519_pub: [u8; ECPUB_LEN],
    /// The initiator's ephemeral Ed25519 public key for this Link.
    pub initiator_ed25519_pub: [u8; ECPUB_LEN],
    /// `signalling_bytes` (MTU+mode hint). Our sender ALWAYS includes them;
    /// the parser accepts both variants (present / absent).
    pub signalling: Option<[u8; SIGNALLING_LEN]>,
    /// A-S1-persist-startup-wiring S2: opt-in restore-marker. `Some(_)` →
    /// the initiator has persisted state and asks the receiver to resume (S3
    /// dispatch). `None` → vanilla regular-LR (default, backward-compat).
    /// **Does NOT contribute** to `compute_link_id` (mirrors signalling) — the initiator
    /// and the responder get an identical link_id regardless of the marker.
    pub restore_marker: Option<RestoreMarker>,
    /// S6-A4: ML-KEM-1024 encapsulation key for the PQ link handshake (1568 B).
    /// `Some(_)` → PQ-LR (hard cutover); `None` → classical (pre-cutover /
    /// tests). Box — to avoid bloating the struct on the stack. **Does NOT contribute** to
    /// `compute_link_id` (like signalling/marker), but IS part of the transcript
    /// binding (`min_ratchet::link_handshake_context` hashes the full wire).
    pub initiator_mlkem_ek: Option<Box<[u8; MLKEM_EK_LEN]>>,
}

/// An `LRPROOF` packet (responder to initiator), addressed by `link_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkProof {
    /// Id of the Link being proved, see [`compute_link_id`].
    pub link_id: [u8; LINK_ID_LEN],
    /// Hop count from the header.
    pub hops: u8,
    /// Ed25519 signature by the responder's long-term key over
    /// [`signed_data_for_proof`], or [`signed_data_for_proof_pq`] when an
    /// ML-KEM ciphertext is present.
    pub signature: [u8; SIG_LEN],
    /// The responder's X25519 public key for this Link's key exchange.
    pub responder_x25519_pub: [u8; ECPUB_LEN],
    /// MTU and mode hint (see [`parse_signalling`]); `None` when absent.
    pub signalling: Option<[u8; SIGNALLING_LEN]>,
    /// S6-A4: ML-KEM-1024 ciphertext for the PQ link handshake (1568 B). `Some(_)`
    /// → PQ-LP; `None` → classical. Signed via
    /// [`signed_data_for_proof_pq`] (R4: integrity of the CT — Ed25519, not link_id).
    pub responder_mlkem_ct: Option<Box<[u8; MLKEM_CT_LEN]>>,
    /// S8c-6: the ML-DSA-65 signature of the responder over the same `signed_data_for_proof_pq`
    /// transcript as the Ed25519 [`Self::signature`]. `Some(_)` → PQ-LP with a PQ proof
    /// (the responder always signs); `None` → classical LP. The initiator verifies
    /// it against the **bound** ML-DSA pub of the peer (embedded in dest_hash via S8c) — not
    /// against a key in the LP itself (anti-PQ-theatre: a quantum forgery of Ed25519 without
    /// a valid ML-DSA signature against the bound address does not pass).
    pub responder_mldsa_sig: Option<Box<[u8; MLDSA_SIG_LEN]>>,
}

/// Why a `LinkRequest` or `LinkProof` could not be parsed.
#[derive(Debug, Error)]
pub enum LinkParseError {
    /// The buffer is shorter than the header plus the smallest payload.
    #[error("buffer too short: {got} bytes, minimum {min}")]
    TooShort {
        /// Length of the buffer received, in bytes.
        got: usize,
        /// The smallest packet of that kind, in bytes.
        min: usize,
    },
    /// The flags byte is not a HEADER_1 LINK_REQUEST to SINGLE (or LRPROOF
    /// to LINK) with the context flag clear; carries the byte.
    #[error(
        "unsupported flags 0x{0:02x}: expected LINK_REQUEST (SINGLE+LR) or LRPROOF (LINK+PROOF)"
    )]
    UnsupportedFlags(u8),
    /// The context byte is not the one this packet kind uses.
    #[error("unexpected context 0x{got:02x}, expected 0x{expected:02x}")]
    BadContext {
        /// [`LR_CONTEXT_NONE`] or [`LRPROOF_CONTEXT`].
        expected: u8,
        /// The context byte received.
        got: u8,
    },
    /// The payload length is no combination of the base part and the
    /// optional parts.
    #[error("unexpected payload length: {got} bytes, expected {expected_min} or {expected_max}")]
    BadPayloadLen {
        /// Length of the base payload, with no optional part.
        expected_min: usize,
        /// Length of the payload with every optional part.
        expected_max: usize,
        /// Length of the payload received.
        got: usize,
    },
}

impl LinkRequest {
    /// TASK-354: the MTU this request offers.
    pub fn mtu(&self) -> u32 {
        signalled_mtu(self.signalling)
    }

    /// TASK-354: clamp the offered MTU to a hop of `ceiling`. A request
    /// without signalling offers the floor already and is left as it is.
    /// The signalling is outside the `link_id` (`compute_link_id`), so a
    /// relay clamps without changing the Link it names.
    pub fn clamp_mtu(&mut self, ceiling: u32) {
        if let Some(s) = self.signalling {
            let (offered, mode) = parse_signalling(s);
            self.signalling = Some(signalling_bytes(negotiate_mtu(offered, ceiling), mode));
        }
    }

    /// Serialize the LR into wire bytes (HEADER_1).
    pub fn to_bytes(&self) -> Vec<u8> {
        let flags = PacketFlags {
            header_type: HeaderType::Header1,
            context_flag: false,
            transport_type: TransportType::Broadcast,
            destination_type: DestinationType::Single,
            packet_type: PacketType::LinkRequest,
        };
        let payload_len = ECPUB_LEN * 2
            + self.signalling.map_or(0, |_| SIGNALLING_LEN)
            + self.restore_marker.map_or(0, |_| RESTORE_MARKER_LEN)
            + self.initiator_mlkem_ek.as_ref().map_or(0, |_| MLKEM_EK_LEN);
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
        if let Some(m) = self.restore_marker {
            out.extend_from_slice(&m.pack());
        }
        if let Some(ek) = &self.initiator_mlkem_ek {
            out.extend_from_slice(ek.as_slice());
        }
        out
    }

    /// Parse wire bytes into `LinkRequest`. The payload is the two 32-byte
    /// keys followed by any of the optional parts: the ML-KEM key, the restore
    /// marker, the signalling bytes.
    pub fn from_bytes(buf: &[u8]) -> Result<Self, LinkParseError> {
        if buf.len() < LR_HEADER_LEN + LR_PAYLOAD_MIN {
            return Err(LinkParseError::TooShort {
                got: buf.len(),
                min: LR_HEADER_LEN + LR_PAYLOAD_MIN,
            });
        }
        let flags_byte = buf[0];
        let flags = PacketFlags::unpack(flags_byte)
            .map_err(|_| LinkParseError::UnsupportedFlags(flags_byte))?;
        let ok = !flags.context_flag
            && flags.header_type == HeaderType::Header1
            && flags.destination_type == DestinationType::Single
            && flags.packet_type == PacketType::LinkRequest;
        if !ok {
            return Err(LinkParseError::UnsupportedFlags(flags_byte));
        }
        let hops = buf[1];
        let mut destination_hash = [0u8; ADDRESS_LEN];
        destination_hash.copy_from_slice(&buf[2..2 + ADDRESS_LEN]);
        let ctx_pos = 2 + ADDRESS_LEN;
        if buf[ctx_pos] != LR_CONTEXT_NONE {
            return Err(LinkParseError::BadContext {
                expected: LR_CONTEXT_NONE,
                got: buf[ctx_pos],
            });
        }
        let payload = &buf[ctx_pos + 1..];
        // S6-A4: greedy size decomposition of the optional components
        // {pq:1568, marker:40, signalling:3} — pairwise well-separated
        // (1568 > 40+3, 40 > 3) ⇒ every combination gives a unique size,
        // greedy with `>=` decodes unambiguously. leftover ≠ 0 ⇒ an invalid LR.
        // (a vanilla RNS peer on 88/91/PQ-LR will get BadPayloadLen and drop it.)
        let bad_len = || LinkParseError::BadPayloadLen {
            expected_min: LR_PAYLOAD_MIN,
            expected_max: LR_PAYLOAD_RESTORE_MAX + MLKEM_EK_LEN,
            got: payload.len(),
        };
        let mut rem = payload
            .len()
            .checked_sub(LR_PAYLOAD_MIN)
            .ok_or_else(bad_len)?;
        let has_pq = rem >= MLKEM_EK_LEN;
        if has_pq {
            rem -= MLKEM_EK_LEN;
        }
        let has_marker = rem >= RESTORE_MARKER_LEN;
        if has_marker {
            rem -= RESTORE_MARKER_LEN;
        }
        let has_signalling = rem >= SIGNALLING_LEN;
        if has_signalling {
            rem -= SIGNALLING_LEN;
        }
        if rem != 0 {
            return Err(bad_len());
        }
        let mut initiator_x25519_pub = [0u8; ECPUB_LEN];
        initiator_x25519_pub.copy_from_slice(&payload[..ECPUB_LEN]);
        let mut initiator_ed25519_pub = [0u8; ECPUB_LEN];
        initiator_ed25519_pub.copy_from_slice(&payload[ECPUB_LEN..ECPUB_LEN * 2]);
        // wire order: signalling, marker, mlkem_ek (mirror to_bytes).
        let mut off = ECPUB_LEN * 2;
        let signalling = if has_signalling {
            let mut s = [0u8; SIGNALLING_LEN];
            s.copy_from_slice(&payload[off..off + SIGNALLING_LEN]);
            off += SIGNALLING_LEN;
            Some(s)
        } else {
            None
        };
        let restore_marker = if has_marker {
            let m = RestoreMarker::unpack(&payload[off..off + RESTORE_MARKER_LEN]);
            off += RESTORE_MARKER_LEN;
            Some(m)
        } else {
            None
        };
        let initiator_mlkem_ek = if has_pq {
            let mut ek = Box::new([0u8; MLKEM_EK_LEN]);
            ek.copy_from_slice(&payload[off..off + MLKEM_EK_LEN]);
            Some(ek)
        } else {
            None
        };
        Ok(Self {
            destination_hash,
            hops,
            initiator_x25519_pub,
            initiator_ed25519_pub,
            signalling,
            restore_marker,
            initiator_mlkem_ek,
        })
    }
}

impl LinkProof {
    /// TASK-354: the MTU the responder settled the Link on.
    pub fn mtu(&self) -> u32 {
        signalled_mtu(self.signalling)
    }

    /// Serialize the LP into wire bytes (HEADER_1).
    pub fn to_bytes(&self) -> Vec<u8> {
        // A special flags byte: when context==LRPROOF, Packet.get_packed_flags forcibly
        // sets destination_type=LINK (Packet.py:171). Here it is LINK too, and packet_type=PROOF.
        let flags = PacketFlags {
            header_type: HeaderType::Header1,
            context_flag: false,
            transport_type: TransportType::Broadcast,
            destination_type: DestinationType::Link,
            packet_type: PacketType::Proof,
        };
        let payload_len = SIG_LEN
            + ECPUB_LEN
            + self.signalling.map_or(0, |_| SIGNALLING_LEN)
            + self.responder_mlkem_ct.as_ref().map_or(0, |_| MLKEM_CT_LEN)
            + self
                .responder_mldsa_sig
                .as_ref()
                .map_or(0, |_| MLDSA_SIG_LEN);
        let mut out = Vec::with_capacity(LP_HEADER_LEN + payload_len);
        out.push(flags.pack());
        out.push(self.hops);
        out.extend_from_slice(&self.link_id); // instead of destination_hash
        out.push(LRPROOF_CONTEXT);
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&self.responder_x25519_pub);
        if let Some(s) = self.signalling {
            out.extend_from_slice(&s);
        }
        if let Some(ct) = &self.responder_mlkem_ct {
            out.extend_from_slice(ct.as_slice());
        }
        if let Some(sig) = &self.responder_mldsa_sig {
            out.extend_from_slice(sig.as_slice());
        }
        out
    }

    /// Parse wire bytes into `LinkProof`. The payload is the signature and
    /// the X25519 key followed by any of the optional parts: the signalling
    /// bytes, the ML-KEM ciphertext, the ML-DSA signature.
    pub fn from_bytes(buf: &[u8]) -> Result<Self, LinkParseError> {
        if buf.len() < LP_HEADER_LEN + LP_PAYLOAD_MIN {
            return Err(LinkParseError::TooShort {
                got: buf.len(),
                min: LP_HEADER_LEN + LP_PAYLOAD_MIN,
            });
        }
        let flags_byte = buf[0];
        let flags = PacketFlags::unpack(flags_byte)
            .map_err(|_| LinkParseError::UnsupportedFlags(flags_byte))?;
        let ok = !flags.context_flag
            && flags.header_type == HeaderType::Header1
            && flags.destination_type == DestinationType::Link
            && flags.packet_type == PacketType::Proof;
        if !ok {
            return Err(LinkParseError::UnsupportedFlags(flags_byte));
        }
        let hops = buf[1];
        let mut link_id = [0u8; LINK_ID_LEN];
        link_id.copy_from_slice(&buf[2..2 + LINK_ID_LEN]);
        let ctx_pos = 2 + LINK_ID_LEN;
        if buf[ctx_pos] != LRPROOF_CONTEXT {
            return Err(LinkParseError::BadContext {
                expected: LRPROOF_CONTEXT,
                got: buf[ctx_pos],
            });
        }
        let payload = &buf[ctx_pos + 1..];
        // S8c-6: greedy decomposition {mldsa_sig:3309, mlkem_ct:1568, signalling:3}
        // over base 96. Superincreasing from above (3309 > 1568+3, 1568 > 3) ⇒
        // greedy-largest-first decodes unambiguously; leftover ≠ 0 ⇒ an invalid LP.
        let bad_len = || LinkParseError::BadPayloadLen {
            expected_min: LP_PAYLOAD_MIN,
            expected_max: LP_PAYLOAD_MAX + MLKEM_CT_LEN + MLDSA_SIG_LEN,
            got: payload.len(),
        };
        let mut rem = payload
            .len()
            .checked_sub(LP_PAYLOAD_MIN)
            .ok_or_else(bad_len)?;
        let has_mldsa = rem >= MLDSA_SIG_LEN;
        if has_mldsa {
            rem -= MLDSA_SIG_LEN;
        }
        let has_pq = rem >= MLKEM_CT_LEN;
        if has_pq {
            rem -= MLKEM_CT_LEN;
        }
        let has_signalling = rem >= SIGNALLING_LEN;
        if has_signalling {
            rem -= SIGNALLING_LEN;
        }
        if rem != 0 {
            return Err(bad_len());
        }
        let mut signature = [0u8; SIG_LEN];
        signature.copy_from_slice(&payload[..SIG_LEN]);
        let mut responder_x25519_pub = [0u8; ECPUB_LEN];
        responder_x25519_pub.copy_from_slice(&payload[SIG_LEN..SIG_LEN + ECPUB_LEN]);
        // wire order: signalling, mlkem_ct, mldsa_sig (mirror to_bytes).
        let mut off = SIG_LEN + ECPUB_LEN;
        let signalling = if has_signalling {
            let mut s = [0u8; SIGNALLING_LEN];
            s.copy_from_slice(&payload[off..off + SIGNALLING_LEN]);
            off += SIGNALLING_LEN;
            Some(s)
        } else {
            None
        };
        let responder_mlkem_ct = if has_pq {
            let mut ct = Box::new([0u8; MLKEM_CT_LEN]);
            ct.copy_from_slice(&payload[off..off + MLKEM_CT_LEN]);
            off += MLKEM_CT_LEN;
            Some(ct)
        } else {
            None
        };
        let responder_mldsa_sig = if has_mldsa {
            let mut sig = Box::new([0u8; MLDSA_SIG_LEN]);
            sig.copy_from_slice(&payload[off..off + MLDSA_SIG_LEN]);
            Some(sig)
        } else {
            None
        };
        Ok(Self {
            link_id,
            hops,
            signature,
            responder_x25519_pub,
            signalling,
            responder_mlkem_ct,
            responder_mldsa_sig,
        })
    }
}

/// Compute the `link_id` from a LinkRequest (`Link.link_id_from_lr_packet`).
///
/// `link_id = SHA-256( masked_flags(1) || destination_hash(24) || context(1) || x25519_pub(32) || ed25519_pub(32) )[:16]`.
///
/// **Without** signalling_bytes — even if the LR includes them, they are cut off in hashable_part
/// (`Link.py:344-345`). Both sides (initiator and responder) get an identical link_id.
pub fn compute_link_id(lr: &LinkRequest) -> [u8; LINK_ID_LEN] {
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
    let mut out = [0u8; LINK_ID_LEN];
    out.copy_from_slice(&digest[..LINK_ID_LEN]);
    out
}

/// Build the `signed_data` for LRPROOF (`Link.prove`).
///
/// `signed_data = link_id(16) || responder_x25519_pub(32) || responder_ed25519_pub_LONG_TERM(32) [|| signalling_bytes(3)]`.
///
/// `responder_ed25519_pub_long_term` — Bob's permanent sig pub key from the destination identity
/// (NOT ephemeral, unlike Alice's).
pub fn signed_data_for_proof(
    link_id: &[u8; LINK_ID_LEN],
    responder_x25519_pub: &[u8; ECPUB_LEN],
    responder_ed25519_pub_long_term: &[u8; ECPUB_LEN],
    signalling: Option<&[u8; SIGNALLING_LEN]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(LINK_ID_LEN + ECPUB_LEN * 2 + SIGNALLING_LEN);
    out.extend_from_slice(link_id);
    out.extend_from_slice(responder_x25519_pub);
    out.extend_from_slice(responder_ed25519_pub_long_term);
    if let Some(s) = signalling {
        out.extend_from_slice(s);
    }
    out
}

/// S6-A4/R4: `signed_data` for the PQ-LRPROOF — extends
/// [`signed_data_for_proof`] with the ML-KEM ciphertext at the end.
///
/// `signed_data = link_id(16) || responder_x25519_pub(32) ||
/// responder_ed25519_pub_LT(32) [|| signalling_bytes(3)] || mlkem_ct(1568)`.
///
/// The Ed25519 signature over this authenticates the CT (integrity of the post-quantum
/// half): `compute_link_id` and the link_id itself do NOT cover the KEM material, and without
/// this an attacker could substitute the CT (splice). The initiator verifies the signature
/// over the RECEIVED CT before trusting the bundle.
pub fn signed_data_for_proof_pq(
    link_id: &[u8; LINK_ID_LEN],
    responder_x25519_pub: &[u8; ECPUB_LEN],
    responder_ed25519_pub_long_term: &[u8; ECPUB_LEN],
    signalling: Option<&[u8; SIGNALLING_LEN]>,
    mlkem_ct: &[u8; MLKEM_CT_LEN],
) -> Vec<u8> {
    let mut out = signed_data_for_proof(
        link_id,
        responder_x25519_pub,
        responder_ed25519_pub_long_term,
        signalling,
    );
    out.extend_from_slice(mlkem_ct);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_lr() -> LinkRequest {
        let mut dest = [0u8; ADDRESS_LEN];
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
            signalling: Some(signalling_bytes(RNS_MTU, SIGNALLING_MODE)),
            restore_marker: None,
            initiator_mlkem_ek: None,
        }
    }

    #[test]
    fn signalling_encode_decode_roundtrip() {
        let s = signalling_bytes(RNS_MTU, SIGNALLING_MODE);
        let (mtu, mode) = parse_signalling(s);
        assert_eq!(mtu, RNS_MTU);
        assert_eq!(mode, SIGNALLING_MODE);
    }

    /// TASK-354: a hop narrows the offer, never widens it, never takes it
    /// under the floor, keeps the mode, and leaves the `link_id` alone.
    #[test]
    fn a_hop_clamps_the_offered_mtu_without_changing_the_link() {
        let mut lr = fixed_lr();
        lr.signalling = Some(signalling_bytes(4096, SIGNALLING_MODE));
        let link_id = compute_link_id(&lr);
        lr.clamp_mtu(8192);
        assert_eq!(lr.mtu(), 4096, "a wider hop does not widen the offer");
        lr.clamp_mtu(1168);
        assert_eq!(lr.mtu(), 1168);
        lr.clamp_mtu(255);
        assert_eq!(lr.mtu(), RNS_MTU, "a hop under the floor keeps the floor");
        assert_eq!(parse_signalling(lr.signalling.unwrap()).1, SIGNALLING_MODE);
        assert_eq!(compute_link_id(&lr), link_id);

        let mut bare = fixed_lr();
        bare.signalling = None;
        bare.clamp_mtu(4096);
        assert_eq!(bare.signalling, None);
        assert_eq!(bare.mtu(), RNS_MTU, "no signalling offers the floor");
    }

    #[test]
    fn link_request_roundtrip_with_signalling() {
        let lr = fixed_lr();
        let bytes = lr.to_bytes();
        assert_eq!(bytes.len(), LR_HEADER_LEN + LR_PAYLOAD_MAX);
        assert_eq!(bytes[0], 0x02); // flags: SINGLE+LINKREQUEST
        assert_eq!(bytes[1], 0); // hops
        assert_eq!(bytes[2 + ADDRESS_LEN], LR_CONTEXT_NONE);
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
            link_id: [0xAB; LINK_ID_LEN],
            hops: 0,
            signature,
            responder_x25519_pub: x25519,
            signalling: Some(signalling_bytes(RNS_MTU, SIGNALLING_MODE)),
            responder_mlkem_ct: None,
            responder_mldsa_sig: None,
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
        assert_eq!(id_with, id_without, "link_id must ignore signalling_bytes");
    }

    // A-S1-S2: restore-marker wire-roundtrip + link_id invariant + reject.

    fn fixed_marker() -> RestoreMarker {
        let mut fp = [0u8; 16];
        for (i, b) in fp.iter_mut().enumerate() {
            *b = 0xE0 + i as u8;
        }
        let mut salt = [0u8; 16];
        for (i, b) in salt.iter_mut().enumerate() {
            *b = 0xD0 + i as u8;
        }
        RestoreMarker {
            epoch: 42,
            salt,
            blinded: blind_restore_fingerprint(&fp, &salt),
        }
    }

    #[test]
    fn link_request_roundtrip_with_marker_and_signalling() {
        let mut lr = fixed_lr();
        lr.restore_marker = Some(fixed_marker());
        let bytes = lr.to_bytes();
        assert_eq!(bytes.len(), LR_HEADER_LEN + LR_PAYLOAD_RESTORE_MAX);
        let parsed = LinkRequest::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, lr);
        assert_eq!(parsed.restore_marker, Some(fixed_marker()));
    }

    #[test]
    fn link_request_roundtrip_with_marker_no_signalling() {
        let mut lr = fixed_lr();
        lr.signalling = None;
        lr.restore_marker = Some(fixed_marker());
        let bytes = lr.to_bytes();
        assert_eq!(bytes.len(), LR_HEADER_LEN + LR_PAYLOAD_RESTORE_MIN);
        let parsed = LinkRequest::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, lr);
    }

    #[test]
    fn marker_does_not_change_link_id() {
        // CRIT invariant: the initiator (with the marker) and the responder (without on the
        // compute side) must get the same link_id.
        let mut lr_no_marker = fixed_lr();
        let lr_marker = LinkRequest {
            restore_marker: Some(fixed_marker()),
            ..lr_no_marker.clone()
        };
        let id_no = compute_link_id(&lr_no_marker);
        let id_marker = compute_link_id(&lr_marker);
        assert_eq!(
            id_no, id_marker,
            "restore_marker does NOT contribute to link_id (nor does signalling)"
        );
        // And through the signalling=None combination too.
        lr_no_marker.signalling = None;
        let id_no_sig = compute_link_id(&lr_no_marker);
        assert_eq!(id_no, id_no_sig, "regression check of signalling");
    }

    #[test]
    fn marker_endianness_big_endian() {
        // epoch 0x0102030405060708 — the wire must be 01..08.
        let lr = LinkRequest {
            restore_marker: Some(RestoreMarker {
                epoch: 0x0102030405060708,
                salt: [0xBB; 16],
                blinded: [0xAA; 16],
            }),
            ..fixed_lr()
        };
        let bytes = lr.to_bytes();
        let marker_start = LR_HEADER_LEN + LR_PAYLOAD_MAX;
        assert_eq!(
            &bytes[marker_start..marker_start + 8],
            &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
            "epoch BE wire-order"
        );
    }

    #[test]
    fn reject_invalid_payload_lengths() {
        // Payload 70 (between MAX=67 and RESTORE_MIN=104) — in none of the 4 valid
        // sizes → BadPayloadLen. fixed_lr().to_bytes() = 19+67=86, cutting it
        // to 19+70=89 does NOT work (truncate only reduces); extending with bytes
        // gives a 70-byte payload.
        let mut bytes = fixed_lr().to_bytes();
        bytes.truncate(LR_HEADER_LEN); // 19 bytes of header
        bytes.extend_from_slice(&[0u8; 70]); // +70 bytes of junk payload
        let err = LinkRequest::from_bytes(&bytes).err();
        assert!(
            matches!(err, Some(LinkParseError::BadPayloadLen { .. })),
            "got {err:?}"
        );
    }

    #[test]
    fn vanilla_lr_decodes_with_marker_none() {
        // Regression: the 64/67-byte legacy LR — restore_marker must be None.
        let mut lr = fixed_lr();
        lr.restore_marker = None;
        let parsed = LinkRequest::from_bytes(&lr.to_bytes()).unwrap();
        assert_eq!(parsed.restore_marker, None);
    }

    #[test]
    fn signed_data_for_proof_layout() {
        let link_id = [0x11; LINK_ID_LEN];
        let xpub = [0x22; ECPUB_LEN];
        let edpub = [0x33; ECPUB_LEN];
        let s = signalling_bytes(RNS_MTU, SIGNALLING_MODE);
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

    // ── S6-A4: PQ-LinkRequest / PQ-LinkProof ──────────────────────────

    fn fixed_ek() -> Box<[u8; MLKEM_EK_LEN]> {
        let mut ek = Box::new([0u8; MLKEM_EK_LEN]);
        for (i, b) in ek.iter_mut().enumerate() {
            *b = (i % 256) as u8;
        }
        ek
    }

    fn fixed_ct() -> Box<[u8; MLKEM_CT_LEN]> {
        let mut ct = Box::new([0u8; MLKEM_CT_LEN]);
        for (i, b) in ct.iter_mut().enumerate() {
            *b = (0x5A ^ (i % 256)) as u8;
        }
        ct
    }

    fn fixed_mldsa_sig() -> Box<[u8; MLDSA_SIG_LEN]> {
        let mut sig = Box::new([0u8; MLDSA_SIG_LEN]);
        for (i, b) in sig.iter_mut().enumerate() {
            *b = (0xA5 ^ (i % 256)) as u8;
        }
        sig
    }

    /// PQ-LR round trip in all 4 combinations (signalling × marker), greedy decode.
    #[test]
    fn pq_link_request_roundtrip_all_combos() {
        for sig in [true, false] {
            for marker in [true, false] {
                let mut lr = fixed_lr();
                lr.signalling = if sig {
                    Some(signalling_bytes(RNS_MTU, SIGNALLING_MODE))
                } else {
                    None
                };
                lr.restore_marker = if marker { Some(fixed_marker()) } else { None };
                lr.initiator_mlkem_ek = Some(fixed_ek());
                let bytes = lr.to_bytes();
                let parsed = LinkRequest::from_bytes(&bytes)
                    .unwrap_or_else(|e| panic!("sig={sig} marker={marker}: {e:?}"));
                assert_eq!(parsed, lr, "sig={sig} marker={marker}");
                assert!(parsed.initiator_mlkem_ek.is_some());
            }
        }
    }

    /// The PQ-EK does not change link_id (like signalling/marker).
    #[test]
    fn pq_ek_does_not_change_link_id() {
        let base = fixed_lr();
        let mut pq = base.clone();
        pq.initiator_mlkem_ek = Some(fixed_ek());
        assert_eq!(compute_link_id(&base), compute_link_id(&pq));
    }

    /// PQ-LP round trip in all combinations (signalling × CT × ML-DSA sig), greedy decode.
    #[test]
    fn pq_link_proof_roundtrip() {
        for sig in [true, false] {
            for ct in [true, false] {
                for mldsa in [true, false] {
                    let lp = LinkProof {
                        link_id: [0xAB; LINK_ID_LEN],
                        hops: 0,
                        signature: [0x11; SIG_LEN],
                        responder_x25519_pub: [0x22; ECPUB_LEN],
                        signalling: if sig {
                            Some(signalling_bytes(RNS_MTU, SIGNALLING_MODE))
                        } else {
                            None
                        },
                        responder_mlkem_ct: if ct { Some(fixed_ct()) } else { None },
                        responder_mldsa_sig: if mldsa { Some(fixed_mldsa_sig()) } else { None },
                    };
                    let bytes = lp.to_bytes();
                    let parsed = LinkProof::from_bytes(&bytes)
                        .unwrap_or_else(|e| panic!("sig={sig} ct={ct} mldsa={mldsa}: {e:?}"));
                    assert_eq!(parsed, lp, "sig={sig} ct={ct} mldsa={mldsa}");
                }
            }
        }
    }

    /// signed_data_for_proof_pq = classical signed_data ‖ CT.
    #[test]
    fn signed_data_pq_appends_ct() {
        let link_id = [0x11; LINK_ID_LEN];
        let xpub = [0x22; ECPUB_LEN];
        let edpub = [0x33; ECPUB_LEN];
        let ct = fixed_ct();
        let classical = signed_data_for_proof(&link_id, &xpub, &edpub, None);
        let pq = signed_data_for_proof_pq(&link_id, &xpub, &edpub, None, &ct);
        assert_eq!(pq.len(), classical.len() + MLKEM_CT_LEN);
        assert_eq!(&pq[..classical.len()], &classical[..]);
        assert_eq!(&pq[classical.len()..], ct.as_slice());
    }

    /// Greedy decomposition rejects leftover bytes (an LR with +1B to the PQ size).
    #[test]
    fn pq_lr_rejects_leftover_bytes() {
        let mut lr = fixed_lr();
        lr.signalling = None;
        lr.restore_marker = None;
        lr.initiator_mlkem_ek = Some(fixed_ek());
        let mut bytes = lr.to_bytes();
        bytes.push(0xFF); // an extra byte ⇒ rem != 0
        assert!(matches!(
            LinkRequest::from_bytes(&bytes),
            Err(LinkParseError::BadPayloadLen { .. })
        ));
    }
}
