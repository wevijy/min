// SPDX-License-Identifier: Apache-2.0
//! Reticulum data packet to a SINGLE destination.
//!
//! Wire format (HEADER_1, BROADCAST, SINGLE, DATA, without ratchet):
//! ```text
//! flags (1)         = 0x00
//! hops (1)
//! address field     = destination_hash (ADDRESS_LEN) for SINGLE
//!                   | link_id (LINK_ID_LEN) for LINK — the width is set by flags
//! context (1)       = 0x00 (NONE)
//! encrypted_token   = ephemeral_pub(32) || AEAD envelope
//! ```
//!
//! HEADER_2 (transport relay) adds `transport_id (ADDRESS_LEN)` between
//! `hops` and the address field. As originator we always send HEADER_1; we accept both.

use min_identity::ADDRESS_LEN;
use thiserror::Error;

use crate::header::{DestinationType, HeaderType, PacketFlags, PacketType};
use crate::link::LINK_ID_LEN;
use crate::mtu;

/// Context byte of a plain data packet.
pub const CONTEXT_NONE: u8 = 0x00;
/// A-S4c2 (Min extension, NOT RNS): a DataPacket-over-Link with this context
/// carries the PQXDH→MLS handshake/app message under the Link AEAD (`seal_link`)
/// (see `min_crypto::wrapper::flags::F_MLS_HANDSHAKE / F_MLS_APP_MESSAGE`).
/// Reserved outside the Resource range 0x01–0x07 / Channel 0x0E /
/// RNS 0xFA–0xFE; dispatch-peek in `min-node::handlers::handle_incoming_link_data`.
pub const CONTEXT_RATCHET: u8 = 0x10;
/// ANNOUNCE-A3b (Min extension, NOT RNS): a DataPacket-over-Link with this context
/// carries a **request for the peer's PQ bundle** (`min_ratchet::pq_bundle::encode_bundle_
/// request`, 26 B). The reply does NOT travel with this context but as a Resource (6915 B
/// does not fit in one Link packet) and is recognised by the prefix `0xC1` in the payload.
/// Adjacent to [`CONTEXT_RATCHET`] and likewise outside the Resource ranges 0x01–0x07 /
/// Channel 0x0E / RNS 0xFA–0xFE.
pub const CONTEXT_PQ_BUNDLE_REQ: u8 = 0x11;
/// TASK-170 (Min extension, not RNS): a Data packet with this context carries
/// a pair ack (`min_crypto::pair_envelope::pair_ack`, [`mtu::PAIR_ACK_LEN`]),
/// over a Link under `seal_link` or single and open — it holds no secret
/// (`plans/pq-pair-envelope.md` §3.3). `0x12` is the propagation verdict,
/// `0x13` the Link PQ upgrade.
pub const CONTEXT_PAIR_ACK: u8 = 0x14;
/// TASK-593 (Min extension, not RNS): a single Data packet with this context
/// goes to one direct neighbour and no further — `relay::ends_here` stops it
/// at the first node. It carries the "is a contact of mine next to me" exchange
/// (`min_node::nearby`): random numbers and tags, open, no secret in them.
pub const CONTEXT_NEARBY: u8 = 0x15;
/// Link keepalive: a DataPacket-over-Link with this context and payload = `encrypt([0xFF])`.
/// Reference: `RNS/Packet.py: KEEPALIVE = 0xFA`.
pub const CONTEXT_KEEPALIVE: u8 = 0xFA;
/// Link teardown: a DataPacket-over-Link with this context and payload = `encrypt(link_id)`.
/// Reference: `RNS/Packet.py: LINKCLOSE = 0xFC`. The receiver checks `plaintext == link_id`
/// — a proof of possession of the session key.
pub const CONTEXT_LINKCLOSE: u8 = 0xFC;
/// Minimum valid AEAD envelope on the wire (WIRE-CRYPTO-2 cutover):
/// `suite_tag(1) + nonce(24) + Poly1305-tag(16) = 41` (= `min_crypto::aead::
/// AEAD_MIN_WIRE_LEN`; a literal, because min-crypto is only a dev-dep here). A smaller
/// buffer does not carry even an empty AEAD envelope. The Link seal adds a flags byte (≥42),
/// SINGLE — eph_pub (≥73); the common floor accepts both. It was 96 (AES-256-CBC
/// IV+block+HMAC+wrapper) — obsolete after the hard cutover to AEAD (it cut
/// Link-REQ/keepalive < 115 B → a silent drop in `from_bytes`).
const MIN_TOKEN_LEN: usize = mtu::AEAD_WIRE_OVERHEAD;
/// Bytes before the address field: `flags(1) + hops(1)`.
use mtu::PRE_TARGET_LEN;

/// The addressee of a data packet: one field on the wire, two incompatible meanings.
///
/// `Single` carries the recipient's destination hash, `Link` — the `link_id` of an already
/// established link (RNS addresses link packets exactly this way, distinguishing them by
/// `destination_type` in the flags byte). Previously both lay in one shared field
/// `destination_hash: [u8; ADDRESS_LEN]`, which made the address and the link_id
/// interchangeable for the compiler, and the doc comment was forced to
/// explain that "destination_hash is sometimes not a destination hash".
///
/// The separation is a prerequisite for widening the address: the address will become wider
/// (`min_identity::ADDRESS_LEN`), [`LINK_ID_LEN`] stays 16 bytes, and
/// the field width on the wire starts depending on `destination_type`. The parser learns
/// the type from the flags before reading the field, so the differing width is unambiguous.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataTarget {
    /// The recipient's destination hash.
    Single([u8; ADDRESS_LEN]),
    /// The `link_id` of an established Link.
    Link([u8; LINK_ID_LEN]),
}

impl DataTarget {
    /// The value of `destination_type` in the flags byte for this addressee.
    pub fn destination_type(&self) -> DestinationType {
        match self {
            DataTarget::Single(_) => DestinationType::Single,
            DataTarget::Link(_) => DestinationType::Link,
        }
    }

    /// The raw bytes of the field — for logs and cache keys, where the meaning no longer matters.
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            DataTarget::Single(h) => h,
            DataTarget::Link(id) => id,
        }
    }

    /// The destination address, or `None` if the packet is addressed to a link.
    pub fn as_single(&self) -> Option<&[u8; ADDRESS_LEN]> {
        match self {
            DataTarget::Single(h) => Some(h),
            DataTarget::Link(_) => None,
        }
    }

    /// The `link_id`, or `None` if the packet is addressed to a destination.
    pub fn as_link(&self) -> Option<&[u8; LINK_ID_LEN]> {
        match self {
            DataTarget::Link(id) => Some(id),
            DataTarget::Single(_) => None,
        }
    }

    fn wire_len(&self) -> usize {
        self.as_bytes().len()
    }

    /// The width of the address field on the wire for the given `destination_type`.
    /// `None` ⇒ a type this parser does not serve.
    fn wire_len_for(destination_type: DestinationType) -> Option<usize> {
        match destination_type {
            DestinationType::Single => Some(ADDRESS_LEN),
            DestinationType::Link => Some(LINK_ID_LEN),
            _ => None,
        }
    }
}

/// A data packet to a SINGLE destination or over a Link, as built for
/// sending or parsed from the wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataPacket {
    /// The addressee: destination hash (`Single`, the envelope under a pair,
    /// `min_crypto::pair_envelope`) or link_id (`Link`, sealed with the Link
    /// AEAD, `min_crypto::link::seal_link`).
    pub target: DataTarget,
    /// The context byte: [`CONTEXT_NONE`] or one of the other `CONTEXT_*`
    /// values that name what the payload carries.
    pub context: u8,
    /// Hop count from the header; 0 in a packet built here.
    pub hops: u8,
    /// The packet is relayed: written and read as HEADER_2, otherwise HEADER_1.
    /// TASK-625: the bit alone — no relay's `transport_id` follows it.
    pub relayed: bool,
    /// Everything after the context byte: an AEAD envelope, or an open pair
    /// ack under [`CONTEXT_PAIR_ACK`].
    pub encrypted_token: Vec<u8>,
}

/// Why [`DataPacket::from_bytes`] rejected a buffer.
#[derive(Debug, Error)]
pub enum DataParseError {
    /// The buffer ends before the header, or before the smallest payload
    /// its context allows.
    #[error("buffer too short: {got} bytes, minimum {min}")]
    TooShort {
        /// Length of the buffer received, in bytes.
        got: usize,
        /// The smallest length that check accepts, in bytes.
        min: usize,
    },
    /// The flags byte is not a DATA packet with the context flag clear to a
    /// SINGLE or LINK destination; carries the byte.
    #[error("unsupported flags 0x{0:02x}: expected a base DATA packet to SINGLE")]
    UnsupportedFlags(u8),
}

impl DataPacket {
    /// Build a SINGLE data packet (the envelope under a pair, `pair_envelope::seal`).
    pub fn new(destination_hash: [u8; ADDRESS_LEN], encrypted_token: Vec<u8>, context: u8) -> Self {
        Self {
            target: DataTarget::Single(destination_hash),
            context,
            hops: 0,
            relayed: false,
            encrypted_token,
        }
    }

    /// Build a LINK data packet (sealed with the Link AEAD, the addressee = link_id).
    pub fn new_for_link(link_id: [u8; LINK_ID_LEN], encrypted_token: Vec<u8>, context: u8) -> Self {
        Self {
            target: DataTarget::Link(link_id),
            context,
            hops: 0,
            relayed: false,
            encrypted_token,
        }
    }

    /// Length of the wire representation, **without** serialization.
    ///
    /// The relay needs it: the decision "does the relayed copy fit the MTU" is made
    /// before the copy is assembled (`min_node::relay::prepare_relayed_data`,
    /// `RELAY-DOES-NOT-CHECK-MTU`), and there is no point paying for it with an extra
    /// `to_bytes` on each transit packet. The formula here is exactly one — the same one
    /// that sets the buffer capacity in [`Self::to_bytes`], so they cannot diverge
    /// (they cannot drift apart).
    pub fn wire_len(&self) -> usize {
        PRE_TARGET_LEN + self.target.wire_len() + 1 + self.encrypted_token.len()
    }

    /// Serialize into wire bytes.
    ///
    /// `relayed = false` → HEADER_1 BROADCAST (originator); `true` → HEADER_2
    /// TRANSPORT (relay), the same bytes under another header bit (TASK-625).
    pub fn to_bytes(&self) -> Vec<u8> {
        let (header_type, transport_type) = crate::header::relay_header_parts(self.relayed);
        let flags = PacketFlags {
            header_type,
            context_flag: false,
            transport_type,
            destination_type: self.target.destination_type(),
            packet_type: PacketType::Data,
        };
        let mut out = Vec::with_capacity(self.wire_len());
        out.push(flags.pack());
        out.push(self.hops);
        out.extend_from_slice(self.target.as_bytes());
        out.push(self.context);
        out.extend_from_slice(&self.encrypted_token);
        out
    }

    /// [`Self::to_bytes`] with a size-budget check — the analogue of
    /// `RNS.Packet.pack()`, which ends with `raise IOError` when
    /// `len(raw) > MTU` (`Packet.py:235`).
    ///
    /// The budget differs by the packet's role, and this is not pedantry: our own (HEADER_1)
    /// packet must fit AFTER a transit node appends its
    /// `transport_id` to it — otherwise it is not us who will exceed the MTU, but the first relay.
    /// A relayed (HEADER_2) packet is measured directly against [`mtu::MTU`].
    ///
    /// Call this instead of [`Self::to_bytes`] where exceeding is an error
    /// of the sender, not a fact for the log; how each caller handles it is up to the caller
    /// (`min_node::sender`).
    pub fn to_bytes_checked(&self) -> Result<Vec<u8>, mtu::OversizeError> {
        let wire = self.to_bytes();
        if self.relayed {
            mtu::ensure_within_mtu(&wire)?
        } else {
            mtu::ensure_relayable(&wire)?
        }
        Ok(wire)
    }

    /// Parse wire bytes. HEADER_1 and HEADER_2 are accepted (without ratchet).
    ///
    /// The width of the address field is taken from `destination_type` in the flags — it
    /// is read before the field, so the SINGLE address and `link_id` can have different
    /// lengths without ambiguity (see [`DataTarget`]).
    pub fn from_bytes(buf: &[u8]) -> Result<Self, DataParseError> {
        if buf.len() < PRE_TARGET_LEN {
            return Err(DataParseError::TooShort {
                got: buf.len(),
                min: PRE_TARGET_LEN,
            });
        }
        let flags_byte = buf[0];
        let flags = PacketFlags::unpack(flags_byte)
            .map_err(|_| DataParseError::UnsupportedFlags(flags_byte))?;
        if flags.context_flag || flags.packet_type != PacketType::Data {
            return Err(DataParseError::UnsupportedFlags(flags_byte));
        }
        let Some(target_len) = DataTarget::wire_len_for(flags.destination_type) else {
            return Err(DataParseError::UnsupportedFlags(flags_byte));
        };

        let overhead = PRE_TARGET_LEN + target_len + 1;
        if buf.len() < overhead {
            return Err(DataParseError::TooShort {
                got: buf.len(),
                min: overhead,
            });
        }
        // TASK-170 §3.3: an open pair ack is shorter than any AEAD envelope;
        // its context is the one token whose floor is its own length.
        let floor = match buf[overhead - 1] {
            CONTEXT_PAIR_ACK => mtu::PAIR_ACK_LEN,
            CONTEXT_NEARBY => mtu::NEARBY_MIN_LEN,
            _ => MIN_TOKEN_LEN,
        };
        if buf.len() < overhead + floor {
            return Err(DataParseError::TooShort {
                got: buf.len(),
                min: overhead + floor,
            });
        }

        let hops = buf[1];
        let mut cursor = PRE_TARGET_LEN;
        let relayed = flags.header_type == HeaderType::Header2;

        let target = match flags.destination_type {
            DestinationType::Link => {
                let mut id = [0u8; LINK_ID_LEN];
                id.copy_from_slice(&buf[cursor..cursor + LINK_ID_LEN]);
                DataTarget::Link(id)
            }
            _ => {
                let mut h = [0u8; ADDRESS_LEN];
                h.copy_from_slice(&buf[cursor..cursor + ADDRESS_LEN]);
                DataTarget::Single(h)
            }
        };
        cursor += target_len;

        let context = buf[cursor];
        cursor += 1;

        let encrypted_token = buf[cursor..].to_vec();

        Ok(Self {
            target,
            context,
            hops,
            relayed,
            encrypted_token,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_token(len: usize) -> Vec<u8> {
        // A simulated envelope of the minimal valid size, filled with 0xAB.
        vec![0xABu8; len.max(MIN_TOKEN_LEN)]
    }

    /// TASK-687: a frame whose `htype` is reserved (2 or 3) is refused, not
    /// read as a relayed (HEADER_2) frame.
    #[test]
    fn data_frame_with_reserved_htype_is_refused() {
        let wire = DataPacket::new([0x5A; ADDRESS_LEN], dummy_token(0), CONTEXT_NONE).to_bytes();
        assert!(
            DataPacket::from_bytes(&wire).is_ok(),
            "control: htype 0 parses"
        );
        let mut accepted = Vec::new();
        for htype in [2u8, 3] {
            let mut bad = wire.clone();
            bad[0] = (bad[0] & 0b0011_1111) | (htype << 6);
            if let Ok(p) = DataPacket::from_bytes(&bad) {
                accepted.push((htype, p.relayed));
            }
        }
        assert!(
            accepted.is_empty(),
            "reserved htype accepted as (htype, relayed): {accepted:?}"
        );
    }

    /// TASK-170 §3.3: a pair ack travels open, shorter than any AEAD
    /// envelope; under its own context it parses, under any other it is
    /// still too short.
    #[test]
    fn an_open_pair_ack_parses_and_nothing_else_that_short_does() {
        let ack = vec![0x5A; mtu::PAIR_ACK_LEN];
        let pkt = DataPacket::new([0x11; ADDRESS_LEN], ack.clone(), CONTEXT_PAIR_ACK);
        assert_eq!(DataPacket::from_bytes(&pkt.to_bytes()).unwrap(), pkt);
        let short = DataPacket::new([0x11; ADDRESS_LEN], ack[1..].to_vec(), CONTEXT_PAIR_ACK);
        assert!(matches!(
            DataPacket::from_bytes(&short.to_bytes()),
            Err(DataParseError::TooShort { .. })
        ));
        let other = DataPacket::new([0x11; ADDRESS_LEN], ack, CONTEXT_NONE);
        assert!(matches!(
            DataPacket::from_bytes(&other.to_bytes()),
            Err(DataParseError::TooShort { .. })
        ));
    }

    #[test]
    fn header1_to_from_bytes_roundtrip() {
        let pkt = DataPacket::new([0x11; ADDRESS_LEN], dummy_token(120), CONTEXT_NONE);
        let bytes = pkt.to_bytes();
        let parsed = DataPacket::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, pkt);
        assert!(!parsed.relayed);
        assert_eq!(parsed.target, DataTarget::Single([0x11; ADDRESS_LEN]));
    }

    #[test]
    fn link_data_packet_roundtrip_and_flag_byte() {
        let pkt = DataPacket::new_for_link([0xCC; LINK_ID_LEN], dummy_token(120), CONTEXT_NONE);
        let bytes = pkt.to_bytes();
        // HEADER_1, BROADCAST, LINK(3)<<2, DATA = 0b00001100 = 0x0C
        assert_eq!(bytes[0], 0x0C);
        let parsed = DataPacket::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, pkt);
        assert_eq!(parsed.target, DataTarget::Link([0xCC; LINK_ID_LEN]));
    }

    /// The address and `link_id` are of different widths, so one cannot be substituted for
    /// the other even by accident: this test would not compile if
    /// the variants became the same size again. The field width on the wire is at the same time
    /// unambiguous, because `destination_type` in the flags is read earlier.
    #[test]
    fn single_and_link_targets_have_different_widths() {
        assert_ne!(ADDRESS_LEN, LINK_ID_LEN);
        let single = DataTarget::Single([0x5A; ADDRESS_LEN]);
        let link = DataTarget::Link([0x5A; LINK_ID_LEN]);
        assert_eq!(single.wire_len(), ADDRESS_LEN);
        assert_eq!(link.wire_len(), LINK_ID_LEN);
        assert!(single.as_link().is_none());
        assert!(link.as_single().is_none());
        assert_eq!(single.destination_type(), DestinationType::Single);
        assert_eq!(link.destination_type(), DestinationType::Link);
        assert_eq!(
            DataTarget::wire_len_for(DestinationType::Single),
            Some(ADDRESS_LEN)
        );
        assert_eq!(
            DataTarget::wire_len_for(DestinationType::Link),
            Some(LINK_ID_LEN)
        );
    }

    #[test]
    fn data_packet_flags_byte_is_zero() {
        // HEADER_1, BROADCAST, SINGLE, DATA, without context_flag → 0x00
        let pkt = DataPacket::new([0u8; ADDRESS_LEN], dummy_token(96), CONTEXT_NONE);
        let bytes = pkt.to_bytes();
        assert_eq!(bytes[0], 0x00);
        assert_eq!(bytes[1], 0); // hops
        assert_eq!(bytes[PRE_TARGET_LEN + ADDRESS_LEN], CONTEXT_NONE);
    }

    /// The boundary of `to_bytes_checked` at the originator — the one past which the relay
    /// takes the packet out of the MTU, not the MTU itself.
    #[test]
    fn to_bytes_checked_stops_at_the_relay_safe_budget() {
        let fits = mtu::ORIGINATOR_WIRE_MAX - mtu::HEADER_MINSIZE_SINGLE;
        let pkt = DataPacket::new([0x11; ADDRESS_LEN], dummy_token(fits), CONTEXT_NONE);
        assert_eq!(
            pkt.to_bytes_checked().unwrap().len(),
            mtu::ORIGINATOR_WIRE_MAX
        );

        let over = DataPacket::new([0x11; ADDRESS_LEN], dummy_token(fits + 1), CONTEXT_NONE);
        assert_eq!(
            over.to_bytes_checked(),
            Err(mtu::OversizeError {
                len: mtu::ORIGINATOR_WIRE_MAX + 1,
                max: mtu::ORIGINATOR_WIRE_MAX,
            })
        );
        // to_bytes is deliberately left without a check: the relay and the tests build
        // the buffer without asking permission.
        assert_eq!(over.to_bytes().len(), mtu::ORIGINATOR_WIRE_MAX + 1);
    }

    /// A relayed packet is measured by the MTU. Our relay adds no byte
    /// (TASK-625), so since TASK-636 the originator's budget is the same
    /// ceiling: a payload at the boundary passes on both sides, one byte more
    /// on neither.
    #[test]
    fn relayed_packet_is_measured_against_mtu_not_the_relay_budget() {
        let payload = mtu::MTU - 1 - mtu::HEADER_MINSIZE_SINGLE;
        let mut pkt = DataPacket::new([0x11; ADDRESS_LEN], dummy_token(payload), CONTEXT_NONE);
        pkt.relayed = true;
        assert_eq!(pkt.to_bytes_checked().unwrap().len(), mtu::MTU - 1);
        pkt.relayed = false;
        assert_eq!(
            pkt.to_bytes_checked().unwrap().len(),
            mtu::MTU - 1,
            "the originator keeps no reserve for the relay"
        );

        let mut over = DataPacket::new([0x11; ADDRESS_LEN], dummy_token(payload + 1), CONTEXT_NONE);
        over.relayed = true;
        assert!(over.to_bytes_checked().is_err());
    }

    #[test]
    fn from_bytes_rejects_non_data_flags() {
        let mut buf = vec![0u8; PRE_TARGET_LEN + ADDRESS_LEN + 1 + MIN_TOKEN_LEN];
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
    fn header2_parsing_reads_the_address_right_after_hops() {
        // Construct HEADER_2 DATA packet by hand.
        // flags = HEADER_2 (1<<6) | SINGLE (0<<2) | DATA (0) = 0x40, plus the transport bit
        // RNS uses transport_type=TRANSPORT (1<<4) with HEADER_2 → 0x50.
        // TASK-625: no `transport_id` between `hops` and the address.
        let mut buf = Vec::new();
        buf.push(0x50); // header2 + transport + single + data
        buf.push(1); // hops = 1
        let dest_hash = [0x77u8; ADDRESS_LEN];
        buf.extend_from_slice(&dest_hash);
        buf.push(CONTEXT_NONE);
        buf.extend_from_slice(&dummy_token(100));

        let parsed = DataPacket::from_bytes(&buf).unwrap();
        assert!(parsed.relayed);
        assert_eq!(parsed.target, DataTarget::Single(dest_hash));
        assert_eq!(parsed.hops, 1);
    }
}
