// SPDX-License-Identifier: Apache-2.0
//! Reticulum packet header: 1 byte flags + 1 byte hops + 24 bytes dest_hash
//! (`min_identity::ADDRESS_LEN`; RNS uses 16) + 1 byte context
//! for HEADER_1 (normal mode, without transport relay).
//!
//! Bits of `flags`:
//! ```text
//!  7 6 | 5      | 4         | 3 2       | 1 0
//!  htype| cflag | transport | dest_type | packet_type
//! ```
//! Where:
//! - `htype` (2 bits): HEADER_1 = 0, HEADER_2 = 1.
//! - `cflag` (1 bit): context_flag, set for a context-dependent flag (e.g. ratchet present).
//! - `transport` (1 bit): BROADCAST = 0, TRANSPORT = 1.
//! - `dest_type` (2 bits): SINGLE = 0, GROUP = 1, PLAIN = 2, LINK = 3.
//! - `packet_type` (2 bits): DATA = 0, ANNOUNCE = 1, LINKREQUEST = 2, PROOF = 3.

/// The `htype` bits: whether the frame carries a `transport_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderType {
    /// No `transport_id`: the packet is not relayed.
    Header1 = 0,
    /// A `transport_id` of `ADDRESS_LEN` bytes follows `hops`: the packet is
    /// relayed through the transport node it names.
    Header2 = 1,
}

/// The `transport` bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportType {
    /// Sent without a relay; paired with [`HeaderType::Header1`].
    Broadcast = 0,
    /// Sent through a relay; paired with [`HeaderType::Header2`].
    Transport = 1,
}

/// The `dest_type` bits: what kind of destination `dest_hash` names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestinationType {
    /// One identity's destination.
    Single = 0,
    /// A group destination whose members share a symmetric key.
    Group = 1,
    /// A destination with no identity and no encryption.
    Plain = 2,
    /// An established Link; `dest_hash` is the link id.
    Link = 3,
}

/// The `packet_type` bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketType {
    /// Payload for a destination or a Link.
    Data = 0,
    /// A destination announcing its public key.
    Announce = 1,
    /// A request to open a Link.
    LinkRequest = 2,
    /// A delivery proof or a Link proof.
    Proof = 3,
}

/// Decoded flags bits (1 byte).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketFlags {
    /// Bits 7-6.
    pub header_type: HeaderType,
    /// Bit 5: a context-dependent flag, e.g. a ratchet present in an announce.
    pub context_flag: bool,
    /// Bit 4.
    pub transport_type: TransportType,
    /// Bits 3-2.
    pub destination_type: DestinationType,
    /// Bits 1-0.
    pub packet_type: PacketType,
}

/// Choose `header_type`/`transport_type` and the transport_id field width by
/// whether the packet is relayed or not.
///
/// The same `match self.transport_id` was in `announce::to_bytes` and
/// `data::to_bytes` - the only two types that work with HEADER_2.
/// Returns `extra`, the number of bytes transport_id takes up in the frame.
pub fn relay_header_parts(is_relayed: bool) -> (HeaderType, TransportType, usize) {
    if is_relayed {
        (
            HeaderType::Header2,
            TransportType::Transport,
            min_identity::ADDRESS_LEN,
        )
    } else {
        (HeaderType::Header1, TransportType::Broadcast, 0)
    }
}

impl PacketFlags {
    /// Width of the `transport_id` field in a frame with these flags: `ADDRESS_LEN` for
    /// HEADER_2, otherwise 0.
    pub fn transport_id_len(&self) -> usize {
        match self.header_type {
            HeaderType::Header1 => 0,
            HeaderType::Header2 => min_identity::ADDRESS_LEN,
        }
    }

    /// Encode into the `flags` byte.
    pub fn pack(self) -> u8 {
        ((self.header_type as u8) << 6)
            | ((self.context_flag as u8) << 5)
            | ((self.transport_type as u8) << 4)
            | ((self.destination_type as u8) << 2)
            | (self.packet_type as u8)
    }

    /// Decode a `flags` byte. Never fails: the reserved `htype` values 2
    /// and 3 decode as [`HeaderType::Header2`].
    pub fn unpack(byte: u8) -> Self {
        Self {
            header_type: match (byte >> 6) & 0b11 {
                0 => HeaderType::Header1,
                _ => HeaderType::Header2,
            },
            context_flag: (byte >> 5) & 0b1 != 0,
            transport_type: match (byte >> 4) & 0b1 {
                0 => TransportType::Broadcast,
                _ => TransportType::Transport,
            },
            destination_type: match (byte >> 2) & 0b11 {
                0 => DestinationType::Single,
                1 => DestinationType::Group,
                2 => DestinationType::Plain,
                _ => DestinationType::Link,
            },
            packet_type: match byte & 0b11 {
                0 => PacketType::Data,
                1 => PacketType::Announce,
                2 => PacketType::LinkRequest,
                _ => PacketType::Proof,
            },
        }
    }
}

/// TASK-345: the `link_id` a wire frame is addressed to, read from the header
/// alone; `None` for a frame not addressed to a Link, or too short to hold
/// the field. Lets a sender route a Link's packet without parsing it whole.
pub fn link_target(frame: &[u8]) -> Option<[u8; crate::link::LINK_ID_LEN]> {
    let flags = PacketFlags::unpack(*frame.first()?);
    if flags.destination_type != DestinationType::Link {
        return None;
    }
    let start = crate::mtu::PRE_TARGET_LEN + flags.transport_id_len();
    frame
        .get(start..start + crate::link::LINK_ID_LEN)?
        .try_into()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_target_reads_the_link_id_of_both_header_types() {
        let id = [0x5A; crate::link::LINK_ID_LEN];
        let link_data = PacketFlags {
            header_type: HeaderType::Header1,
            context_flag: false,
            transport_type: TransportType::Broadcast,
            destination_type: DestinationType::Link,
            packet_type: PacketType::Data,
        };
        let mut frame = vec![link_data.pack(), 0];
        frame.extend_from_slice(&id);
        frame.push(0);
        assert_eq!(link_target(&frame), Some(id));

        let relayed = PacketFlags {
            header_type: HeaderType::Header2,
            transport_type: TransportType::Transport,
            ..link_data
        };
        let mut frame = vec![relayed.pack(), 1];
        frame.extend_from_slice(&[0xEE; min_identity::ADDRESS_LEN]);
        frame.extend_from_slice(&id);
        assert_eq!(link_target(&frame), Some(id));
        assert_eq!(link_target(&frame[..frame.len() - 1]), None, "cut short");
    }

    #[test]
    fn link_target_ignores_a_frame_to_a_destination() {
        let single = PacketFlags {
            header_type: HeaderType::Header1,
            context_flag: false,
            transport_type: TransportType::Broadcast,
            destination_type: DestinationType::Single,
            packet_type: PacketType::Data,
        };
        let mut frame = vec![single.pack(), 0];
        frame.extend_from_slice(&[0x5A; min_identity::ADDRESS_LEN]);
        assert_eq!(link_target(&frame), None);
        assert_eq!(link_target(&[]), None);
    }

    #[test]
    fn basic_announce_flags_byte() {
        // header1=0, context_flag=0, broadcast=0, single=0, announce=1 → 0x01
        let f = PacketFlags {
            header_type: HeaderType::Header1,
            context_flag: false,
            transport_type: TransportType::Broadcast,
            destination_type: DestinationType::Single,
            packet_type: PacketType::Announce,
        };
        assert_eq!(f.pack(), 0x01);
        assert_eq!(PacketFlags::unpack(0x01), f);
    }

    #[test]
    fn announce_with_ratchet_flag_byte() {
        // context_flag=1 (for announce with ratchet) → 0x21
        let f = PacketFlags {
            header_type: HeaderType::Header1,
            context_flag: true,
            transport_type: TransportType::Broadcast,
            destination_type: DestinationType::Single,
            packet_type: PacketType::Announce,
        };
        assert_eq!(f.pack(), 0x21);
    }

    #[test]
    fn flags_pack_unpack_roundtrip_valid_range() {
        // header_type takes 2 bits, but reference RNS accepts only 0 (Header1) and 1 (Header2).
        // Values 2 and 3 are reserved in Reticulum-protocol — our parser maps them to Header2,
        // so the roundtrip is checked only on valid bytes (bits 7-6 ∈ {00, 01}).
        for byte in 0u8..=255u8 {
            if (byte >> 6) & 0b11 > 1 {
                continue;
            }
            let parsed = PacketFlags::unpack(byte);
            assert_eq!(
                parsed.pack(),
                byte,
                "byte 0x{:02x} does not roundtrip",
                byte
            );
        }
    }
}
