// SPDX-License-Identifier: Apache-2.0
//! Заголовок Reticulum-пакета: 1 байт flags + 1 байт hops + 24 байта dest_hash
//! (`min_identity::ADDRESS_LEN`; у RNS — 16) + 1 байт context
//! для HEADER_1 (нормальный режим, без transport-relay).
//!
//! Биты `flags`:
//! ```text
//!  7 6 | 5      | 4         | 3 2       | 1 0
//!  htype| cflag | transport | dest_type | packet_type
//! ```
//! Где:
//! - `htype` (2 бита): HEADER_1 = 0, HEADER_2 = 1.
//! - `cflag` (1 бит): context_flag — установлен если context-зависимый флаг (например, ratchet present).
//! - `transport` (1 бит): BROADCAST = 0, TRANSPORT = 1.
//! - `dest_type` (2 бита): SINGLE = 0, GROUP = 1, PLAIN = 2, LINK = 3.
//! - `packet_type` (2 бита): DATA = 0, ANNOUNCE = 1, LINKREQUEST = 2, PROOF = 3.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderType {
    Header1 = 0,
    Header2 = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportType {
    Broadcast = 0,
    Transport = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestinationType {
    Single = 0,
    Group = 1,
    Plain = 2,
    Link = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketType {
    Data = 0,
    Announce = 1,
    LinkRequest = 2,
    Proof = 3,
}

/// Декодированные биты flags (1 байт).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketFlags {
    pub header_type: HeaderType,
    pub context_flag: bool,
    pub transport_type: TransportType,
    pub destination_type: DestinationType,
    pub packet_type: PacketType,
}

/// Выбрать `header_type`/`transport_type` и ширину transport_id-поля по тому,
/// релеится пакет или нет.
///
/// Один и тот же `match self.transport_id` стоял в `announce::to_bytes` и
/// `data::to_bytes` — единственные два типа, работающие с HEADER_2.
/// Возвращает `extra` = сколько байт займёт transport_id в кадре.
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
    /// Ширина поля `transport_id` в кадре с этими флагами: `ADDRESS_LEN` для
    /// HEADER_2, иначе 0.
    pub fn transport_id_len(&self) -> usize {
        match self.header_type {
            HeaderType::Header1 => 0,
            HeaderType::Header2 => min_identity::ADDRESS_LEN,
        }
    }

    pub fn pack(self) -> u8 {
        ((self.header_type as u8) << 6)
            | ((self.context_flag as u8) << 5)
            | ((self.transport_type as u8) << 4)
            | ((self.destination_type as u8) << 2)
            | (self.packet_type as u8)
    }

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

#[cfg(test)]
mod tests {
    use super::*;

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
        // context_flag=1 (для announce с ratchet) → 0x21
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
        // header_type занимает 2 бита, но reference RNS допускает только 0 (Header1) и 1 (Header2).
        // Значения 2 и 3 в Reticulum-protocol зарезервированы — наш парсер мапит их в Header2,
        // поэтому roundtrip проверяем только на валидных байтах (биты 7-6 ∈ {00, 01}).
        for byte in 0u8..=255u8 {
            if (byte >> 6) & 0b11 > 1 {
                continue;
            }
            let parsed = PacketFlags::unpack(byte);
            assert_eq!(parsed.pack(), byte, "byte 0x{:02x} не roundtrip'ит", byte);
        }
    }
}
