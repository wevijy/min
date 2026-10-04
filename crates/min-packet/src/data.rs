// SPDX-License-Identifier: Apache-2.0
//! Data-пакет Reticulum к SINGLE destination.
//!
//! Wire-format (HEADER_1, BROADCAST, SINGLE, DATA, без ratchet):
//! ```text
//! flags (1)         = 0x00
//! hops (1)
//! адресное поле     = destination_hash (ADDRESS_LEN) для SINGLE
//!                   | link_id (LINK_ID_LEN) для LINK — ширина по flags
//! context (1)       = 0x00 (NONE)
//! encrypted_token   = ephemeral_pub(32) || AEAD-конверт
//! ```
//!
//! HEADER_2 (transport-relay) добавляет `transport_id (ADDRESS_LEN)` между
//! `hops` и адресным полем. Мы как originator всегда шлём HEADER_1; принимаем оба.

use min_identity::ADDRESS_LEN;
use thiserror::Error;

use crate::header::{DestinationType, HeaderType, PacketFlags, PacketType};
use crate::link::LINK_ID_LEN;
use crate::mtu;

pub const CONTEXT_NONE: u8 = 0x00;
/// A-S4c2 (Min-extension, НЕ RNS): DataPacket-over-Link с этим context
/// несёт PQXDH→MLS handshake/app-сообщение под Link AEAD (`seal_link`)
/// (см. `min_crypto::wrapper::flags::F_MLS_HANDSHAKE / F_MLS_APP_MESSAGE`).
/// Зарезервирован вне диапазона Resource 0x01–0x07 / Channel 0x0E /
/// RNS 0xFA–0xFE; dispatch-peek в `min-node::handlers::handle_incoming_link_data`.
pub const CONTEXT_RATCHET: u8 = 0x10;
/// ANNOUNCE-A3b (Min-extension, НЕ RNS): DataPacket-over-Link с этим context
/// несёт **запрос PQ-бандла** пира (`min_ratchet::pq_bundle::encode_bundle_
/// request`, 26 Б). Ответ едет НЕ этим контекстом, а Resource'ом (6915 Б не
/// влезают в один Link-пакет) и опознаётся по префиксу `0xC1` в payload'е.
/// Соседний с [`CONTEXT_RATCHET`] и так же вне диапазонов Resource 0x01–0x07 /
/// Channel 0x0E / RNS 0xFA–0xFE.
pub const CONTEXT_PQ_BUNDLE_REQ: u8 = 0x11;
/// TASK-170 (Min extension, not RNS): a Data packet with this context carries
/// a pair ack (`min_crypto::pair_envelope::pair_ack`, [`mtu::PAIR_ACK_LEN`]),
/// over a Link under `seal_link` or single and open — it holds no secret
/// (`plans/pq-pair-envelope.md` §3.3). `0x12` is the propagation verdict,
/// `0x13` the Link PQ upgrade.
pub const CONTEXT_PAIR_ACK: u8 = 0x14;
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
const MIN_TOKEN_LEN: usize = mtu::AEAD_WIRE_OVERHEAD;
/// Байты до адресного поля: `flags(1) + hops(1)`.
use mtu::PRE_TARGET_LEN;

/// Адресат data-пакета: одно поле на wire, два несовместимых смысла.
///
/// `Single` несёт destination hash получателя, `Link` — `link_id` уже
/// установленного линка (RNS адресует link-пакеты именно так, отличая их
/// `destination_type` в flags-байте). Раньше оба лежали в общем поле
/// `destination_hash: [u8; ADDRESS_LEN]`, из-за чего адрес и link_id
/// были для компилятора взаимозаменяемы, а doc-комментарий вынужденно
/// объяснял, что «destination_hash иногда не destination hash».
///
/// Разделение — пререквизит расширения адреса: адрес станет шире
/// (`min_identity::ADDRESS_LEN`), [`LINK_ID_LEN`] останется 16-байтовым, и
/// ширина поля на wire начнёт зависеть от `destination_type`. Парсер узнаёт
/// тип из flags до чтения поля, поэтому разная ширина однозначна.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataTarget {
    Single([u8; ADDRESS_LEN]),
    Link([u8; LINK_ID_LEN]),
}

impl DataTarget {
    /// Значение `destination_type` во flags-байте для этого адресата.
    pub fn destination_type(&self) -> DestinationType {
        match self {
            DataTarget::Single(_) => DestinationType::Single,
            DataTarget::Link(_) => DestinationType::Link,
        }
    }

    /// Сырые байты поля — для логов и ключей кешей, где смысл уже не важен.
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            DataTarget::Single(h) => h,
            DataTarget::Link(id) => id,
        }
    }

    /// Адрес назначения, либо `None` если пакет адресован линку.
    pub fn as_single(&self) -> Option<&[u8; ADDRESS_LEN]> {
        match self {
            DataTarget::Single(h) => Some(h),
            DataTarget::Link(_) => None,
        }
    }

    /// `link_id`, либо `None` если пакет адресован destination'у.
    pub fn as_link(&self) -> Option<&[u8; LINK_ID_LEN]> {
        match self {
            DataTarget::Link(id) => Some(id),
            DataTarget::Single(_) => None,
        }
    }

    fn wire_len(&self) -> usize {
        self.as_bytes().len()
    }

    /// Ширина адресного поля на wire для данного `destination_type`.
    /// `None` ⇒ тип, который этот парсер не обслуживает.
    fn wire_len_for(destination_type: DestinationType) -> Option<usize> {
        match destination_type {
            DestinationType::Single => Some(ADDRESS_LEN),
            DestinationType::Link => Some(LINK_ID_LEN),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataPacket {
    /// Адресат: destination hash (`Single`, envelope = ephemeral X25519 +
    /// XChaCha20-Poly1305) либо link_id (`Link`, envelope = чистый
    /// `Token(derived_key).encrypt(plain)` без X25519-префикса).
    pub target: DataTarget,
    pub context: u8,
    pub hops: u8,
    pub transport_id: Option<[u8; ADDRESS_LEN]>,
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
    /// Собрать SINGLE-data пакет (внутри — конверт под парой, `min_crypto::pair_envelope::seal`).
    pub fn new(destination_hash: [u8; ADDRESS_LEN], encrypted_token: Vec<u8>, context: u8) -> Self {
        Self {
            target: DataTarget::Single(destination_hash),
            context,
            hops: 0,
            transport_id: None,
            encrypted_token,
        }
    }

    /// Собрать LINK-data пакет (Token-encrypted через session key, адресат = link_id).
    pub fn new_for_link(link_id: [u8; LINK_ID_LEN], encrypted_token: Vec<u8>, context: u8) -> Self {
        Self {
            target: DataTarget::Link(link_id),
            context,
            hops: 0,
            transport_id: None,
            encrypted_token,
        }
    }

    /// Длина wire-представления, **без** сериализации.
    ///
    /// Нужна релею: решение «влезает ли отрелеенная копия в MTU» принимается
    /// до того, как копия собрана (`min_node::relay::prepare_relayed_data`,
    /// `RELAY-DOES-NOT-CHECK-MTU`), и платить за это лишним `to_bytes` на
    /// каждом транзитном пакете незачем. Формула здесь ровно одна — та же,
    /// что задаёт ёмкость буфера в [`Self::to_bytes`], поэтому разойтись они
    /// не могут.
    pub fn wire_len(&self) -> usize {
        let (_, _, extra) = crate::header::relay_header_parts(self.transport_id.is_some());
        self.wire_len_with_extra(extra)
    }

    fn wire_len_with_extra(&self, extra: usize) -> usize {
        PRE_TARGET_LEN + extra + self.target.wire_len() + 1 + self.encrypted_token.len()
    }

    /// Сериализовать в wire-байты.
    ///
    /// `transport_id = None` → HEADER_1 BROADCAST (originator).
    /// `transport_id = Some(_)` → HEADER_2 TRANSPORT (relay): между `hops` и
    /// адресным полем пишется transport_id промежуточного узла.
    pub fn to_bytes(&self) -> Vec<u8> {
        let (header_type, transport_type, extra) =
            crate::header::relay_header_parts(self.transport_id.is_some());
        let flags = PacketFlags {
            header_type,
            context_flag: false,
            transport_type,
            destination_type: self.target.destination_type(),
            packet_type: PacketType::Data,
        };
        let mut out = Vec::with_capacity(self.wire_len_with_extra(extra));
        out.push(flags.pack());
        out.push(self.hops);
        if let Some(tid) = &self.transport_id {
            out.extend_from_slice(tid);
        }
        out.extend_from_slice(self.target.as_bytes());
        out.push(self.context);
        out.extend_from_slice(&self.encrypted_token);
        out
    }

    /// [`Self::to_bytes`] с проверкой размерного бюджета — аналог
    /// `RNS.Packet.pack()`, который заканчивается `raise IOError` при
    /// `len(raw) > MTU` (`Packet.py:235`).
    ///
    /// Бюджет разный по роли пакета, и это не придирка: свой (HEADER_1) пакет
    /// обязан влезть ПОСЛЕ того, как транзитный узел допишет в него
    /// `transport_id` — иначе за MTU его выведем не мы, а первый же релей.
    /// Отрелеенный (HEADER_2) меряется прямо по [`mtu::MTU`].
    ///
    /// Вызывать вместо [`Self::to_bytes`] стоит там, где превышение — ошибка
    /// отправителя, а не факт для лога; кто как поступает, решает вызывающий
    /// (`min_node::sender`).
    pub fn to_bytes_checked(&self) -> Result<Vec<u8>, mtu::OversizeError> {
        let wire = self.to_bytes();
        match self.transport_id {
            None => mtu::ensure_relayable(&wire)?,
            Some(_) => mtu::ensure_within_mtu(&wire)?,
        }
        Ok(wire)
    }

    /// Парсить wire-байты. Принимаются HEADER_1 и HEADER_2 (без ratchet).
    ///
    /// Ширина адресного поля берётся из `destination_type` во flags — он
    /// читается до поля, поэтому SINGLE-адрес и `link_id` могут иметь разную
    /// длину без неоднозначности (см. [`DataTarget`]).
    pub fn from_bytes(buf: &[u8]) -> Result<Self, DataParseError> {
        if buf.len() < PRE_TARGET_LEN {
            return Err(DataParseError::TooShort {
                got: buf.len(),
                min: PRE_TARGET_LEN,
            });
        }
        let flags_byte = buf[0];
        let flags = PacketFlags::unpack(flags_byte);
        if flags.context_flag || flags.packet_type != PacketType::Data {
            return Err(DataParseError::UnsupportedFlags(flags_byte));
        }
        let Some(target_len) = DataTarget::wire_len_for(flags.destination_type) else {
            return Err(DataParseError::UnsupportedFlags(flags_byte));
        };

        let transport_len = flags.transport_id_len();
        let overhead = PRE_TARGET_LEN + transport_len + target_len + 1;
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
        let transport_id = match flags.header_type {
            HeaderType::Header1 => None,
            HeaderType::Header2 => {
                let mut tid = [0u8; ADDRESS_LEN];
                tid.copy_from_slice(&buf[cursor..cursor + ADDRESS_LEN]);
                cursor += ADDRESS_LEN;
                Some(tid)
            }
        };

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
        assert_eq!(parsed.transport_id, None);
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

    /// Адрес и `link_id` — разной ширины, поэтому подставить один вместо
    /// другого нельзя даже случайно: этот тест не скомпилировался бы, если
    /// бы варианты снова стали одного размера. Ширина поля на wire при этом
    /// однозначна, потому что `destination_type` во flags читается раньше.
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
        // HEADER_1, BROADCAST, SINGLE, DATA, без context_flag → 0x00
        let pkt = DataPacket::new([0u8; ADDRESS_LEN], dummy_token(96), CONTEXT_NONE);
        let bytes = pkt.to_bytes();
        assert_eq!(bytes[0], 0x00);
        assert_eq!(bytes[1], 0); // hops
        assert_eq!(bytes[PRE_TARGET_LEN + ADDRESS_LEN], CONTEXT_NONE);
    }

    /// Граница `to_bytes_checked` у originator'а — та, за которой релей
    /// выводит пакет из MTU, а не сам MTU.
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
        // to_bytes остаётся без проверки намеренно: релей и тесты собирают
        // буфер, не спрашивая разрешения.
        assert_eq!(over.to_bytes().len(), mtu::ORIGINATOR_WIRE_MAX + 1);
    }

    /// Отрелеенный пакет меряется по MTU: тот же payload, что прошёл у
    /// originator'а, у транзитного узла уже на границе.
    #[test]
    fn relayed_packet_is_measured_against_mtu_not_the_relay_budget() {
        let payload = mtu::ORIGINATOR_WIRE_MAX - mtu::HEADER_MINSIZE_SINGLE;
        let mut pkt = DataPacket::new([0x11; ADDRESS_LEN], dummy_token(payload), CONTEXT_NONE);
        pkt.transport_id = Some([0x22; ADDRESS_LEN]);
        assert_eq!(pkt.to_bytes_checked().unwrap().len(), mtu::MTU - 1);

        let mut over = DataPacket::new([0x11; ADDRESS_LEN], dummy_token(payload + 1), CONTEXT_NONE);
        over.transport_id = Some([0x22; ADDRESS_LEN]);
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
    fn header2_parsing_extracts_transport_id() {
        // Construct HEADER_2 DATA packet by hand.
        // flags = HEADER_2 (1<<6) | SINGLE (0<<2) | DATA (0) = 0x40, плюс transport bit для relay
        // RNS использует transport_type=TRANSPORT (1<<4) при HEADER_2 → 0x50.
        let mut buf = Vec::new();
        buf.push(0x50); // header2 + transport + single + data
        buf.push(1); // hops = 1
        let transport_id = [0x55u8; ADDRESS_LEN];
        buf.extend_from_slice(&transport_id);
        let dest_hash = [0x77u8; ADDRESS_LEN];
        buf.extend_from_slice(&dest_hash);
        buf.push(CONTEXT_NONE);
        buf.extend_from_slice(&dummy_token(100));

        let parsed = DataPacket::from_bytes(&buf).unwrap();
        assert_eq!(parsed.transport_id, Some(transport_id));
        assert_eq!(parsed.target, DataTarget::Single(dest_hash));
        assert_eq!(parsed.hops, 1);
    }
}
