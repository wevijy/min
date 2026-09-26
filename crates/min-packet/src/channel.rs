// SPDX-License-Identifier: Apache-2.0
//! Channel/Buffer wire-codec (RNS-Шаг C2, slice S1): framing `Envelope` +
//! `StreamDataMessage`. Reliable-delivery state-machine (rings/window/retry)
//! — slice S2, отдельный crate, НЕ здесь.
//!
//! Reference: `python-rns/RNS/Channel.py::Envelope.{pack,unpack}` — формат
//! `struct.pack(">HHH", msgtype, sequence, len(data)) + data`; и
//! `RNS/Buffer.py::StreamDataMessage.{pack,unpack}` — формат
//! `struct.pack(">H", stream_id&0x3fff | eof?0x8000 | compressed?0x4000) +
//! data`. Channel-сообщение едет как `data` пакета `context=CHANNEL` 0x0E
//! поверх Link (шифруется link-session-key — не здесь).
//!
//! Cross-тест byte-exact: `tests/interop/channel_vectors.json` (golden из
//! РЕАЛЬНОГО python-rns 1.2.5, `gen_channel_vectors.py`). Проектный wire
//! red-line — self-consistent Rust-тестов недостаточно (урок SEC-2).
//!
//! **S1-граница (осознанная девиация, НЕ wire-фича):** bz2-(де)компрессия
//! `StreamDataMessage` = Buffer-слой (slice S4). `StreamDataMessage.pack`
//! в python сам НЕ жмёт (компрессия в `RawChannelWriter.write`), поэтому
//! framing-codec корректен и так — флаг `compressed` пробрасывается наверх
//! без обработки. Envelope `length`-поле кодируется/парсится для fidelity,
//! но декодированный payload = `bytes[6..]` (mirror `Channel.py`: там
//! `length` информационно, `raw = self.raw[6:]` — без усечения).

use thiserror::Error;

/// `Packet.CHANNEL` context-байт — Channel-сообщения поверх Link.
pub const CHANNEL_CONTEXT: u8 = 0x0E;
/// `SystemMessageTypes.SMT_STREAM_DATA` — MSGTYPE для `StreamDataMessage`.
pub const SMT_STREAM_DATA: u16 = 0xFF00;
/// MSGTYPE `>=` этого зарезервированы системой
/// (`Channel._register_message_type`: `>= 0xf000 and not is_system_type`).
pub const MSGTYPE_RESERVED: u16 = 0xF000;
/// Максимальный `stream_id` — 14 бит (`StreamDataMessage.STREAM_ID_MAX`).
pub const STREAM_ID_MAX: u16 = 0x3FFF;

const STREAM_EOF_BIT: u16 = 0x8000;
const STREAM_COMPRESSED_BIT: u16 = 0x4000;
const ENVELOPE_HEADER_LEN: usize = 6;
const STREAM_HEADER_LEN: usize = 2;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ChannelCodecError {
    #[error("envelope too short: {0} bytes < {ENVELOPE_HEADER_LEN}-byte header")]
    EnvelopeTooShort(usize),
    #[error("stream-data too short: {0} bytes < {STREAM_HEADER_LEN}-byte header")]
    StreamDataTooShort(usize),
    #[error("stream_id {0} exceeds 14-bit max (0x3FFF)")]
    StreamIdTooLarge(u16),
}

/// Channel `Envelope` — framing вокруг одного Channel-сообщения.
///
/// Wire: `msgtype:u16-BE ‖ sequence:u16-BE ‖ length:u16-BE ‖ data`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub msgtype: u16,
    pub sequence: u16,
    pub data: Vec<u8>,
}

impl Envelope {
    /// Сериализовать в wire-байты (`Channel.py::Envelope.pack`).
    ///
    /// `length` = `data.len()` усечённое до `u16` — повторяет
    /// `struct.pack(">HHH", …, len(data))`. Инвариант `data.len() <=
    /// 0xFFFF` гарантирует слой Channel (`Channel.mdu` cap 0xFFFF,
    /// slice S2); здесь — `debug_assert` как honest-граница.
    pub fn to_bytes(&self) -> Vec<u8> {
        debug_assert!(
            self.data.len() <= u16::MAX as usize,
            "Envelope.data > 0xFFFF — нарушен инвариант Channel.mdu (S2)"
        );
        let mut out = Vec::with_capacity(ENVELOPE_HEADER_LEN + self.data.len());
        out.extend_from_slice(&self.msgtype.to_be_bytes());
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&(self.data.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    /// Распарсить wire-байты. `length`-поле читается для fidelity, но
    /// payload = `buf[6..]` (mirror `Channel.py`: `raw = self.raw[6:]`,
    /// без усечения до length).
    pub fn from_bytes(buf: &[u8]) -> Result<Self, ChannelCodecError> {
        if buf.len() < ENVELOPE_HEADER_LEN {
            return Err(ChannelCodecError::EnvelopeTooShort(buf.len()));
        }
        Ok(Self {
            msgtype: u16::from_be_bytes([buf[0], buf[1]]),
            sequence: u16::from_be_bytes([buf[2], buf[3]]),
            data: buf[ENVELOPE_HEADER_LEN..].to_vec(),
        })
    }
}

/// `StreamDataMessage` — байтовый чанк стрима поверх Channel (Buffer-слой).
///
/// Wire: `(stream_id&0x3FFF | eof?0x8000 | compressed?0x4000):u16-BE ‖ data`.
/// S1: bz2 НЕ обрабатывается — `compressed` пробрасывается для Buffer (S4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamDataMessage {
    pub stream_id: u16,
    pub eof: bool,
    pub compressed: bool,
    pub data: Vec<u8>,
}

impl StreamDataMessage {
    /// Сериализовать в wire-байты (`Buffer.py::StreamDataMessage.pack`).
    /// Ошибка `StreamIdTooLarge` зеркалит python `ValueError` в
    /// `StreamDataMessage.__init__` (`stream_id > STREAM_ID_MAX`).
    pub fn to_bytes(&self) -> Result<Vec<u8>, ChannelCodecError> {
        if self.stream_id > STREAM_ID_MAX {
            return Err(ChannelCodecError::StreamIdTooLarge(self.stream_id));
        }
        let mut header = self.stream_id & STREAM_ID_MAX;
        if self.eof {
            header |= STREAM_EOF_BIT;
        }
        if self.compressed {
            header |= STREAM_COMPRESSED_BIT;
        }
        let mut out = Vec::with_capacity(STREAM_HEADER_LEN + self.data.len());
        out.extend_from_slice(&header.to_be_bytes());
        out.extend_from_slice(&self.data);
        Ok(out)
    }

    /// Распарсить wire-байты (`Buffer.py::StreamDataMessage.unpack`,
    /// БЕЗ bz2 — см. S1-границу в doc модуля).
    pub fn from_bytes(buf: &[u8]) -> Result<Self, ChannelCodecError> {
        if buf.len() < STREAM_HEADER_LEN {
            return Err(ChannelCodecError::StreamDataTooShort(buf.len()));
        }
        let raw = u16::from_be_bytes([buf[0], buf[1]]);
        Ok(Self {
            stream_id: raw & STREAM_ID_MAX,
            eof: raw & STREAM_EOF_BIT != 0,
            compressed: raw & STREAM_COMPRESSED_BIT != 0,
            data: buf[STREAM_HEADER_LEN..].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_roundtrip_and_layout() {
        let env = Envelope {
            msgtype: 0x1234,
            sequence: 1,
            data: b"hello".to_vec(),
        };
        let raw = env.to_bytes();
        // msgtype(2) ‖ seq(2) ‖ len(2) ‖ data — len = 5.
        assert_eq!(raw, hex::decode("12340001000568656c6c6f").unwrap());
        assert_eq!(Envelope::from_bytes(&raw).unwrap(), env);
    }

    #[test]
    fn envelope_empty_data_header_only() {
        let env = Envelope {
            msgtype: 0xFF00,
            sequence: 0,
            data: vec![],
        };
        let raw = env.to_bytes();
        assert_eq!(raw, hex::decode("ff00000000 00".replace(' ', "")).unwrap());
        assert_eq!(raw.len(), ENVELOPE_HEADER_LEN);
        assert_eq!(Envelope::from_bytes(&raw).unwrap(), env);
    }

    #[test]
    fn envelope_decode_ignores_length_uses_remainder() {
        // length-поле = 0xFFFF, но реальных данных 2 байта — mirror
        // Channel.py: payload = raw[6:], length НЕ усекает.
        let raw = hex::decode("1234abcdffffaabb").unwrap();
        let env = Envelope::from_bytes(&raw).unwrap();
        assert_eq!(env.msgtype, 0x1234);
        assert_eq!(env.sequence, 0xABCD);
        assert_eq!(env.data, vec![0xAA, 0xBB]);
    }

    #[test]
    fn envelope_too_short_errors() {
        assert_eq!(
            Envelope::from_bytes(&[0u8; 5]),
            Err(ChannelCodecError::EnvelopeTooShort(5))
        );
        assert!(Envelope::from_bytes(&[0u8; 6]).is_ok());
    }

    #[test]
    fn stream_data_flags_and_id_masking() {
        let m = StreamDataMessage {
            stream_id: STREAM_ID_MAX,
            eof: true,
            compressed: true,
            data: b"z".to_vec(),
        };
        // 0x3FFF | 0x8000 | 0x4000 = 0xFFFF.
        assert_eq!(m.to_bytes().unwrap(), hex::decode("ffff7a").unwrap());
        let back = StreamDataMessage::from_bytes(&m.to_bytes().unwrap()).unwrap();
        assert_eq!(back, m);
    }

    #[test]
    fn stream_data_plain_roundtrip() {
        let m = StreamDataMessage {
            stream_id: 7,
            eof: false,
            compressed: false,
            data: b"hi".to_vec(),
        };
        assert_eq!(m.to_bytes().unwrap(), hex::decode("00076869").unwrap());
        assert_eq!(
            StreamDataMessage::from_bytes(&hex::decode("00076869").unwrap()).unwrap(),
            m
        );
    }

    #[test]
    fn stream_id_too_large_errors() {
        let m = StreamDataMessage {
            stream_id: STREAM_ID_MAX + 1,
            eof: false,
            compressed: false,
            data: vec![],
        };
        assert_eq!(
            m.to_bytes(),
            Err(ChannelCodecError::StreamIdTooLarge(0x4000))
        );
    }

    #[test]
    fn stream_data_too_short_errors() {
        assert_eq!(
            StreamDataMessage::from_bytes(&[0u8]),
            Err(ChannelCodecError::StreamDataTooShort(1))
        );
        assert!(StreamDataMessage::from_bytes(&[0u8, 0u8]).is_ok());
    }

    #[test]
    fn integration_envelope_wrapping_stream_data() {
        // Buffer-over-Channel wire: Envelope(msgtype=SMT_STREAM_DATA)
        // оборачивает StreamDataMessage.
        let sdm = StreamDataMessage {
            stream_id: 9,
            eof: true,
            compressed: false,
            data: b"payload".to_vec(),
        };
        let env = Envelope {
            msgtype: SMT_STREAM_DATA,
            sequence: 42,
            data: sdm.to_bytes().unwrap(),
        };
        assert_eq!(
            env.to_bytes(),
            hex::decode("ff00002a000980097061796c6f6164").unwrap()
        );
    }
}
