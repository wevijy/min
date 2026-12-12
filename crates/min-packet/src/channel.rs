// SPDX-License-Identifier: Apache-2.0
//! Channel/Buffer wire codec (RNS step C2, slice S1): framing `Envelope` +
//! `StreamDataMessage`. Reliable-delivery state machine (rings/window/retry)
//! is slice S2, a separate crate, NOT here.
//!
//! Reference: `python-rns/RNS/Channel.py::Envelope.{pack,unpack}` — format
//! `struct.pack(">HHH", msgtype, sequence, len(data)) + data`; and
//! `RNS/Buffer.py::StreamDataMessage.{pack,unpack}` — format
//! `struct.pack(">H", stream_id&0x3fff | eof?0x8000 | compressed?0x4000) +
//! data`. A Channel message travels as the `data` of a packet with
//! `context=CHANNEL` 0x0E over a Link (encrypted with the link session key — not here).
//!
//! Byte-exact cross test: `tests/interop/channel_vectors.json` (golden vectors from
//! a REAL python-rns 1.2.5, `gen_channel_vectors.py`). Project wire red line:
//! self-consistent Rust tests are not enough (SEC-2 lesson).
//!
//! **S1 boundary (deliberate deviation, NOT a wire feature):** (de)compression of
//! `StreamDataMessage` is the Buffer layer (slice S4). Python's `StreamDataMessage.pack`
//! does NOT compress by itself (compression happens in `RawChannelWriter.write`), so
//! the framing codec is already correct: the `compressed` flag is passed up
//! without processing. The Envelope `length` field is encoded/parsed for fidelity,
//! but the decoded payload = `bytes[6..]` (mirror `Channel.py`: there `length` is
//! informational, `raw = self.raw[6:]` — no truncation).

use thiserror::Error;

/// `Packet.CHANNEL` context byte — Channel messages over a Link.
pub const CHANNEL_CONTEXT: u8 = 0x0E;
/// Context of a Channel proof: the receiver of a [`CHANNEL_CONTEXT`] frame
/// confirms it by its Envelope `sequence` (TASK-22).
///
/// The byte is RNS `Packet.LINKPROOF` ("packet is a link packet proof"),
/// which upstream names but does not send: there a Channel frame is proved by
/// a separate `PROOF` packet carrying `packet_hash ‖ signature`
/// (`Link.py:383-393`). Min's proof is a Link data packet instead, sealed
/// under the Link AEAD like the frame it answers: the AEAD already tells the
/// sender that only its peer could have written it, and the sequence, unlike
/// a packet hash, survives a resend, which is sealed afresh.
///
/// The context byte travels in clear but is in the Link AAD since TASK-679
/// (`min_crypto::link`: `link_id ‖ dir ‖ flags ‖ context`), so a relabelled
/// packet does not open. [`CHANNEL_PROOF_TAG`] predates that binding and
/// stays as a second, body-level check.
pub const CHANNEL_PROOF_CONTEXT: u8 = 0xFD;
/// Domain tag that opens every Channel proof body, ASCII `min-chpf`.
///
/// An on-path attacker can rewrite the clear context byte of any genuine Link
/// packet from the peer and so present its body as a proof. Before the tag a
/// proof body was the bare 2-byte sequence, and the peer sends 2-byte bodies
/// of its own (the propagation upload verdict, always; the last part of a
/// Resource, at times): relabelled, they acked a frame that never arrived,
/// and the sender stopped resending it. With the tag a body is a proof only
/// if it opens with these 8 bytes, which no fixed-format Link payload of the
/// peer starts with and a keystream-whitened Resource part matches with
/// probability 2^-64. Binding the context into the AAD for every context
/// came after (TASK-679) and closes the relabel on its own; the tag is kept.
pub const CHANNEL_PROOF_TAG: [u8; 8] = [0x6D, 0x69, 0x6E, 0x2D, 0x63, 0x68, 0x70, 0x66];
/// Width of a Channel proof's body: [`CHANNEL_PROOF_TAG`] ‖ the proved
/// `sequence`, `u16` big-endian.
pub const CHANNEL_PROOF_LEN: usize = CHANNEL_PROOF_TAG.len() + 2;
/// `SystemMessageTypes.SMT_STREAM_DATA` — MSGTYPE for `StreamDataMessage`.
pub const SMT_STREAM_DATA: u16 = 0xFF00;
/// MSGTYPE values `>=` this are reserved by the system
/// (`Channel._register_message_type`: `>= 0xf000 and not is_system_type`).
pub const MSGTYPE_RESERVED: u16 = 0xF000;
/// Maximum `stream_id` — 14 bits (`StreamDataMessage.STREAM_ID_MAX`).
pub const STREAM_ID_MAX: u16 = 0x3FFF;

const STREAM_EOF_BIT: u16 = 0x8000;
const STREAM_COMPRESSED_BIT: u16 = 0x4000;
const ENVELOPE_HEADER_LEN: usize = 6;
const STREAM_HEADER_LEN: usize = 2;

/// Why a Channel `Envelope` or `StreamDataMessage` could not be encoded or
/// parsed.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ChannelCodecError {
    /// The buffer is shorter than the 6-byte envelope header; carries its
    /// length.
    #[error("envelope too short: {0} bytes < {ENVELOPE_HEADER_LEN}-byte header")]
    EnvelopeTooShort(usize),
    /// The buffer is shorter than the 2-byte stream header; carries its
    /// length.
    #[error("stream-data too short: {0} bytes < {STREAM_HEADER_LEN}-byte header")]
    StreamDataTooShort(usize),
    /// On encode, `stream_id` is above [`STREAM_ID_MAX`]; carries the id.
    #[error("stream_id {0} exceeds 14-bit max (0x3FFF)")]
    StreamIdTooLarge(u16),
    /// A Channel proof body is not exactly [`CHANNEL_PROOF_LEN`] bytes;
    /// carries its length.
    #[error("channel proof: {0} bytes, expected {CHANNEL_PROOF_LEN}")]
    ProofLength(usize),
    /// A Channel proof body of the right length that does not open with
    /// [`CHANNEL_PROOF_TAG`]: some other packet's body under a rewritten
    /// context byte.
    #[error("channel proof: no domain tag")]
    ProofTag,
}

/// Body of a [`CHANNEL_PROOF_CONTEXT`] packet proving the frame `sequence`.
pub fn encode_channel_proof(sequence: u16) -> [u8; CHANNEL_PROOF_LEN] {
    let mut body = [0u8; CHANNEL_PROOF_LEN];
    body[..CHANNEL_PROOF_TAG.len()].copy_from_slice(&CHANNEL_PROOF_TAG);
    body[CHANNEL_PROOF_TAG.len()..].copy_from_slice(&sequence.to_be_bytes());
    body
}

/// The `sequence` a [`CHANNEL_PROOF_CONTEXT`] body proves. Any other length
/// is refused (the body is fixed), and so is a body without
/// [`CHANNEL_PROOF_TAG`] in front.
pub fn decode_channel_proof(body: &[u8]) -> Result<u16, ChannelCodecError> {
    if body.len() != CHANNEL_PROOF_LEN {
        return Err(ChannelCodecError::ProofLength(body.len()));
    }
    let (tag, sequence) = body.split_at(CHANNEL_PROOF_TAG.len());
    if tag != CHANNEL_PROOF_TAG {
        return Err(ChannelCodecError::ProofTag);
    }
    Ok(u16::from_be_bytes([sequence[0], sequence[1]]))
}

/// Channel `Envelope` — framing around one Channel message.
///
/// Wire: `msgtype:u16-BE ‖ sequence:u16-BE ‖ length:u16-BE ‖ data`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    /// Message type id; values from [`MSGTYPE_RESERVED`] up are system
    /// types, such as [`SMT_STREAM_DATA`].
    pub msgtype: u16,
    /// Sequence number the sending Channel gave this message.
    pub sequence: u16,
    /// The packed message. On parse, everything after the 6-byte header,
    /// whatever the `length` field says.
    pub data: Vec<u8>,
}

impl Envelope {
    /// Serialize to wire bytes (`Channel.py::Envelope.pack`).
    ///
    /// `length` = `data.len()` truncated to `u16` — repeats
    /// `struct.pack(">HHH", …, len(data))`. The invariant `data.len() <=
    /// 0xFFFF` is guaranteed by the Channel layer (`Channel.mdu` cap 0xFFFF,
    /// slice S2); here it is a `debug_assert` as an honest boundary.
    pub fn to_bytes(&self) -> Vec<u8> {
        debug_assert!(
            self.data.len() <= u16::MAX as usize,
            "Envelope.data > 0xFFFF — Channel.mdu invariant (S2) broken"
        );
        let mut out = Vec::with_capacity(ENVELOPE_HEADER_LEN + self.data.len());
        out.extend_from_slice(&self.msgtype.to_be_bytes());
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&(self.data.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    /// Parse wire bytes. The `length` field is read for fidelity, but the
    /// payload = `buf[6..]` (mirror `Channel.py`: `raw = self.raw[6:]`,
    /// without truncation to length).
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

/// `StreamDataMessage` — a byte chunk of a stream over Channel (Buffer layer).
///
/// Wire: `(stream_id&0x3FFF | eof?0x8000 | compressed?0x4000):u16-BE ‖ data`.
/// S1: compression is NOT handled — `compressed` is passed through for Buffer (S4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamDataMessage {
    /// Stream id, at most [`STREAM_ID_MAX`] (14 bits).
    pub stream_id: u16,
    /// Set on the chunk that ends the stream.
    pub eof: bool,
    /// Set when `data` is compressed; carried through, not acted on here.
    pub compressed: bool,
    /// The chunk bytes.
    pub data: Vec<u8>,
}

impl StreamDataMessage {
    /// Serialize to wire bytes (`Buffer.py::StreamDataMessage.pack`).
    /// The `StreamIdTooLarge` error mirrors the python `ValueError` in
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

    /// Parse wire bytes (`Buffer.py::StreamDataMessage.unpack`,
    /// WITHOUT decompression — see the S1 boundary in the module doc).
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
    fn channel_proof_roundtrip_and_fixed_length() {
        let body = encode_channel_proof(0xABCD);
        assert_eq!(body[..8], CHANNEL_PROOF_TAG);
        assert_eq!(body[8..], [0xAB, 0xCD]);
        assert_eq!(decode_channel_proof(&body), Ok(0xABCD));
        assert_eq!(
            decode_channel_proof(&body[..CHANNEL_PROOF_LEN - 1]),
            Err(ChannelCodecError::ProofLength(CHANNEL_PROOF_LEN - 1))
        );
        let mut longer = body.to_vec();
        longer.push(0);
        assert_eq!(
            decode_channel_proof(&longer),
            Err(ChannelCodecError::ProofLength(CHANNEL_PROOF_LEN + 1))
        );
    }

    /// The bare sequence — the pre-tag body, and the shape of the peer's own
    /// 2-byte payloads — is not a proof, nor is a right-length body whose tag
    /// is off by one bit.
    #[test]
    fn channel_proof_without_the_tag_is_refused() {
        assert_eq!(
            decode_channel_proof(&[0x01, 0x01]),
            Err(ChannelCodecError::ProofLength(2))
        );
        let mut forged = encode_channel_proof(7);
        forged[0] ^= 1;
        assert_eq!(
            decode_channel_proof(&forged),
            Err(ChannelCodecError::ProofTag)
        );
    }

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
        // length field = 0xFFFF, but there are only 2 bytes of real data — mirror
        // Channel.py: payload = raw[6:], length does NOT truncate.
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
        // wraps a StreamDataMessage.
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
