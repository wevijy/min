// SPDX-License-Identifier: Apache-2.0
//! HDLC framing for byte streams (TCP/serial).
//!
//! Standard HDLC:
//! - `FLAG = 0x7E` — frame delimiter.
//! - `ESC = 0x7D` — escape byte.
//! - `ESC_MASK = 0x20` — XOR mask for the escape.
//!
//! Encode: `FLAG + escape(payload) + FLAG`. Decode: split on FLAG, unescape.
//!
//! **Important about the escape order:** escape `ESC` first, then `FLAG`.
//! Reversed, `0x7E` becomes `0x7D 0x5E`, and then `0x7D` escapes itself → collapse.
//! Reference `python-rns/Interfaces/TCPInterface.py::HDLC.escape` uses the same order.

use thiserror::Error;

/// Frame delimiter.
pub const FLAG: u8 = 0x7E;
/// Escape byte: the next byte is XORed with [`ESC_MASK`].
pub const ESC: u8 = 0x7D;
/// XOR mask applied to an escaped byte.
pub const ESC_MASK: u8 = 0x20;

/// Why a frame could not be unescaped.
#[derive(Debug, Error)]
pub enum HdlcError {
    /// The frame ends on [`ESC`], with no byte left to unescape.
    #[error("HDLC frame aborts on ESC without a next byte")]
    DanglingEsc,
    /// Nothing between two [`FLAG`] bytes.
    #[error("HDLC frame is empty between FLAG bytes")]
    EmptyFrame,
}

/// Escape the payload and wrap it in FLAG boundaries.
pub fn hdlc_encode(payload: &[u8]) -> Vec<u8> {
    let escaped = escape(payload);
    let mut out = Vec::with_capacity(escaped.len() + 2);
    out.push(FLAG);
    out.extend_from_slice(&escaped);
    out.push(FLAG);
    out
}

/// Unescape inside one frame (without FLAG boundaries).
pub fn hdlc_decode_frame(frame_inner: &[u8]) -> Result<Vec<u8>, HdlcError> {
    if frame_inner.is_empty() {
        return Err(HdlcError::EmptyFrame);
    }
    let mut out = Vec::with_capacity(frame_inner.len());
    let mut iter = frame_inner.iter().copied();
    while let Some(b) = iter.next() {
        if b == ESC {
            match iter.next() {
                Some(next) => out.push(next ^ ESC_MASK),
                None => return Err(HdlcError::DanglingEsc),
            }
        } else {
            out.push(b);
        }
    }
    Ok(out)
}

/// Extract all **complete** frames from `rx_buf` and drop the consumed bytes.
///
/// The only correct pattern for draining the rx buffer — a single point for
/// the `consumed` invariant (see [`split_hdlc_frames_consumed`]): previously three
/// transport call sites copy-pasted split+collect+drain, and the desync of
/// this block was already the cause of a silent frame loss.
pub fn drain_hdlc_frames(rx_buf: &mut Vec<u8>) -> Vec<Vec<u8>> {
    let (frame_slices, consumed) = split_hdlc_frames_consumed(rx_buf);
    let frames: Vec<Vec<u8>> = frame_slices.into_iter().map(|f| f.to_vec()).collect();
    if consumed > 0 {
        rx_buf.drain(..consumed);
    }
    frames
}

/// Split the byte stream into frame payloads on FLAG boundaries,
/// additionally returning `consumed` —
/// how many bytes from the start of the stream can safely be dropped from the buffer.
///
/// `consumed` points RIGHT AFTER the closing FLAG of the last **complete**
/// frame (or after the FLAG that closed an empty keep-alive pair). The bytes after it are
/// a partially received next frame, **including its opening FLAG** —
/// they stay in the buffer until the next read.
///
/// Draining "by the last FLAG of the buffer" (the old caller pattern) lost a
/// frame entirely: if the opening FLAG of the next frame had already arrived, but
/// the body had not, the drain ate that FLAG, and on the rest of reception the frame's bytes
/// looked like garbage up to the first FLAG → a silent drop. Under load
/// (several frames per read) this gave a stochastic loss of
/// packets on reliable TCP.
pub fn split_hdlc_frames_consumed(stream: &[u8]) -> (Vec<&[u8]>, usize) {
    let mut frames = Vec::new();
    let mut consumed = 0;
    let mut i = 0;
    while i < stream.len() && stream[i] != FLAG {
        i += 1;
    }
    while i < stream.len() {
        debug_assert_eq!(stream[i], FLAG);
        i += 1;
        let start = i;
        while i < stream.len() && stream[i] != FLAG {
            i += 1;
        }
        if i >= stream.len() {
            break;
        }
        if i > start {
            frames.push(&stream[start..i]);
            // The closing FLAG of a complete frame is consumed; the next frame
            // will bring its own opening FLAG.
            consumed = i + 1;
        } else {
            // An empty FLAG pair (keep-alive): the previous FLAG is consumed,
            // the current one (i) is left — it may open the next frame.
            consumed = i;
        }
    }
    (frames, consumed)
}

fn escape(data: &[u8]) -> Vec<u8> {
    // The order matters: ESC first, then FLAG.
    let mut out = Vec::with_capacity(data.len() + data.len() / 16);
    for &b in data {
        if b == ESC {
            out.push(ESC);
            out.push(ESC ^ ESC_MASK);
        } else if b == FLAG {
            out.push(ESC);
            out.push(FLAG ^ ESC_MASK);
        } else {
            out.push(b);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_roundtrip_no_special_bytes() {
        let payload = b"hello world";
        let framed = hdlc_encode(payload);
        assert_eq!(framed[0], FLAG);
        assert_eq!(framed[framed.len() - 1], FLAG);
        let inner = &framed[1..framed.len() - 1];
        let decoded = hdlc_decode_frame(inner).unwrap();
        assert_eq!(decoded, payload);
    }

    #[test]
    fn encode_decode_roundtrip_with_special_bytes() {
        let payload = vec![0x7E, 0x00, 0x7D, 0xFF, 0x7E, 0x7D];
        let framed = hdlc_encode(&payload);
        let inner = &framed[1..framed.len() - 1];
        let decoded = hdlc_decode_frame(inner).unwrap();
        assert_eq!(decoded, payload);
    }

    #[test]
    fn escape_byte_layout() {
        // Exact bytes for ESC: 0x7D → 0x7D 0x5D (0x7D ^ 0x20).
        assert_eq!(escape(&[0x7D]), vec![0x7D, 0x5D]);
        // 0x7E → 0x7D 0x5E.
        assert_eq!(escape(&[0x7E]), vec![0x7D, 0x5E]);
        // Non-special bytes unchanged.
        assert_eq!(escape(&[0x01, 0xAB]), vec![0x01, 0xAB]);
    }

    #[test]
    fn dangling_esc_returns_error() {
        let frame_inner = &[0x01, 0x7D];
        let err = hdlc_decode_frame(frame_inner).unwrap_err();
        assert!(matches!(err, HdlcError::DanglingEsc));
    }

    /// Regression of silent frame loss: a complete frame + the opening FLAG and
    /// the start of the next frame in one batch. `consumed` must
    /// stop BEFORE the opening FLAG of the partial frame — otherwise
    /// the drain destroys the boundary and the frame is lost on the rest of reception.
    #[test]
    fn consumed_stops_before_partial_frame_opening_flag() {
        // F p1 F | F p2-start…  (the read broke off in the middle of p2)
        let mut stream = hdlc_encode(b"p1");
        let p2_full = hdlc_encode(b"payload-two");
        stream.extend_from_slice(&p2_full[..5]); // FLAG + 4 bytes of p2
        let (frames, consumed) = split_hdlc_frames_consumed(&stream);
        assert_eq!(frames, vec![b"p1".as_slice()]);
        // Exactly the first frame was consumed (FLAG p1 FLAG = 4 bytes).
        assert_eq!(consumed, 4);

        // The rest of reception: the buffer after drain(..consumed) + rest → p2 intact.
        let mut rest_buf = stream[consumed..].to_vec();
        rest_buf.extend_from_slice(&p2_full[5..]);
        let (frames2, consumed2) = split_hdlc_frames_consumed(&rest_buf);
        assert_eq!(frames2, vec![b"payload-two".as_slice()]);
        assert_eq!(consumed2, rest_buf.len());
    }

    /// A complete frame without a tail: consumed = the whole length (incl. the closing FLAG).
    #[test]
    fn consumed_covers_whole_complete_frame() {
        let stream = hdlc_encode(b"solo");
        let (frames, consumed) = split_hdlc_frames_consumed(&stream);
        assert_eq!(frames, vec![b"solo".as_slice()]);
        assert_eq!(consumed, stream.len());
    }

    /// No complete frame (a partial without the closing FLAG) — nothing is consumed.
    #[test]
    fn consumed_zero_when_no_complete_frame() {
        let full = hdlc_encode(b"partial-me");
        let stream = &full[..full.len() - 1]; // without the closing FLAG
        let (frames, consumed) = split_hdlc_frames_consumed(stream);
        assert!(frames.is_empty());
        assert_eq!(consumed, 0);
    }

    /// A keep-alive FLAG flood does not grow the buffer indefinitely: consumed advances,
    /// leaving at most one trailing FLAG (a potential opener).
    #[test]
    fn consumed_advances_on_keepalive_flags() {
        let stream = [FLAG, FLAG, FLAG, FLAG];
        let (frames, consumed) = split_hdlc_frames_consumed(&stream);
        assert!(frames.is_empty());
        assert_eq!(consumed, stream.len() - 1);
    }

    /// drain_hdlc_frames: the buffer scenario of the frame-loss regression —
    /// a complete frame + the start of the next one in one batch; after the drain,
    /// the rest of reception returns the second frame whole.
    #[test]
    fn drain_keeps_partial_frame_in_buffer() {
        let mut rx_buf = hdlc_encode(b"p1");
        let p2_full = hdlc_encode(b"payload-two");
        rx_buf.extend_from_slice(&p2_full[..5]); // FLAG + 4 bytes of p2

        let frames = drain_hdlc_frames(&mut rx_buf);
        assert_eq!(frames, vec![b"p1".to_vec()]);
        assert_eq!(
            rx_buf,
            p2_full[..5].to_vec(),
            "partial p2 remained in the buffer"
        );

        rx_buf.extend_from_slice(&p2_full[5..]);
        let frames2 = drain_hdlc_frames(&mut rx_buf);
        assert_eq!(frames2, vec![b"payload-two".to_vec()]);
        assert!(rx_buf.is_empty());
    }

    /// Back-to-back frames: both are returned, consumed = the whole length.
    #[test]
    fn consumed_back_to_back_frames() {
        let mut stream = hdlc_encode(b"one");
        stream.extend_from_slice(&hdlc_encode(b"two"));
        let (frames, consumed) = split_hdlc_frames_consumed(&stream);
        assert_eq!(frames, vec![b"one".as_slice(), b"two".as_slice()]);
        assert_eq!(consumed, stream.len());
    }
}
