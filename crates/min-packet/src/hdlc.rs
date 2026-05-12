//! HDLC-кадрирование для байтовых потоков (TCP/serial).
//!
//! Стандартный HDLC:
//! - `FLAG = 0x7E` — разделитель кадров.
//! - `ESC = 0x7D` — escape-байт.
//! - `ESC_MASK = 0x20` — XOR-маска для escape.
//!
//! Encode: `FLAG + escape(payload) + FLAG`. Decode: разделить по FLAG, развернуть escape.
//!
//! **Важно про порядок escape:** сначала экранируем `ESC`, потом `FLAG`.
//! Если сделать наоборот, `0x7E` превратится в `0x7D 0x5E`, потом `0x7D` сам экранируется → коллапс.
//! Reference `python-rns/Interfaces/TCPInterface.py::HDLC.escape` использует тот же порядок.

use thiserror::Error;

pub const FLAG: u8 = 0x7E;
pub const ESC: u8 = 0x7D;
pub const ESC_MASK: u8 = 0x20;

#[derive(Debug, Error)]
pub enum HdlcError {
    #[error("HDLC frame обрывается на ESC без следующего байта")]
    DanglingEsc,
    #[error("HDLC frame пустой между FLAG-байтами")]
    EmptyFrame,
}

/// Заэкранировать payload и обернуть в FLAG-границы.
pub fn hdlc_encode(payload: &[u8]) -> Vec<u8> {
    let escaped = escape(payload);
    let mut out = Vec::with_capacity(escaped.len() + 2);
    out.push(FLAG);
    out.extend_from_slice(&escaped);
    out.push(FLAG);
    out
}

/// Развернуть escape внутри одного frame (без FLAG-границ).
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

/// Разделить байтовый поток на отдельные frame-payload'ы по FLAG-границам.
/// Пустые «keep-alive» FLAG-последовательности пропускаются.
/// Trailing-байты после последнего FLAG (незавершённый frame) **не** возвращаются —
/// caller должен буферизовать остаток для следующего чтения.
pub fn split_hdlc_frames(stream: &[u8]) -> Vec<&[u8]> {
    let mut frames = Vec::new();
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
        }
    }
    frames
}

fn escape(data: &[u8]) -> Vec<u8> {
    // Порядок важен: сначала ESC, потом FLAG.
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
        // Точные байты для ESC: 0x7D → 0x7D 0x5D (0x7D ^ 0x20).
        assert_eq!(escape(&[0x7D]), vec![0x7D, 0x5D]);
        // 0x7E → 0x7D 0x5E.
        assert_eq!(escape(&[0x7E]), vec![0x7D, 0x5E]);
        // Не-специальные байты без изменений.
        assert_eq!(escape(&[0x01, 0xAB]), vec![0x01, 0xAB]);
    }

    #[test]
    fn dangling_esc_returns_error() {
        let frame_inner = &[0x01, 0x7D];
        let err = hdlc_decode_frame(frame_inner).unwrap_err();
        assert!(matches!(err, HdlcError::DanglingEsc));
    }
}
