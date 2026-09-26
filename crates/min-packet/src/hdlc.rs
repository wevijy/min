// SPDX-License-Identifier: Apache-2.0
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

/// Выделить все **полные** кадры из `rx_buf` и выбросить потреблённые байты.
///
/// Единственный правильный паттерн дренажа rx-буфера — единая точка для
/// инварианта `consumed` (см. [`split_hdlc_frames_consumed`]): раньше три
/// transport-call-сайта копипастили split+collect+drain, и рассинхронизация
/// этого блока уже была причиной silent frame loss.
pub fn drain_hdlc_frames(rx_buf: &mut Vec<u8>) -> Vec<Vec<u8>> {
    let (frame_slices, consumed) = split_hdlc_frames_consumed(rx_buf);
    let frames: Vec<Vec<u8>> = frame_slices.into_iter().map(|f| f.to_vec()).collect();
    if consumed > 0 {
        rx_buf.drain(..consumed);
    }
    frames
}

/// Разделить байтовый поток на frame-payload'ы по FLAG-границам,
/// дополнительно вернув `consumed` —
/// сколько байт от начала потока можно безопасно выбросить из буфера.
///
/// `consumed` указывает СРАЗУ ЗА закрывающий FLAG последнего **полного**
/// кадра (либо за FLAG, закрывший пустую keep-alive-пару). Байты после —
/// частично принятый следующий кадр, **включая его открывающий FLAG** —
/// остаются в буфере до следующего чтения.
///
/// Дренаж «по последнему FLAG буфера» (старый паттерн caller'ов) терял
/// кадр целиком: если открывающий FLAG следующего кадра уже пришёл, а
/// тело — нет, drain съедал этот FLAG, и на доприёме байты кадра
/// выглядели как мусор до первого FLAG → silent drop. Под нагрузкой
/// (несколько кадров на один read) это давало стохастическую потерю
/// пакетов на надёжном TCP.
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
            // Закрывающий FLAG полного кадра потреблён; следующий кадр
            // принесёт свой открывающий FLAG.
            consumed = i + 1;
        } else {
            // Пустая FLAG-пара (keep-alive): предыдущий FLAG потреблён,
            // текущий (i) оставляем — он может открывать следующий кадр.
            consumed = i;
        }
    }
    (frames, consumed)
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

    /// Регрессия silent frame loss: полный кадр + открывающий FLAG и
    /// начало следующего кадра в одном батче. `consumed` обязан
    /// остановиться ПЕРЕД открывающим FLAG частичного кадра — иначе
    /// drain уничтожает границу и кадр теряется при доприёме.
    #[test]
    fn consumed_stops_before_partial_frame_opening_flag() {
        // F p1 F | F p2-нач…  (read оборвался посреди p2)
        let mut stream = hdlc_encode(b"p1");
        let p2_full = hdlc_encode(b"payload-two");
        stream.extend_from_slice(&p2_full[..5]); // FLAG + 4 байта p2
        let (frames, consumed) = split_hdlc_frames_consumed(&stream);
        assert_eq!(frames, vec![b"p1".as_slice()]);
        // Потреблён ровно первый кадр (FLAG p1 FLAG = 4 байта).
        assert_eq!(consumed, 4);

        // Доприём остатка: буфер после drain(..consumed) + rest → p2 цел.
        let mut rest_buf = stream[consumed..].to_vec();
        rest_buf.extend_from_slice(&p2_full[5..]);
        let (frames2, consumed2) = split_hdlc_frames_consumed(&rest_buf);
        assert_eq!(frames2, vec![b"payload-two".as_slice()]);
        assert_eq!(consumed2, rest_buf.len());
    }

    /// Полный кадр без хвоста: consumed = вся длина (включая закрывающий FLAG).
    #[test]
    fn consumed_covers_whole_complete_frame() {
        let stream = hdlc_encode(b"solo");
        let (frames, consumed) = split_hdlc_frames_consumed(&stream);
        assert_eq!(frames, vec![b"solo".as_slice()]);
        assert_eq!(consumed, stream.len());
    }

    /// Нет полного кадра (partial без закрывающего FLAG) — ничего не потребляем.
    #[test]
    fn consumed_zero_when_no_complete_frame() {
        let full = hdlc_encode(b"partial-me");
        let stream = &full[..full.len() - 1]; // без закрывающего FLAG
        let (frames, consumed) = split_hdlc_frames_consumed(stream);
        assert!(frames.is_empty());
        assert_eq!(consumed, 0);
    }

    /// Keep-alive FLAG-флуд не растит буфер бесконечно: consumed двигается,
    /// оставляя максимум один trailing FLAG (потенциальный opener).
    #[test]
    fn consumed_advances_on_keepalive_flags() {
        let stream = [FLAG, FLAG, FLAG, FLAG];
        let (frames, consumed) = split_hdlc_frames_consumed(&stream);
        assert!(frames.is_empty());
        assert_eq!(consumed, stream.len() - 1);
    }

    /// drain_hdlc_frames: буферный сценарий регрессии frame-loss —
    /// полный кадр + начало следующего в одном батче; после дренажа
    /// доприём остатка возвращает второй кадр целым.
    #[test]
    fn drain_keeps_partial_frame_in_buffer() {
        let mut rx_buf = hdlc_encode(b"p1");
        let p2_full = hdlc_encode(b"payload-two");
        rx_buf.extend_from_slice(&p2_full[..5]); // FLAG + 4 байта p2

        let frames = drain_hdlc_frames(&mut rx_buf);
        assert_eq!(frames, vec![b"p1".to_vec()]);
        assert_eq!(
            rx_buf,
            p2_full[..5].to_vec(),
            "частичный p2 остался в буфере"
        );

        rx_buf.extend_from_slice(&p2_full[5..]);
        let frames2 = drain_hdlc_frames(&mut rx_buf);
        assert_eq!(frames2, vec![b"payload-two".to_vec()]);
        assert!(rx_buf.is_empty());
    }

    /// Back-to-back кадры: оба возвращаются, consumed = вся длина.
    #[test]
    fn consumed_back_to_back_frames() {
        let mut stream = hdlc_encode(b"one");
        stream.extend_from_slice(&hdlc_encode(b"two"));
        let (frames, consumed) = split_hdlc_frames_consumed(&stream);
        assert_eq!(frames, vec![b"one".as_slice(), b"two".as_slice()]);
        assert_eq!(consumed, stream.len());
    }
}
