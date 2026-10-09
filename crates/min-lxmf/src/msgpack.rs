// SPDX-License-Identifier: Apache-2.0
//! msgpack primitives: skipping a value, tolerant reading of f64/bin/str.

use std::io::Cursor;

#[allow(unused_imports)]
use crate::*;

/// Skip exactly one msgpack value (forward-compat). `Err(())` means
/// malformed or too deep (the caller treats it as `None`). Recursion is
/// bounded by [`MAX_SKIP_DEPTH`] (DoS resistance against adversarial nesting).
pub(crate) fn skip_value(cursor: &mut Cursor<&[u8]>, depth: u32) -> Result<(), ()> {
    use rmp::Marker;
    if depth > MAX_SKIP_DEPTH {
        return Err(());
    }
    let marker = rmp::decode::read_marker(cursor).map_err(|_| ())?;
    let advance = |c: &mut Cursor<&[u8]>, n: u64| -> Result<(), ()> {
        let new = c.position().checked_add(n).ok_or(())?;
        if new as usize > c.get_ref().len() {
            return Err(());
        }
        c.set_position(new);
        Ok(())
    };
    let len_pfx = |c: &mut Cursor<&[u8]>, bytes: usize| -> Result<u64, ()> {
        let p = c.position() as usize;
        let s = c.get_ref().get(p..p + bytes).ok_or(())?;
        let mut v: u64 = 0;
        for &b in s {
            v = (v << 8) | u64::from(b);
        }
        c.set_position((p + bytes) as u64);
        Ok(v)
    };
    match marker {
        Marker::FixPos(_) | Marker::FixNeg(_) | Marker::Null | Marker::True | Marker::False => {
            Ok(())
        }
        Marker::U8 | Marker::I8 => advance(cursor, 1),
        Marker::U16 | Marker::I16 => advance(cursor, 2),
        Marker::U32 | Marker::I32 | Marker::F32 => advance(cursor, 4),
        Marker::U64 | Marker::I64 | Marker::F64 => advance(cursor, 8),
        Marker::FixStr(n) => advance(cursor, u64::from(n)),
        Marker::Str8 | Marker::Bin8 => {
            let l = len_pfx(cursor, 1)?;
            advance(cursor, l)
        }
        Marker::Str16 | Marker::Bin16 => {
            let l = len_pfx(cursor, 2)?;
            advance(cursor, l)
        }
        Marker::Str32 | Marker::Bin32 => {
            let l = len_pfx(cursor, 4)?;
            advance(cursor, l)
        }
        Marker::FixArray(n) => {
            for _ in 0..n {
                skip_value(cursor, depth + 1)?;
            }
            Ok(())
        }
        Marker::Array16 | Marker::Array32 => {
            let cnt = len_pfx(cursor, if marker == Marker::Array16 { 2 } else { 4 })?;
            if cnt > MAX_SKIP_ELEMENTS {
                return Err(());
            }
            for _ in 0..cnt {
                skip_value(cursor, depth + 1)?;
            }
            Ok(())
        }
        Marker::FixMap(n) => {
            for _ in 0..(u64::from(n) * 2) {
                skip_value(cursor, depth + 1)?;
            }
            Ok(())
        }
        Marker::Map16 | Marker::Map32 => {
            let cnt = len_pfx(cursor, if marker == Marker::Map16 { 2 } else { 4 })?;
            if cnt > MAX_SKIP_ELEMENTS {
                return Err(());
            }
            for _ in 0..(cnt * 2) {
                skip_value(cursor, depth + 1)?;
            }
            Ok(())
        }
        Marker::FixExt1 => advance(cursor, 2),
        Marker::FixExt2 => advance(cursor, 3),
        Marker::FixExt4 => advance(cursor, 5),
        Marker::FixExt8 => advance(cursor, 9),
        Marker::FixExt16 => advance(cursor, 17),
        Marker::Ext8 => {
            let l = len_pfx(cursor, 1)?;
            advance(cursor, l + 1)
        }
        Marker::Ext16 => {
            let l = len_pfx(cursor, 2)?;
            advance(cursor, l + 1)
        }
        Marker::Ext32 => {
            let l = len_pfx(cursor, 4)?;
            advance(cursor, l + 1)
        }
        Marker::Reserved => Err(()),
    }
}

pub(crate) fn read_f64_flexible(cursor: &mut Cursor<&[u8]>) -> Result<f64, LxmfError> {
    use rmp::decode::read_marker;
    use rmp::Marker;
    let pos = cursor.position();
    let marker = read_marker(cursor).map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
    cursor.set_position(pos);
    match marker {
        Marker::F64 => {
            rmp::decode::read_f64(cursor).map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))
        }
        Marker::F32 => rmp::decode::read_f32(cursor)
            .map(|v| v as f64)
            .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}"))),
        _ => Err(LxmfError::BadPayloadShape),
    }
}

/// Read a `bin` or `str` msgpack type. The reference LXMF encodes bytes as `bin`.
/// `max_bytes` is a hard cap on the declared length; exceeding it ⇒ `BadPayloadShape`.
/// Pass `MAX_BIN_OR_STR_BYTES` for common fields, or a stricter cap
/// for title/content.
pub(crate) fn read_bin_or_str(
    cursor: &mut Cursor<&[u8]>,
    max_bytes: u32,
) -> Result<Vec<u8>, LxmfError> {
    use rmp::decode::read_marker;
    use rmp::Marker;
    use std::io::Read;

    let marker = read_marker(cursor).map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
    let len: u32 = match marker {
        Marker::Bin8 | Marker::Str8 => {
            let mut b = [0u8; 1];
            cursor
                .read_exact(&mut b)
                .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
            b[0] as u32
        }
        Marker::Bin16 | Marker::Str16 => {
            let mut b = [0u8; 2];
            cursor
                .read_exact(&mut b)
                .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
            u16::from_be_bytes(b) as u32
        }
        Marker::Bin32 | Marker::Str32 => {
            let mut b = [0u8; 4];
            cursor
                .read_exact(&mut b)
                .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
            u32::from_be_bytes(b)
        }
        Marker::FixStr(n) => n as u32,
        _ => return Err(LxmfError::BadPayloadShape),
    };
    if len > max_bytes {
        return Err(LxmfError::BadPayloadShape);
    }
    let mut buf = vec![0u8; len as usize];
    cursor
        .read_exact(&mut buf)
        .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
    Ok(buf)
}
