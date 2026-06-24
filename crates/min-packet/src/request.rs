//! G8 REQUEST/RESPONSE payload-codec (RNS Шаг 6.5).
//!
//! Reference:
//!   - REQUEST  `python-rns/RNS/Link.py:489-497`:
//!     `unpacked  = [time.time(), path_hash16, data]`
//!     `packed    = umsgpack.packb(unpacked)`
//!     `RNS.Packet(self, packed, context=RNS.Packet.REQUEST=0x09)`
//!   - RESPONSE `python-rns/RNS/Link.py:897-899`:
//!     `unpacked  = [request_id16, response]`
//!     `packed    = umsgpack.packb(unpacked)`
//!     `RNS.Packet(self, packed, context=RNS.Packet.RESPONSE=0x0A)`
//!
//! Контекст-байты (`Packet.py:81-82`): REQUEST=0x09, RESPONSE=0x0A.
//!
//! `request_path_hash` / `request_id` — `RNS.Identity.truncated_hash` =
//! `SHA-256(data)[:16]` (`Identity.py:360-367`).
//!
//! Cross-тест byte-exact: `tests/interop/request_response_vectors.json`
//! (golden из РЕАЛЬНОГО python-rns 1.2.5; проектный wire red-line).
//!
//! Scope: `data`/`response` поддерживаются как `Option<Vec<u8>>` — nil
//! (msgpack `0xC0`) или bin (`0xC4..0xC6`). Это охватывает все известные
//! request-handler паттерны RNS (status-ping `data=None`, raw-blob
//! `data=bytes`). Расширенные msgpack-типы (dict/list/int/str) НЕ в scope
//! — honest-boundary: если callback-handler пошлёт `dict`, кодек upstream
//! отвергнет с `Decode("array[2]: not bin/nil")`. Расширять при появлении
//! реального потребителя.

use thiserror::Error;

/// `Packet.REQUEST` (`Packet.py:81`) — контекст-байт REQUEST-пакета.
pub const REQUEST_CONTEXT: u8 = 0x09;

/// `Packet.RESPONSE` (`Packet.py:82`) — контекст-байт RESPONSE-пакета.
pub const RESPONSE_CONTEXT: u8 = 0x0A;

/// `RNS.Reticulum.TRUNCATED_HASHLENGTH / 8` = 16 байт (`Identity.py:84`).
pub const TRUNCATED_HASH_LEN: usize = 16;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RequestCodecError {
    #[error("REQUEST/RESPONSE decode failed: {0}")]
    Decode(String),
}

/// Усечённый SHA-256 (16 байт), mirror `RNS.Identity.truncated_hash`
/// (`Identity.py:360-367`). Используется и для `request_path_hash`
/// (`SHA-256(path.encode('utf-8'))[:16]`) и для `request_id`
/// (`SHA-256(packed_request)[:16]`).
pub fn truncated_hash(data: &[u8]) -> [u8; TRUNCATED_HASH_LEN] {
    use sha2::{Digest, Sha256};
    let full = Sha256::digest(data);
    let mut out = [0u8; TRUNCATED_HASH_LEN];
    out.copy_from_slice(&full[..TRUNCATED_HASH_LEN]);
    out
}

/// Распарсенный REQUEST-payload: `[time, path_hash16, data]`.
#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    /// Wall-clock `time.time()` отправителя (секунды), f64.
    pub time_s: f64,
    /// `request_path_hash` = `truncated_hash(path.encode('utf-8'))`.
    pub path_hash: [u8; TRUNCATED_HASH_LEN],
    /// `data` payload — `None` = msgpack-nil; `Some(_)` = msgpack-bin.
    pub data: Option<Vec<u8>>,
}

impl Request {
    /// Закодировать как umsgpack 3-element array (mirror `Link.py:490-491`).
    /// Detereministic: `0x93 (array3) ‖ 0xCB+f64BE ‖ 0xC4..0xC6+len+path16 ‖
    ///                  (0xC0 | bin-prefix+data)`.
    pub fn pack(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + self.data.as_ref().map_or(0, |d| d.len() + 5));
        out.push(0x93); // fixarray n=3
        write_f64(&mut out, self.time_s);
        write_bin(&mut out, &self.path_hash);
        match &self.data {
            None => out.push(0xC0),
            Some(b) => write_bin(&mut out, b),
        }
        out
    }

    /// Распаковать. Требует 3-element fixarray; `time`=msgpack f64;
    /// `path_hash`=msgpack bin 16B; `data`=msgpack nil/bin (любая длина).
    pub fn unpack(buf: &[u8]) -> Result<Self, RequestCodecError> {
        let mut cur = Cursor::new(buf);
        cur.expect_array(3)?;
        let time_s = cur.read_f64()?;
        let path_hash_vec = cur.read_bin()?;
        let path_hash: [u8; TRUNCATED_HASH_LEN] =
            path_hash_vec.try_into().map_err(|v: Vec<u8>| {
                RequestCodecError::Decode(format!(
                    "path_hash len {}, expected {}",
                    v.len(),
                    TRUNCATED_HASH_LEN,
                ))
            })?;
        let data = cur.read_bin_or_nil()?;
        cur.expect_eof()?;
        Ok(Request {
            time_s,
            path_hash,
            data,
        })
    }
}

/// Распарсенный RESPONSE-payload: `[request_id16, response]`.
#[derive(Debug, Clone, PartialEq)]
pub struct Response {
    /// `request_id` инициатора (тот же 16B truncated_hash `packed_request`).
    pub request_id: [u8; TRUNCATED_HASH_LEN],
    /// `response` — `None` = msgpack-nil; `Some(_)` = msgpack-bin.
    pub response: Option<Vec<u8>>,
}

impl Response {
    /// Закодировать как umsgpack 2-element array (mirror `Link.py:897`).
    pub fn pack(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(24 + self.response.as_ref().map_or(0, |r| r.len() + 5));
        out.push(0x92); // fixarray n=2
        write_bin(&mut out, &self.request_id);
        match &self.response {
            None => out.push(0xC0),
            Some(b) => write_bin(&mut out, b),
        }
        out
    }

    /// Распаковать. Требует 2-element fixarray; `request_id` = bin 16B;
    /// `response` = msgpack nil/bin.
    pub fn unpack(buf: &[u8]) -> Result<Self, RequestCodecError> {
        let mut cur = Cursor::new(buf);
        cur.expect_array(2)?;
        let req_id_vec = cur.read_bin()?;
        let request_id: [u8; TRUNCATED_HASH_LEN] =
            req_id_vec.try_into().map_err(|v: Vec<u8>| {
                RequestCodecError::Decode(format!(
                    "request_id len {}, expected {}",
                    v.len(),
                    TRUNCATED_HASH_LEN,
                ))
            })?;
        let response = cur.read_bin_or_nil()?;
        cur.expect_eof()?;
        Ok(Response {
            request_id,
            response,
        })
    }
}

// ──────────────────────────── msgpack primitives ──────────────────────────
// Намеренно subset: ровно те ветки, которые шлёт `RNS.vendor.umsgpack` для
// REQUEST/RESPONSE-payload. Никаких generic-types (str/int/list/dict) — см.
// honest-boundary в module-doc.

fn write_f64(out: &mut Vec<u8>, v: f64) {
    out.push(0xCB);
    out.extend_from_slice(&v.to_be_bytes());
}

fn write_bin(out: &mut Vec<u8>, data: &[u8]) {
    let n = data.len();
    if n <= u8::MAX as usize {
        out.push(0xC4);
        out.push(n as u8);
    } else if n <= u16::MAX as usize {
        out.push(0xC5);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        out.push(0xC6);
        let n32: u32 = n.try_into().expect("data > 4 GiB not supported");
        out.extend_from_slice(&n32.to_be_bytes());
    }
    out.extend_from_slice(data);
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], RequestCodecError> {
        if self.pos + n > self.buf.len() {
            return Err(RequestCodecError::Decode(format!(
                "truncated: need {n} at pos {}, have {}",
                self.pos,
                self.buf.len()
            )));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn byte(&mut self) -> Result<u8, RequestCodecError> {
        Ok(self.take(1)?[0])
    }

    fn expect_array(&mut self, n: usize) -> Result<(), RequestCodecError> {
        let b = self.byte()?;
        // umsgpack для N=2/3 шлёт fixarray (0x90+N).
        let expected = 0x90u8 | (n as u8);
        if b != expected {
            return Err(RequestCodecError::Decode(format!(
                "expected fixarray-{n} (0x{expected:02X}), got 0x{b:02X}"
            )));
        }
        Ok(())
    }

    fn read_f64(&mut self) -> Result<f64, RequestCodecError> {
        let marker = self.byte()?;
        if marker != 0xCB {
            return Err(RequestCodecError::Decode(format!(
                "expected f64 (0xCB), got 0x{marker:02X}"
            )));
        }
        let raw = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(raw);
        Ok(f64::from_be_bytes(a))
    }

    fn read_bin(&mut self) -> Result<Vec<u8>, RequestCodecError> {
        let marker = self.byte()?;
        let len = match marker {
            0xC4 => self.byte()? as usize,
            0xC5 => {
                let raw = self.take(2)?;
                u16::from_be_bytes([raw[0], raw[1]]) as usize
            }
            0xC6 => {
                let raw = self.take(4)?;
                u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize
            }
            _ => {
                return Err(RequestCodecError::Decode(format!(
                    "expected bin (0xC4/C5/C6), got 0x{marker:02X}"
                )));
            }
        };
        Ok(self.take(len)?.to_vec())
    }

    fn read_bin_or_nil(&mut self) -> Result<Option<Vec<u8>>, RequestCodecError> {
        let marker = self.byte()?;
        if marker == 0xC0 {
            return Ok(None);
        }
        // Откат на 1 байт — read_bin прочтёт marker сам.
        self.pos -= 1;
        Ok(Some(self.read_bin()?))
    }

    fn expect_eof(&mut self) -> Result<(), RequestCodecError> {
        if self.pos != self.buf.len() {
            return Err(RequestCodecError::Decode(format!(
                "trailing bytes: pos {} != len {}",
                self.pos,
                self.buf.len()
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncated_hash_matches_sha256_prefix() {
        // SHA-256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        let h = truncated_hash(b"");
        assert_eq!(hex::encode(h), "e3b0c44298fc1c149afbf4c8996fb924");
    }

    #[test]
    fn request_roundtrip_nil_data() {
        let req = Request {
            time_s: 1234.5,
            path_hash: [0xAB; TRUNCATED_HASH_LEN],
            data: None,
        };
        let bytes = req.pack();
        // 1 (array3) + 9 (f64) + 18 (bin8 + 16B) + 1 (nil) = 29
        assert_eq!(bytes.len(), 29);
        let back = Request::unpack(&bytes).unwrap();
        assert_eq!(back, req);
    }

    #[test]
    fn request_roundtrip_short_bin() {
        let req = Request {
            time_s: 0.0,
            path_hash: [0u8; TRUNCATED_HASH_LEN],
            data: Some(vec![1, 2, 3, 4]),
        };
        let bytes = req.pack();
        let back = Request::unpack(&bytes).unwrap();
        assert_eq!(back, req);
    }

    #[test]
    fn request_roundtrip_medium_bin() {
        // 300B = bin16 ветка (> u8::MAX)
        let req = Request {
            time_s: -1.5,
            path_hash: [0x77; TRUNCATED_HASH_LEN],
            data: Some(vec![0xCD; 300]),
        };
        let bytes = req.pack();
        let back = Request::unpack(&bytes).unwrap();
        assert_eq!(back, req);
    }

    #[test]
    fn response_roundtrip() {
        let resp = Response {
            request_id: [0x42; TRUNCATED_HASH_LEN],
            response: Some(b"OK".to_vec()),
        };
        let bytes = resp.pack();
        let back = Response::unpack(&bytes).unwrap();
        assert_eq!(back, resp);
    }

    #[test]
    fn response_roundtrip_nil() {
        let resp = Response {
            request_id: [0x42; TRUNCATED_HASH_LEN],
            response: None,
        };
        let bytes = resp.pack();
        let back = Response::unpack(&bytes).unwrap();
        assert_eq!(back, resp);
    }

    #[test]
    fn unpack_rejects_wrong_array_size() {
        // fixarray-2 vs expected-3
        let buf = [0x92u8, 0xC0, 0xC0];
        assert!(matches!(
            Request::unpack(&buf),
            Err(RequestCodecError::Decode(_))
        ));
    }

    #[test]
    fn unpack_rejects_trailing_bytes() {
        let req = Request {
            time_s: 0.0,
            path_hash: [0u8; TRUNCATED_HASH_LEN],
            data: None,
        };
        let mut bytes = req.pack();
        bytes.push(0xDE);
        assert!(matches!(
            Request::unpack(&bytes),
            Err(RequestCodecError::Decode(_))
        ));
    }

    #[test]
    fn contexts_locked() {
        assert_eq!(REQUEST_CONTEXT, 0x09);
        assert_eq!(RESPONSE_CONTEXT, 0x0A);
    }
}
