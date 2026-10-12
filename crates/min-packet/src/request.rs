// SPDX-License-Identifier: Apache-2.0
//! G8 REQUEST/RESPONSE payload codec (RNS step 6.5).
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
//! Context bytes (`Packet.py:81-82`): REQUEST=0x09, RESPONSE=0x0A.
//!
//! `request_path_hash` / `request_id` — `RNS.Identity.truncated_hash` =
//! `SHA-256(data)[:16]` (`Identity.py:360-367`).
//!
//! Byte-exact cross test: `tests/interop/request_response_vectors.json`
//! (golden vectors from a REAL python-rns 1.2.5; project wire red line).
//!
//! Scope: `data`/`response` are supported as `Option<Vec<u8>>` — nil
//! (msgpack `0xC0`) or bin (`0xC4..0xC6`). This covers all known RNS request-handler
//! patterns (status ping `data=None`, raw blob `data=bytes`). Extended msgpack types
//! (dict/list/int/str) are NOT in scope — honest boundary: if a callback handler sends
//! a `dict`, the upstream codec rejects it with `Decode("array[2]: not bin/nil")`.
//! Extend when a real consumer appears.

use thiserror::Error;

/// `Packet.REQUEST` (`Packet.py:81`) — context byte of the REQUEST packet.
pub const REQUEST_CONTEXT: u8 = 0x09;

/// `Packet.RESPONSE` (`Packet.py:82`) — context byte of the RESPONSE packet.
pub const RESPONSE_CONTEXT: u8 = 0x0A;

/// `RNS.Reticulum.TRUNCATED_HASHLENGTH / 8` = 16 bytes (`Identity.py:84`).
pub const TRUNCATED_HASH_LEN: usize = min_identity::TRUNCATED_HASH_LEN;

/// Why a REQUEST or RESPONSE payload could not be decoded.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RequestCodecError {
    /// The payload is not the expected msgpack array; carries what was
    /// wrong.
    #[error("REQUEST/RESPONSE decode failed: {0}")]
    Decode(String),
}

/// Truncated SHA-256 (16 bytes), mirror of `RNS.Identity.truncated_hash`
/// (`Identity.py:360-367`). Used for both `request_path_hash`
/// (`SHA-256(path.encode('utf-8'))[:16]`) and for `request_id`
/// (`SHA-256(packed_request)[:16]`).
pub fn truncated_hash(data: &[u8]) -> [u8; TRUNCATED_HASH_LEN] {
    min_identity::truncated_hash(data)
}

/// Parsed REQUEST payload: `[time, path_hash16, data]`.
#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    /// Sender's wall-clock `time.time()` (seconds), f64.
    pub time_s: f64,
    /// `request_path_hash` = `truncated_hash(path.encode('utf-8'))`.
    pub path_hash: [u8; TRUNCATED_HASH_LEN],
    /// `data` payload — `None` = msgpack-nil; `Some(_)` = msgpack-bin.
    pub data: Option<Vec<u8>>,
}

impl Request {
    /// Encode as an umsgpack 3-element array (mirror `Link.py:490-491`).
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

    /// Unpack. Requires a 3-element fixarray; `time`=msgpack f64;
    /// `path_hash`=msgpack bin 16B; `data`=msgpack nil/bin (any length).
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

/// Parsed RESPONSE payload: `[request_id16, response]`.
#[derive(Debug, Clone, PartialEq)]
pub struct Response {
    /// The initiator's `request_id` (the same 16B truncated_hash of `packed_request`).
    pub request_id: [u8; TRUNCATED_HASH_LEN],
    /// `response` — `None` = msgpack-nil; `Some(_)` = msgpack-bin.
    pub response: Option<Vec<u8>>,
}

impl Response {
    /// Encode as an umsgpack 2-element array (mirror `Link.py:897`).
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

    /// Unpack. Requires a 2-element fixarray; `request_id` = bin 16B;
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
// Deliberately a subset: exactly the branches that `RNS.vendor.umsgpack` sends for
// the REQUEST/RESPONSE payload. No generic types (str/int/list/dict) — see the
// honest boundary in the module doc.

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
        // umsgpack for N=2/3 sends a fixarray (0x90+N).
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
        // Roll back 1 byte — read_bin reads the marker itself.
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
        // 300B = bin16 branch (> u8::MAX)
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
