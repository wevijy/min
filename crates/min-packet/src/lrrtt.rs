// SPDX-License-Identifier: Apache-2.0
//! LRRTT (Link Round-Trip-Time measurement) payload codec (RNS step S3a).
//!
//! Reference: `python-rns/RNS/Link.py:440-442` — after the Link is established
//! the initiator sends `RNS.Packet(self, umsgpack.packb(self.rtt),
//! context=RNS.Packet.LRRTT)`. I.e. payload = msgpack-encoded
//! `float` (RTT in seconds), packet context byte = `LRRTT = 0xFE`
//! (`Packet.py:91`).
//!
//! Checked against `RNS.vendor.umsgpack`: `packb(float)` ALWAYS
//! `0xCB` + 8 bytes BE IEEE754 double (Python `float` ≡ C double;
//! never float32 `0xCA`). So we encode explicitly
//! `rmp::encode::write_f64` (NOT auto-shrink `rmp_serde`). Decode —
//! strictly f64: the only producer (python-rns) sends only f64
//! (verified) — an honest boundary; extend when other producers appear.
//! producers. Cross-test byte-exact: `tests/interop/lrrtt_vectors.json`
//! (golden from REAL python-rns 1.2.5; project wire red line).

use thiserror::Error;

/// `Packet.LRRTT` (`Packet.py:91`) — context byte of the LRRTT packet
/// (DataPacket-over-Link). Sending/dispatch = S3b (not here).
pub const LRRTT_CONTEXT: u8 = 0xFE;

/// Why [`decode_rtt`] rejected a payload.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum LrrttError {
    /// The payload is not a msgpack f64; carries the reader's error text.
    #[error("LRRTT payload decode failed (expected msgpack f64): {0}")]
    Decode(String),
}

/// Encode the measured RTT (seconds) into an LRRTT payload.
/// Equivalent of `umsgpack.packb(rtt)` (`Link.py:440`): `0xCB` + f64-BE.
pub fn encode_rtt(rtt: f64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(9);
    // Vec<u8>: io::Write is infallible → write_f64 cannot fail.
    rmp::encode::write_f64(&mut buf, rtt).expect("Vec<u8> write is infallible");
    buf
}

/// Parse an LRRTT payload back into RTT. Strictly msgpack f64
/// (`0xCB`+8B) — the format python-rns actually sends.
pub fn decode_rtt(buf: &[u8]) -> Result<f64, LrrttError> {
    let mut rd = buf;
    rmp::decode::read_f64(&mut rd).map_err(|e| LrrttError::Decode(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_byte_is_0xfe() {
        assert_eq!(LRRTT_CONTEXT, 0xFE);
    }

    #[test]
    fn encode_is_cb_plus_f64_be() {
        let raw = encode_rtt(0.5);
        // 0.5 = IEEE754 double 0x3FE0000000000000.
        assert_eq!(raw, hex::decode("cb3fe0000000000000").unwrap());
        assert_eq!(raw.len(), 9);
        assert_eq!(raw[0], 0xCB);
    }

    #[test]
    fn roundtrip_exact() {
        for rtt in [0.0, 1e-6, 0.001, 0.0428, 0.123, 0.5, 1.5, 2.5, 4.2] {
            let back = decode_rtt(&encode_rtt(rtt)).unwrap();
            assert_eq!(back.to_bits(), rtt.to_bits(), "rtt {rtt} roundtrip");
        }
    }

    #[test]
    fn decode_rejects_non_f64() {
        // 0xCA = msgpack float32 — python-rns does not send it; strict
        // decode must reject it (not silently accept a truncated value).
        assert!(matches!(
            decode_rtt(&[0xCA, 0x3F, 0x00, 0x00, 0x00]),
            Err(LrrttError::Decode(_))
        ));
        assert!(matches!(decode_rtt(&[]), Err(LrrttError::Decode(_))));
    }
}
