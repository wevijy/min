// SPDX-License-Identifier: Apache-2.0
//! LRRTT (Link Round-Trip-Time measurement) payload-codec (RNS-Шаг S3a).
//!
//! Reference: `python-rns/RNS/Link.py:440-442` — после установления Link
//! инициатор шлёт `RNS.Packet(self, umsgpack.packb(self.rtt),
//! context=RNS.Packet.LRRTT)`. Т.е. payload = msgpack-кодированный
//! `float` (RTT в секундах), контекст-байт пакета = `LRRTT = 0xFE`
//! (`Packet.py:91`).
//!
//! Проверено против `RNS.vendor.umsgpack`: `packb(float)` ВСЕГДА
//! `0xCB` + 8 байт BE IEEE754 double (Python `float` ≡ C double;
//! никогда float32 `0xCA`). Поэтому кодируем явным
//! `rmp::encode::write_f64` (НЕ auto-shrink `rmp_serde`). Декод —
//! строго f64: единственный продьюсер (python-rns) шлёт только f64
//! (verified) — честная граница; расширить при появлении иных
//! продьюсеров. Cross-тест byte-exact: `tests/interop/lrrtt_vectors.json`
//! (golden из РЕАЛЬНОГО python-rns 1.2.5; проектный wire red-line).

use thiserror::Error;

/// `Packet.LRRTT` (`Packet.py:91`) — контекст-байт LRRTT-пакета
/// (DataPacket-over-Link). Отправка/диспатч = S3b (не здесь).
pub const LRRTT_CONTEXT: u8 = 0xFE;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LrrttError {
    #[error("LRRTT payload decode failed (expected msgpack f64): {0}")]
    Decode(String),
}

/// Закодировать измеренный RTT (сек) в LRRTT-payload.
/// Эквивалент `umsgpack.packb(rtt)` (`Link.py:440`): `0xCB` + f64-BE.
pub fn encode_rtt(rtt: f64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(9);
    // Vec<u8>: io::Write инфаллибелен → write_f64 не может упасть.
    rmp::encode::write_f64(&mut buf, rtt).expect("Vec<u8> write is infallible");
    buf
}

/// Распарсить LRRTT-payload обратно в RTT. Строго msgpack f64
/// (`0xCB`+8B) — формат, который реально шлёт python-rns.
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
        // 0xCA = msgpack float32 — python-rns его не шлёт; строгий
        // декод обязан отвергнуть (не молча принять усечённое).
        assert!(matches!(
            decode_rtt(&[0xCA, 0x3F, 0x00, 0x00, 0x00]),
            Err(LrrttError::Decode(_))
        ));
        assert!(matches!(decode_rtt(&[]), Err(LrrttError::Decode(_))));
    }
}
