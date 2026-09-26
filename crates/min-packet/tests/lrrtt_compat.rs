// SPDX-License-Identifier: Apache-2.0
//! LRRTT payload cross-test — byte-exact против golden из РЕАЛЬНОГО
//! python-rns 1.2.5. RNS-Шаг S3a.
//!
//! Источник: `tests/interop/lrrtt_vectors.json`, сгенерирован
//! `tests/interop/gen_lrrtt_vectors.py` (`RNS.vendor.umsgpack.packb(rtt)`
//! = ровно то, что эмитит `Link.py:440`). Проектный wire red-line:
//! авторитет = реальный python-rns, не self-consistent Rust (урок SEC-2).

use min_packet::lrrtt::{decode_rtt, encode_rtt, LRRTT_CONTEXT};
use serde_json::Value;

const VECTORS: &str = include_str!("../../../tests/interop/lrrtt_vectors.json");

#[test]
fn lrrtt_golden_vectors_byte_exact() {
    let root: Value = serde_json::from_str(VECTORS).expect("parse lrrtt_vectors.json");

    // Контекст-байт залочен против python `RNS.Packet.LRRTT`.
    assert_eq!(
        root["lrrtt_context"].as_u64().expect("lrrtt_context"),
        LRRTT_CONTEXT as u64,
        "LRRTT_CONTEXT разошёлся с python-rns Packet.LRRTT"
    );

    let vectors = root["vectors"].as_array().expect("vectors array");
    assert!(!vectors.is_empty());
    for (idx, v) in vectors.iter().enumerate() {
        let rtt = v["rtt"].as_f64().expect("rtt f64");
        let expected = hex::decode(v["packb_hex"].as_str().expect("packb_hex")).unwrap();

        // (1) encode byte-exact == umsgpack.packb(rtt).
        let encoded = encode_rtt(rtt);
        assert_eq!(
            hex::encode(&encoded),
            hex::encode(&expected),
            "vec[{idx}] encode_rtt({rtt}) mismatch vs python-rns"
        );

        // (2) decode восстанавливает RTT бит-в-бит.
        let decoded = decode_rtt(&expected).expect("decode golden");
        assert_eq!(
            decoded.to_bits(),
            rtt.to_bits(),
            "vec[{idx}] decode_rtt roundtrip mismatch"
        );
    }
}
