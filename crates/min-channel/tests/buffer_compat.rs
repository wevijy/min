// SPDX-License-Identifier: Apache-2.0
//! S4a wire red-line: Rust `bzip2` (libbz2 через `bzip2-sys`)
//! `compress_chunk` обязан давать байт-в-байт тот же выход, что
//! `bz2.compress` РЕАЛЬНОГО python-rns runtime (`RNS/Buffer.py:243`);
//! `decompress_chunk(golden)` обязан вернуть исходный plaintext.
//!
//! Это де-рискует ядро S4: что Rust-libbz2 == Python-libbz2 для
//! `compresslevel=9` (тот же C-алгоритм). Источник — committed
//! `tests/interop/buffer_vectors.json` (паттерн как `channel_compat`/
//! `lrrtt_compat`, 5-е применение wire red-line).

use min_channel::buffer::{compress_chunk, decompress_chunk};
use serde_json::Value;

const V: &str = include_str!("../../../tests/interop/buffer_vectors.json");

#[test]
fn buffer_bz2_golden_vectors_byte_exact() {
    let root: Value = serde_json::from_str(V).expect("buffer_vectors.json parse");
    let vectors = root["vectors"].as_array().expect("vectors array");
    assert!(
        !vectors.is_empty(),
        "пустой golden — генератор не отработал"
    );

    for (i, v) in vectors.iter().enumerate() {
        let plain = hex::decode(v["plain_hex"].as_str().unwrap()).unwrap();
        let golden = hex::decode(v["bz2_hex"].as_str().unwrap()).unwrap();

        // (1) Сжатие байт-в-байт vs python-rns libbz2 level-9.
        let got = compress_chunk(&plain).expect("compress_chunk");
        assert_eq!(
            got,
            golden,
            "vector {i} (plain_len={}): compress НЕ byte-exact vs python-rns bz2",
            plain.len()
        );

        // (2) Разжатие golden round-trip'ит к исходному plaintext.
        let back = decompress_chunk(&golden).expect("decompress_chunk");
        assert_eq!(back, plain, "vector {i}: decompress roundtrip mismatch");
    }
}
