// SPDX-License-Identifier: Apache-2.0
//! S4a wire red line: Rust `bzip2` (libbz2 via `bzip2-sys`)
//! `compress_chunk` must give byte-for-byte the same output as
//! `bz2.compress` of the REAL python-rns runtime (`RNS/Buffer.py:243`);
//! `decompress_chunk(golden)` must return the original plaintext.
//!
//! This de-risks the core of S4: that Rust libbz2 == Python libbz2 for
//! `compresslevel=9` (the same C algorithm). Source — the committed
//! `tests/interop/buffer_vectors.json` (the pattern of `channel_compat`/
//! `lrrtt_compat`, the 5th application of the wire red line).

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

        // (1) Compression byte-for-byte vs python-rns libbz2 level 9.
        let got = compress_chunk(&plain).expect("compress_chunk");
        assert_eq!(
            got,
            golden,
            "vector {i} (plain_len={}): compress НЕ byte-exact vs python-rns bz2",
            plain.len()
        );

        // (2) Decompressing the golden round-trips to the original plaintext.
        let back = decompress_chunk(&golden).expect("decompress_chunk");
        assert_eq!(back, plain, "vector {i}: decompress roundtrip mismatch");
    }
}
