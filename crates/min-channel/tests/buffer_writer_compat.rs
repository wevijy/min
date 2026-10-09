// SPDX-License-Identifier: Apache-2.0
//! S4b wire red line: Rust `RawChannelWriter::write_chunk` in a loop like
//! `BufferedWriter` must emit byte-for-byte the same `StreamData
//! Message`s (via the S1 golden `.to_bytes()`) and the same `processed`
//! as the REAL python-rns `RawChannelWriter` (`Buffer.py:231-279`).
//!
//! Source — the committed `tests/interop/buffer_writer_vectors.json`
//! (driven by the real python-rns; the pattern of `buffer_compat`/
//! `channel_compat`, the 6th application of the wire red line). Covers all
//! branches of write(): raw, comp_try=1, comp_try retries, the MAX_CHUNK_LEN
//! clamp, multi-call loops, the EOF sentinel.

use min_channel::buffer::RawChannelWriter;
use serde_json::Value;

const V: &str = include_str!("../../../tests/interop/buffer_writer_vectors.json");

#[test]
fn buffer_writer_golden_byte_exact() {
    let root: Value = serde_json::from_str(V).expect("buffer_writer_vectors.json parse");
    let stream_id = root["stream_id"].as_u64().expect("stream_id") as u16;
    let vectors = root["vectors"].as_array().expect("vectors array");
    assert!(
        !vectors.is_empty(),
        "пустой golden — генератор не отработал"
    );

    for vec in vectors {
        let name = vec["name"].as_str().unwrap();
        let input = hex::decode(vec["input_hex"].as_str().unwrap()).unwrap();
        let expected = vec["messages"].as_array().unwrap();

        let w = RawChannelWriter::new(stream_id);
        let mut cursor = 0usize;
        let mut step = 0usize;

        // The loop like python's BufferedWriter: write(remainder), advance the cursor.
        while cursor < input.len() {
            let exp = &expected[step];
            let (msg, processed) = w
                .write_chunk(&input[cursor..])
                .unwrap_or_else(|e| panic!("{name} step {step}: write_chunk err {e:?}"));

            let got = msg.to_bytes().expect("StreamDataMessage::to_bytes");
            let want = hex::decode(exp["pack_hex"].as_str().unwrap()).unwrap();
            assert_eq!(
                got, want,
                "{name} step {step}: pack НЕ byte-exact vs python-rns RawChannelWriter"
            );
            assert_eq!(
                processed,
                exp["processed"].as_u64().unwrap() as usize,
                "{name} step {step}: processed_length расходится"
            );
            assert_eq!(
                msg.compressed,
                exp["compressed"].as_bool().unwrap(),
                "{name} step {step}: compressed"
            );
            assert!(!msg.eof, "{name} step {step}: data-чанк не должен быть eof");

            assert!(processed > 0, "{name} step {step}: нет прогресса");
            cursor += processed;
            step += 1;
        }

        // The EOF sentinel = the last message in the golden.
        let eof_exp = &expected[step];
        let eof = w.finish();
        let eof_got = eof.to_bytes().expect("eof to_bytes");
        let eof_want = hex::decode(eof_exp["pack_hex"].as_str().unwrap()).unwrap();
        assert_eq!(eof_got, eof_want, "{name}: EOF-сентинел НЕ byte-exact");
        assert!(eof.eof && !eof.compressed, "{name}: EOF флаги");
        assert_eq!(
            step + 1,
            expected.len(),
            "{name}: число сообщений расходится"
        );
    }
}
