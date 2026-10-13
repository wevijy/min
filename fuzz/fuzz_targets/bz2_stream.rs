// SPDX-License-Identifier: Apache-2.0
//! TASK-78: the `libbz2-rs-sys` decoder state machine under split input.
//!
//! The decoder is resumable: it saves its locals whenever input runs out and
//! restores them on the next call. `decompress_chunk` feeds a whole message at
//! once, but `bzip2::read::BzDecoder` refills in 8 KiB pieces, so a longer
//! stream crosses that save/restore seam. This target decodes the same bytes
//! twice and compares:
//! - reference: one call with all input, fast mode, the way Min decodes;
//! - candidate: input fed `step` bytes at a time (1 B to 32 KiB) into an
//!   output window of `window` bytes, fast or small mode (all three taken
//!   from the first three bytes).
//!
//! Verdicts:
//! - a call with input left and output room makes progress (otherwise
//!   `BzDecoder::read` spins forever on that stream);
//! - if the candidate reaches the stream end, the reference does too, with the
//!   same bytes; while both are still running, the shared prefix agrees.
//!
//! Known divergence, not asserted by default: libbz2-rs-sys 0.2.5 reads the
//! coding tables on a fast path sized by an estimate (`decompress.rs:1027`),
//! and a table longer than the estimate that crosses an input seam is rejected
//! although C libbz2 accepts it. Set `BZ2_STRICT_DIFF=1` to assert it as well.
//!
//! Output is capped at `OUT_CAP` per arm: past it the arms are compared on
//! their common prefix only. Seeds: `fuzz/seeds/bz2/`.

#![no_main]

use bzip2::{Decompress, Status};
use libfuzzer_sys::fuzz_target;

/// Bytes of decoded output each arm may produce before it stops: four times
/// Min's `MAX_CHUNK_LEN`, small enough that a one-byte window stays fast.
const OUT_CAP: usize = 64 * 1024;
/// Bytes at the front of the input that choose the candidate's parameters.
const PARAM_LEN: usize = 3;

#[derive(Debug, PartialEq, Eq)]
enum End {
    StreamEnd,
    Error,
    InputExhausted,
    Capped,
}

fn decode(stream: &[u8], step: usize, window: usize, small: bool) -> (End, Vec<u8>) {
    let mut decoder = Decompress::new(small);
    let mut out = Vec::new();
    let mut buf = vec![0u8; window];
    let mut pos: usize = 0;
    loop {
        let end = pos.saturating_add(step).min(stream.len());
        let before_in = decoder.total_in();
        let before_out = decoder.total_out();
        let status = decoder.decompress(&stream[pos..end], &mut buf);
        let used = (decoder.total_in() - before_in) as usize;
        let got = (decoder.total_out() - before_out) as usize;
        pos += used;
        out.extend_from_slice(&buf[..got]);
        match status {
            Ok(Status::StreamEnd) => return (End::StreamEnd, out),
            Err(_) => return (End::Error, out),
            Ok(_) => {}
        }
        if out.len() >= OUT_CAP {
            return (End::Capped, out);
        }
        if used == 0 && got == 0 {
            assert_eq!(
                pos,
                stream.len(),
                "decoder stalled with input and output room left"
            );
            return (End::InputExhausted, out);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < PARAM_LEN {
        return;
    }
    let (params, stream) = data.split_at(PARAM_LEN);
    // 1..=256 bytes, scaled by 2^0..=2^7 so the 8 KiB refill seam is reachable.
    let step = (usize::from(params[0]) + 1) << ((params[2] >> 1) & 7);
    let window = usize::from(params[1]) * 16 + 1;
    let small = params[2] & 1 == 1;

    let (ref_end, ref_out) = decode(stream, usize::MAX, OUT_CAP, false);
    let (cand_end, cand_out) = decode(stream, step, window, small);

    let shared = ref_out.len().min(cand_out.len());
    assert_eq!(
        ref_out[..shared],
        cand_out[..shared],
        "decoded bytes differ"
    );

    if cand_end == End::StreamEnd {
        assert_eq!(
            ref_end,
            End::StreamEnd,
            "split input finished, one-shot did not"
        );
        assert_eq!(
            ref_out.len(),
            cand_out.len(),
            "lengths differ at stream end"
        );
    }
    if std::env::var_os("BZ2_STRICT_DIFF").is_some() && ref_end == End::StreamEnd {
        assert!(
            cand_end == End::StreamEnd || cand_end == End::Capped,
            "one-shot finished, split input ended with {cand_end:?}"
        );
    }
});
