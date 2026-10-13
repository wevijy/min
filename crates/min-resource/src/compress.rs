// SPDX-License-Identifier: Apache-2.0
//! Conditional zstd compression on the sender side (WIRE-CRYPTO-2 S7, §4.3).
//!
//! The RNS heuristic is kept: we compress **only if** the size
//! `≤ AUTO_COMPRESS_MAX_SIZE` AND the compressed output is strictly smaller than the raw one;
//! otherwise — raw data (already-compressed jpg/png/mp4/zip stay as they are, only a one-off
//! CPU probe). The `c` flag in the advertisement still means "compressed or not" — the wire
//! is not forked; only the algorithm behind the flag changes.
//!
//! **S7 cutover:** the algorithm was switched bz2→zstd. This is NOT byte-compatible with
//! python-rns (which expects bz2), but WIRE-CRYPTO-2 has already performed a hard cutover
//! to our own suite (RNS compatibility is not kept; zero users).
//! zstd gives the best ratio/speed on mesh load. The level [`ZSTD_LEVEL`] is
//! bounded by the node loop, which runs the compression inline (TASK-327).

use crate::consts::AUTO_COMPRESS_MAX_SIZE;

/// zstd level for Resource auto-compression (TASK-327). `start_send` runs on
/// the node loop, so the level is what the loop stalls for. Measured on a
/// 1 MiB-1 segment (host, release, median of 5): level 19 took 147 ms on
/// Rust source and 209 ms on 4-letter noise, level 3 took 2.9 and 2.5 ms;
/// level 19's output was 18-22 % smaller. On incompressible data, the usual
/// large payload (JPEG, Opus), level 19 burned 32 ms to send it raw anyway,
/// level 3 0.1 ms. Under 4 KiB the two levels differ by 4 % of output.
const ZSTD_LEVEL: i32 = 3;

/// Try zstd-compressing `data`. Returns `(stream, compressed)`:
/// what to pass to `ResourceSender::new` as `payload_stream` + the `c` flag.
/// The compressed output is returned ONLY if it is strictly shorter than the raw one and the
/// size of the source data is `≤ AUTO_COMPRESS_MAX_SIZE`; otherwise — raw + `false`.
///
/// The frame is single-segment, its window the size of `data`, which the
/// receiver's window cap relies on (`RESOURCE_WINDOW_LOG_MAX`, TASK-325); a
/// streamed encoder would declare a window by level, 2^23 at level 19, and
/// cost about 84 MiB per call.
pub fn auto_compress(data: &[u8]) -> (Vec<u8>, bool) {
    if data.len() > AUTO_COMPRESS_MAX_SIZE {
        return (data.to_vec(), false);
    }
    match zstd::bulk::compress(data, ZSTD_LEVEL) {
        Ok(compressed) if compressed.len() < data.len() => (compressed, true),
        _ => (data.to_vec(), false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressible_payload_is_compressed() {
        // A repeating stream: zstd will shrink it many times over.
        let data = vec![0xABu8; 8000];
        let (stream, compressed) = auto_compress(&data);
        assert!(compressed, "repeated data must compress");
        assert!(
            stream.len() < data.len(),
            "compressed is strictly smaller than raw"
        );
    }

    /// TASK-327: the largest segment must not stall the node loop for a
    /// level-19 compression. Timed against level 19 on the same bytes in the
    /// same process, so machine speed and load cancel out; best of three
    /// runs. Measured ratio: ~80x in release, ~40x in the test build; the
    /// bound asks for 10x.
    #[test]
    fn the_largest_segment_compresses_far_below_level_19_cost() {
        let mut data = vec![0u8; crate::consts::MAX_EFFICIENT_SIZE];
        let mut s: u64 = 7;
        for b in data.iter_mut() {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            *b = b"ACGT"[(s % 4) as usize];
        }
        let best = |f: &dyn Fn()| {
            (0..3)
                .map(|_| {
                    let t = std::time::Instant::now();
                    f();
                    t.elapsed()
                })
                .min()
                .expect("three runs")
        };
        let ours = best(&|| assert!(auto_compress(&data).1, "the sample compresses"));
        let level_19 = best(&|| {
            zstd::bulk::compress(&data, 19).expect("level 19");
        });
        assert!(
            ours * 10 <= level_19,
            "auto_compress {ours:?} vs level 19 {level_19:?}"
        );
    }

    #[test]
    fn incompressible_payload_stays_raw() {
        // An LCG "random" stream: zstd will not shrink it ⇒ it stays raw.
        let mut data = vec![0u8; 8000];
        let mut s: u32 = 0xDEADBEEF;
        for b in data.iter_mut() {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            *b = (s >> 24) as u8;
        }
        let (stream, compressed) = auto_compress(&data);
        assert!(!compressed, "incompressible data stays raw");
        assert_eq!(stream, data, "a raw stream returns unchanged");
    }
}
