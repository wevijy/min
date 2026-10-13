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
//! zstd gives the best ratio/speed on mesh load; the level
//! [`ZSTD_LEVEL`] = max-practical (ratio is prioritized over CPU — the bottleneck
//! on BLE/LoRa is the link, not the CPU; compression is one-off on send).

use crate::consts::AUTO_COMPRESS_MAX_SIZE;

/// zstd level for Resource auto-compression. 19 = max-practical ratio
/// (22 is the extreme, with a disproportionate CPU cost). Slow-link rationale:
/// the link is more expensive than CPU; compression is one-off.
const ZSTD_LEVEL: i32 = 19;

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
