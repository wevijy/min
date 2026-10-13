// SPDX-License-Identifier: Apache-2.0
//! Min's Buffer chunk entry points, `decompress_chunk` and a compressed
//! `StreamDataMessage` through `RawChannelReader::on_message`. Both run the
//! zstd decoder on peer bytes (TASK-324; the bz2 targets of TASK-78 are gone
//! with bz2).
//!
//! Verdicts beyond "no panic":
//! - the bomb guard: an accepted chunk is never longer than `MAX_CHUNK_LEN`;
//! - the reader agrees with `decompress_chunk` on accept versus reject;
//! - an accepted chunk survives Min's own encoder and decodes back unchanged.
//!
//! Run with `-rss_limit_mb=512 -malloc_limit_mb=64`: the window is capped at
//! `CHUNK_WINDOW_LOG`, so a larger single allocation means a frame header
//! got past the cap. Seeds: `fuzz/seeds/buffer_chunk/`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use min_channel::buffer::{compress_chunk, decompress_chunk, RawChannelReader, MAX_CHUNK_LEN};
use min_packet::channel::StreamDataMessage;

const STREAM_ID: u16 = 1;

fuzz_target!(|data: &[u8]| {
    let direct = decompress_chunk(data);

    let mut reader = RawChannelReader::new(STREAM_ID);
    let message = StreamDataMessage {
        stream_id: STREAM_ID,
        eof: false,
        compressed: true,
        data: data.to_vec(),
    };
    let via_reader = reader.on_message(&message);
    assert_eq!(
        direct.is_ok(),
        via_reader.is_ok(),
        "reader and decompress_chunk disagree"
    );

    let Ok(plain) = direct else { return };
    assert!(
        plain.len() <= MAX_CHUNK_LEN,
        "bomb guard let {} bytes through",
        plain.len()
    );
    assert_eq!(via_reader.ok().flatten(), Some(plain.len()));
    // An empty chunk before EOF reads as "would block", not as empty data.
    let expected = (!plain.is_empty()).then_some(&plain[..]);
    assert_eq!(reader.read(MAX_CHUNK_LEN + 1).as_deref(), expected);

    let again = compress_chunk(&plain).expect("Min's encoder failed on decoded bytes");
    assert_eq!(decompress_chunk(&again).as_deref(), Ok(&plain[..]));
});
