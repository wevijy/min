// SPDX-License-Identifier: Apache-2.0
//! The Buffer chunk codec is zstd (TASK-324; bz2 removed). Its frames come
//! from a peer, so every check here builds the input with the `zstd` crate
//! directly, not with `compress_chunk`: a guard tested only on its own
//! encoder's output proves nothing about what an attacker can send.

use std::io::Write;

use min_channel::buffer::{
    decompress_chunk, BufferError, RawChannelReader, RawChannelWriter, MAX_CHUNK_LEN,
};

/// A frame with the content size in its header (single segment).
fn frame(plain: &[u8]) -> Vec<u8> {
    zstd::bulk::compress(plain, 3).expect("bulk compress")
}

/// A streamed frame: no content size in the header, window from `window_log`.
fn streamed_frame(plain: &[u8], window_log: u32) -> Vec<u8> {
    let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 3).expect("encoder");
    enc.window_log(window_log).expect("window log");
    enc.write_all(plain).expect("write");
    enc.finish().expect("finish")
}

#[test]
fn a_chunk_of_exactly_the_limit_is_accepted_and_one_byte_more_is_not() {
    let at_limit = vec![0x5Au8; MAX_CHUNK_LEN];
    assert!(decompress_chunk(&frame(&at_limit)) == Ok(at_limit));

    // A declared size above the limit is refused by the header's window
    // before a byte is decoded; one that declares nothing, by the output count.
    let past = vec![0x5Au8; MAX_CHUNK_LEN + 1];
    assert!(decompress_chunk(&frame(&past)).is_err());
    assert_eq!(
        decompress_chunk(&streamed_frame(&past, 14)),
        Err(BufferError::ChunkTooLarge),
        "the guard must not rely on the declared content size"
    );
}

#[test]
fn a_bomb_is_refused_from_a_few_bytes() {
    let bomb = streamed_frame(&vec![0u8; 64 * 1024 * 1024], 14);
    assert!(
        bomb.len() < 64 * 1024,
        "the bomb is small on the wire: {} B",
        bomb.len()
    );
    assert_eq!(decompress_chunk(&bomb), Err(BufferError::ChunkTooLarge));
}

/// A frame whose header asks for a 128 MiB window: the decoder would
/// allocate it before producing a byte. A chunk never needs more than
/// [`MAX_CHUNK_LEN`] of window, so the frame is refused as invalid, not
/// decoded up to the output limit.
#[test]
fn a_frame_asking_for_a_huge_window_is_refused() {
    let wide = streamed_frame(&vec![0x11u8; MAX_CHUNK_LEN * 2], 27);
    assert!(
        matches!(decompress_chunk(&wide), Err(BufferError::Decompress(_))),
        "got {:?}",
        decompress_chunk(&wide)
    );
}

#[test]
fn bytes_after_the_frame_are_refused() {
    let mut chunk = frame(b"hello");
    chunk.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    assert!(matches!(
        decompress_chunk(&chunk),
        Err(BufferError::Decompress(_))
    ));
}

/// What the writer sends the reader gives back, compressed messages and raw
/// ones alike.
#[test]
fn writer_to_reader_gives_the_stream_back() {
    let text: Vec<u8> = b"Min mesh messenger, a Telegram-like UX over Reticulum. "
        .iter()
        .copied()
        .cycle()
        .take(40_000)
        .collect();
    let mut noise = vec![0u8; 3000];
    let mut s: u32 = 0x1234_5678;
    for b in noise.iter_mut() {
        s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *b = (s >> 24) as u8;
    }
    let (mut compressed, mut raw) = (0, 0);
    for input in [text, noise, vec![0u8; 50_000]] {
        let writer = RawChannelWriter::new(7);
        let mut reader = RawChannelReader::new(7);
        let mut cursor = 0;
        while cursor < input.len() {
            let (msg, processed) = writer.write_chunk(&input[cursor..]).expect("write");
            if msg.compressed {
                compressed += 1;
            } else {
                raw += 1;
            }
            reader.on_message(&msg).expect("on_message");
            cursor += processed;
        }
        reader.on_message(&writer.finish()).expect("eof");
        let mut back = Vec::new();
        while let Some(part) = reader.read(4096) {
            if part.is_empty() {
                break;
            }
            back.extend(part);
        }
        assert_eq!(back, input);
    }
    assert!(
        compressed > 0 && raw > 0,
        "compressed {compressed}, raw {raw}"
    );
}

/// A legacy (v0.7) frame, found by `fuzz/fuzz_targets/buffer_chunk.rs`: the
/// legacy decoders ignore `window_log_max` and this one allocated 92 MB from
/// 32 bytes. zstd builds without its `legacy` feature, so the magic is
/// unknown and nothing is allocated.
#[test]
fn a_legacy_format_frame_is_refused_before_any_allocation() {
    const LEGACY_V07: [u8; 32] = [
        0x27, 0xb5, 0x2f, 0xfd, 0x00, 0x83, 0x4f, 0x00, 0x99, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x27,
        0xd8, 0x51,
    ];
    match decompress_chunk(&LEGACY_V07) {
        Err(BufferError::Decompress(reason)) => {
            assert!(
                reason.contains("Unknown frame descriptor"),
                "legacy decoder ran: {reason}"
            )
        }
        other => panic!("legacy frame accepted: {other:?}"),
    }
}
