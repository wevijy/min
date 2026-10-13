// SPDX-License-Identifier: Apache-2.0
//! TASK-325: the zstd decode path of an incoming Resource, through the public
//! receiver API.
//!
//! `decompress_bombguarded` (`min-resource/src/receiver.rs`) is private, so the
//! target reaches it the way a peer does: `ResourceReceiver::accept` on an
//! advertisement with the compressed flag, every part through `on_part`, then
//! `assemble`. The advertisement is unencrypted (`e = false`): the Link cipher
//! is a keystream XOR that runs before decompression and changes nothing about
//! which bytes reach zstd. Parts are cut at the production `SDU`.
//!
//! Input: the first three bytes are `adv.d` (24-bit, clamped by
//! `decompress_ceiling` exactly as `assemble` does), the rest is the zstd body.
//!
//! Differential against libzstd's one-shot decoder (`zstd::bulk::decompress`,
//! capacity = the same ceiling): when the reference decodes, `adv.h` is set to
//! the hash of its output, so Min must assemble the same bytes, and a stream
//! the reference rejects must not assemble. Four divergence classes are tolerated,
//! all with Min on the stricter side:
//! - a frame whose window exceeds the streaming limit (`windowLogMax`, Min's
//!   `RESOURCE_WINDOW_LOG_MAX`), which the one-shot decoder does not apply;
//!   named by a byte copy of the decode loop;
//! - an empty body: one-shot returns zero bytes, the stream reader reports an
//!   incomplete frame;
//! - `corruption_detected` or `dstSize_tooSmall` from the stream: one-shot
//!   does not check an RLE block against `blockSizeMax` (libzstd 1.5.7
//!   `zstd_decompress.c:1024`), streaming does (`:1367`) or runs out of its
//!   window buffer first, so a 255 KiB RLE block under a 128 KiB window decodes
//!   one way only. Both first hit within a minute of fuzzing; the inputs are
//!   the seeds `rle_oversize_block*`;
//! - any body holding a legacy (v0.1-v0.7) magic: the legacy one-shot and
//!   streaming decoders are separate code and disagree (`Error (generic)`, seed
//!   `legacy_v07_diverges`). Legacy support was on at 545ce4cc only because
//!   zstd's default features include it; it is off since TASK-324, and both
//!   sides now refuse.
//!
//! No sender round trip here: `auto_compress` at level 19 took most of the
//! run time (as a streamed encoder, about 7.5 ms and 84 MiB per call on the
//! host; it writes a single-segment frame since TASK-325). The unit test
//! `sender_compress_then_receiver_decompress_symmetric` holds that pair.
//!
//! Seeds: `fuzz/seeds/zstd/`. The C side needs its own instrumentation, or
//! libFuzzer sees only the Rust glue and ASan misses libzstd:
//!   CC=clang CFLAGS='-fsanitize=address,fuzzer-no-link -DZSTD_DISABLE_ASM=1' \
//!   cargo +nightly fuzz run zstd_resource fuzz/corpus/zstd_resource fuzz/seeds/zstd -- \
//!     -rss_limit_mb=2048 -timeout=10 -max_len=131072
//! `ZSTD_DISABLE_ASM` swaps the x86-64 Huffman assembly for the C path that
//! arm64 builds use anyway, and that ASan can see.

#![no_main]

use std::io::Read;

use libfuzzer_sys::fuzz_target;
use min_packet::resource::{compose_adv_flags, ResourceAdvertisement};
use min_resource::consts::{decompress_ceiling, MAX_TRANSFER_SIZE, RESOURCE_WINDOW_LOG_MAX, SDU};
use min_resource::hash::{map_hash, resource_hash};
use min_resource::receiver::{AssembleOutcome, PartOutcome, ReceiverError, ResourceReceiver};

/// The advertisement's `r`; any 4 bytes do.
const RANDOM_HASH: [u8; 4] = [0x5A, 0x17, 0xC3, 0x01];
/// Leading input bytes that carry `adv.d`.
const DECLARED_LEN: usize = 3;
/// libzstd's messages for the refusals Min may make where one-shot decodes:
/// `frameParameter_windowTooLarge`, `corruption_detected`, `dstSize_tooSmall`.
const TOLERATED_REFUSALS: [&str; 3] = [
    "Frame requires too much memory for decoding",
    "Data corruption detected",
    "Destination buffer is too small",
];

/// Whether `body` holds a legacy frame magic anywhere (`ZSTD_isLegacy`,
/// `zstd_legacy.h`): v0.2-v0.7 are `0xFD2FB522..=0xFD2FB527` read
/// little-endian, v0.1 is `0x1EB52FFD` read little-endian.
fn holds_legacy_magic(body: &[u8]) -> bool {
    body.windows(4).any(|w| {
        w[1..] == [0xB5, 0x2F, 0xFD] && (0x22..=0x27).contains(&w[0])
            || w == [0xFD, 0x2F, 0xB5, 0x1E]
    })
}

/// Feed `body` (the zstd stream, without the random prefix) to a fresh
/// receiver and assemble it. `None` when the stream is over the transfer cap,
/// which `accept` refuses before any decoding.
fn receive(
    body: &[u8],
    declared: usize,
    hash: &[u8; 32],
) -> Option<Result<AssembleOutcome, ReceiverError>> {
    let mut stream = RANDOM_HASH.to_vec();
    stream.extend_from_slice(body);
    if stream.len() > MAX_TRANSFER_SIZE {
        return None;
    }
    let parts: Vec<&[u8]> = stream.chunks(SDU).collect();
    let mut map = Vec::with_capacity(parts.len() * 4);
    for part in &parts {
        map.extend_from_slice(&map_hash(part, &RANDOM_HASH));
    }
    let adv = ResourceAdvertisement {
        t: stream.len() as u64,
        d: declared as u64,
        n: parts.len() as u64,
        h: hash.to_vec(),
        r: RANDOM_HASH.to_vec(),
        o: hash.to_vec(),
        i: 1,
        l: 1,
        q: None,
        f: compose_adv_flags(false, true, false, false, false, false),
        m: map,
    };
    let mut rx = ResourceReceiver::accept(&adv, SDU).expect("stream is under the transfer cap");
    let mut last = PartOutcome::NoMatch;
    for part in &parts {
        last = rx.on_part(part);
    }
    // Two parts with one `map_hash` would leave a slot empty; with a 4-byte
    // hash that is rare but possible, and it is not a decoder question.
    if last != PartOutcome::ReadyToAssemble {
        return None;
    }
    Some(rx.assemble(|s| Some(s.to_vec())))
}

/// Byte copy of `decompress_bombguarded` (`receiver.rs`), used only to name
/// the error behind a divergence; the verdict itself comes from `receive`.
fn replica_error(data: &[u8], limit: usize) -> Option<String> {
    let mut dec = match zstd::stream::read::Decoder::new(data) {
        Ok(d) => d,
        Err(e) => return Some(e.to_string()),
    };
    if let Err(e) = dec.window_log_max(RESOURCE_WINDOW_LOG_MAX) {
        return Some(e.to_string());
    }
    let mut out_len = 0usize;
    let mut buf = [0u8; 64 * 1024];
    loop {
        match dec.read(&mut buf) {
            Ok(0) => return None,
            Ok(n) => {
                if out_len + n > limit {
                    return Some("bomb".into());
                }
                out_len += n;
            }
            Err(e) => return Some(e.to_string()),
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < DECLARED_LEN {
        return;
    }
    let (declared, body) = data.split_at(DECLARED_LEN);
    let declared =
        usize::from(declared[0]) << 16 | usize::from(declared[1]) << 8 | usize::from(declared[2]);
    let ceiling = decompress_ceiling(declared);

    let reference = zstd::bulk::decompress(body, ceiling).ok();
    let hash = match &reference {
        Some(out) => resource_hash(out, &RANDOM_HASH),
        None => [0u8; 32],
    };
    let Some(outcome) = receive(body, declared, &hash) else {
        return;
    };
    match (outcome, reference) {
        (Ok(AssembleOutcome::Complete(a)), Some(out)) => {
            assert_eq!(a.data, out, "assembled bytes differ from the reference");
            assert!(a.data.len() <= ceiling, "output over the ceiling");
        }
        (Ok(AssembleOutcome::Complete(_)), None) => {
            panic!("assembled a stream the reference rejects")
        }
        (_, Some(out)) => {
            let why = replica_error(body, ceiling);
            let tolerated = body.is_empty()
                || holds_legacy_magic(body)
                || why
                    .as_deref()
                    .is_some_and(|e| TOLERATED_REFUSALS.iter().any(|t| e.contains(t)));
            assert!(
                tolerated,
                "reference decoded {} B, Min refused: {why:?}",
                out.len()
            );
        }
        (_, None) => {}
    }
});
