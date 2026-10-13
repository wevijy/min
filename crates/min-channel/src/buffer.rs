// SPDX-License-Identifier: Apache-2.0
//! RNS `Buffer` — chunk compression primitives (RNS step S4a).
//!
//! Reference: `python-rns/RNS/Buffer.py`:
//! - `RawChannelWriter.write` (:243) compresses a chunk; the chunk algorithm
//!   (`COMPRESSION_TRIES` loop, `MAX_CHUNK_LEN` clamp) = S4b.
//! - `StreamDataMessage.unpack` (:94-97) decompresses at most
//!   `RawChannelWriter.MAX_CHUNK_LEN` and raises `IOError("Decompressed buffer
//!   chunk exceeds maximum legitimate size")` past it — the bomb guard.
//!
//! **Codec: zstd, not bz2 (TASK-324).** Upstream uses bz2; Min's wire is not
//! RNS-compatible since `WIRE-CRYPTO-2`, and Resource already compresses with
//! zstd, so the project runs one compressor. The chunk algorithm, its
//! constants and the bomb guard follow python unchanged; only the codec
//! differs.
//!
//! **A frame is peer input.** Besides the output limit, the decoder refuses a
//! frame whose header asks for a window above [`CHUNK_WINDOW_LOG`]: zstd
//! allocates the window from the header before it produces a byte, and its
//! default ceiling is 128 MiB.

use std::collections::VecDeque;
use std::io::Read;

use min_packet::channel::StreamDataMessage;
use thiserror::Error;

/// `RawChannelWriter.MAX_CHUNK_LEN = 1024*16` (`Buffer.py:216`). The limit
/// of a decompressed chunk (decompression-bomb guard).
pub const MAX_CHUNK_LEN: usize = 1024 * 16;

/// `RawChannelWriter.COMPRESSION_TRIES = 4` (`Buffer.py:217`).
pub const COMPRESSION_TRIES: u32 = 4;

/// Ceiling on unread bytes in [`RawChannelReader`]
/// (`BUF-READER-BUFFER-UNBOUNDED`; upstream has none).
///
/// The per-message bomb guard ([`MAX_CHUNK_LEN`]) limits ONE
/// chunk and says nothing about their SUM: `_handle_message`
/// (`Buffer.py:150-164`) does `_buffer.extend(...)` in a loop, and
/// python's back-pressure comes from a blocking `BufferedReader` on the
/// other end — a mechanism the sans-io core does not have by construction.
/// A peer that simply never reads used to fill the node's memory this way, without limit.
///
/// 64 chunks of the ceiling: the writer slices the stream by [`MAX_CHUNK_LEN`], so
/// this is exactly 64 messages the reader did not collect.
pub const MAX_BUFFER_LEN: usize = MAX_CHUNK_LEN * 64;

/// `StreamDataMessage.MAX_DATA_LEN` (`Buffer.py:57`) = `Link.MDU - OVERHEAD`.
/// **Pinned from the REAL python-rns runtime** (`Link.MDU=431`,
/// `OVERHEAD=2+6=8`, default `Reticulum.MTU=500` — matches
/// `min_packet::RNS_MTU`). KEY: `RawChannelWriter.write`
/// (`Buffer.py:245,255`) gates compression/truncation by THIS fixed
/// class constant, NOT by the per-link `channel.mdu` (python does NOT
/// recompute `MAX_DATA_LEN` per link) → the chunking decision
/// is determined by two constants (this one + [`MAX_CHUNK_LEN`]) ⇒
/// byte-exact is reachable. Not derivable from Min's code — anchor S4b
/// (advisor #1: pin before transcription).
pub const MAX_DATA_LEN: usize = 423;

/// zstd level for outgoing chunks. A chunk is at most [`MAX_CHUNK_LEN`], so
/// the top level costs little time; Resource compresses 1 MiB segments on
/// the node loop and stays at level 3 (`min_resource::compress::ZSTD_LEVEL`,
/// TASK-327).
pub const CHUNK_ZSTD_LEVEL: i32 = 19;

/// Largest window (log2) the decoder accepts from a peer's frame header. A
/// legitimate chunk never needs more than its own size of window, and a chunk
/// is at most [`MAX_CHUNK_LEN`].
pub const CHUNK_WINDOW_LOG: u32 = 14;

const _: () = assert!(1usize << CHUNK_WINDOW_LOG >= MAX_CHUNK_LEN);

/// Why a Buffer stream chunk could not be written or read.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum BufferError {
    /// The zstd encoder failed on an outgoing chunk.
    #[error("zstd compress failed: {0}")]
    Compress(String),
    /// An incoming chunk flagged as compressed is not a valid zstd frame, or
    /// asks for a window above [`CHUNK_WINDOW_LOG`].
    #[error("zstd decompress failed: {0}")]
    Decompress(String),
    /// Mirror of `Buffer.py:97` `raise IOError("Decompressed buffer chunk
    /// exceeds maximum legitimate size")`.
    #[error("decompressed buffer chunk exceeds maximum legitimate size")]
    ChunkTooLarge,
    /// `BUF-ACCEPTS-DATA-AFTER-EOF`: a message with data arrived AFTER
    /// the EOF sentinel of this stream. Upstream has no such rejection —
    /// `_handle_message` appends to the buffer even after `_eof`, so one
    /// stream_id merges two streams (stream confusion).
    #[error("stream data received after EOF")]
    DataAfterEof,
    /// `BUF-READER-BUFFER-UNBOUNDED`: unread data exceeded
    /// [`MAX_BUFFER_LEN`]. The reader does not take the bytes, and the writer sends.
    #[error("reader buffer overflow: {have} + {incoming} > {limit}")]
    BufferOverflow {
        /// Unread bytes already held.
        have: usize,
        /// Bytes the refused message carried.
        incoming: usize,
        /// The cap, [`MAX_BUFFER_LEN`].
        limit: usize,
    },
}

/// zstd-compress a chunk at [`CHUNK_ZSTD_LEVEL`]. The size is known, so the
/// frame is single-segment and its window is the chunk size.
pub fn compress_chunk(data: &[u8]) -> Result<Vec<u8>, BufferError> {
    zstd::bulk::compress(data, CHUNK_ZSTD_LEVEL).map_err(|e| BufferError::Compress(e.to_string()))
}

/// Decompress a chunk with the decompression-bomb guard. Mirror of
/// `StreamDataMessage.unpack` (`Buffer.py:94-97`): return ≤
/// [`MAX_CHUNK_LEN`] bytes; if the stream continues past the limit —
/// [`BufferError::ChunkTooLarge`] (python `if not decompressor.eof`).
///
/// The limit is counted on the output, not taken from the frame header: a
/// streamed frame declares no size. Bytes after the frame are read as the
/// next frame, so trailing garbage is [`BufferError::Decompress`].
pub fn decompress_chunk(data: &[u8]) -> Result<Vec<u8>, BufferError> {
    let mut dec = zstd::stream::read::Decoder::with_buffer(data)
        .map_err(|e| BufferError::Decompress(e.to_string()))?;
    dec.window_log_max(CHUNK_WINDOW_LOG)
        .map_err(|e| BufferError::Decompress(e.to_string()))?;
    let mut out = vec![0u8; MAX_CHUNK_LEN];
    let mut filled = 0;
    while filled < MAX_CHUNK_LEN {
        match dec.read(&mut out[filled..]) {
            Ok(0) => break, // stream EOF within the limit — legitimate
            Ok(n) => filled += n,
            Err(e) => return Err(BufferError::Decompress(e.to_string())),
        }
    }
    out.truncate(filled);
    // python: `decompressor.eof` must be True. If the stream still yields
    // bytes beyond the limit → bomb guard (`Buffer.py:97`).
    let mut probe = [0u8; 1];
    match dec.read(&mut probe) {
        Ok(0) => Ok(out),
        Ok(_) => Err(BufferError::ChunkTooLarge),
        Err(e) => Err(BufferError::Decompress(e.to_string())),
    }
}

/// `RawChannelWriter` — slicing of a byte stream into `StreamDataMessage`s
/// (RNS step S4b). Sans-io: one [`write_chunk`](Self::write_chunk) =
/// one `RawChannelWriter.write()` (`Buffer.py:231-266`) = ONE
/// message + how many INPUT bytes were processed (the caller advances the input
/// and sends the msg via `Channel::send`). `ChannelException(LINK_NOT_
/// READY)` in python (`:263-266`, return 0/retry) = the driver's decision
/// (`Channel::send`→`NotReady`) — not modelled here.
///
/// EOF in RNS is ALWAYS a separate empty message (`close()` `:268-279`
/// sets `_eof=True` and calls `write(b"")`); during data writes
/// `_eof=False`. → data chunks are always `eof=false`, [`finish`](Self::finish)
/// emits an empty `eof=true`. The `close()` sleep for the RTT = I/O
/// of the driver (sans-io); the pure wire part = this emit.
#[derive(Debug, Clone)]
pub struct RawChannelWriter {
    stream_id: u16,
}

impl RawChannelWriter {
    /// A writer for stream `stream_id` of the channel.
    pub fn new(stream_id: u16) -> Self {
        Self { stream_id }
    }

    /// One write step. Verbatim transcription of `RawChannelWriter.write`
    /// (`Buffer.py:231-261`): clamp to [`MAX_CHUNK_LEN`], the
    /// `COMPRESSION_TRIES` loop (comp_try ∈ {1,2,3}; segment = `chunk_len/
    /// `comp_try`, floor like python `int()`), accept the compression iff
    /// `len(compressed) < MAX_DATA_LEN && < segment_len`. Return:
    /// `(message, processed)` — `processed` = HOW MANY INPUT bytes
    /// were consumed (on successful compression = `segment_len`, NOT `len(compressed)`).
    pub fn write_chunk(&self, input: &[u8]) -> Result<(StreamDataMessage, usize), BufferError> {
        let mut chunk_len = input.len();
        let clamped: &[u8] = if chunk_len > MAX_CHUNK_LEN {
            chunk_len = MAX_CHUNK_LEN;
            &input[..MAX_CHUNK_LEN]
        } else {
            input
        };

        let mut comp_try: u32 = 1;
        let mut comp_success = false;
        let mut compressed_chunk: Vec<u8> = Vec::new();
        let mut segment_len = 0usize;
        // python: `while chunk_len > 32 and comp_try < COMPRESSION_TRIES`
        while chunk_len > 32 && comp_try < COMPRESSION_TRIES {
            segment_len = chunk_len / comp_try as usize; // int(): floor (≥0)
            let candidate = compress_chunk(&clamped[..segment_len])?;
            if candidate.len() < MAX_DATA_LEN && candidate.len() < segment_len {
                compressed_chunk = candidate;
                comp_success = true;
                break;
            }
            comp_try += 1;
        }

        let (data, processed) = if comp_success {
            (compressed_chunk, segment_len)
        } else {
            // python: `bytes(__b[:MAX_DATA_LEN])`, processed = len(chunk)
            let take = clamped.len().min(MAX_DATA_LEN);
            (clamped[..take].to_vec(), take)
        };

        Ok((
            StreamDataMessage {
                stream_id: self.stream_id,
                eof: false,
                compressed: comp_success,
                data,
            },
            processed,
        ))
    }

    /// EOF sentinel: empty message `eof=true, compressed=false`
    /// (`close()`→`_eof=True; write(b"")` → `Buffer.py:278-279`;
    /// `chunk_len=0` ⇒ loop skipped, raw branch with an empty slice).
    pub fn finish(&self) -> StreamDataMessage {
        StreamDataMessage {
            stream_id: self.stream_id,
            eof: true,
            compressed: false,
            data: Vec::new(),
        }
    }
}

/// `RawChannelReader` — reassembly of a byte stream from `StreamDataMessage`s
/// (RNS step S4c). Sans-io: the caller (driver) routes decoded S1-codec
/// `StreamDataMessage` into [`on_message`](Self::on_message), then pulls
/// [`read`](Self::read). **NOT a wire feature** (no bytes are emitted outward;
/// codec bytes are locked by S1, the chunk codec — S4a, writer — S4b) → verification =
/// transcribed invariants of `Buffer.py:150-170` (behavioural
/// interop parity, honest boundary as S2a/S2b).
///
/// **Min layer (not a deviation):** python's `StreamDataMessage.unpack`
/// (`:94-97`) decompresses INLINE on decode, so `_handle_message`
/// sees plaintext already. In Min the S1 codec deliberately does NOT compress → the reader
/// decompresses itself when `compressed` ([`decompress_chunk`]) before
/// extend. Observably identical (the buffer accumulates decompressed bytes).
/// python listener threads → RORO (`on_message`→`Option<available>`),
/// like `Channel::receive`→`Vec` in S2a. Registration of the system msgtype in
/// Channel-registry (`_register_message_type`, MSGTYPE≥0xF000) =
/// the driver's concern / S2 (S4c does not do this).
#[derive(Debug)]
pub struct RawChannelReader {
    stream_id: u16,
    buffer: VecDeque<u8>,
    eof: bool,
}

impl RawChannelReader {
    /// A reader of stream `stream_id`: empty, before EOF.
    pub fn new(stream_id: u16) -> Self {
        Self {
            stream_id,
            buffer: VecDeque::new(),
            eof: false,
        }
    }

    /// Mirror of `_handle_message` (`Buffer.py:150-164`). If the message is
    /// OURS (`stream_id` matched): decompress when `compressed`,
    /// `_buffer.extend(data)`, `eof |= message.eof`, return
    /// `Ok(Some(available_bytes))`. A foreign stream → `Ok(None)` (python
    /// `return False`; the caller routes further/ignores). A broken frame →
    /// `Err` (python's `unpack` would have raised — we do not silently accept).
    ///
    /// Two rejections that upstream does NOT have:
    /// [`DataAfterEof`](BufferError::DataAfterEof) and
    /// [`BufferOverflow`](BufferError::BufferOverflow) — see their docs.
    pub fn on_message(
        &mut self,
        message: &StreamDataMessage,
    ) -> Result<Option<usize>, BufferError> {
        if message.stream_id != self.stream_id {
            return Ok(None);
        }
        // `BUF-ACCEPTS-DATA-AFTER-EOF`: the stream ended before the EOF sentinel.
        // The check runs BEFORE decompression — otherwise a rejected message would still
        // be paid for by decompression (and the bomb guard) at our expense.
        // A repeated empty sentinel is harmless and stays idempotent.
        if self.eof && !message.data.is_empty() {
            return Err(BufferError::DataAfterEof);
        }
        let chunk = if message.compressed {
            decompress_chunk(&message.data)?
        } else {
            message.data.clone()
        };
        // `BUF-READER-BUFFER-UNBOUNDED`: the sum of chunks is bounded the same way
        // as each one individually. The buffer is NOT mutated before the check —
        // otherwise a rejection would leave half a message in the stream.
        if self.buffer.len() + chunk.len() > MAX_BUFFER_LEN {
            return Err(BufferError::BufferOverflow {
                have: self.buffer.len(),
                incoming: chunk.len(),
                limit: MAX_BUFFER_LEN,
            });
        }
        self.buffer.extend(chunk);
        if message.eof {
            self.eof = true;
        }
        Ok(Some(self.buffer.len()))
    }

    /// Mirror of `_read` (`Buffer.py:166-170`): return up to `size` bytes FIFO.
    /// `None` = buffer empty AND not EOF (python would block);
    /// `Some(non-empty)` = data; `Some(empty)` = EOF reached and everything
    /// drained (python `return b"" if ... or self._eof`).
    pub fn read(&mut self, size: usize) -> Option<Vec<u8>> {
        let take = size.min(self.buffer.len());
        let result: Vec<u8> = self.buffer.drain(..take).collect();
        if !result.is_empty() || self.eof {
            Some(result)
        } else {
            None
        }
    }

    /// python `self._eof` — the EOF sentinel has been received.
    pub fn is_eof(&self) -> bool {
        self.eof
    }

    /// How many bytes are available now without blocking.
    pub fn available(&self) -> usize {
        self.buffer.len()
    }
}

/// `RNS.Buffer` static factory (`Buffer.py:297-371`) — parity
/// constructors. python wraps in stdlib `BufferedReader/Writer`
/// (I/O buffering) + registers the channel handler; in sans-io Min
/// the buffering is already inside [`RawChannelReader`], and the handler routing =
/// the driver → the factory is thin (no speculative I/O layer, YAGNI).
pub struct Buffer;

impl Buffer {
    /// `Buffer.create_reader` (`:307`).
    pub fn create_reader(stream_id: u16) -> RawChannelReader {
        RawChannelReader::new(stream_id)
    }

    /// `Buffer.create_writer` (`:331`).
    pub fn create_writer(stream_id: u16) -> RawChannelWriter {
        RawChannelWriter::new(stream_id)
    }

    /// `Buffer.create_bidirectional_buffer` (`:348`): reader@`rx_stream_id`
    /// + writer@`tx_stream_id`.
    pub fn create_bidirectional(
        rx_stream_id: u16,
        tx_stream_id: u16,
    ) -> (RawChannelReader, RawChannelWriter) {
        (
            RawChannelReader::new(rx_stream_id),
            RawChannelWriter::new(tx_stream_id),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_various_sizes() {
        for plain in [
            Vec::new(),
            b"a".to_vec(),
            b"hello reticulum ".repeat(8),
            (0u8..=255).cycle().take(4096).collect::<Vec<_>>(),
            vec![0u8; 8192], // highly compressible
        ] {
            let c = compress_chunk(&plain).expect("compress");
            let back = decompress_chunk(&c).expect("decompress");
            assert_eq!(back, plain, "roundtrip len={}", plain.len());
        }
    }

    #[test]
    fn empty_input_roundtrips() {
        // An empty chunk is still a whole frame: magic, header, empty block.
        let c = compress_chunk(&[]).expect("compress empty");
        assert!(
            !c.is_empty(),
            "a zstd frame of empty input still has a header"
        );
        assert_eq!(
            decompress_chunk(&c).expect("decompress empty"),
            Vec::<u8>::new()
        );
    }

    #[test]
    fn decompression_bomb_rejected() {
        // A chunk that decompresses to > MAX_CHUNK_LEN (zeros compress extremely).
        let bomb_plain = vec![0u8; MAX_CHUNK_LEN * 4];
        let bomb = compress_chunk(&bomb_plain).expect("compress bomb");
        assert!(
            bomb.len() < MAX_CHUNK_LEN,
            "compressed bomb is compact ({} B), decompressed = 4*limit",
            bomb.len()
        );
        // Our encoder declares the size, so the header's window (64 KiB)
        // trips first; a streamed bomb that declares none hits the output
        // limit instead (`tests/buffer_zstd_guard.rs`).
        assert!(matches!(
            decompress_chunk(&bomb),
            Err(BufferError::Decompress(_))
        ));
    }

    #[test]
    fn garbage_input_is_decompress_error() {
        assert!(matches!(
            decompress_chunk(&[0xDE, 0xAD, 0xBE, 0xEF, 0x00]),
            Err(BufferError::Decompress(_))
        ));
    }

    #[test]
    fn exactly_max_chunk_len_accepted() {
        // Boundary: decompressed exactly MAX_CHUNK_LEN — legitimate (not a bomb).
        let plain = vec![7u8; MAX_CHUNK_LEN];
        let c = compress_chunk(&plain).expect("compress");
        assert_eq!(decompress_chunk(&c).expect("decompress"), plain);
    }

    // ── S4b RawChannelWriter ───────────────────────────────────────

    #[test]
    fn s4b_short_input_raw_no_compress() {
        // chunk_len ≤ 32 ⇒ loop skipped ⇒ raw, eof=false.
        let w = RawChannelWriter::new(7);
        let (msg, processed) = w.write_chunk(b"hello").unwrap();
        assert_eq!(msg.stream_id, 7);
        assert!(!msg.compressed);
        assert!(!msg.eof);
        assert_eq!(msg.data, b"hello");
        assert_eq!(processed, 5);
    }

    #[test]
    fn s4b_incompressible_over_max_data_len_is_truncated_raw() {
        // Incompressible (pseudo-random) > MAX_DATA_LEN ⇒ raw,
        // truncated to MAX_DATA_LEN, processed = MAX_DATA_LEN.
        // xorshift64: a multiplicative hash of the index has structure zstd
        // finds (it compressed below the segment), a real PRNG has none.
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let blob: Vec<u8> = (0..2000)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 56) as u8
            })
            .collect();
        let w = RawChannelWriter::new(1);
        let (msg, processed) = w.write_chunk(&blob).unwrap();
        assert!(!msg.compressed, "pseudo-case must not shrink below segment");
        assert_eq!(processed, MAX_DATA_LEN);
        assert_eq!(msg.data.len(), MAX_DATA_LEN);
        assert_eq!(msg.data, &blob[..MAX_DATA_LEN]);
    }

    #[test]
    fn s4b_highly_compressible_takes_compress_path() {
        // Large, highly compressible ⇒ comp_success, processed=segment_len,
        // the data decompresses back into the consumed prefix.
        let plain = vec![0xABu8; 4096];
        let w = RawChannelWriter::new(42);
        let (msg, processed) = w.write_chunk(&plain).unwrap();
        assert!(msg.compressed, "uniform 4 KiB must compress");
        assert!(!msg.eof);
        assert!(msg.data.len() < MAX_DATA_LEN && msg.data.len() < processed);
        // comp_try=1 ⇒ segment = the whole input (4096 ≤ MAX_CHUNK_LEN).
        assert_eq!(processed, 4096);
        assert_eq!(decompress_chunk(&msg.data).unwrap(), plain);
    }

    #[test]
    fn s4b_over_max_chunk_len_clamped() {
        // Input > MAX_CHUNK_LEN ⇒ only the first MAX_CHUNK_LEN is considered
        // (processed ≤ MAX_CHUNK_LEN).
        let plain = vec![0u8; MAX_CHUNK_LEN + 5000];
        let w = RawChannelWriter::new(3);
        let (msg, processed) = w.write_chunk(&plain).unwrap();
        assert!(msg.compressed);
        assert!(processed <= MAX_CHUNK_LEN, "clamp: processed={processed}");
        assert_eq!(decompress_chunk(&msg.data).unwrap(), vec![0u8; processed]);
    }

    #[test]
    fn s4b_finish_emits_empty_eof_sentinel() {
        let w = RawChannelWriter::new(9);
        let eof = w.finish();
        assert_eq!(eof.stream_id, 9);
        assert!(eof.eof);
        assert!(!eof.compressed);
        assert!(eof.data.is_empty());
    }

    #[test]
    fn s4b_stream_loop_reconstructs_original() {
        // Drive write_chunk in a loop (like BufferedWriter) + per-message
        // decompression ⇒ the original stream is restored byte for byte.
        let original: Vec<u8> = (0..50_000u32).map(|i| (i % 251) as u8).collect();
        let w = RawChannelWriter::new(5);
        let mut cursor = 0usize;
        let mut reassembled: Vec<u8> = Vec::new();
        while cursor < original.len() {
            let (msg, processed) = w.write_chunk(&original[cursor..]).unwrap();
            assert!(processed > 0, "progress is required");
            let piece = if msg.compressed {
                decompress_chunk(&msg.data).unwrap()
            } else {
                msg.data.clone()
            };
            assert_eq!(piece.len(), processed, "decompressed = absorbed prefix");
            reassembled.extend_from_slice(&piece);
            cursor += processed;
        }
        assert_eq!(reassembled, original);
    }

    // ── S4c RawChannelReader / Buffer factory ──────────────────────

    #[test]
    fn s4c_foreign_stream_id_ignored() {
        // python `_handle_message`: stream_id != self._stream_id → False.
        let mut r = RawChannelReader::new(7);
        let other = StreamDataMessage {
            stream_id: 9,
            eof: false,
            compressed: false,
            data: b"x".to_vec(),
        };
        assert_eq!(r.on_message(&other).unwrap(), None);
        assert_eq!(r.available(), 0);
        assert!(!r.is_eof());
    }

    #[test]
    fn s4c_uncompressed_extends_buffer() {
        let mut r = RawChannelReader::new(7);
        let m = StreamDataMessage {
            stream_id: 7,
            eof: false,
            compressed: false,
            data: b"hello".to_vec(),
        };
        assert_eq!(r.on_message(&m).unwrap(), Some(5));
        assert_eq!(r.read(5), Some(b"hello".to_vec()));
    }

    #[test]
    fn s4c_compressed_message_is_decompressed_into_buffer() {
        // Min layer: the reader decompresses itself when compressed.
        let plain = vec![0xCDu8; 4096];
        let m = StreamDataMessage {
            stream_id: 1,
            eof: false,
            compressed: true,
            data: compress_chunk(&plain).unwrap(),
        };
        let mut r = RawChannelReader::new(1);
        assert_eq!(r.on_message(&m).unwrap(), Some(4096));
        assert_eq!(r.read(usize::MAX), Some(plain));
    }

    #[test]
    fn s4c_read_blocks_then_eof_drains_empty() {
        // python `_read`: empty AND not eof → None; eof → b"" (not None).
        let mut r = RawChannelReader::new(2);
        assert_eq!(r.read(16), None, "no data, not eof → would-block (None)");
        let eof = StreamDataMessage {
            stream_id: 2,
            eof: true,
            compressed: false,
            data: Vec::new(),
        };
        assert_eq!(r.on_message(&eof).unwrap(), Some(0));
        assert!(r.is_eof());
        assert_eq!(r.read(16), Some(Vec::new()), "eof, drained → Some(empty)");
    }

    #[test]
    fn s4c_partial_reads_preserve_fifo_order() {
        let mut r = RawChannelReader::new(0);
        let m = StreamDataMessage {
            stream_id: 0,
            eof: false,
            compressed: false,
            data: b"abcdefgh".to_vec(),
        };
        r.on_message(&m).unwrap();
        assert_eq!(r.read(3), Some(b"abc".to_vec()));
        assert_eq!(r.read(2), Some(b"de".to_vec()));
        assert_eq!(r.read(100), Some(b"fgh".to_vec()));
        assert_eq!(r.read(1), None, "drained, not eof → None");
    }

    #[test]
    fn s4c_corrupt_compressed_payload_is_error() {
        let mut r = RawChannelReader::new(4);
        let bad = StreamDataMessage {
            stream_id: 4,
            eof: false,
            compressed: true,
            data: vec![0xDE, 0xAD, 0xBE, 0xEF],
        };
        assert!(matches!(
            r.on_message(&bad),
            Err(BufferError::Decompress(_))
        ));
    }

    #[test]
    fn s4c_writer_reader_full_roundtrip() {
        // End-to-end behavioural contract of Buffer: writer (S4b) →
        // per-message → reader (S4c, decompress inside) → source
        // byte for byte. This is the user-facing invariant of file transfer.
        let original: Vec<u8> = (0..60_000u32)
            .map(|i| ((i * 7 + i / 13) % 256) as u8)
            .collect();
        let (mut reader, writer) = Buffer::create_bidirectional(11, 11);
        let mut cursor = 0usize;
        while cursor < original.len() {
            let (msg, processed) = writer.write_chunk(&original[cursor..]).unwrap();
            assert!(reader.on_message(&msg).unwrap().is_some());
            cursor += processed;
        }
        reader.on_message(&writer.finish()).unwrap();
        assert!(reader.is_eof());
        let got = reader.read(usize::MAX).unwrap();
        assert_eq!(got, original, "writer↔reader round-trip byte-for-byte");
    }

    // ────────────── BUF-ACCEPTS-DATA-AFTER-EOF ──────────────────────

    /// The EOF sentinel closes the stream. Before the fix, `_handle_message` appended
    /// to the same buffer after it, so one `stream_id` merged two
    /// streams, and the reader could not tell the tail of the first from the start of the second.
    #[test]
    fn s4c_data_after_eof_is_rejected() {
        let mut r = RawChannelReader::new(3);
        let data = |eof: bool, body: &[u8]| StreamDataMessage {
            stream_id: 3,
            eof,
            compressed: false,
            data: body.to_vec(),
        };
        assert_eq!(r.on_message(&data(false, b"first")).unwrap(), Some(5));
        assert_eq!(r.on_message(&data(true, b"")).unwrap(), Some(5));
        assert!(r.is_eof(), "note: sentinel was indeed accepted");

        // A tail after EOF — a rejection, and the buffer did NOT grow from it.
        assert_eq!(
            r.on_message(&data(false, b"second")),
            Err(BufferError::DataAfterEof)
        );
        assert_eq!(r.available(), 5, "rejected data must not reach the buffer");
        // A compressed tail is rejected there too — before decompression.
        let packed = compress_chunk(b"second").unwrap();
        assert_eq!(
            r.on_message(&StreamDataMessage {
                stream_id: 3,
                eof: false,
                compressed: true,
                data: packed,
            }),
            Err(BufferError::DataAfterEof)
        );
        // A repeated EMPTY sentinel is harmless: the network duplicates frames.
        assert_eq!(r.on_message(&data(true, b"")).unwrap(), Some(5));
        assert_eq!(r.read(usize::MAX), Some(b"first".to_vec()));
    }

    // ────────────── BUF-READER-BUFFER-UNBOUNDED ─────────────────────

    /// MEASUREMENT: how much unread data a peer can put into the node's memory. The scene
    /// is one — "the reader does not read"; the difference between the arms is only the ceiling.
    #[test]
    fn s4c_reader_buffer_is_capped_between_messages() {
        /// Messages in the stream — four times more than fit into the ceiling.
        const FLOOD: usize = (MAX_BUFFER_LEN / MAX_CHUNK_LEN) * 4;

        let mut r = RawChannelReader::new(1);
        let body = vec![0x5Au8; MAX_CHUNK_LEN];
        let msg = StreamDataMessage {
            stream_id: 1,
            eof: false,
            compressed: false,
            data: body,
        };
        let (mut accepted, mut refused) = (0usize, 0usize);
        for _ in 0..FLOOD {
            match r.on_message(&msg) {
                Ok(Some(_)) => accepted += 1,
                Err(BufferError::BufferOverflow { .. }) => refused += 1,
                other => panic!("unexpected outcome: {other:?}"),
            }
        }
        assert_eq!(accepted + refused, FLOOD, "note: fed {FLOOD}");
        // Counterfactual — the same stream without the ceiling: upstream would have accepted ALL.
        assert_eq!(
            FLOOD * MAX_CHUNK_LEN,
            MAX_BUFFER_LEN * 4,
            "BEFORE: 4 MiB of unread data across {FLOOD} messages"
        );
        assert_eq!(accepted, MAX_BUFFER_LEN / MAX_CHUNK_LEN);
        assert_eq!(r.available(), MAX_BUFFER_LEN, "AFTER: exactly the ceiling");

        // The ceiling is back-pressure, not the death of the stream: the reader took
        // the bytes, and there is room again.
        assert_eq!(r.read(MAX_CHUNK_LEN).map(|v| v.len()), Some(MAX_CHUNK_LEN));
        assert_eq!(r.on_message(&msg).unwrap(), Some(MAX_BUFFER_LEN));
    }

    #[test]
    fn s4c_factory_constructs_expected_stream_ids() {
        let _rd = Buffer::create_reader(3);
        let _wr = Buffer::create_writer(8);
        let (rd, _wr2) = Buffer::create_bidirectional(1, 2);
        // reader@1 ignores the message for stream 2 (the writer side).
        let mut rd = rd;
        let m = StreamDataMessage {
            stream_id: 2,
            eof: false,
            compressed: false,
            data: b"z".to_vec(),
        };
        assert_eq!(rd.on_message(&m).unwrap(), None);
    }
}
