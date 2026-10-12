// SPDX-License-Identifier: Apache-2.0
//! `min-channel` — reliable bidirectional message delivery on top of Link
//! (RNS `Channel`). Reference: `python-rns/RNS/Channel.py`.
//!
//! **Architecture — sans-io** (the quinn-proto/rustls/h2 idiom): the core does NOT
//! do I/O and knows nothing about async; it accepts bytes/events and returns
//! decisions + deadlines. The driver (in S3 — the async `node_loop`) runs the I/O and
//! calls the sync methods + `tick(now)`. This is NOT a port of python threading
//! (`threading.RLock`/callback threads in `Channel.py` — a Python artifact).
//!
//! Slice S2a (this commit): **receive-only** — decode Envelope (the codec from
//! `min-packet`, S1, golden-locked), `rx_ring` ordered-emplace + dedup +
//! wrap-around (seq mod 0x10000) + contiguous in-order delivery +
//! window-overflow drop. Send/window/retry/adaptive = S2b/S2c (carry).
//!
//! S2a — **NOT a wire feature** (no bytes are emitted outward; the Envelope bytes are already
//! byte-exact in S1). Verification = unit tests transcribing the deciding
//! rules of `Channel.py` verbatim (cited) — behavioural interop parity,
//! honest boundary like SEC-1 at-rest "logic-locked, not wire".
//!
//! Module [`buffer`] (S4) — bz2 chunk primitives on top of the Channel (RNS
//! `Buffer.py`). S4a: compress/decompress — **wire feature** (bz2 bytes
//! travel on the wire) → byte-exact golden vs the REAL python-rns
//! (backend `libbz2-rs-sys` = pure-Rust port of libbz2, NOT C; bit-parity
//! proven by golden 6/6). Chunk algorithm/reader = S4b/S4c (carry).

#![warn(missing_docs)]

pub mod buffer;
mod channel;
mod message;
mod outlet;

pub use buffer::{
    compress_chunk, decompress_chunk, Buffer, BufferError, RawChannelReader, RawChannelWriter,
    COMPRESSION_TRIES, MAX_CHUNK_LEN, MAX_DATA_LEN,
};
pub use channel::{
    Channel, ChannelError, ChannelEvent, RetryExhaustedAction, MAX_TRIES, SEQ_MAX, SEQ_MODULUS,
    WINDOW, WINDOW_MAX, WINDOW_MAX_SLOW, WINDOW_MIN,
};
pub use message::ChannelMessage;
pub use outlet::{ChannelOutlet, MessageState, PacketId};
