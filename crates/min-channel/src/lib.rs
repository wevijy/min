// SPDX-License-Identifier: Apache-2.0
//! `min-channel` — надёжная двунаправленная доставка сообщений поверх Link
//! (RNS `Channel`). Reference: `python-rns/RNS/Channel.py`.
//!
//! **Архитектура — sans-io** (идиома quinn-proto/rustls/h2): ядро НЕ
//! делает I/O и не знает про async; принимает байты/события, отдаёт
//! решения + дедлайны. Драйвер (в S3 — async `node_loop`) гоняет I/O и
//! зовёт sync-методы + `tick(now)`. Это НЕ порт python-threading
//! (`threading.RLock`/callback-нити в `Channel.py` — артефакт Python).
//!
//! Slice S2a (этот коммит): **receive-only** — decode Envelope (codec из
//! `min-packet`, S1, golden-locked), `rx_ring` ordered-emplace + dedup +
//! wrap-around (seq mod 0x10000) + contiguous in-order delivery +
//! window-overflow drop. Send/window/retry/adaptive = S2b/S2c (carry).
//!
//! S2a — **НЕ wire-фича** (байты наружу не эмитятся; Envelope-байты уже
//! byte-exact в S1). Верификация = unit-тесты, транскрибирующие решающие
//! правила `Channel.py` дословно (cited) — поведенческий interop-паритет,
//! честная граница как SEC-1 at-rest «logic-locked, не wire».
//!
//! Модуль [`buffer`] (S4) — bz2 chunk-примитивы поверх Channel (RNS
//! `Buffer.py`). S4a: compress/decompress — **wire-фича** (bz2-байты
//! едут на проводе) → byte-exact golden vs РЕАЛЬНОГО python-rns
//! (backend `libbz2-rs-sys` = pure-Rust порт libbz2, НЕ C; bit-parity
//! доказана golden 6/6). Chunk-алгоритм/reader = S4b/S4c (carry).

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
