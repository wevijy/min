//! RNS `Buffer` — bz2 chunk-примитивы (RNS-Шаг S4a).
//!
//! Reference: `python-rns/RNS/Buffer.py`:
//! - `RawChannelWriter.write` (:243): `bz2.compress(__b[:n])` — libbz2 с
//!   `compresslevel=9` (дефолт `bz2.compress`, проверено `inspect.
//!   signature`). Чанк-алгоритм (`COMPRESSION_TRIES`-петля, `MAX_CHUNK_
//!   LEN`-клемп) = S4b (carry).
//! - `StreamDataMessage.unpack` (:94-97): `BZ2Decompressor().decompress(
//!   data, max_length=RawChannelWriter.MAX_CHUNK_LEN)`; затем
//!   `if not decompressor.eof: raise IOError("Decompressed buffer chunk
//!   exceeds maximum legitimate size")` — decompression-bomb guard.
//!
//! **S4a-скоуп: ТОЛЬКО `compress_chunk`/`decompress_chunk` + bomb-guard.**
//! Reassembly reader'а (`RawChannelReader`) и chunk-алгоритм writer'а =
//! S4b/S4c. **Wire-фича** (bz2-байты едут поверх Channel) → byte-exact
//! golden vs РЕАЛЬНОГО python-rns: `tests/interop/buffer_vectors.json`
//! (проектный wire red-line).
//!
//! **Backend (verified `cargo tree`):** `bzip2`=0.6 → `libbz2-rs-sys`
//! — **pure-Rust порт libbz2, НЕ C `bzip2-sys`**. Порт таргетит
//! bit-parity с C libbz2; байт-идентичность с python-rns `bz2.
//! compress` level-9 доказана ЭМПИРИЧЕСКИ golden-red-line (6/6 incl.
//! empty-stream). Гарантия = «порт + golden-gate» (не «буквально та
//! же C»); риск низкий, hardening-рычаг (version-pin + расширение
//! golden-корпуса) документирован как carry [RNS-C2-S4a]. User-
//! решение 2026-05-17: оставить pure-Rust (ноль C/NDK для Android).

use std::io::{Read, Write};

use thiserror::Error;

/// `RawChannelWriter.MAX_CHUNK_LEN = 1024*16` (`Buffer.py:216`). Лимит
/// разжатого чанка (decompression-bomb guard).
pub const MAX_CHUNK_LEN: usize = 1024 * 16;

/// `RawChannelWriter.COMPRESSION_TRIES = 4` (`Buffer.py:217`). Использует
/// chunk-алгоритм writer'а — S4b (здесь экспортируется как зафиксированная
/// константа протокола).
pub const COMPRESSION_TRIES: u32 = 4;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BufferError {
    #[error("bz2 compress failed: {0}")]
    Compress(String),
    #[error("bz2 decompress failed: {0}")]
    Decompress(String),
    /// Зеркало `Buffer.py:97` `raise IOError("Decompressed buffer chunk
    /// exceeds maximum legitimate size")`.
    #[error("decompressed buffer chunk exceeds maximum legitimate size")]
    ChunkTooLarge,
}

/// bz2-сжать чанк. Эквивалент `bz2.compress(data)` из `Buffer.py:243`
/// (`compresslevel=9`). Backend `libbz2-rs-sys` (pure-Rust порт);
/// байт-идентичность с python-rns C libbz2 level-9 — golden-locked
/// (проектный red-line, эмпирически 6/6).
pub fn compress_chunk(data: &[u8]) -> Result<Vec<u8>, BufferError> {
    let mut enc = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::new(9));
    enc.write_all(data)
        .map_err(|e| BufferError::Compress(e.to_string()))?;
    enc.finish().map_err(|e| BufferError::Compress(e.to_string()))
}

/// bz2-распаковать чанк с decompression-bomb guard'ом. Зеркало
/// `StreamDataMessage.unpack` (`Buffer.py:94-97`): отдать ≤
/// [`MAX_CHUNK_LEN`] байт; если поток продолжается за лимитом —
/// [`BufferError::ChunkTooLarge`] (python `if not decompressor.eof`).
///
/// Честная граница: python проверяет ровно `decompressor.eof`; мы
/// отвергаем строго `> MAX_CHUNK_LEN` (легитимный writer всегда жмёт
/// ≤ `MAX_CHUNK_LEN` входа → разжатый чанк ≤ лимита; security-намерение
/// bomb-guard сохранено дословно).
pub fn decompress_chunk(data: &[u8]) -> Result<Vec<u8>, BufferError> {
    let mut dec = bzip2::read::BzDecoder::new(data);
    let mut out = vec![0u8; MAX_CHUNK_LEN];
    let mut filled = 0;
    while filled < MAX_CHUNK_LEN {
        match dec.read(&mut out[filled..]) {
            Ok(0) => break, // stream EOF в пределах лимита — легитимно
            Ok(n) => filled += n,
            Err(e) => return Err(BufferError::Decompress(e.to_string())),
        }
    }
    out.truncate(filled);
    // python: `decompressor.eof` обязан быть True. Если поток ещё отдаёт
    // байты сверх лимита → bomb-guard (`Buffer.py:97`).
    let mut probe = [0u8; 1];
    match dec.read(&mut probe) {
        Ok(0) => Ok(out),
        Ok(_) => Err(BufferError::ChunkTooLarge),
        Err(e) => Err(BufferError::Decompress(e.to_string())),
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
            vec![0u8; 8192], // высоко сжимаемый
        ] {
            let c = compress_chunk(&plain).expect("compress");
            let back = decompress_chunk(&c).expect("decompress");
            assert_eq!(back, plain, "roundtrip len={}", plain.len());
        }
    }

    #[test]
    fn empty_input_roundtrips() {
        // python `bz2.compress(b"")` — валидный пустой bz2-поток.
        let c = compress_chunk(&[]).expect("compress empty");
        assert!(!c.is_empty(), "bz2 пустого входа всё равно имеет header/footer");
        assert_eq!(decompress_chunk(&c).expect("decompress empty"), Vec::<u8>::new());
    }

    #[test]
    fn decompression_bomb_rejected() {
        // Чанк, разжимающийся в > MAX_CHUNK_LEN (нули жмутся экстремально).
        let bomb_plain = vec![0u8; MAX_CHUNK_LEN * 4];
        let bomb = compress_chunk(&bomb_plain).expect("compress bomb");
        assert!(
            bomb.len() < MAX_CHUNK_LEN,
            "сжатый bomb компактен ({} B), разжатый = 4*лимит",
            bomb.len()
        );
        assert_eq!(decompress_chunk(&bomb), Err(BufferError::ChunkTooLarge));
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
        // Граница: разжатый ровно MAX_CHUNK_LEN — легитимен (не bomb).
        let plain = vec![7u8; MAX_CHUNK_LEN];
        let c = compress_chunk(&plain).expect("compress");
        assert_eq!(decompress_chunk(&c).expect("decompress"), plain);
    }
}
