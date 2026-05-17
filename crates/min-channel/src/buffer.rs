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

use min_packet::channel::StreamDataMessage;
use thiserror::Error;

/// `RawChannelWriter.MAX_CHUNK_LEN = 1024*16` (`Buffer.py:216`). Лимит
/// разжатого чанка (decompression-bomb guard).
pub const MAX_CHUNK_LEN: usize = 1024 * 16;

/// `RawChannelWriter.COMPRESSION_TRIES = 4` (`Buffer.py:217`).
pub const COMPRESSION_TRIES: u32 = 4;

/// `StreamDataMessage.MAX_DATA_LEN` (`Buffer.py:57`) = `Link.MDU - OVERHEAD`.
/// **Запинено из РЕАЛЬНОГО python-rns runtime** (`Link.MDU=431`,
/// `OVERHEAD=2+6=8`, дефолтный `Reticulum.MTU=500` — совпадает с
/// `min_packet::RNS_MTU`). КЛЮЧЕВОЕ: `RawChannelWriter.write`
/// (`Buffer.py:245,255`) гейтит сжатие/обрезку по ЭТОЙ фикс.
/// class-константе, НЕ по per-link `channel.mdu` (python НЕ
/// пересчитывает `MAX_DATA_LEN` под линк) → chunking-решение
/// детерминировано двумя константами (этой + [`MAX_CHUNK_LEN`]) ⇒
/// byte-exact достижим. Не-выводимо из кода Min — anchor S4b
/// (advisor #1: запинить до транскрипции).
pub const MAX_DATA_LEN: usize = 423;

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

/// `RawChannelWriter` — нарезка байт-потока в `StreamDataMessage`'ы
/// (RNS-Шаг S4b). Sans-io: один [`write_chunk`](Self::write_chunk) =
/// один `RawChannelWriter.write()` (`Buffer.py:231-266`) = ОДНО
/// сообщение + сколько ВХОДНЫХ байт обработано (caller сдвигает вход
/// и шлёт msg через `Channel::send`). `ChannelException(LINK_NOT_
/// READY)` в python (`:263-266`, вернуть 0/повтор) = решение драйвера
/// (`Channel::send`→`NotReady`) — здесь не моделируется.
///
/// EOF в RNS — ВСЕГДА отдельное пустое сообщение (`close()` `:268-279`
/// ставит `_eof=True` и зовёт `write(b"")`); во время data-записей
/// `_eof=False`. → data-чанки всегда `eof=false`, [`finish`](Self::
/// finish) эмитит пустой `eof=true`. `close()`-sleep по RTT = I/O
/// драйвера (sans-io), чистая wire-часть = этот эмит.
#[derive(Debug, Clone)]
pub struct RawChannelWriter {
    stream_id: u16,
}

impl RawChannelWriter {
    pub fn new(stream_id: u16) -> Self {
        Self { stream_id }
    }

    /// Один шаг записи. Дословный транскрипт `RawChannelWriter.write`
    /// (`Buffer.py:231-261`): клемп до [`MAX_CHUNK_LEN`], петля
    /// `COMPRESSION_TRIES` (comp_try ∈ {1,2,3}; сегмент = `chunk_len/
    /// comp_try`, floor как python `int()`), приём сжатия iff
    /// `len(compressed) < MAX_DATA_LEN && < segment_len`. Возврат:
    /// `(сообщение, processed)` — `processed` = СКОЛЬКО ВХОДНЫХ байт
    /// поглощено (на успехе сжатия = `segment_len`, НЕ `len(compressed)`).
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

    /// EOF-сентинел: пустое сообщение `eof=true, compressed=false`
    /// (`close()`→`_eof=True; write(b"")` → `Buffer.py:278-279`;
    /// `chunk_len=0` ⇒ петля пропущена, raw-ветка с пустым срезом).
    pub fn finish(&self) -> StreamDataMessage {
        StreamDataMessage {
            stream_id: self.stream_id,
            eof: true,
            compressed: false,
            data: Vec::new(),
        }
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

    // ── S4b RawChannelWriter ───────────────────────────────────────

    #[test]
    fn s4b_short_input_raw_no_compress() {
        // chunk_len ≤ 32 ⇒ петля пропущена ⇒ raw, eof=false.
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
        // Несжимаемый (псевдо-случайный) > MAX_DATA_LEN ⇒ raw,
        // обрезан до MAX_DATA_LEN, processed = MAX_DATA_LEN.
        let blob: Vec<u8> = (0..2000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        let w = RawChannelWriter::new(1);
        let (msg, processed) = w.write_chunk(&blob).unwrap();
        assert!(!msg.compressed, "псевдо-случай не должен ужаться < segment");
        assert_eq!(processed, MAX_DATA_LEN);
        assert_eq!(msg.data.len(), MAX_DATA_LEN);
        assert_eq!(msg.data, &blob[..MAX_DATA_LEN]);
    }

    #[test]
    fn s4b_highly_compressible_takes_compress_path() {
        // Большой высоко-сжимаемый ⇒ comp_success, processed=segment_len,
        // данные разжимаются обратно в поглощённый префикс.
        let plain = vec![0xABu8; 4096];
        let w = RawChannelWriter::new(42);
        let (msg, processed) = w.write_chunk(&plain).unwrap();
        assert!(msg.compressed, "однородный 4 КиБ обязан сжаться");
        assert!(!msg.eof);
        assert!(msg.data.len() < MAX_DATA_LEN && msg.data.len() < processed);
        // comp_try=1 ⇒ segment = весь вход (4096 ≤ MAX_CHUNK_LEN).
        assert_eq!(processed, 4096);
        assert_eq!(decompress_chunk(&msg.data).unwrap(), plain);
    }

    #[test]
    fn s4b_over_max_chunk_len_clamped() {
        // Вход > MAX_CHUNK_LEN ⇒ рассматривается только первый MAX_CHUNK_LEN
        // (processed ≤ MAX_CHUNK_LEN).
        let plain = vec![0u8; MAX_CHUNK_LEN + 5000];
        let w = RawChannelWriter::new(3);
        let (msg, processed) = w.write_chunk(&plain).unwrap();
        assert!(msg.compressed);
        assert!(processed <= MAX_CHUNK_LEN, "клемп: processed={processed}");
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
        // Драйв write_chunk в петле (как BufferedWriter) + per-message
        // де-компрессия ⇒ исходный поток восстановлен байт-в-байт.
        let original: Vec<u8> = (0..50_000u32).map(|i| (i % 251) as u8).collect();
        let w = RawChannelWriter::new(5);
        let mut cursor = 0usize;
        let mut reassembled: Vec<u8> = Vec::new();
        while cursor < original.len() {
            let (msg, processed) = w.write_chunk(&original[cursor..]).unwrap();
            assert!(processed > 0, "прогресс обязателен");
            let piece = if msg.compressed {
                decompress_chunk(&msg.data).unwrap()
            } else {
                msg.data.clone()
            };
            assert_eq!(piece.len(), processed, "разжатое = поглощённый префикс");
            reassembled.extend_from_slice(&piece);
            cursor += processed;
        }
        assert_eq!(reassembled, original);
    }
}
