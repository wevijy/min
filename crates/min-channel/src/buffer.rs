// SPDX-License-Identifier: Apache-2.0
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
//! golden-корпуса) — задача `RNS-C2-S4a-BZ2-PIN`. User-
//! решение 2026-05-17: оставить pure-Rust (ноль C/NDK для Android).

use std::collections::VecDeque;
use std::io::{Read, Write};

use min_packet::channel::StreamDataMessage;
use thiserror::Error;

/// `RawChannelWriter.MAX_CHUNK_LEN = 1024*16` (`Buffer.py:216`). Лимит
/// разжатого чанка (decompression-bomb guard).
pub const MAX_CHUNK_LEN: usize = 1024 * 16;

/// `RawChannelWriter.COMPRESSION_TRIES = 4` (`Buffer.py:217`).
pub const COMPRESSION_TRIES: u32 = 4;

/// Потолок нечитанных байт в [`RawChannelReader`]
/// (`BUF-READER-BUFFER-UNBOUNDED`; у upstream'а нет).
///
/// Пер-сообщенческий страж бомбы ([`MAX_CHUNK_LEN`]) ограничивает ОДИН
/// чанк и ничего не говорит про их СУММУ: `_handle_message`
/// (`Buffer.py:150-164`) в цикле делает `_buffer.extend(...)`, а
/// back-pressure у python приходит из блокирующего `BufferedReader` на
/// другом конце — механизма, которого у sans-io ядра нет по построению.
/// Пир, который просто не читает, набивал этим память узла без предела.
///
/// 64 чанка потолка: writer нарезает поток по [`MAX_CHUNK_LEN`], так что
/// это ровно 64 сообщения, которые читатель не забрал.
pub const MAX_BUFFER_LEN: usize = MAX_CHUNK_LEN * 64;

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
    /// `BUF-ACCEPTS-DATA-AFTER-EOF`: сообщение с данными пришло ПОСЛЕ
    /// EOF-сентинела этого потока. У upstream'а такого отказа нет —
    /// `_handle_message` дописывает в буфер и после `_eof`, то есть один
    /// stream_id склеивает два потока (stream confusion).
    #[error("stream data received after EOF")]
    DataAfterEof,
    /// `BUF-READER-BUFFER-UNBOUNDED`: непрочитанное превысило
    /// [`MAX_BUFFER_LEN`]. Читатель не забирает байты, а писатель шлёт.
    #[error("reader buffer overflow: {have} + {incoming} > {limit}")]
    BufferOverflow {
        have: usize,
        incoming: usize,
        limit: usize,
    },
}

/// bz2-сжать чанк. Эквивалент `bz2.compress(data)` из `Buffer.py:243`
/// (`compresslevel=9`). Backend `libbz2-rs-sys` (pure-Rust порт);
/// байт-идентичность с python-rns C libbz2 level-9 — golden-locked
/// (проектный red-line, эмпирически 6/6).
pub fn compress_chunk(data: &[u8]) -> Result<Vec<u8>, BufferError> {
    let mut enc = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::new(9));
    enc.write_all(data)
        .map_err(|e| BufferError::Compress(e.to_string()))?;
    enc.finish()
        .map_err(|e| BufferError::Compress(e.to_string()))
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

/// `RawChannelReader` — пере-сборка байт-потока из `StreamDataMessage`'ей
/// (RNS-Шаг S4c). Sans-io: caller (драйвер) роутит декодированные S1-codec
/// `StreamDataMessage` в [`on_message`](Self::on_message), затем тянет
/// [`read`](Self::read). **НЕ wire-фича** (наружу байты не эмитятся;
/// codec-байты залочены S1, bz2 — S4a, writer — S4b) → верификация =
/// транскрибированные инварианты `Buffer.py:150-170` (поведенческий
/// interop-паритет, честная граница как S2a/S2b).
///
/// **Min-слойка (не девиация):** python `StreamDataMessage.unpack`
/// (`:94-97`) декомпрессит ИНЛАЙН при декоде, поэтому `_handle_message`
/// видит уже plaintext. В Min S1-codec намеренно НЕ жмёт → reader
/// декомпрессит сам при `compressed` ([`decompress_chunk`]) перед
/// extend. Наблюдаемо идентично (буфер копит распакованные байты).
/// python listener-нити → RORO (`on_message`→`Option<доступно>`),
/// как `Channel::receive`→`Vec` в S2a. Регистрация system-msgtype в
/// Channel-registry (`_register_message_type`, MSGTYPE≥0xF000) =
/// концерн драйвера/S2 (S4c этого не делает).
#[derive(Debug)]
pub struct RawChannelReader {
    stream_id: u16,
    buffer: VecDeque<u8>,
    eof: bool,
}

impl RawChannelReader {
    pub fn new(stream_id: u16) -> Self {
        Self {
            stream_id,
            buffer: VecDeque::new(),
            eof: false,
        }
    }

    /// Зеркало `_handle_message` (`Buffer.py:150-164`). Если сообщение
    /// НАШЕ (`stream_id` совпал): декомпрессить при `compressed`,
    /// `_buffer.extend(data)`, `eof |= message.eof`, вернуть
    /// `Ok(Some(доступно_байт))`. Чужой stream → `Ok(None)` (python
    /// `return False`; caller роутит дальше/игнор). Битый bz2 →
    /// `Err` (python `unpack` кинул бы — мы не молча принимаем).
    ///
    /// Два отказа, которых у upstream'а НЕТ:
    /// [`DataAfterEof`](BufferError::DataAfterEof) и
    /// [`BufferOverflow`](BufferError::BufferOverflow) — см. их доки.
    pub fn on_message(
        &mut self,
        message: &StreamDataMessage,
    ) -> Result<Option<usize>, BufferError> {
        if message.stream_id != self.stream_id {
            return Ok(None);
        }
        // `BUF-ACCEPTS-DATA-AFTER-EOF`: до EOF-сентинела поток кончился.
        // Проверка ДО декомпрессии — иначе отвергнутое сообщение всё равно
        // оплачивалось бы разжатием (и bomb-guard'ом) за наш счёт.
        // Повторный пустой сентинел безвреден и остаётся идемпотентным.
        if self.eof && !message.data.is_empty() {
            return Err(BufferError::DataAfterEof);
        }
        let chunk = if message.compressed {
            decompress_chunk(&message.data)?
        } else {
            message.data.clone()
        };
        // `BUF-READER-BUFFER-UNBOUNDED`: сумма чанков ограничена так же,
        // как каждый по отдельности. Буфер НЕ мутируем до проверки —
        // иначе отказ оставлял бы половину сообщения в потоке.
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

    /// Зеркало `_read` (`Buffer.py:166-170`): отдать до `size` байт FIFO.
    /// `None` = буфер пуст И не EOF (python заблокировался бы);
    /// `Some(непустой)` = данные; `Some(пустой)` = EOF достигнут и всё
    /// дренировано (python `return b"" if ... or self._eof`).
    pub fn read(&mut self, size: usize) -> Option<Vec<u8>> {
        let take = size.min(self.buffer.len());
        let result: Vec<u8> = self.buffer.drain(..take).collect();
        if !result.is_empty() || self.eof {
            Some(result)
        } else {
            None
        }
    }

    /// python `self._eof` — EOF-сентинел получен.
    pub fn is_eof(&self) -> bool {
        self.eof
    }

    /// Сколько байт сейчас доступно без блокировки.
    pub fn available(&self) -> usize {
        self.buffer.len()
    }
}

/// `RNS.Buffer` static factory (`Buffer.py:297-371`) — парити-
/// конструкторы. python оборачивает в stdlib `BufferedReader/Writer`
/// (io-буферизация) + регистрирует channel-handler; в sans-io Min
/// буферизация уже внутри [`RawChannelReader`], handler-роутинг =
/// драйвер → факторка тонкая (без спекулятивного io-слоя, YAGNI).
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
        assert!(
            !c.is_empty(),
            "bz2 пустого входа всё равно имеет header/footer"
        );
        assert_eq!(
            decompress_chunk(&c).expect("decompress empty"),
            Vec::<u8>::new()
        );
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
        let blob: Vec<u8> = (0..2000u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
            .collect();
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
        // Min-слойка: reader сам декомпрессит при compressed.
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
        // python `_read`: пусто И не eof → None; eof → b"" (не None).
        let mut r = RawChannelReader::new(2);
        assert_eq!(r.read(16), None, "нет данных, не eof → would-block (None)");
        let eof = StreamDataMessage {
            stream_id: 2,
            eof: true,
            compressed: false,
            data: Vec::new(),
        };
        assert_eq!(r.on_message(&eof).unwrap(), Some(0));
        assert!(r.is_eof());
        assert_eq!(
            r.read(16),
            Some(Vec::new()),
            "eof, дренировано → Some(empty)"
        );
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
        assert_eq!(r.read(1), None, "осушено, не eof → None");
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
        // Сквозной поведенческий контракт Buffer: writer (S4b) →
        // per-message → reader (S4c, decompress внутри) → исходник
        // байт-в-байт. Это и есть user-facing инвариант file-transfer.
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
        assert_eq!(got, original, "writer↔reader round-trip байт-в-байт");
    }

    // ────────────── BUF-ACCEPTS-DATA-AFTER-EOF ──────────────────────

    /// EOF-сентинел закрывает поток. До правки `_handle_message` дописывал
    /// в тот же буфер и после него, то есть один `stream_id` склеивал два
    /// потока, а читатель не мог отличить хвост первого от начала второго.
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
        assert!(r.is_eof(), "справка: сентинел действительно принят");

        // Хвост после EOF — отказ, и буфер от него НЕ вырос.
        assert_eq!(
            r.on_message(&data(false, b"second")),
            Err(BufferError::DataAfterEof)
        );
        assert_eq!(r.available(), 5, "отвергнутое не должно попасть в буфер");
        // Сжатый хвост отвергается там же — до разжатия.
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
        // Повторный ПУСТОЙ сентинел безвреден: сеть дублирует кадры.
        assert_eq!(r.on_message(&data(true, b"")).unwrap(), Some(5));
        assert_eq!(r.read(usize::MAX), Some(b"first".to_vec()));
    }

    // ────────────── BUF-READER-BUFFER-UNBOUNDED ─────────────────────

    /// ЗАМЕР: сколько нечитанного пир может положить в память узла. Сцена
    /// одна — «читатель не читает»; различие рук только в потолке.
    #[test]
    fn s4c_reader_buffer_is_capped_between_messages() {
        /// Сообщений в потоке — вчетверо больше, чем влезает в потолок.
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
                other => panic!("неожиданный исход: {other:?}"),
            }
        }
        assert_eq!(accepted + refused, FLOOD, "справка: скормлено {FLOOD}");
        // Контрфакт — тот же поток без потолка: upstream принял бы ВСЁ.
        assert_eq!(
            FLOOD * MAX_CHUNK_LEN,
            MAX_BUFFER_LEN * 4,
            "ДО: 4 МиБ нечитанного за {FLOOD} сообщений"
        );
        assert_eq!(accepted, MAX_BUFFER_LEN / MAX_CHUNK_LEN);
        assert_eq!(r.available(), MAX_BUFFER_LEN, "ПОСЛЕ: ровно потолок");

        // Потолок — back-pressure, а не смерть потока: читатель забрал
        // байты, и место снова есть.
        assert_eq!(r.read(MAX_CHUNK_LEN).map(|v| v.len()), Some(MAX_CHUNK_LEN));
        assert_eq!(r.on_message(&msg).unwrap(), Some(MAX_BUFFER_LEN));
    }

    #[test]
    fn s4c_factory_constructs_expected_stream_ids() {
        let _rd = Buffer::create_reader(3);
        let _wr = Buffer::create_writer(8);
        let (rd, _wr2) = Buffer::create_bidirectional(1, 2);
        // reader@1 игнорит сообщение для stream 2 (writer-сторона).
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
