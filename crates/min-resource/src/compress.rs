//! Условное bz2-сжатие на стороне отправителя (P2, roadmap §4.3).
//!
//! python-rns сжимает поток Resource bz2, **только если** размер
//! `≤ AUTO_COMPRESS_MAX_SIZE` И сжатое строго меньше сырого
//! (`Resource.py` `__init__`: `compressed_data = bz2.compress(self.data)`;
//! `if len(compressed_data) < len(self.data): … self.compressed = True`).
//! Min раньше хардкодил `compressed=false` (`sender.rs`/`resource_
//! session.rs`) — декомпрессия на приёме уже работала
//! (`receiver::decompress_bombguarded`), отправка просто не сжимала.
//!
//! Это **byte-compatible, без wire-форка**: флаг `c` в advertisement
//! уже есть, приёмник уже умеет обе ветки. Уже-сжатые форматы
//! (jpg/png/mp4/zip) bz2 не уменьшит ⇒ условие `compressed < raw`
//! оставит их сырыми (только разовая CPU-проба, как в RNS).

use crate::consts::AUTO_COMPRESS_MAX_SIZE;
use std::io::Write;

/// Попытаться bz2-сжать `data`. Возвращает `(stream, compressed)`:
/// что подавать в `ResourceSender::new` как `payload_stream` + флаг `c`.
/// Сжатое возвращается ТОЛЬКО если строго короче сырого и размер
/// исходных данных `≤ AUTO_COMPRESS_MAX_SIZE`; иначе — сырьё + `false`.
pub fn auto_compress(data: &[u8]) -> (Vec<u8>, bool) {
    if data.len() > AUTO_COMPRESS_MAX_SIZE {
        return (data.to_vec(), false);
    }
    let mut enc = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::best());
    if enc.write_all(data).is_err() {
        return (data.to_vec(), false);
    }
    match enc.finish() {
        Ok(compressed) if compressed.len() < data.len() => (compressed, true),
        _ => (data.to_vec(), false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressible_payload_is_compressed() {
        // Повторяющийся поток bz2 ужмёт многократно.
        let data = vec![0xABu8; 8000];
        let (stream, compressed) = auto_compress(&data);
        assert!(compressed, "повторяющиеся данные должны сжаться");
        assert!(stream.len() < data.len(), "сжатое строго меньше сырого");
    }

    #[test]
    fn incompressible_payload_stays_raw() {
        // LCG-«случайный» поток bz2 не ужмёт ⇒ остаётся сырым.
        let mut data = vec![0u8; 8000];
        let mut s: u32 = 0xDEADBEEF;
        for b in data.iter_mut() {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            *b = (s >> 24) as u8;
        }
        let (stream, compressed) = auto_compress(&data);
        assert!(!compressed, "несжимаемые данные остаются сырыми");
        assert_eq!(stream, data, "сырой поток возвращается без изменений");
    }
}
