// SPDX-License-Identifier: Apache-2.0
//! Условное zstd-сжатие на стороне отправителя (WIRE-CRYPTO-2 S7, §4.3).
//!
//! Эвристика RNS сохранена: сжимаем **только если** размер
//! `≤ AUTO_COMPRESS_MAX_SIZE` И сжатое строго меньше сырого; иначе —
//! сырьё (уже-сжатые jpg/png/mp4/zip остаются как есть, только разовая
//! CPU-проба). Флаг `c` в advertisement по-прежнему «сжато/нет» — wire
//! не форкается, меняется только алгоритм за флагом.
//!
//! **S7 cutover:** алгоритм сменён bz2→zstd. Это НЕ byte-compatible с
//! python-rns (тот ждёт bz2), но WIRE-CRYPTO-2 уже выполнил hard cutover
//! на собственный suite (RNS-совместимость не держим, ноль пользователей).
//! zstd даёт лучший ratio/скорость на mesh-нагрузке; уровень
//! [`ZSTD_LEVEL`] = max-практичный (приоритет ratio над CPU — узкое место
//! на BLE/LoRa = линк, не CPU; сжатие разовое на отправке).

use crate::consts::AUTO_COMPRESS_MAX_SIZE;

/// Уровень zstd для авто-сжатия Resource. 19 = max-практичный ratio
/// (22 — экстремум с непропорциональной ценой CPU). Slow-link rationale:
/// линк дороже CPU, сжатие разовое.
const ZSTD_LEVEL: i32 = 19;

/// Попытаться zstd-сжать `data`. Возвращает `(stream, compressed)`:
/// что подавать в `ResourceSender::new` как `payload_stream` + флаг `c`.
/// Сжатое возвращается ТОЛЬКО если строго короче сырого и размер
/// исходных данных `≤ AUTO_COMPRESS_MAX_SIZE`; иначе — сырьё + `false`.
pub fn auto_compress(data: &[u8]) -> (Vec<u8>, bool) {
    if data.len() > AUTO_COMPRESS_MAX_SIZE {
        return (data.to_vec(), false);
    }
    match zstd::encode_all(data, ZSTD_LEVEL) {
        Ok(compressed) if compressed.len() < data.len() => (compressed, true),
        _ => (data.to_vec(), false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressible_payload_is_compressed() {
        // Повторяющийся поток zstd ужмёт многократно.
        let data = vec![0xABu8; 8000];
        let (stream, compressed) = auto_compress(&data);
        assert!(compressed, "повторяющиеся данные должны сжаться");
        assert!(stream.len() < data.len(), "сжатое строго меньше сырого");
    }

    #[test]
    fn incompressible_payload_stays_raw() {
        // LCG-«случайный» поток zstd не ужмёт ⇒ остаётся сырым.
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
