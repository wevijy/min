//! BLE-фрагментация — clean-room порт `ble-reticulum` `BLEFragmentation`
//! (MIT) на Rust. Шаг 6 S1.
//!
//! BLE GATT MTU (20–512) < `RNS_MTU=500` ⇒ Reticulum-пакет режется на
//! фрагменты с 5-байтовым заголовком и собирается обратно. Wire-формат
//! byte-exact против golden из РЕАЛЬНОГО исходника (см.
//! `tests/interop/gen_ble_fragment_vectors.py` + `ble_fragment_compat.rs`)
//! — BLE-interop red-line.
//!
//! Заголовок (источник `struct.pack("!BHH", type, seq, total)`):
//! `[type:u8][seq:u16 BE][total:u16 BE][payload]`, `HEADER_SIZE=5`.
//! `payload_size = mtu − 5`; `num_fragments = ceil(len / payload_size)`;
//! single-fragment ⇒ `START` (ветка `i==0` выигрывает); `seq` 0-based;
//! `total = num_fragments`.

use std::collections::BTreeMap;
use std::collections::HashMap;

use thiserror::Error;

/// Размер заголовка фрагмента: `type(1) + seq(2 BE) + total(2 BE)`.
pub const HEADER_SIZE: usize = 5;
/// Первый (или единственный) фрагмент.
pub const TYPE_START: u8 = 0x01;
/// Промежуточный фрагмент.
pub const TYPE_CONTINUE: u8 = 0x02;
/// Последний фрагмент.
pub const TYPE_END: u8 = 0x03;
/// `total` — поле u16 ⇒ потолок числа фрагментов (источник:
/// `if num_fragments > 65535`). Недостижимо для Reticulum-пакетов
/// (≤500B, минимальный payload при MTU=23 → ≤28 фрагментов).
pub const MAX_FRAGMENTS: usize = 65535;

/// Идентификатор отправителя для реассембли. Шаг 6: 16-байтовый
/// identity-hash пира (D2 — peer ключуется по identity, НЕ MAC).
pub type SenderId = [u8; 16];

/// Резалка пакета на BLE-фрагменты. Без состояния (per-MTU).
#[derive(Debug, Clone, Copy)]
pub struct BleFragmenter {
    payload_size: usize,
}

impl BleFragmenter {
    /// `mtu` — согласованный GATT-MTU (минимум 23 по BLE-спеке ⇒
    /// `payload_size ≥ 18 > 0`).
    ///
    /// # Panics
    /// Если `mtu <= HEADER_SIZE` (payload не вмещается — конфиг-баг,
    /// не runtime-вход).
    pub fn new(mtu: u16) -> Self {
        let mtu = mtu as usize;
        assert!(
            mtu > HEADER_SIZE,
            "BLE MTU {mtu} <= HEADER_SIZE {HEADER_SIZE} (payload_size <= 0)"
        );
        Self {
            payload_size: mtu - HEADER_SIZE,
        }
    }

    /// Полезная нагрузка на фрагмент = `mtu − HEADER_SIZE`.
    pub fn payload_size(&self) -> usize {
        self.payload_size
    }

    /// Режет `packet` на фрагменты (заголовок + срез).
    ///
    /// Пустой `packet` ⇒ 0 фрагментов (faithful-mirror источника:
    /// `ceil(0/p)=0`). Reticulum wire-пакеты всегда непусты (≥ header)
    /// — это граница, не wire-кейс.
    ///
    /// # Panics
    /// Если требуется > [`MAX_FRAGMENTS`] (`total` не влезает в u16;
    /// зеркалит error-path источника; недостижимо для Reticulum-MTU).
    pub fn fragment_packet(&self, packet: &[u8]) -> Vec<Vec<u8>> {
        let packet_size = packet.len();
        // ceil-деление: (size + p - 1) / p; для size==0 ⇒ 0.
        let num_fragments = packet_size.div_ceil(self.payload_size);
        assert!(
            num_fragments <= MAX_FRAGMENTS,
            "пакет {packet_size}B требует {num_fragments} фрагментов (max {MAX_FRAGMENTS})"
        );
        let total = num_fragments as u16;
        let total_be = total.to_be_bytes();

        let mut fragments = Vec::with_capacity(num_fragments);
        for i in 0..num_fragments {
            let frag_type = if i == 0 {
                TYPE_START
            } else if i == num_fragments - 1 {
                TYPE_END
            } else {
                TYPE_CONTINUE
            };
            let start_idx = i * self.payload_size;
            let end_idx = (start_idx + self.payload_size).min(packet_size);
            let data = &packet[start_idx..end_idx];

            let seq_be = (i as u16).to_be_bytes();
            let mut frag = Vec::with_capacity(HEADER_SIZE + data.len());
            frag.push(frag_type);
            frag.extend_from_slice(&seq_be);
            frag.extend_from_slice(&total_be);
            frag.extend_from_slice(data);
            fragments.push(frag);
        }
        fragments
    }
}

/// Ошибки разбора/реассембли фрагмента.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum FragError {
    /// Фрагмент короче 5-байтового заголовка.
    #[error("фрагмент {0}B < HEADER_SIZE")]
    HeaderTooShort(usize),
    /// `total == 0` — некорректный заголовок.
    #[error("total == 0")]
    ZeroTotal,
    /// `seq >= total` — seq вне диапазона пакета.
    #[error("seq {seq} >= total {total}")]
    SeqOutOfRange { seq: u16, total: u16 },
    /// Тот же `seq` пришёл с ДРУГИМИ данными — буфер сброшен (источник:
    /// duplicate-with-different-data ⇒ discard + raise).
    #[error("duplicate seq {0} с конфликтующими данными — буфер сброшен")]
    DuplicateConflict(u16),
}

#[derive(Debug)]
struct Buffer {
    total: u16,
    fragments: BTreeMap<u16, Vec<u8>>,
}

/// Сборщик пакетов из BLE-фрагментов.
///
/// Буфер ключуется `(sender_id, total)`. Источник ключует
/// `(sender_id, seq // total, total)`, но при корректном входе
/// `seq < total` ⇒ `seq // total == 0` всегда — эквивалентно
/// `(sender_id, total)`. Ограничение источника (один in-flight пакет
/// на `(sender, total)`) сохранено осознанно (faithful-boundary).
#[derive(Debug, Default)]
pub struct BleReassembler {
    buffers: HashMap<(SenderId, u16), Buffer>,
}

impl BleReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Принять один фрагмент. `Ok(Some(packet))` — пакет собран целиком;
    /// `Ok(None)` — ждём ещё (или дубликат с теми же данными —
    /// игнорируется как в источнике).
    pub fn receive_fragment(
        &mut self,
        fragment: &[u8],
        sender_id: SenderId,
    ) -> Result<Option<Vec<u8>>, FragError> {
        if fragment.len() < HEADER_SIZE {
            return Err(FragError::HeaderTooShort(fragment.len()));
        }
        let _frag_type = fragment[0];
        let seq = u16::from_be_bytes([fragment[1], fragment[2]]);
        let total = u16::from_be_bytes([fragment[3], fragment[4]]);
        let data = &fragment[HEADER_SIZE..];

        if total == 0 {
            return Err(FragError::ZeroTotal);
        }
        if seq >= total {
            return Err(FragError::SeqOutOfRange { seq, total });
        }

        let key = (sender_id, total);
        let buf = self.buffers.entry(key).or_insert_with(|| Buffer {
            total,
            fragments: BTreeMap::new(),
        });

        // total-mismatch внутри буфера ⇒ сброс + пере-инициализация
        // (источник: «Fragment total mismatch ... triggers discarding»).
        if buf.total != total {
            *buf = Buffer {
                total,
                fragments: BTreeMap::new(),
            };
        }

        match buf.fragments.get(&seq) {
            Some(existing) if existing.as_slice() == data => {
                // дубликат с теми же данными — игнорируем.
                return Ok(None);
            }
            Some(_) => {
                // дубликат с другими данными — сброс буфера + ошибка.
                self.buffers.remove(&key);
                return Err(FragError::DuplicateConflict(seq));
            }
            None => {
                buf.fragments.insert(seq, data.to_vec());
            }
        }

        if buf.fragments.len() == total as usize
            && (0..total).all(|i| buf.fragments.contains_key(&i))
        {
            // _reassemble: ordered concat 0..total.
            let mut packet = Vec::new();
            for i in 0..total {
                packet.extend_from_slice(&buf.fragments[&i]);
            }
            self.buffers.remove(&key);
            return Ok(Some(packet));
        }
        Ok(None)
    }

    /// Удалить все partial-буферы для `peer`. Вызывается из
    /// converter-task при `PeerDisconnected`, чтобы partial-фрагменты
    /// давно дисконнект-нутых пиров не копились в HashMap
    /// (SEC-2, fix BleReassembler leak).
    pub fn clear_peer(&mut self, peer: SenderId) {
        self.buffers.retain(|(p, _), _| *p != peer);
    }

    /// Сколько partial-буферов для `peer` сейчас в памяти
    /// (test-only assert-helper).
    #[cfg(test)]
    pub(crate) fn buffer_count_for_peer(&self, peer: SenderId) -> usize {
        self.buffers.keys().filter(|(p, _)| *p == peer).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SEC-2: `clear_peer` удаляет partial-буферы только указанного
    /// пира и не трогает чужие.
    #[test]
    fn clear_peer_removes_only_target_peer_buffers() {
        let peer_a: SenderId = [0xAA; 16];
        let peer_b: SenderId = [0xBB; 16];
        let mut reasm = BleReassembler::new();

        // Заполняем partial для A: START фрагмент пакета 0..3 (total=3, seq=0).
        // payload может быть любым — пакет не достроится без seq=1,2.
        let frag_a_start = build_fragment(TYPE_START, 0, 3, &[0xA0, 0xA1]);
        assert_eq!(reasm.receive_fragment(&frag_a_start, peer_a), Ok(None));

        // Ещё один partial для A с другим total — создаст второй buffer-ключ.
        let frag_a_other = build_fragment(TYPE_START, 0, 5, &[0xA2]);
        assert_eq!(reasm.receive_fragment(&frag_a_other, peer_a), Ok(None));

        // Partial для B: START total=2.
        let frag_b_start = build_fragment(TYPE_START, 0, 2, &[0xB0]);
        assert_eq!(reasm.receive_fragment(&frag_b_start, peer_b), Ok(None));

        assert_eq!(reasm.buffer_count_for_peer(peer_a), 2);
        assert_eq!(reasm.buffer_count_for_peer(peer_b), 1);

        // Чистим A.
        reasm.clear_peer(peer_a);

        // A пуст, B нетронут.
        assert_eq!(reasm.buffer_count_for_peer(peer_a), 0);
        assert_eq!(reasm.buffer_count_for_peer(peer_b), 1);

        // B всё ещё может собрать пакет: догоняем seq=1 (TYPE_END).
        let frag_b_end = build_fragment(TYPE_END, 1, 2, &[0xB1]);
        assert_eq!(
            reasm.receive_fragment(&frag_b_end, peer_b),
            Ok(Some(vec![0xB0, 0xB1]))
        );
        assert_eq!(reasm.buffer_count_for_peer(peer_b), 0);
    }

    /// `clear_peer` на пустом/незнакомом пире — no-op.
    #[test]
    fn clear_peer_unknown_is_noop() {
        let mut reasm = BleReassembler::new();
        reasm.clear_peer([0x42; 16]);
        assert_eq!(reasm.buffer_count_for_peer([0x42; 16]), 0);
    }

    fn build_fragment(frag_type: u8, seq: u16, total: u16, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_SIZE + data.len());
        out.push(frag_type);
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&total.to_be_bytes());
        out.extend_from_slice(data);
        out
    }
}
