// SPDX-License-Identifier: Apache-2.0
//! Generic pre-auth fragmenter — транспорт-агностичный codec для
//! фрагментации PQ Link-handshake (S6-A, слайс A1).
//!
//! Зачем отдельный от [`crate::ble::fragment`]: BLE-фрагментер byte-exact
//! golden-locked против `ble-reticulum` (BLE-interop red-line) и ключует
//! буфер `(sender_id, total)` со СБРОСОМ всего буфера на конфликте — это
//! 1-пакетный teardown чужого in-flight handshake от неаутентифицированного
//! источника. Pre-Link PQ-handshake (ML-KEM-1024 EK/CT 1568B ≫ MTU)
//! аутентифицируется ТОЛЬКО после сборки + verify LinkProof-подписи ⇒
//! reassembly идёт ДО auth и должен быть DoS-устойчив by construction.
//!
//! Отличия от BLE-фрагментера (advisor-checkpoint S6-A, R1/R4):
//! - **Ключ буфера = `hs_id` (16B)**, не `(sender, total)` ⇒ нет
//!   cross-handshake poisoning (фраг handshake X не отравит Y).
//! - **drop-not-wipe** на dup-seq-конфликте: отвергаем ОДИН фрагмент
//!   ([`FragError::DuplicateConflict`]), буфер НЕ стираем. Реальный
//!   integrity-gate — Ed25519-verify собранного bundle (A3/A4), поэтому
//!   неверный фраг просто не даст собрать валидный bundle, а не рушит
//!   жертве сборку.
//! - **Структурные bounds** (pre-auth memory): clamp `total` ≤
//!   [`MAX_FRAGMENTS`], cap собранного размера [`MAX_REASSEMBLY_BYTES`],
//!   глобальный потолок числа одновременных буферов
//!   ([`ReassemblerLimits::max_buffers`]).
//!
//! Per-source cap + TTL + stateless-cookie + handshake-dedup = слайс A2
//! (нужны source-атрибуция и часы — слой ПОВЕРХ этого примитива).
//!
//! Wire-заголовок: `[hs_id:16][seq:u16 BE][total:u16 BE][payload]`,
//! [`HEADER_SIZE`] = 20. `seq` 0-based; `total` = число фрагментов.

use std::collections::BTreeMap;
use std::collections::HashMap;

use thiserror::Error;

/// Длина идентификатора handshake'а (ключ реассембли).
pub const HS_ID_LEN: usize = 16;
/// Идентификатор handshake'а: случайные 16B, выбираются инициатором,
/// эхо-ятся responder'ом; общий для всех фрагментов LR/LP одного обмена.
pub type HandshakeId = [u8; HS_ID_LEN];

/// Размер заголовка: `hs_id(16) + seq(2 BE) + total(2 BE)`.
pub const HEADER_SIZE: usize = HS_ID_LEN + 2 + 2;

/// Потолок числа фрагментов (clamp pre-auth). Легитимный максимум:
/// PQ-bundle ~1640B при BLE MTU 185 → payload 165B/фраг → ≤10 фрагментов;
/// 64 даёт запас под будущие большие bundle'ы (PQ-подписи S8) и при этом
/// режет attacker-controlled `total=65535` memory-knob.
pub const MAX_FRAGMENTS: u16 = 64;

/// Потолок собранного пакета (pre-auth memory-bound на буфер). PQ-bundle
/// = 1601/1618B; 8 KiB даёт запас и при этом не даёт раздуть один буфер.
pub const MAX_REASSEMBLY_BYTES: usize = 8 * 1024;

/// Потолок числа одновременных reassembly-буферов (глобальный, structural).
/// Per-source-атрибуция = A2; здесь — грубый общий потолок против взрыва
/// числа hs_id-ключей.
pub const DEFAULT_MAX_BUFFERS: usize = 256;

/// Смещение старшего байта `seq` внутри фрагмента.
const SEQ_HIGH_OFFSET: usize = HS_ID_LEN;
/// Смещение старшего байта `total` внутри фрагмента.
const TOTAL_HIGH_OFFSET: usize = HS_ID_LEN + 2;

/// Структурный признак pre-auth фрагмента: оба старших байта `seq`/`total`
/// нулевые.
///
/// Это НЕ эвристика, а следствие клампов приёмника: `total > MAX_FRAGMENTS`
/// отвергается ([`FragError::TooManyFragments`]), `seq >= total` тоже
/// ([`FragError::SeqOutOfRange`]), а `MAX_FRAGMENTS` = 64 ⇒ оба значения
/// всегда влезают в младший байт. Фрагмент с занятым старшим байтом до буфера
/// не доходит ни при каком входе, поэтому проверка не отбрасывает ничего
/// законного.
///
/// Зачем наружу: с тех пор как marker-байт перестал быть структурно
/// невозможным `flags`-байтом (см. `PREAUTH_FRAG_MARKER`), различитель стал
/// двойным — маркер И эта проверка. Живёт она здесь, рядом с форматом, а не у
/// вызывающего: предсказатель, оторванный от предсказываемого, разъезжается с
/// ним на первой же правке заголовка.
pub fn header_high_bytes_are_free(fragment: &[u8]) -> bool {
    fragment.len() >= HEADER_SIZE
        && fragment[SEQ_HIGH_OFFSET] == 0
        && fragment[TOTAL_HIGH_OFFSET] == 0
}

/// Прочитать `hs_id` из заголовка фрагмента без полного приёма. `None`,
/// если фрагмент короче заголовка. Используется guard-слоем (A2) для
/// per-source/dedup-учёта до делегации в [`PreauthReassembler`].
pub fn peek_hs_id(fragment: &[u8]) -> Option<HandshakeId> {
    if fragment.len() < HEADER_SIZE {
        return None;
    }
    let mut hs_id: HandshakeId = [0u8; HS_ID_LEN];
    hs_id.copy_from_slice(&fragment[..HS_ID_LEN]);
    Some(hs_id)
}

/// Резалка пакета на generic-фрагменты. Без состояния (per-payload-size).
#[derive(Debug, Clone, Copy)]
pub struct PreauthFragmenter {
    payload_size: usize,
}

impl PreauthFragmenter {
    /// `mtu` — потолок размера одного фрагмента на wire (вкл. заголовок).
    ///
    /// # Panics
    /// Если `mtu <= HEADER_SIZE` (payload не вмещается — конфиг-баг).
    pub fn new(mtu: usize) -> Self {
        assert!(
            mtu > HEADER_SIZE,
            "MTU {mtu} <= HEADER_SIZE {HEADER_SIZE} (payload_size <= 0)"
        );
        Self {
            payload_size: mtu - HEADER_SIZE,
        }
    }

    /// Полезная нагрузка на фрагмент = `mtu − HEADER_SIZE`.
    pub fn payload_size(&self) -> usize {
        self.payload_size
    }

    /// Режет `payload` на фрагменты под `hs_id`.
    ///
    /// Пустой `payload` ⇒ 0 фрагментов (граница, не wire-кейс — PQ-bundle
    /// всегда непуст).
    ///
    /// # Panics
    /// Если требуется > [`MAX_FRAGMENTS`] (caller обязан резать payload,
    /// помещающийся в потолок — это не runtime-вход извне).
    pub fn fragment(&self, hs_id: HandshakeId, payload: &[u8]) -> Vec<Vec<u8>> {
        let num_fragments = payload.len().div_ceil(self.payload_size);
        assert!(
            num_fragments <= MAX_FRAGMENTS as usize,
            "payload {}B требует {num_fragments} фрагментов (max {MAX_FRAGMENTS})",
            payload.len()
        );
        let total = num_fragments as u16;
        let total_be = total.to_be_bytes();

        let mut fragments = Vec::with_capacity(num_fragments);
        for i in 0..num_fragments {
            let start_idx = i * self.payload_size;
            let end_idx = (start_idx + self.payload_size).min(payload.len());
            let data = &payload[start_idx..end_idx];

            let mut frag = Vec::with_capacity(HEADER_SIZE + data.len());
            frag.extend_from_slice(&hs_id);
            frag.extend_from_slice(&(i as u16).to_be_bytes());
            frag.extend_from_slice(&total_be);
            frag.extend_from_slice(data);
            fragments.push(frag);
        }
        fragments
    }
}

/// Ошибки разбора/реассембли pre-auth-фрагмента. Все — НЕразрушающие для
/// буфера (кроме отсутствия буфера вообще): отвергают ОДИН фрагмент.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum FragError {
    /// Фрагмент короче 20-байтового заголовка.
    #[error("фрагмент {0}B < HEADER_SIZE")]
    HeaderTooShort(usize),
    /// `total == 0` — некорректный заголовок.
    #[error("total == 0")]
    ZeroTotal,
    /// `seq >= total` — seq вне диапазона.
    #[error("seq {seq} >= total {total}")]
    SeqOutOfRange { seq: u16, total: u16 },
    /// `total` превышает [`MAX_FRAGMENTS`] (pre-auth clamp).
    #[error("total {total} > MAX_FRAGMENTS {max}")]
    TooManyFragments { total: u16, max: u16 },
    /// Тот же `seq` пришёл с ДРУГИМИ данными. Фрагмент отвергнут, буфер
    /// СОХРАНЁН (drop-not-wipe): integrity решает Ed25519-verify bundle'а.
    #[error("duplicate seq {seq} с конфликтующими данными — фрагмент отвергнут")]
    DuplicateConflict { hs_id: HandshakeId, seq: u16 },
    /// Сборка превысила бы [`MAX_REASSEMBLY_BYTES`]. Фрагмент отвергнут.
    #[error("буфер переполнен (> {0}B)")]
    BufferOverflow(usize),
    /// Достигнут потолок одновременных буферов — новый hs_id отвергнут.
    #[error("исчерпан потолок буферов ({0})")]
    CapacityExhausted(usize),
}

#[derive(Debug)]
struct Buffer {
    total: u16,
    /// Сумма длин уже принятых payload'ов (для [`MAX_REASSEMBLY_BYTES`]).
    bytes: usize,
    fragments: BTreeMap<u16, Vec<u8>>,
}

/// Конфиг bounds реассемблера.
#[derive(Debug, Clone, Copy)]
pub struct ReassemblerLimits {
    /// Глобальный потолок числа одновременных hs_id-буферов.
    pub max_buffers: usize,
    /// Потолок собранного размера на буфер.
    pub max_reassembly_bytes: usize,
}

impl Default for ReassemblerLimits {
    fn default() -> Self {
        Self {
            max_buffers: DEFAULT_MAX_BUFFERS,
            max_reassembly_bytes: MAX_REASSEMBLY_BYTES,
        }
    }
}

/// Сборщик пакетов из generic pre-auth-фрагментов. Буфер ключуется
/// `hs_id` ⇒ нет cross-handshake-poisoning.
#[derive(Debug)]
pub struct PreauthReassembler {
    buffers: HashMap<HandshakeId, Buffer>,
    limits: ReassemblerLimits,
}

impl Default for PreauthReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl PreauthReassembler {
    pub fn new() -> Self {
        Self::with_limits(ReassemblerLimits::default())
    }

    pub fn with_limits(limits: ReassemblerLimits) -> Self {
        Self {
            buffers: HashMap::new(),
            limits,
        }
    }

    /// Число живых буферов (A2-cap/TTL будет читать это).
    pub fn buffer_count(&self) -> usize {
        self.buffers.len()
    }

    /// Удалить буфер по hs_id (вызовет A2 по TTL / при teardown Link).
    pub fn drop_handshake(&mut self, hs_id: &HandshakeId) {
        self.buffers.remove(hs_id);
    }

    /// Принять один фрагмент. `Ok(Some(packet))` — собран целиком (буфер
    /// удалён); `Ok(None)` — ждём ещё (или benign-дубликат с теми же
    /// данными). `Err` — фрагмент отвергнут, буфер (если был) сохранён.
    pub fn receive_fragment(&mut self, fragment: &[u8]) -> Result<Option<Vec<u8>>, FragError> {
        if fragment.len() < HEADER_SIZE {
            return Err(FragError::HeaderTooShort(fragment.len()));
        }
        let mut hs_id: HandshakeId = [0u8; HS_ID_LEN];
        hs_id.copy_from_slice(&fragment[..HS_ID_LEN]);
        let seq = u16::from_be_bytes([fragment[HS_ID_LEN], fragment[HS_ID_LEN + 1]]);
        let total = u16::from_be_bytes([fragment[HS_ID_LEN + 2], fragment[HS_ID_LEN + 3]]);
        let data = &fragment[HEADER_SIZE..];

        if total == 0 {
            return Err(FragError::ZeroTotal);
        }
        if total > MAX_FRAGMENTS {
            return Err(FragError::TooManyFragments {
                total,
                max: MAX_FRAGMENTS,
            });
        }
        if seq >= total {
            return Err(FragError::SeqOutOfRange { seq, total });
        }

        // Новый hs_id под потолком?
        if !self.buffers.contains_key(&hs_id) && self.buffers.len() >= self.limits.max_buffers {
            return Err(FragError::CapacityExhausted(self.limits.max_buffers));
        }

        let buf = self.buffers.entry(hs_id).or_insert_with(|| Buffer {
            total,
            bytes: 0,
            fragments: BTreeMap::new(),
        });

        // total-mismatch для существующего hs_id: НЕ доверяем перезаписи
        // (pre-auth) — отвергаем фрагмент, буфер с первым total сохраняем.
        if buf.total != total {
            return Err(FragError::DuplicateConflict { hs_id, seq });
        }

        match buf.fragments.get(&seq) {
            Some(existing) if existing.as_slice() == data => {
                return Ok(None); // benign-дубликат
            }
            Some(_) => {
                // конфликт: drop-not-wipe — отвергаем фрагмент, буфер цел.
                return Err(FragError::DuplicateConflict { hs_id, seq });
            }
            None => {
                if buf.bytes + data.len() > self.limits.max_reassembly_bytes {
                    return Err(FragError::BufferOverflow(self.limits.max_reassembly_bytes));
                }
                buf.bytes += data.len();
                buf.fragments.insert(seq, data.to_vec());
            }
        }

        if buf.fragments.len() == total as usize {
            let mut packet = Vec::with_capacity(buf.bytes);
            for i in 0..total {
                packet.extend_from_slice(&buf.fragments[&i]);
            }
            self.buffers.remove(&hs_id);
            return Ok(Some(packet));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HS_A: HandshakeId = [0xAA; HS_ID_LEN];
    const HS_B: HandshakeId = [0xBB; HS_ID_LEN];

    /// Round-trip: фрагментация + сборка восстанавливает payload byte-exact.
    #[test]
    fn fragment_reassemble_roundtrip() {
        let payload: Vec<u8> = (0..1601u32).map(|i| (i % 251) as u8).collect();
        let fr = PreauthFragmenter::new(185); // BLE MTU
        let frags = fr.fragment(HS_A, &payload);
        // 1601 / (185-20)=165 → ceil = 10 фрагментов.
        assert_eq!(frags.len(), 10);

        let mut reasm = PreauthReassembler::new();
        let mut out = None;
        for f in &frags {
            out = reasm.receive_fragment(f).unwrap();
        }
        assert_eq!(out.as_deref(), Some(payload.as_slice()));
        assert_eq!(reasm.buffer_count(), 0);
    }

    /// Out-of-order доставка собирается корректно.
    #[test]
    fn out_of_order_reassembly() {
        let payload: Vec<u8> = (0..500u32).map(|i| i as u8).collect();
        let fr = PreauthFragmenter::new(100);
        let mut frags = fr.fragment(HS_A, &payload);
        frags.reverse();

        let mut reasm = PreauthReassembler::new();
        let mut out = None;
        for f in &frags {
            out = reasm.receive_fragment(f).unwrap();
        }
        assert_eq!(out.as_deref(), Some(payload.as_slice()));
    }

    /// Два разных hs_id не мешают друг другу (нет cross-poisoning).
    #[test]
    fn distinct_handshakes_isolated() {
        let fr = PreauthFragmenter::new(60);
        let pa: Vec<u8> = vec![1; 200];
        let pb: Vec<u8> = vec![2; 200];
        let fa = fr.fragment(HS_A, &pa);
        let fb = fr.fragment(HS_B, &pb);

        let mut reasm = PreauthReassembler::new();
        // чередуем
        let max = fa.len().max(fb.len());
        let mut done_a = None;
        let mut done_b = None;
        for i in 0..max {
            if i < fa.len() {
                if let Some(p) = reasm.receive_fragment(&fa[i]).unwrap() {
                    done_a = Some(p);
                }
            }
            if i < fb.len() {
                if let Some(p) = reasm.receive_fragment(&fb[i]).unwrap() {
                    done_b = Some(p);
                }
            }
        }
        assert_eq!(done_a, Some(pa));
        assert_eq!(done_b, Some(pb));
    }

    /// drop-not-wipe: конфликтующий дубликат отвергается, буфер ЖИВ и
    /// затем собирается корректными фрагментами.
    #[test]
    fn duplicate_conflict_drops_fragment_keeps_buffer() {
        let fr = PreauthFragmenter::new(40);
        let payload: Vec<u8> = (0..100u32).map(|i| i as u8).collect();
        let frags = fr.fragment(HS_A, &payload); // 100/20=5 фрагментов
        assert!(frags.len() >= 3);

        let mut reasm = PreauthReassembler::new();
        // принимаем фрагмент 0
        assert_eq!(reasm.receive_fragment(&frags[0]).unwrap(), None);

        // инжектируем seq=0 с другими данными — DuplicateConflict, буфер цел.
        let mut poison = frags[0].clone();
        let last = poison.len() - 1;
        poison[last] ^= 0xFF;
        assert_eq!(
            reasm.receive_fragment(&poison),
            Err(FragError::DuplicateConflict {
                hs_id: HS_A,
                seq: 0
            })
        );
        assert_eq!(reasm.buffer_count(), 1); // НЕ стёрт

        // достраиваем валидными фрагментами — собирается.
        let mut out = None;
        for f in &frags[1..] {
            out = reasm.receive_fragment(f).unwrap();
        }
        assert_eq!(out.as_deref(), Some(payload.as_slice()));
    }

    /// benign-дубликат (те же данные) игнорируется без ошибки.
    #[test]
    fn benign_duplicate_ignored() {
        let fr = PreauthFragmenter::new(40);
        let payload = vec![7u8; 60];
        let frags = fr.fragment(HS_A, &payload);
        let mut reasm = PreauthReassembler::new();
        assert_eq!(reasm.receive_fragment(&frags[0]).unwrap(), None);
        assert_eq!(reasm.receive_fragment(&frags[0]).unwrap(), None); // повтор
        assert_eq!(reasm.buffer_count(), 1);
    }

    #[test]
    fn header_too_short() {
        let mut reasm = PreauthReassembler::new();
        assert_eq!(
            reasm.receive_fragment(&[0u8; HEADER_SIZE - 1]),
            Err(FragError::HeaderTooShort(HEADER_SIZE - 1))
        );
    }

    #[test]
    fn zero_total_and_seq_out_of_range() {
        let mut frag = vec![0u8; HEADER_SIZE + 1];
        // hs_id=0..16, seq=0, total=0 (уже нули)
        let mut reasm = PreauthReassembler::new();
        assert_eq!(reasm.receive_fragment(&frag), Err(FragError::ZeroTotal));
        // seq>=total path: total=1, seq=1
        frag[HS_ID_LEN + 3] = 1; // total=1
        frag[HS_ID_LEN + 1] = 1; // seq=1
        assert_eq!(
            reasm.receive_fragment(&frag),
            Err(FragError::SeqOutOfRange { seq: 1, total: 1 })
        );
    }

    #[test]
    fn too_many_fragments_clamp() {
        let mut frag = vec![0u8; HEADER_SIZE + 1];
        let total = MAX_FRAGMENTS + 1;
        frag[HS_ID_LEN + 2..HS_ID_LEN + 4].copy_from_slice(&total.to_be_bytes());
        let mut reasm = PreauthReassembler::new();
        assert_eq!(
            reasm.receive_fragment(&frag),
            Err(FragError::TooManyFragments {
                total,
                max: MAX_FRAGMENTS
            })
        );
    }

    /// total-mismatch для того же hs_id отвергается (pre-auth: не доверяем
    /// перезаписи), первый буфер сохранён.
    #[test]
    fn total_mismatch_rejected() {
        let fr = PreauthFragmenter::new(40);
        let frags = fr.fragment(HS_A, &[1u8; 60]); // total=3
        let mut reasm = PreauthReassembler::new();
        reasm.receive_fragment(&frags[0]).unwrap();

        // тот же hs_id, другой total
        let mut other = vec![0u8; HEADER_SIZE + 1];
        other[..HS_ID_LEN].copy_from_slice(&HS_A);
        other[HS_ID_LEN + 3] = 9; // total=9, seq=0
        assert_eq!(
            reasm.receive_fragment(&other),
            Err(FragError::DuplicateConflict {
                hs_id: HS_A,
                seq: 0
            })
        );
        assert_eq!(reasm.buffer_count(), 1);
    }

    /// Глобальный потолок буферов: новый hs_id сверх лимита отвергнут,
    /// существующие продолжают приниматься.
    #[test]
    fn capacity_exhausted_for_new_handshakes() {
        let fr = PreauthFragmenter::new(40);
        let limits = ReassemblerLimits {
            max_buffers: 2,
            ..Default::default()
        };
        let mut reasm = PreauthReassembler::with_limits(limits);

        let f0 = fr.fragment([0x01; 16], &[1u8; 60]);
        let f1 = fr.fragment([0x02; 16], &[1u8; 60]);
        let f2 = fr.fragment([0x03; 16], &[1u8; 60]);
        reasm.receive_fragment(&f0[0]).unwrap();
        reasm.receive_fragment(&f1[0]).unwrap();
        assert_eq!(reasm.buffer_count(), 2);

        // третий hs_id — отвергнут
        assert_eq!(
            reasm.receive_fragment(&f2[0]),
            Err(FragError::CapacityExhausted(2))
        );
        // но существующий hs_id всё ещё принимает
        assert_eq!(reasm.receive_fragment(&f0[1]).unwrap(), None);
    }

    /// max_reassembly_bytes: переполнение буфера отвергает фрагмент.
    #[test]
    fn buffer_overflow_rejected() {
        let fr = PreauthFragmenter::new(HEADER_SIZE + 100); // payload 100B/фраг
        let limits = ReassemblerLimits {
            max_reassembly_bytes: 150,
            ..Default::default()
        };
        let mut reasm = PreauthReassembler::with_limits(limits);
        let frags = fr.fragment(HS_A, &vec![9u8; 300]); // 3 фрагмента ×100B
        assert_eq!(reasm.receive_fragment(&frags[0]).unwrap(), None); // 100B
                                                                      // второй довёл бы до 200 > 150 → overflow
        assert_eq!(
            reasm.receive_fragment(&frags[1]),
            Err(FragError::BufferOverflow(150))
        );
    }

    /// drop_handshake удаляет буфер.
    #[test]
    fn drop_handshake_clears_buffer() {
        let fr = PreauthFragmenter::new(40);
        let frags = fr.fragment(HS_A, &[1u8; 60]);
        let mut reasm = PreauthReassembler::new();
        reasm.receive_fragment(&frags[0]).unwrap();
        assert_eq!(reasm.buffer_count(), 1);
        reasm.drop_handshake(&HS_A);
        assert_eq!(reasm.buffer_count(), 0);
    }
}
