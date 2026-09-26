// SPDX-License-Identifier: Apache-2.0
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

use min_identity::ADDRESS_LEN;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::time::{Duration, Instant};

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

/// Потолок одновременных partial-буферов реассемблера (общий на все пиры
/// одного converter-task). Без него аутентифицированный пир, оставаясь
/// connected, пинит до ~65534 незавершённых буферов, шля START-only
/// фрагменты с уникальными `total` (C3, resource-DoS). Сверено с
/// `preauth_frag::DEFAULT_MAX_BUFFERS` (256) — здесь ниже, т.к. BLE-mesh
/// держит единицы одновременных пиров, легит in-flight ≈ 1 на пира.
pub const MAX_PARTIAL_BUFFERS: usize = 64;

/// `BLE-REASM-CAP-GLOBAL-AND-TTL-RESETTABLE`: потолок partial-буферов ОДНОГО
/// пира. [`MAX_PARTIAL_BUFFERS`] считает карту целиком (`buffers.len()`),
/// поэтому один пир, набрав 64 незавершённых буфера, отказывал в приёме
/// **всем остальным**: страж от resource-DoS сам становился инструментом
/// вытеснения. Глобальный потолок бережёт память узла, этот — долю соседа.
///
/// 8, а не 1: докблок [`MAX_PARTIAL_BUFFERS`] называет легит in-flight ≈1 на
/// пира, но `total` входит в ключ буфера, и пакеты разного размера, идущие
/// внахлёст, законно дают несколько ключей. 64/8 = 8 пиров нужно, чтобы
/// заполнить карту целиком, — при [`crate::ble::MAX_BLE_PEERS`] это заведомо
/// меньше, чем пиров.
pub const MAX_PARTIAL_BUFFERS_PER_PEER: usize = 8;

/// Потолок собранного размера ОДНОГО буфера. `total` (u16) допускает до 65535
/// фрагментов; при крупном GATT-MTU (до 512) один буфер иначе раздулся бы до
/// ~65535×507 ≈ 33 МБ, а с [`MAX_PARTIAL_BUFFERS`]=64 — до ~2 ГБ (memory-DoS
/// от аутентифицированного пира START-only фрагментами). Выровнено с
/// `auto_iface::RECV_BUF` (64 КиБ) = потолок принимаемого узлом пакета: любой
/// легит Min-пакет заведомо меньше (визитка после `ANNOUNCE-A5` — 187 Б;
/// прежняя оценка «PQ-hybrid announce ~5.4 КБ» устарела вместе с монолитным
/// announce). Зеркало
/// `preauth_frag::MAX_REASSEMBLY_BYTES` (там 8 КиБ — только handshake-фрагменты;
/// здесь data-plane несёт полные пакеты, поэтому выше).
pub const MAX_REASSEMBLY_BYTES: usize = 64 * 1024;

/// TTL незавершённого буфера от СОЗДАНИЯ записи. По истечении `sweep`
/// выселяет его, не дожидаясь `PeerDisconnected` (C3 — slow-drip не
/// продлевает аренду памяти). ~30s покрывает медленный BLE-GATT
/// reassembly-RTT с запасом (сверено с `multi::TUNNEL_TTL`).
pub const PARTIAL_BUFFER_TTL: Duration = Duration::from_secs(30);

/// `BLE-REASM-CHIMERA-ON-LOSS`: допустимый разрыв между СОСЕДНИМИ фрагментами
/// одного пакета. Больше — буфер считается брошенным, и пришедший фрагмент
/// начинает новый пакет.
///
/// Зачем отдельно от [`PARTIAL_BUFFER_TTL`] (30 с): тот про возраст буфера и
/// про память, этот — про склейку. Фрагменты одного пакета уходят в радио
/// подряд одним вызовом отправки, поэтому секундный разрыв между ними означает
/// не «медленно», а «прежний пакет уже не доедет».
///
/// **2 секунды — с запасом к худшему случаю BLE**, а не «на глаз»: минимальный
/// GATT-MTU 23 даёт payload 18 Б, то есть 500-байтовый пакет режется на 28
/// фрагментов; при connection-интервале 30 мс и одной нотификации на интервал
/// это ≈840 мс на весь пакет. Правило закрывает не всё: два пакета, посланные
/// подряд ВНУТРИ этого окна, при потере последнего фрагмента у первого
/// по-прежнему склеиваются — идентификатора пакета на проводе нет, и локально
/// этот случай неразличим ничем (остаток закреплён тестом
/// `back_to_back_packets_within_the_window_still_merge_known_residue`).
pub const INTER_FRAGMENT_TIMEOUT: Duration = Duration::from_secs(2);

/// Идентификатор отправителя для реассембли. Шаг 6: 16-байтовый
/// identity-hash пира (D2 — peer ключуется по identity, НЕ MAC).
pub type SenderId = [u8; ADDRESS_LEN];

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
    /// Достигнут потолок [`MAX_PARTIAL_BUFFERS`] — новый `total`-ключ
    /// отвергнут (C3 resource-DoS guard).
    #[error("partial-buffer cap {0} reached")]
    CapacityExhausted(usize),
    /// Сборка буфера превысила бы [`MAX_REASSEMBLY_BYTES`] — фрагмент
    /// отвергнут, буфер сброшен (memory-DoS guard).
    #[error("reassembly {have}+{add}B > cap {cap}B")]
    ReassemblyTooLarge { have: usize, add: usize, cap: usize },
}

#[derive(Debug)]
struct Buffer {
    /// Момент СОЗДАНИЯ записи в карте — база TTL для `sweep` (C3).
    ///
    /// `BLE-REASM-CAP-GLOBAL-AND-TTL-RESETTABLE`: не «первого фрагмента
    /// текущего пакета». Сброс по [`INTER_FRAGMENT_TIMEOUT`] ниже намеренно
    /// **сохраняет** это поле: иначе базу TTL обнуляет сам атакующий — роняя
    /// фрагмент чаще, чем раз в [`INTER_FRAGMENT_TIMEOUT`], он каждый раз
    /// проходит через сброс, и `sweep` не выселяет запись никогда.
    started: Instant,
    /// `BLE-REASM-CHIMERA-ON-LOSS`: момент ПОСЛЕДНЕГО принятого фрагмента —
    /// база [`INTER_FRAGMENT_TIMEOUT`]. Отдельно от `started`: тот про
    /// возраст буфера целиком, этот — про разрыв между соседними фрагментами.
    last_seen: Instant,
    fragments: BTreeMap<u16, Vec<u8>>,
    /// Сумма длин уже принятых payload'ов — для [`MAX_REASSEMBLY_BYTES`]
    /// (растущий счётчик, чтобы не пересчитывать по `fragments` на каждый вход).
    bytes: usize,
}

/// Сборщик пакетов из BLE-фрагментов.
///
/// Буфер ключуется `(sender_id, total)`. Источник ключует
/// `(sender_id, seq // total, total)`, но при корректном входе
/// `seq < total` ⇒ `seq // total == 0` всегда — эквивалентно
/// `(sender_id, total)`. Ограничение источника (один in-flight пакет
/// на `(sender, total)`) сохранено осознанно (faithful-boundary).
///
/// Structural bounds (C3): [`MAX_PARTIAL_BUFFERS`]-потолок на число
/// одновременных partial-буферов + [`PARTIAL_BUFFER_TTL`] с выселением
/// через [`BleReassembler::sweep`] — незавершённые буферы не пинятся до
/// `PeerDisconnected` (см. `clear_peer`).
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
    ///
    /// Часы (`Instant::now()`) для TTL берутся автоматически; тесты, где
    /// нужен инжектируемый clock, зовут [`Self::receive_fragment_at`].
    pub fn receive_fragment(
        &mut self,
        fragment: &[u8],
        sender_id: SenderId,
    ) -> Result<Option<Vec<u8>>, FragError> {
        self.receive_fragment_at(fragment, sender_id, Instant::now())
    }

    /// Как [`Self::receive_fragment`], но с инжектируемыми часами `now`
    /// (детерминированный тест TTL/cap). Прод зовёт обёртку.
    pub fn receive_fragment_at(
        &mut self,
        fragment: &[u8],
        sender_id: SenderId,
        now: Instant,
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

        // C3: потолок одновременных partial-буферов. Новый `total`-ключ
        // сверх cap отвергается; существующие буферы достраиваются как
        // прежде (аналог `preauth_frag` CapacityExhausted).
        if !self.buffers.contains_key(&key) {
            if self.buffers.len() >= MAX_PARTIAL_BUFFERS {
                tracing::debug!(
                    cap = MAX_PARTIAL_BUFFERS,
                    "ble: partial-buffer cap reached, fragment dropped"
                );
                return Err(FragError::CapacityExhausted(MAX_PARTIAL_BUFFERS));
            }
            // `BLE-REASM-CAP-GLOBAL-AND-TTL-RESETTABLE`: доля одного пира.
            // Без неё потолок выше проверялся по всей карте, и один пир
            // вытеснял остальных, оставаясь в своём праве.
            if self.buffer_count_for_peer(sender_id) >= MAX_PARTIAL_BUFFERS_PER_PEER {
                tracing::debug!(
                    cap = MAX_PARTIAL_BUFFERS_PER_PEER,
                    "ble: per-peer partial-buffer cap reached, fragment dropped"
                );
                return Err(FragError::CapacityExhausted(MAX_PARTIAL_BUFFERS_PER_PEER));
            }
        }

        let buf = self.buffers.entry(key).or_insert_with(|| Buffer {
            started: now,
            last_seen: now,
            fragments: BTreeMap::new(),
            bytes: 0,
        });

        // `BLE-REASM-CHIMERA-ON-LOSS`, второй различитель — ВРЕМЯ. Фрагменты
        // одного пакета уходят в радио подряд, одним вызовом отправки; разрыв
        // в секунды означает, что прежний пакет уже не доедет, а пришедшее —
        // начало следующего. Без этого правила чужой ПОСЛЕДНИЙ фрагмент
        // садится ровно в дыру от своего потерянного последнего, и локально
        // эти два случая неразличимы ничем, кроме паузы.
        if now.saturating_duration_since(buf.last_seen) > INTER_FRAGMENT_TIMEOUT
            && !buf.fragments.is_empty()
        {
            tracing::debug!(
                gap_ms = now.saturating_duration_since(buf.last_seen).as_millis(),
                total,
                "ble: разрыв между фрагментами — прежний буфер сброшен"
            );
            *buf = Buffer {
                // `started` переживает сброс — см. докблок поля.
                started: buf.started,
                last_seen: now,
                fragments: BTreeMap::new(),
                bytes: 0,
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
                // memory-DoS guard: новый фрагмент не должен раздуть буфер
                // сверх MAX_REASSEMBLY_BYTES (total=65535 × крупный MTU).
                if buf.bytes + data.len() > MAX_REASSEMBLY_BYTES {
                    let have = buf.bytes;
                    self.buffers.remove(&key);
                    return Err(FragError::ReassemblyTooLarge {
                        have,
                        add: data.len(),
                        cap: MAX_REASSEMBLY_BYTES,
                    });
                }
                buf.bytes += data.len();
                buf.last_seen = now;
                buf.fragments.insert(seq, data.to_vec());
            }
        }

        // Второй конъюнкт `(0..total).all(contains_key)` снят как тождественно
        // истинный: `seq >= total` отвергается выше, ключ буфера содержит
        // `total`, ключи карты уникальны ⇒ `len == total` уже влечёт полноту.
        // Был O(n log n) скан на каждый собранный пакет.
        if buf.fragments.len() == total as usize {
            // _reassemble: ordered concat 0..total.
            let mut packet = Vec::with_capacity(buf.bytes);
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

    /// Выселить незавершённые буферы старше [`PARTIAL_BUFFER_TTL`] (по
    /// времени создания записи — `Buffer::started`, которое сброс по
    /// [`INTER_FRAGMENT_TIMEOUT`] намеренно не трогает). Зовётся из converter-task
    /// (`transport_handle`), чтобы slow-drip partial'ы не пинили память до
    /// `PeerDisconnected` (C3 resource-DoS). Успешная сборка удаляет буфер
    /// раньше, поэтому здесь остаются только реально незавершённые.
    pub fn sweep(&mut self, now: Instant) {
        let before = self.buffers.len();
        self.buffers
            .retain(|_, buf| now.saturating_duration_since(buf.started) <= PARTIAL_BUFFER_TTL);
        let evicted = before - self.buffers.len();
        if evicted > 0 {
            tracing::debug!(evicted, "ble: swept expired partial-buffers");
        }
    }

    /// Сколько partial-буферов для `peer` сейчас в памяти. Читается
    /// [`MAX_PARTIAL_BUFFERS_PER_PEER`]-стражем и тестами; скан по карте
    /// дёшев — она ограничена [`MAX_PARTIAL_BUFFERS`].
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
        let peer_a: SenderId = [0xAA; ADDRESS_LEN];
        let peer_b: SenderId = [0xBB; ADDRESS_LEN];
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

    /// `BLE-REASM-CHIMERA-ON-LOSS`: два пакета ОДНОГО размера от одного пира
    /// не имеют права дополнить друг друга, если радио потеряло у каждого
    /// разные фрагменты.
    ///
    /// Сцена детерминированная и построенная, а не выпавшая: буфер ключуется
    /// `(sender_id, total)`, отдельного идентификатора пакета на проводе нет,
    /// поэтому недостающий фрагмент пакета A может приехать из пакета B.
    /// Конфликт по одинаковому `seq` реассемблер ловит и сегодня — а вот
    /// НЕПЕРЕСЕКАЮЩИЕСЯ наборы (у A уцелели 0 и 1, у B — только 2) собирались
    /// в химеру, которая уходила дальше по стеку как настоящий пакет.
    #[test]
    fn interleaved_packets_of_equal_total_do_not_form_a_chimera() {
        let peer: SenderId = [0xCC; ADDRESS_LEN];
        let mut reasm = BleReassembler::new();
        let t0 = Instant::now();

        // Пакет A (total=3): доехали 0 и 1, фрагмент 2 съело радио.
        assert_eq!(
            reasm.receive_fragment_at(&build_fragment(TYPE_START, 0, 3, &[0xA0]), peer, t0),
            Ok(None)
        );
        assert_eq!(
            reasm.receive_fragment_at(
                &build_fragment(TYPE_CONTINUE, 1, 3, &[0xA1]),
                peer,
                t0 + Duration::from_millis(30)
            ),
            Ok(None)
        );

        // Пакет B (total=3) — СЛЕДУЮЩАЯ отправка, через паузу: его 0 и 1 съело
        // радио, доехал только последний. Раньше он садился в дыру от A.
        // Пауза отсчитывается от ПОСЛЕДНЕГО принятого фрагмента (t0+30 мс),
        // а не от начала буфера — иначе окно закрывается на 30 мс раньше.
        let out = reasm.receive_fragment_at(
            &build_fragment(TYPE_END, 2, 3, &[0xB2]),
            peer,
            t0 + Duration::from_millis(30) + INTER_FRAGMENT_TIMEOUT + Duration::from_millis(1),
        );
        assert!(
            !matches!(out, Ok(Some(_))),
            "склеен пакет из фрагментов ДВУХ разных: {out:?}"
        );

        // Огрызок первого пакета не пережил паузу: буфер начат заново и держит
        // ровно один фрагмент НОВОГО пакета, а не смесь двух.
        assert_eq!(reasm.buffer_count_for_peer(peer), 1);
    }

    /// `BLE-REASM-CHIMERA-ON-LOSS`, дыра В СЕРЕДИНЕ: чужой фрагмент не имеет
    /// права её заполнить — различитель тот же, пауза.
    ///
    /// Порядок различителем быть НЕ может: сборка out-of-order документирована
    /// эталоном (`ble_fragment_compat::reassemble_out_of_order_and_types`) и
    /// входит в BLE-interop red-line — попытка требовать порядок ломает её.
    #[test]
    fn middle_gap_is_not_filled_by_a_foreign_fragment_after_a_pause() {
        let peer: SenderId = [0xDD; ADDRESS_LEN];
        let mut reasm = BleReassembler::new();
        let t0 = Instant::now();

        assert_eq!(
            reasm.receive_fragment_at(&build_fragment(TYPE_START, 0, 3, &[0xA0]), peer, t0),
            Ok(None)
        );
        assert_eq!(
            reasm.receive_fragment_at(
                &build_fragment(TYPE_END, 2, 3, &[0xA2]),
                peer,
                t0 + Duration::from_millis(30)
            ),
            Ok(None),
            "out-of-order внутри одного пакета обязан собираться — это red-line"
        );
        // seq=1 своего пакета съело радио; через паузу приходит seq=1 ЧУЖОГО.
        let out = reasm.receive_fragment_at(
            &build_fragment(TYPE_CONTINUE, 1, 3, &[0xB1]),
            peer,
            t0 + Duration::from_millis(30) + INTER_FRAGMENT_TIMEOUT + Duration::from_millis(1),
        );
        assert_eq!(out, Ok(None), "склейка через паузу: {out:?}");
        assert_eq!(reasm.buffer_count_for_peer(peer), 1, "начат новый буфер");
    }

    /// Что правило НЕ закрывает, зафиксировано тестом, а не умолчанием: два
    /// пакета подряд внутри [`INTER_FRAGMENT_TIMEOUT`] при потере последнего
    /// фрагмента у первого по-прежнему склеиваются. Идентификатора пакета на
    /// проводе нет, локально этот случай неотличим от продолжения — закрытие
    /// требует поля в заголовке, то есть решения по BLE-wire.
    #[test]
    fn back_to_back_packets_within_the_window_still_merge_known_residue() {
        let peer: SenderId = [0xEE; ADDRESS_LEN];
        let mut reasm = BleReassembler::new();
        let t0 = Instant::now();

        assert_eq!(
            reasm.receive_fragment_at(&build_fragment(TYPE_START, 0, 2, &[0xA0]), peer, t0),
            Ok(None)
        );
        // Последний фрагмент A потерян; фрагмент B приходит сразу же.
        let out = reasm.receive_fragment_at(
            &build_fragment(TYPE_END, 1, 2, &[0xB1]),
            peer,
            t0 + Duration::from_millis(10),
        );
        assert_eq!(
            out,
            Ok(Some(vec![0xA0, 0xB1])),
            "остаток осознан: внутри окна склейка ещё возможна"
        );
    }

    /// `clear_peer` на пустом/незнакомом пире — no-op.
    #[test]
    fn clear_peer_unknown_is_noop() {
        let mut reasm = BleReassembler::new();
        reasm.clear_peer([0x42; ADDRESS_LEN]);
        assert_eq!(reasm.buffer_count_for_peer([0x42; ADDRESS_LEN]), 0);
    }

    /// C3: cap на partial-буферы — новый `total`-ключ сверх
    /// [`MAX_PARTIAL_BUFFERS`] отвергнут; существующий ключ достраивается.
    ///
    /// Карту наполняют РАЗНЫЕ пиры: с
    /// [`MAX_PARTIAL_BUFFERS_PER_PEER`] один пир до глобального потолка не
    /// достаёт, и это ровно то, что чинила
    /// `BLE-REASM-CAP-GLOBAL-AND-TTL-RESETTABLE`.
    #[test]
    fn cap_rejects_new_total_keys_over_limit() {
        let t0 = Instant::now();
        let mut reasm = BleReassembler::new();

        // Заполняем глобальный cap уникальными total-ключами (START seq=0 —
        // никогда не достроятся без остальных seq), по доле на пира.
        let peers_needed = MAX_PARTIAL_BUFFERS.div_ceil(MAX_PARTIAL_BUFFERS_PER_PEER);
        let mut opened = 0usize;
        for p in 0..peers_needed {
            let peer: SenderId = [0xC0 + p as u8; ADDRESS_LEN];
            for k in 0..MAX_PARTIAL_BUFFERS_PER_PEER {
                if opened == MAX_PARTIAL_BUFFERS {
                    break;
                }
                let total = 2 + k as u16;
                let f = build_fragment(TYPE_START, 0, total, &[0x00]);
                assert_eq!(reasm.receive_fragment_at(&f, peer, t0), Ok(None));
                opened += 1;
            }
        }
        assert_eq!(opened, MAX_PARTIAL_BUFFERS);

        // Новый пир с новым total сверх глобального cap — отвергнут.
        let newcomer: SenderId = [0xFE; ADDRESS_LEN];
        let over = build_fragment(TYPE_START, 0, 0xFFFF, &[0x00]);
        assert_eq!(
            reasm.receive_fragment_at(&over, newcomer, t0),
            Err(FragError::CapacityExhausted(MAX_PARTIAL_BUFFERS))
        );
        assert_eq!(reasm.buffer_count_for_peer(newcomer), 0);

        // Существующий ключ (total=2 у первого пира) по-прежнему принимает
        // фрагменты и достраивается — cap не блокирует уже открытые буферы.
        let first: SenderId = [0xC0; ADDRESS_LEN];
        let end = build_fragment(TYPE_END, 1, 2, &[0x11]);
        assert_eq!(
            reasm.receive_fragment_at(&end, first, t0),
            Ok(Some(vec![0x00, 0x11]))
        );
    }

    /// `BLE-REASM-CAP-GLOBAL-AND-TTL-RESETTABLE`, половина первая: потолок
    /// считался по ВСЕЙ карте, поэтому один пир, набрав 64 незавершённых
    /// буфера, отказывал в приёме настоящему соседу. Сцена именно про
    /// вытеснение: сначала жадный пир упирается в СВОЙ потолок, потом сосед
    /// приходит на пустое место.
    ///
    /// Справка об исполнении: счётчики буферов сняты по обоим пирам, и жадный
    /// остановлен ровно на [`MAX_PARTIAL_BUFFERS_PER_PEER`], а не на
    /// [`MAX_PARTIAL_BUFFERS`].
    #[test]
    fn one_peer_cannot_spend_the_whole_map_and_evict_a_real_neighbour() {
        let greedy: SenderId = [0x11; ADDRESS_LEN];
        let neighbour: SenderId = [0x22; ADDRESS_LEN];
        let t0 = Instant::now();
        let mut reasm = BleReassembler::new();

        // Жадный пир пытается открыть столько буферов, сколько вмещает вся
        // карта. Принято должно быть ровно MAX_PARTIAL_BUFFERS_PER_PEER.
        let mut accepted = 0usize;
        let mut refused = 0usize;
        for total in 2..(2 + MAX_PARTIAL_BUFFERS as u16) {
            let f = build_fragment(TYPE_START, 0, total, &[0x00]);
            match reasm.receive_fragment_at(&f, greedy, t0) {
                Ok(None) => accepted += 1,
                Err(FragError::CapacityExhausted(cap)) => {
                    assert_eq!(cap, MAX_PARTIAL_BUFFERS_PER_PEER);
                    refused += 1;
                }
                other => panic!("неожиданный исход на total={total}: {other:?}"),
            }
        }
        assert_eq!(accepted, MAX_PARTIAL_BUFFERS_PER_PEER);
        assert_eq!(refused, MAX_PARTIAL_BUFFERS - MAX_PARTIAL_BUFFERS_PER_PEER);
        assert_eq!(
            reasm.buffer_count_for_peer(greedy),
            MAX_PARTIAL_BUFFERS_PER_PEER
        );

        // Настоящий сосед приходит после — и место для него есть.
        let start = build_fragment(TYPE_START, 0, 2, &[0xB0]);
        let end = build_fragment(TYPE_END, 1, 2, &[0xB1]);
        assert_eq!(reasm.receive_fragment_at(&start, neighbour, t0), Ok(None));
        assert_eq!(reasm.buffer_count_for_peer(neighbour), 1);
        assert_eq!(
            reasm.receive_fragment_at(&end, neighbour, t0),
            Ok(Some(vec![0xB0, 0xB1]))
        );
    }

    /// `BLE-REASM-CAP-GLOBAL-AND-TTL-RESETTABLE`, половина вторая: базу TTL
    /// сбрасывал сам атакующий. Сброс по [`INTER_FRAGMENT_TIMEOUT`] заменял
    /// буфер целиком, вместе с `started`, поэтому пир, роняющий фрагмент чуть
    /// чаще, чем раз в 2 с, держал слот бессрочно — `sweep` не выселял его
    /// никогда.
    ///
    /// Справка об исполнении для «путь пройден»: каждый дрип несёт seq=0 с
    /// РАЗНЫМИ данными. Не сработай сброс — второй такой фрагмент вернул бы
    /// [`FragError::DuplicateConflict`]; `Ok(None)` на каждом шаге и есть
    /// доказательство, что ветка сброса исполнялась (12 раз).
    #[test]
    fn a_dripping_peer_cannot_reset_the_ttl_of_its_own_buffer() {
        let peer: SenderId = [0x33; ADDRESS_LEN];
        let t0 = Instant::now();
        let mut reasm = BleReassembler::new();

        let step = INTER_FRAGMENT_TIMEOUT + Duration::from_millis(100);
        let drips = (PARTIAL_BUFFER_TTL.as_millis() / step.as_millis()) as u32 + 1;
        let mut now = t0;
        let mut resets = 0u32;
        for i in 0..drips {
            let f = build_fragment(TYPE_START, 0, 3, &[i as u8]);
            assert_eq!(
                reasm.receive_fragment_at(&f, peer, now),
                Ok(None),
                "дрип {i}: ветка сброса не исполнилась (иначе был бы DuplicateConflict)"
            );
            if i > 0 {
                resets += 1;
            }
            now += step;
        }
        assert!(resets >= 1, "сцена не прогнала ни одного сброса");
        assert_eq!(reasm.buffer_count_for_peer(peer), 1);
        // Возраст ЗАПИСИ больше TTL, хотя последний фрагмент пришёл только что.
        assert!(now.saturating_duration_since(t0) > PARTIAL_BUFFER_TTL);

        reasm.sweep(now);
        assert_eq!(
            reasm.buffer_count_for_peer(peer),
            0,
            "буфер пережил TTL: базу сброса держит атакующий"
        );
    }

    /// C3: `sweep` выселяет протухший незавершённый буфер, но не трогает
    /// свежий (TTL по времени создания записи).
    #[test]
    fn sweep_evicts_stale_keeps_fresh() {
        let peer: SenderId = [0xDD; ADDRESS_LEN];
        let t0 = Instant::now();
        let mut reasm = BleReassembler::new();

        // Старый partial в t0.
        let stale = build_fragment(TYPE_START, 0, 3, &[0xA0]);
        assert_eq!(reasm.receive_fragment_at(&stale, peer, t0), Ok(None));

        // Свежий partial (другой total-ключ) спустя TTL.
        let t_fresh = t0 + PARTIAL_BUFFER_TTL;
        let fresh = build_fragment(TYPE_START, 0, 4, &[0xB0]);
        assert_eq!(reasm.receive_fragment_at(&fresh, peer, t_fresh), Ok(None));
        assert_eq!(reasm.buffer_count_for_peer(peer), 2);

        // Sweep спустя TTL+1s от t0: старый (age > TTL) выселен,
        // свежий (age = 1s) жив.
        reasm.sweep(t_fresh + Duration::from_secs(1));
        assert_eq!(reasm.buffer_count_for_peer(peer), 1);
    }

    /// C3: успешная сборка в пределах лимитов не сломана (регресс-guard).
    #[test]
    fn assembly_within_limits_unbroken() {
        let peer: SenderId = [0xEE; ADDRESS_LEN];
        let t0 = Instant::now();
        let mut reasm = BleReassembler::new();

        let start = build_fragment(TYPE_START, 0, 2, &[0x01, 0x02]);
        let end = build_fragment(TYPE_END, 1, 2, &[0x03]);
        assert_eq!(reasm.receive_fragment_at(&start, peer, t0), Ok(None));
        assert_eq!(
            reasm.receive_fragment_at(&end, peer, t0),
            Ok(Some(vec![0x01, 0x02, 0x03]))
        );
        assert_eq!(reasm.buffer_count_for_peer(peer), 0);
    }

    /// memory-DoS guard: буфер, чья сборка превышает MAX_REASSEMBLY_BYTES,
    /// отвергается на переполняющем фрагменте и сбрасывается.
    #[test]
    fn reassembly_over_cap_rejected_and_buffer_dropped() {
        let peer: SenderId = [0xDD; ADDRESS_LEN];
        let t0 = Instant::now();
        let mut reasm = BleReassembler::new();

        // Два фрагмента по 40 КБ (total=2): второй перевалит 64 КБ.
        let big = vec![0xAB; 40 * 1024];
        let f0 = build_fragment(TYPE_START, 0, 2, &big);
        let f1 = build_fragment(TYPE_END, 1, 2, &big);

        assert_eq!(reasm.receive_fragment_at(&f0, peer, t0), Ok(None));
        assert_eq!(reasm.buffer_count_for_peer(peer), 1);
        assert_eq!(
            reasm.receive_fragment_at(&f1, peer, t0),
            Err(FragError::ReassemblyTooLarge {
                have: 40 * 1024,
                add: 40 * 1024,
                cap: MAX_REASSEMBLY_BYTES,
            })
        );
        // Буфер сброшен (не остался пиниться в памяти).
        assert_eq!(reasm.buffer_count_for_peer(peer), 0);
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
