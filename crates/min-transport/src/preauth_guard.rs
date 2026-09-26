// SPDX-License-Identifier: Apache-2.0
//! DoS-guard слой над [`PreauthReassembler`] (S6-A, слайс A2).
//!
//! Pre-Link PQ-handshake собирается ДО аутентификации ⇒ reassembly-буферы
//! аллоцируются от неаутентифицированного источника. A1 дал структурные
//! bounds (clamp total, max-bytes, глобальный max-buffers); A2 добавляет
//! **источник-атрибуцию во времени** (advisor-checkpoint R2/R5):
//!
//! - **per-source cap:** не более `max_per_source` одновременных pending-
//!   handshake'ов на один [`TransportAddr`] (directly-connected DoS).
//! - **TTL:** неполный буфер живёт ≤ `ttl` от ПЕРВОГО фрагмента (не от
//!   последнего) ⇒ slow-loris-дрип не продлевает аренду памяти.
//! - **handshake-dedup:** завершённый/истёкший `hs_id` попадает в `seen`
//!   на `seen_ttl` ⇒ replay целого LR не форсит повторную ML-KEM-работу
//!   responder'а (advisor P1-1).
//!
//! Часы инжектируются (`now: Instant`) — слой чист и детерминированно
//! тестируем; node-loop передаёт `Instant::now()`. Stateless-cookie
//! (анти-amplification против spoofed-source) — примитив
//! `min_crypto::cookie`; его round-trip вплетается в Link-SM на A4.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use crate::preauth_frag::{peek_hs_id, FragError, HandshakeId, PreauthReassembler};
use crate::transport::TransportAddr;

/// Дефолтный потолок одновременных pending-handshake'ов на источник.
pub const DEFAULT_MAX_PER_SOURCE: usize = 4;
/// Дефолтный TTL неполного буфера (от первого фрагмента).
pub const DEFAULT_TTL: Duration = Duration::from_secs(5);
/// Дефолтное окно dedup завершённых/истёкших hs_id.
pub const DEFAULT_SEEN_TTL: Duration = Duration::from_secs(30);
/// Дефолтный потолок числа dedup-записей (`seen`).
///
/// `PREAUTH-SWEEP-IS-QUADRATIC`: у `seen` был TTL, но не было потолка, а
/// [`PreauthGuard::sweep`] звался на КАЖДЫЙ `receive()` и делал полный
/// `retain` по всей карте. Одно-фрагментный handshake завершается сразу и в
/// `max_per_source` (тот считает только pending) не попадает — то есть `seen`
/// рос свободно, и работа на пакет росла вместе с ним. Замер до правки:
/// 2000 фрагментов → 99 мс, 4000 → 421, 8000 → 1725, 16000 → 7436,
/// 32000 → 26992 (удвоение N учетверяет время) — инлайн на главном цикле узла.
///
/// Число — политика, а не эталон: у RNS dedup'а pre-auth handshake'ов нет
/// вовсе. 4096 записей при `DEFAULT_SEEN_TTL` = 30 с покрывают ~136
/// завершённых handshake'ов в секунду, чего гражданский узел не делает, а
/// стоят ~200 КБ.
pub const DEFAULT_MAX_SEEN: usize = 4096;

/// Конфиг guard-слоя.
#[derive(Debug, Clone, Copy)]
pub struct GuardLimits {
    pub max_per_source: usize,
    pub ttl: Duration,
    pub seen_ttl: Duration,
    /// Потолок числа dedup-записей. При переполнении вытесняется САМАЯ
    /// СТАРАЯ — она же ближе всех к истечению по `seen_ttl`.
    pub max_seen: usize,
}

impl Default for GuardLimits {
    fn default() -> Self {
        Self {
            max_per_source: DEFAULT_MAX_PER_SOURCE,
            ttl: DEFAULT_TTL,
            seen_ttl: DEFAULT_SEEN_TTL,
            max_seen: DEFAULT_MAX_SEEN,
        }
    }
}

/// Результат приёма фрагмента через guard.
#[derive(Debug, PartialEq, Eq)]
pub enum GuardOutcome {
    /// Ждём ещё фрагментов.
    Pending,
    /// Handshake собран целиком.
    Complete(Vec<u8>),
}

/// Ошибки guard-слоя.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GuardError {
    /// Фрагмент короче заголовка (hs_id не прочитать).
    #[error("malformed fragment header")]
    MalformedHeader,
    /// Превышен per-source потолок pending-handshake'ов.
    #[error("per-source pending-handshake cap {0} reached")]
    PerSourceLimit(usize),
    /// `hs_id` уже завершён/истёк недавно — replay отвергнут.
    #[error("handshake replayed (hs_id in dedup window)")]
    Replayed,
    /// Ошибка нижележащего reassembler'а (фрагмент отвергнут).
    #[error(transparent)]
    Frag(#[from] FragError),
}

#[derive(Debug)]
struct HsMeta {
    source: TransportAddr,
    started: Instant,
}

/// Guard над reassembler'ом: per-source cap + TTL + handshake-dedup.
#[derive(Debug)]
pub struct PreauthGuard {
    reasm: PreauthReassembler,
    /// Живые буферы: hs_id → (источник, момент первого фрагмента).
    meta: HashMap<HandshakeId, HsMeta>,
    /// Число живых буферов на источник.
    per_source: HashMap<TransportAddr, usize>,
    /// Недавно завершённые/истёкшие hs_id (dedup).
    seen: HashMap<HandshakeId, Instant>,
    /// Тот же набор в порядке ВСТАВКИ. `seen_ttl` одинаков для всех записей,
    /// поэтому порядок вставки = порядок истечения, и `sweep` снимает только
    /// голову очереди вместо полного прохода по карте.
    ///
    /// Запись живёт в паре с отметкой: повторная вставка того же `hs_id`
    /// (например `drop_handshake` по уже виденному) оставляет в очереди
    /// устаревший элемент, и он опознаётся несовпадением отметки — тогда из
    /// карты ничего не снимается.
    seen_order: VecDeque<(HandshakeId, Instant)>,
    limits: GuardLimits,
    /// Сколько записей `sweep` РАССМОТРЕЛ за жизнь guard'а. Прибор, а не
    /// метрика: «работа на пакет не растёт» и «путь не исполнялся» без
    /// счётчика рассмотренного неотличимы.
    swept_entries: u64,
}

impl Default for PreauthGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl PreauthGuard {
    pub fn new() -> Self {
        Self::with_limits(GuardLimits::default(), PreauthReassembler::new())
    }

    pub fn with_limits(limits: GuardLimits, reasm: PreauthReassembler) -> Self {
        Self {
            reasm,
            meta: HashMap::new(),
            per_source: HashMap::new(),
            seen: HashMap::new(),
            seen_order: VecDeque::new(),
            limits,
            swept_entries: 0,
        }
    }

    /// Число живых pending-буферов (тест/метрика).
    pub fn pending_count(&self) -> usize {
        self.meta.len()
    }

    /// Число живых dedup-записей. Не может превысить `limits.max_seen`.
    pub fn seen_count(&self) -> usize {
        self.seen.len()
    }

    /// Сколько записей [`PreauthGuard::sweep`] рассмотрел за всё время.
    /// Монотонно растёт; растёт ЛИНЕЙНО по числу принятых фрагментов —
    /// в этом и состоит лечение `PREAUTH-SWEEP-IS-QUADRATIC`.
    pub fn swept_entries(&self) -> u64 {
        self.swept_entries
    }

    /// Число pending-буферов для источника.
    pub fn pending_for(&self, source: &TransportAddr) -> usize {
        self.per_source.get(source).copied().unwrap_or(0)
    }

    /// Принять один фрагмент от `source` на момент `now`.
    pub fn receive(
        &mut self,
        fragment: &[u8],
        source: TransportAddr,
        now: Instant,
    ) -> Result<GuardOutcome, GuardError> {
        let hs_id = peek_hs_id(fragment).ok_or(GuardError::MalformedHeader)?;

        // TTL-прунинг перед учётом — освобождает слоты истёкших буферов.
        self.sweep(now);

        if self.seen.contains_key(&hs_id) {
            return Err(GuardError::Replayed);
        }

        let is_new = !self.meta.contains_key(&hs_id);
        if is_new && self.pending_for(&source) >= self.limits.max_per_source {
            return Err(GuardError::PerSourceLimit(self.limits.max_per_source));
        }

        match self.reasm.receive_fragment(fragment)? {
            Some(packet) => {
                // Собран целиком: снять учёт (если буфер был) + dedup.
                if !is_new {
                    self.untrack(&hs_id);
                }
                self.note_seen(hs_id, now);
                Ok(GuardOutcome::Complete(packet))
            }
            None => {
                if is_new {
                    self.meta.insert(
                        hs_id,
                        HsMeta {
                            source,
                            started: now,
                        },
                    );
                    *self.per_source.entry(source).or_insert(0) += 1;
                }
                Ok(GuardOutcome::Pending)
            }
        }
    }

    /// Принудительно снять handshake (teardown Link / успешный auth в A4).
    pub fn drop_handshake(&mut self, hs_id: &HandshakeId, now: Instant) {
        self.reasm.drop_handshake(hs_id);
        self.untrack(hs_id);
        self.note_seen(*hs_id, now);
    }

    /// Прунинг истёкших буферов (TTL) и dedup-записей (seen_ttl).
    ///
    /// Обе половины ограничены сверху и НЕ растут вместе с трафиком:
    /// - `meta` живёт ровно столько, сколько буферов держит reassembler
    ///   (запись заводится только когда тот принял фрагмент и вернул `None`,
    ///   и снимается вместе с его буфером) ⇒ ≤ `ReassemblerLimits::max_buffers`;
    /// - `seen` разбирается с головы `seen_order` до первой неистёкшей
    ///   записи, а сама карта ограничена `limits.max_seen`.
    pub fn sweep(&mut self, now: Instant) {
        let ttl = self.limits.ttl;
        self.swept_entries += self.meta.len() as u64;
        let expired: Vec<HandshakeId> = self
            .meta
            .iter()
            .filter(|(_, m)| now.saturating_duration_since(m.started) > ttl)
            .map(|(k, _)| *k)
            .collect();
        for hs_id in expired {
            self.reasm.drop_handshake(&hs_id);
            self.untrack(&hs_id);
            self.note_seen(hs_id, now); // поздний дрип того же hs_id → Replayed
        }
        let seen_ttl = self.limits.seen_ttl;
        while let Some(&(hs_id, at)) = self.seen_order.front() {
            if now.saturating_duration_since(at) <= seen_ttl {
                break;
            }
            self.seen_order.pop_front();
            self.swept_entries += 1;
            self.forget_seen(hs_id, at);
        }
    }

    /// Занести `hs_id` в dedup-окно, удерживая потолок `limits.max_seen`.
    ///
    /// Вытесняется самая старая запись — она же ближе всех к истечению по
    /// `seen_ttl`. Размен назван вслух: под флудом одно-фрагментных
    /// handshake'ов законный завершённый `hs_id` может выпасть из окна раньше
    /// `seen_ttl` и стать replay-able. Это слабее прежнего обещания, но
    /// прежнее обещание держалось неограниченной памятью и квадратичным
    /// временем на главном цикле; у эталона такого окна нет вовсе.
    fn note_seen(&mut self, hs_id: HandshakeId, now: Instant) {
        self.seen.insert(hs_id, now);
        self.seen_order.push_back((hs_id, now));
        while self.seen_order.len() > self.limits.max_seen {
            let Some((oldest, at)) = self.seen_order.pop_front() else {
                break;
            };
            self.swept_entries += 1;
            self.forget_seen(oldest, at);
        }
    }

    /// Снять запись из `seen`, если она та самая, что стояла в очереди.
    /// Несовпадение отметки означает устаревший элемент очереди (тот же
    /// `hs_id` был занесён повторно) — карту он не трогает.
    fn forget_seen(&mut self, hs_id: HandshakeId, at: Instant) {
        if self.seen.get(&hs_id) == Some(&at) {
            self.seen.remove(&hs_id);
        }
    }

    /// Снять метаданные + декремент per-source.
    fn untrack(&mut self, hs_id: &HandshakeId) {
        if let Some(meta) = self.meta.remove(hs_id) {
            if let Some(count) = self.per_source.get_mut(&meta.source) {
                *count -= 1;
                if *count == 0 {
                    self.per_source.remove(&meta.source);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::preauth_frag::PreauthFragmenter;
    use min_identity::ADDRESS_LEN;

    fn src(n: u8) -> TransportAddr {
        TransportAddr::Ble([n; ADDRESS_LEN])
    }

    /// Завершённый handshake освобождает per-source слот + ловится replay.
    #[test]
    fn complete_frees_slot_and_dedups() {
        let fr = PreauthFragmenter::new(40);
        let frags = fr.fragment([0x11; 16], &[1u8; 100]); // >1 фрагмент
        let mut g = PreauthGuard::new();
        let t0 = Instant::now();
        let s = src(1);

        let n = frags.len();
        for (i, f) in frags.iter().enumerate() {
            let out = g.receive(f, s, t0).unwrap();
            if i + 1 < n {
                assert_eq!(out, GuardOutcome::Pending);
                assert_eq!(g.pending_for(&s), 1);
            } else {
                assert!(matches!(out, GuardOutcome::Complete(_)));
            }
        }
        assert_eq!(g.pending_for(&s), 0); // слот освобождён
        assert_eq!(g.pending_count(), 0);

        // replay первого фрагмента того же hs_id → Replayed
        assert_eq!(g.receive(&frags[0], s, t0), Err(GuardError::Replayed));
    }

    /// Per-source cap: (max+1)-й одновременный handshake отвергнут;
    /// другой источник не затронут.
    #[test]
    fn per_source_cap_enforced() {
        let fr = PreauthFragmenter::new(40);
        let limits = GuardLimits {
            max_per_source: 2,
            ..Default::default()
        };
        let mut g = PreauthGuard::with_limits(limits, PreauthReassembler::new());
        let t0 = Instant::now();
        let s = src(1);

        // 2 разных hs_id (по одному START-фрагменту) от одного источника
        let a = fr.fragment([0x01; 16], &[9u8; 100]);
        let b = fr.fragment([0x02; 16], &[9u8; 100]);
        let c = fr.fragment([0x03; 16], &[9u8; 100]);
        assert_eq!(g.receive(&a[0], s, t0).unwrap(), GuardOutcome::Pending);
        assert_eq!(g.receive(&b[0], s, t0).unwrap(), GuardOutcome::Pending);
        assert_eq!(g.pending_for(&s), 2);

        // третий — отвергнут
        assert_eq!(g.receive(&c[0], s, t0), Err(GuardError::PerSourceLimit(2)));

        // другой источник свободен
        let s2 = src(2);
        assert_eq!(g.receive(&c[0], s2, t0).unwrap(), GuardOutcome::Pending);
        assert_eq!(g.pending_for(&s2), 1);
    }

    /// TTL: истёкший буфер выселяется, освобождая слот; повторный hs_id
    /// после выселения ловится как replay (seen).
    #[test]
    fn ttl_evicts_and_frees_slot() {
        let fr = PreauthFragmenter::new(40);
        let limits = GuardLimits {
            max_per_source: 1,
            ttl: Duration::from_secs(5),
            seen_ttl: Duration::from_secs(30),
            ..Default::default()
        };
        let mut g = PreauthGuard::with_limits(limits, PreauthReassembler::new());
        let t0 = Instant::now();
        let s = src(1);

        let a = fr.fragment([0x01; 16], &[9u8; 100]);
        assert_eq!(g.receive(&a[0], s, t0).unwrap(), GuardOutcome::Pending);
        assert_eq!(g.pending_for(&s), 1);

        // спустя 6с — другой hs_id: sweep выселит истёкший, слот свободен
        let t6 = t0 + Duration::from_secs(6);
        let b = fr.fragment([0x02; 16], &[9u8; 100]);
        assert_eq!(g.receive(&b[0], s, t6).unwrap(), GuardOutcome::Pending);
        assert_eq!(g.pending_for(&s), 1); // старый ушёл, новый занял
        assert_eq!(g.pending_count(), 1);

        // выселенный hs_id теперь в seen → replay отвергнут
        assert_eq!(g.receive(&a[1], s, t6), Err(GuardError::Replayed));
    }

    /// seen-запись истекает по seen_ttl → тот же hs_id снова принимается.
    #[test]
    fn seen_expires_after_seen_ttl() {
        let fr = PreauthFragmenter::new(40);
        let limits = GuardLimits {
            max_per_source: 4,
            ttl: Duration::from_secs(5),
            seen_ttl: Duration::from_secs(30),
            ..Default::default()
        };
        let mut g = PreauthGuard::with_limits(limits, PreauthReassembler::new());
        let t0 = Instant::now();
        let s = src(1);

        // одно-фрагментный handshake завершается сразу → в seen
        let one = fr.fragment([0x07; 16], &[3u8; 10]); // 10B < payload 20 → 1 фраг
        assert_eq!(one.len(), 1);
        assert!(matches!(
            g.receive(&one[0], s, t0).unwrap(),
            GuardOutcome::Complete(_)
        ));
        assert_eq!(g.receive(&one[0], s, t0), Err(GuardError::Replayed));

        // спустя 31с seen истёк → снова принимается (Complete)
        let t31 = t0 + Duration::from_secs(31);
        assert!(matches!(
            g.receive(&one[0], s, t31).unwrap(),
            GuardOutcome::Complete(_)
        ));
    }

    /// Malformed-фрагмент (короче заголовка) → MalformedHeader.
    #[test]
    fn malformed_header_rejected() {
        let mut g = PreauthGuard::new();
        let t0 = Instant::now();
        assert_eq!(
            g.receive(&[0u8; 4], src(1), t0),
            Err(GuardError::MalformedHeader)
        );
    }

    /// Одно-фрагментный handshake от одного источника: сколько бы их ни
    /// пришло, dedup-окно не растёт выше потолка, а работа `sweep` растёт
    /// ЛИНЕЙНО по числу принятых фрагментов.
    ///
    /// `PREAUTH-SWEEP-IS-QUADRATIC`. Справка об исполнении — три счёта
    /// РАССМОТРЕННОГО, а не «не упало»: `offered` (подано фрагментов),
    /// `completed` (сколько путь `GuardOutcome::Complete` реально прошёл — он
    /// и есть тот, что кладёт запись в `seen`) и `swept_entries()` (сколько
    /// записей рассмотрел `sweep`). Расхождение `offered` и `completed`
    /// значит, что фрагменты гасли раньше и вывод про `sweep` читать нельзя.
    ///
    /// Порог `swept < 4 * offered` — не подгонка под факт, а граница класса:
    /// у квадратичной сцены то же число равно `offered^2 / 2`, то есть при
    /// N = 4000 отличается от порога на три порядка.
    #[test]
    fn the_dedup_window_is_capped_and_sweep_work_stays_linear() {
        let fr = PreauthFragmenter::new(40);
        let limits = GuardLimits {
            max_seen: 512,
            ..Default::default()
        };
        let mut g = PreauthGuard::with_limits(limits, PreauthReassembler::new());
        let t0 = Instant::now();
        let s = src(1);

        let offered = 4000u32;
        let mut completed = 0u32;
        for i in 0..offered {
            let mut hs_id = [0u8; 16];
            hs_id[..4].copy_from_slice(&i.to_be_bytes());
            let frags = fr.fragment(hs_id, &[3u8; 10]);
            assert_eq!(frags.len(), 1, "сцена — одно-фрагментный handshake");
            if matches!(
                g.receive(&frags[0], s, t0).unwrap(),
                GuardOutcome::Complete(_)
            ) {
                completed += 1;
            }
        }

        assert_eq!(
            completed, offered,
            "путь Complete исполнен на каждом фрагменте: {completed} из {offered}"
        );
        assert_eq!(
            g.pending_for(&s),
            0,
            "одно-фрагментный handshake не занимает pending-слот — \
             ровно поэтому max_per_source его не ловит"
        );
        assert!(
            g.swept_entries() < 4 * u64::from(offered),
            "sweep рассмотрел {} записей на {offered} фрагментов — это не линия",
            g.swept_entries()
        );
        assert!(
            g.seen_count() <= 512,
            "dedup-окно {} при потолке 512",
            g.seen_count()
        );
    }

    /// Контроль на той же сцене: ниже потолка окно не режется, то есть
    /// различитель — потолок, а не что-либо ещё в стенде.
    #[test]
    fn below_the_cap_the_dedup_window_keeps_everything() {
        let fr = PreauthFragmenter::new(40);
        let limits = GuardLimits {
            max_seen: 512,
            ..Default::default()
        };
        let mut g = PreauthGuard::with_limits(limits, PreauthReassembler::new());
        let t0 = Instant::now();
        let s = src(1);

        for i in 0..512u32 {
            let mut hs_id = [0u8; 16];
            hs_id[..4].copy_from_slice(&i.to_be_bytes());
            let frags = fr.fragment(hs_id, &[3u8; 10]);
            g.receive(&frags[0], s, t0).unwrap();
        }
        assert_eq!(g.seen_count(), 512, "ровно до потолка ничего не вытеснено");

        // И самый первый hs_id всё ещё ловится как replay.
        let mut first = [0u8; 16];
        first[..4].copy_from_slice(&0u32.to_be_bytes());
        let frags = fr.fragment(first, &[3u8; 10]);
        assert_eq!(g.receive(&frags[0], s, t0), Err(GuardError::Replayed));
    }

    /// drop_handshake снимает учёт и заносит в seen.
    #[test]
    fn explicit_drop_untracks_and_dedups() {
        let fr = PreauthFragmenter::new(40);
        let a = fr.fragment([0x01; 16], &[9u8; 100]);
        let mut g = PreauthGuard::new();
        let t0 = Instant::now();
        let s = src(1);
        g.receive(&a[0], s, t0).unwrap();
        assert_eq!(g.pending_for(&s), 1);

        g.drop_handshake(&[0x01; 16], t0);
        assert_eq!(g.pending_for(&s), 0);
        assert_eq!(g.receive(&a[1], s, t0), Err(GuardError::Replayed));
    }
}
