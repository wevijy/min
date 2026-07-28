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

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::preauth_frag::{peek_hs_id, FragError, HandshakeId, PreauthReassembler};
use crate::transport::TransportAddr;

/// Дефолтный потолок одновременных pending-handshake'ов на источник.
pub const DEFAULT_MAX_PER_SOURCE: usize = 4;
/// Дефолтный TTL неполного буфера (от первого фрагмента).
pub const DEFAULT_TTL: Duration = Duration::from_secs(5);
/// Дефолтное окно dedup завершённых/истёкших hs_id.
pub const DEFAULT_SEEN_TTL: Duration = Duration::from_secs(30);

/// Конфиг guard-слоя.
#[derive(Debug, Clone, Copy)]
pub struct GuardLimits {
    pub max_per_source: usize,
    pub ttl: Duration,
    pub seen_ttl: Duration,
}

impl Default for GuardLimits {
    fn default() -> Self {
        Self {
            max_per_source: DEFAULT_MAX_PER_SOURCE,
            ttl: DEFAULT_TTL,
            seen_ttl: DEFAULT_SEEN_TTL,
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
    limits: GuardLimits,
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
            limits,
        }
    }

    /// Число живых pending-буферов (тест/метрика).
    pub fn pending_count(&self) -> usize {
        self.meta.len()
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
                self.seen.insert(hs_id, now);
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
        self.seen.insert(*hs_id, now);
    }

    /// Прунинг истёкших буферов (TTL) и dedup-записей (seen_ttl).
    pub fn sweep(&mut self, now: Instant) {
        let ttl = self.limits.ttl;
        let expired: Vec<HandshakeId> = self
            .meta
            .iter()
            .filter(|(_, m)| now.saturating_duration_since(m.started) > ttl)
            .map(|(k, _)| *k)
            .collect();
        for hs_id in expired {
            self.reasm.drop_handshake(&hs_id);
            self.untrack(&hs_id);
            self.seen.insert(hs_id, now); // поздний дрип того же hs_id → Replayed
        }
        let seen_ttl = self.limits.seen_ttl;
        self.seen
            .retain(|_, t| now.saturating_duration_since(*t) <= seen_ttl);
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
