// SPDX-License-Identifier: Apache-2.0
//! NonceCache — in-memory защита от replay-атак на decrypt-путь.
//!
//! Реализует C-S3 (SEC-8). The key is 32 bytes holding the 24-byte AEAD
//! nonce of the sealed packet, zero-padded: a fresh random nonce per seal,
//! so a repeat means a captured replay.
//!
//! Алгоритм — handroll LRU без новых depencency: `VecDeque` хранит
//! insertion order (FIFO для capacity-eviction), `HashMap` даёт O(1) lookup
//! и хранит `inserted_at_ms` для TTL.
//!
//! Долговременная персистентность — таблица `nonce_journal` (C-S3b);
//! `populate_from` восстанавливает кэш после рестарта.

use std::collections::{HashMap, VecDeque};

/// Дефолтная ёмкость in-memory кэша (решение SEC-8: LRU на 10k записей).
pub const DEFAULT_CAPACITY: usize = 10_000;
/// Дефолтный TTL — 1 час (решение SEC-8: окно, которое журнал поднимает на boot).
pub const DEFAULT_TTL_MS: i64 = 60 * 60 * 1_000;

/// A nonce the cache has seen: when, and whether the packet was proven.
#[derive(Debug, Clone, Copy)]
struct Seen {
    at_ms: i64,
    /// TASK-197: we sent a delivery proof for this packet, so a byte copy
    /// (the sender's resend after a lost proof) earns the proof again.
    proven: bool,
}

/// In-memory LRU-кэш увиденных nonce'ов.
#[derive(Debug)]
pub struct NonceCache {
    order: VecDeque<[u8; 32]>,
    seen: HashMap<[u8; 32], Seen>,
    capacity: usize,
    ttl_ms: i64,
}

impl NonceCache {
    /// Создать кэш с заданной ёмкостью и TTL (мс).
    pub fn new(capacity: usize, ttl_ms: i64) -> Self {
        Self {
            order: VecDeque::with_capacity(capacity),
            seen: HashMap::with_capacity(capacity),
            capacity,
            ttl_ms,
        }
    }

    /// Создать кэш с дефолтами (10k записей, 1ч TTL).
    pub fn with_defaults() -> Self {
        Self::new(DEFAULT_CAPACITY, DEFAULT_TTL_MS)
    }

    /// Проверить и записать nonce. Возвращает `true`, если впервые видим;
    /// `false`, если это replay (уже в кэше и не expired).
    ///
    /// Истёкшие записи лениво не вычищаются — для этого есть
    /// [`Self::evict_expired`] (зовётся периодически из tick'а).
    pub fn check_and_record(&mut self, nonce: [u8; 32], now_ms: i64) -> bool {
        if self.contains(&nonce, now_ms) {
            return false;
        }
        while self.seen.len() >= self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            } else {
                break;
            }
        }
        // `NONCE-ORDER-GROWS-ON-POST-TTL-REACCEPT`: позицию в очереди заводит
        // только НОВЫЙ nonce. Повторный приём после истечения TTL — штатный
        // исход (см. `duplicate_after_ttl_is_fresh`), и безусловный
        // `push_back` клал по второму экземпляру на каждый такой приём: `seen`
        // перезаписывался, `order` рос. Форма — та же, что у сиблинга
        // [`Self::populate_from`] тридцатью строками ниже.
        let fresh = Seen {
            at_ms: now_ms,
            proven: false,
        };
        if self.seen.insert(nonce, fresh).is_none() {
            self.order.push_back(nonce);
        }
        true
    }

    /// Seen within the TTL — a replay. Records nothing.
    pub fn contains(&self, nonce: &[u8; 32], now_ms: i64) -> bool {
        self.seen
            .get(nonce)
            .is_some_and(|s| now_ms.saturating_sub(s.at_ms) < self.ttl_ms)
    }

    /// TASK-197: note that the packet under `nonce` was proven.
    pub fn mark_proven(&mut self, nonce: &[u8; 32]) {
        if let Some(s) = self.seen.get_mut(nonce) {
            s.proven = true;
        }
    }

    /// TASK-197: was the packet under `nonce` proven (see [`Self::mark_proven`]).
    pub fn is_proven(&self, nonce: &[u8; 32]) -> bool {
        self.seen.get(nonce).is_some_and(|s| s.proven)
    }

    /// Удалить записи старше `ttl_ms` относительно `now_ms`.
    pub fn evict_expired(&mut self, now_ms: i64) {
        while let Some(front) = self.order.front() {
            let Some(inserted_at) = self.seen.get(front).map(|s| s.at_ms) else {
                self.order.pop_front();
                continue;
            };
            if now_ms.saturating_sub(inserted_at) >= self.ttl_ms {
                let f = *front;
                self.order.pop_front();
                self.seen.remove(&f);
            } else {
                break;
            }
        }
    }

    /// Восстановить кэш из journal-выгрузки (boot-replay). Entries должны
    /// быть отсортированы по `seen_at_ms` по возрастанию.
    pub fn populate_from(&mut self, entries: Vec<([u8; 32], i64)>) {
        for (nonce, at) in entries {
            if self.seen.len() >= self.capacity {
                if let Some(oldest) = self.order.pop_front() {
                    self.seen.remove(&oldest);
                }
            }
            let seen = Seen {
                at_ms: at,
                proven: false,
            };
            if self.seen.insert(nonce, seen).is_none() {
                self.order.push_back(nonce);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

impl Default for NonceCache {
    fn default() -> Self {
        Self::with_defaults()
    }
}

/// Адаптер над [`NonceCache`] для интеграции в `node_loop`. Хранит pending-
/// батч новых nonce'ов до следующего persist-tick'а (C-S3c).
#[derive(Debug, Default)]
pub struct NonceTracker {
    cache: NonceCache,
    pending: Vec<([u8; 32], i64)>,
}

impl NonceTracker {
    /// Создать tracker с дефолтным кэшем (10k / 1ч).
    pub fn new() -> Self {
        Self {
            cache: NonceCache::with_defaults(),
            pending: Vec::new(),
        }
    }

    /// Seen within the TTL: the caller drops the packet before decrypt.
    /// Records nothing — see [`Self::record`].
    pub fn is_replay(&self, nonce: &[u8; 32], now_ms: i64) -> bool {
        self.cache.contains(nonce, now_ms)
    }

    /// Record `nonce` once its packet has OPENED (TASK-197).
    ///
    /// Recording before the AEAD open let anyone who copied the nonce into
    /// garbage burn the genuine packet for the whole TTL, and let a stream of
    /// garbage nonces evict the cache without one valid ciphertext.
    pub fn record(&mut self, nonce: [u8; 32], now_ms: i64) {
        if self.cache.check_and_record(nonce, now_ms) {
            self.pending.push((nonce, now_ms));
        }
    }

    /// TASK-197: the packet under `nonce` was proven.
    pub fn mark_proven(&mut self, nonce: &[u8; 32]) {
        self.cache.mark_proven(nonce);
    }

    /// TASK-197: a byte copy of a proven packet earns the proof again.
    pub fn was_proven(&self, nonce: &[u8; 32]) -> bool {
        self.cache.is_proven(nonce)
    }

    /// Забрать накопленные nonce'ы для persist-batch'а (`Store::
    /// nonce_journal_append_batch`).
    pub fn drain_pending(&mut self) -> Vec<([u8; 32], i64)> {
        std::mem::take(&mut self.pending)
    }

    /// Восстановить кэш на boot из journal'а. Принимает уже отсортированные
    /// записи (см. `Store::nonce_journal_load_recent`).
    pub fn populate_from(&mut self, entries: Vec<([u8; 32], i64)>) {
        self.cache.populate_from(entries);
    }

    /// Истечь устаревшие записи (gc-tick).
    pub fn evict_expired(&mut self, now_ms: i64) {
        self.cache.evict_expired(now_ms);
    }

    pub fn len(&self) -> usize {
        self.cache.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cache.is_empty()
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(b: u8) -> [u8; 32] {
        [b; 32]
    }

    #[test]
    fn first_seen_returns_true() {
        let mut c = NonceCache::new(10, 1_000);
        assert!(c.check_and_record(n(1), 0));
    }

    #[test]
    fn duplicate_within_ttl_is_replay() {
        let mut c = NonceCache::new(10, 1_000);
        assert!(c.check_and_record(n(1), 0));
        assert!(!c.check_and_record(n(1), 500));
    }

    #[test]
    fn duplicate_after_ttl_is_fresh() {
        let mut c = NonceCache::new(10, 1_000);
        assert!(c.check_and_record(n(1), 0));
        c.evict_expired(2_000);
        assert!(c.check_and_record(n(1), 2_001));
    }

    #[test]
    fn capacity_overflow_evicts_oldest() {
        let mut c = NonceCache::new(3, 10_000);
        for i in 1..=3u8 {
            assert!(c.check_and_record(n(i), i as i64));
        }
        assert!(c.check_and_record(n(4), 4));
        assert_eq!(c.len(), 3);
        assert!(c.check_and_record(n(1), 5));
    }

    #[test]
    fn populate_from_restores_seen() {
        let mut c = NonceCache::new(10, 10_000);
        c.populate_from(vec![(n(1), 100), (n(2), 200)]);
        assert!(!c.check_and_record(n(1), 300));
        assert!(!c.check_and_record(n(2), 300));
        assert!(c.check_and_record(n(3), 300));
    }

    #[test]
    fn populate_from_respects_capacity() {
        let mut c = NonceCache::new(2, 10_000);
        c.populate_from(vec![(n(1), 1), (n(2), 2), (n(3), 3)]);
        assert_eq!(c.len(), 2);
        assert!(c.check_and_record(n(1), 100));
    }

    #[test]
    fn tracker_record_pushes_pending_only_on_fresh() {
        let mut t = NonceTracker::new();
        assert!(!t.is_replay(&n(1), 100));
        t.record(n(1), 100);
        assert!(t.is_replay(&n(1), 200));
        t.record(n(1), 200);
        assert_eq!(t.pending_len(), 1);
        t.record(n(2), 300);
        let drained = t.drain_pending();
        assert_eq!(drained.len(), 2);
        assert_eq!(t.pending_len(), 0);
    }

    /// `NONCE-ORDER-GROWS-ON-POST-TTL-REACCEPT`: у кэша с потолком есть режим,
    /// в котором потолок не включается ни разу, — и в нём очередь росла без
    /// предела.
    ///
    /// Сцена — та самая: набор чуть МЕНЬШЕ ёмкости, повторяемый каждый TTL.
    /// `seen` навсегда ниже потолка ⇒ ветка вытеснения по ёмкости не
    /// исполняется, и единственное, что может расти, — `order`. Что сцена
    /// именно такая, рука УТВЕРЖДАЕТ отдельным ассертом (`len` == размер
    /// набора), а не предполагает: иначе равенство длин ниже могло бы
    /// держаться на вытеснении, а не на фиксе.
    ///
    /// Число в контрфакте названо до прогона: без фикса `order` = 9 × 20 = 180
    /// при `seen` = 9.
    #[test]
    fn post_ttl_reaccept_does_not_duplicate_order() {
        const SET: u8 = 9;
        const ROUNDS: i64 = 20;
        let mut c = NonceCache::new(10, 1_000);
        let mut accepted = 0u32;
        for round in 0..ROUNDS {
            for i in 1..=SET {
                if c.check_and_record(n(i), round * 1_001) {
                    accepted += 1;
                }
            }
        }
        assert_eq!(
            accepted,
            SET as u32 * ROUNDS as u32,
            "справка об исполнении: каждый повтор обязан приниматься заново \
             (иначе рука не прошла путь пост-TTL-приёма)"
        );
        assert_eq!(
            c.len(),
            SET as usize,
            "потолок ёмкости в этой сцене не включается — она про очередь"
        );
        assert_eq!(
            c.order.len(),
            c.seen.len(),
            "очередь и карта обязаны быть одной длины"
        );
    }

    #[test]
    fn evict_expired_drains_only_expired_prefix() {
        let mut c = NonceCache::new(10, 1_000);
        c.check_and_record(n(1), 0);
        c.check_and_record(n(2), 500);
        c.check_and_record(n(3), 1_500);
        c.evict_expired(1_500);
        assert!(c.check_and_record(n(1), 2_000));
        assert!(!c.check_and_record(n(3), 2_001));
    }
}
