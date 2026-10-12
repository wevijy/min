// SPDX-License-Identifier: Apache-2.0
//! NonceCache — in-memory protection against replay attacks on the decrypt path.
//!
//! Implements C-S3 (SEC-8). The key is 32 bytes holding the 24-byte AEAD
//! nonce of the sealed packet, zero-padded: a fresh random nonce per seal,
//! so a repeat means a captured replay.
//!
//! Algorithm: handrolled LRU with no new dependency: `VecDeque` holds
//! insertion order (FIFO for capacity eviction), `HashMap` gives O(1) lookup
//! and stores `inserted_at_ms` for the TTL.
//!
//! Long-term persistence is the `nonce_journal` table (C-S3b);
//! `populate_from` restores the cache after a restart.

use std::collections::{HashMap, VecDeque};

/// Default capacity of the in-memory cache (SEC-8 decision: LRU of 10k entries).
pub const DEFAULT_CAPACITY: usize = 10_000;
/// Default TTL: 1 hour (SEC-8 decision: the window the journal lifts on boot).
pub const DEFAULT_TTL_MS: i64 = 60 * 60 * 1_000;

/// A nonce the cache has seen: when, and whether the packet was proven.
#[derive(Debug, Clone, Copy)]
struct Seen {
    at_ms: i64,
    /// TASK-197: we sent a delivery proof for this packet, so a byte copy
    /// (the sender's resend after a lost proof) earns the proof again.
    proven: bool,
}

/// In-memory LRU cache of seen nonces.
#[derive(Debug)]
pub struct NonceCache {
    order: VecDeque<[u8; 32]>,
    seen: HashMap<[u8; 32], Seen>,
    capacity: usize,
    ttl_ms: i64,
}

impl NonceCache {
    /// Create a cache with the given capacity and TTL (ms).
    pub fn new(capacity: usize, ttl_ms: i64) -> Self {
        Self {
            order: VecDeque::with_capacity(capacity),
            seen: HashMap::with_capacity(capacity),
            capacity,
            ttl_ms,
        }
    }

    /// Create a cache with defaults (10k entries, 1h TTL).
    pub fn with_defaults() -> Self {
        Self::new(DEFAULT_CAPACITY, DEFAULT_TTL_MS)
    }

    /// Check and record a nonce. Returns `true` if it is seen for the first time;
    /// `false` if it is a replay (already in the cache and not expired).
    ///
    /// Expired entries are not purged lazily — for that there is
    /// [`Self::evict_expired`] (called periodically from the tick).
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
        // `NONCE-ORDER-GROWS-ON-POST-TTL-REACCEPT`: a queue position is created
        // only by a NEW nonce. Re-acceptance after the TTL has expired is a normal
        // outcome (see `duplicate_after_ttl_is_fresh`), and an unconditional
        // `push_back` added a second entry on each such acceptance: `seen`
        // was overwritten, `order` grew. The shape is the same as the sibling
        // [`Self::populate_from`] thirty lines below.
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

    /// Remove entries older than `ttl_ms` relative to `now_ms`.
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

    /// Restore the cache from a journal dump (boot replay). Entries must
    /// be sorted by `seen_at_ms` in ascending order.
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

    /// Number of nonces held, expired ones included until eviction.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// `true` when no nonce is held.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

impl Default for NonceCache {
    fn default() -> Self {
        Self::with_defaults()
    }
}

/// Adapter over [`NonceCache`] for integration into `node_loop`. Holds a pending
/// batch of new nonces until the next persist tick (C-S3c).
#[derive(Debug, Default)]
pub struct NonceTracker {
    cache: NonceCache,
    pending: Vec<([u8; 32], i64)>,
}

impl NonceTracker {
    /// Create a tracker with the default cache (10k / 1h).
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

    /// Take the accumulated nonces for the persist batch (`Store::
    /// nonce_journal_append_batch`).
    pub fn drain_pending(&mut self) -> Vec<([u8; 32], i64)> {
        std::mem::take(&mut self.pending)
    }

    /// TASK-283: journal the pending nonces, capped at the cache's capacity.
    /// A batch the store refused goes back to the front of `pending` for the
    /// next tick: dropped, its nonces were missing from the journal, and a
    /// restart reopened their replay window.
    pub fn persist_pending(&mut self, store: &mut min_store::Store) -> min_store::Result<()> {
        let batch = self.drain_pending();
        if let Err(e) = store.nonce_journal_append_batch(&batch, DEFAULT_CAPACITY) {
            let newer = std::mem::replace(&mut self.pending, batch);
            self.pending.extend(newer);
            // A store that keeps refusing must not grow RAM in its place:
            // the journal could not hold more than this either.
            let excess = self.pending.len().saturating_sub(DEFAULT_CAPACITY);
            self.pending.drain(..excess);
            return Err(e);
        }
        Ok(())
    }

    /// Restore the cache at boot from the journal. Accepts entries that are already
    /// sorted (see `Store::nonce_journal_load_recent`).
    pub fn populate_from(&mut self, entries: Vec<([u8; 32], i64)>) {
        self.cache.populate_from(entries);
    }

    /// Expire stale entries (gc tick).
    pub fn evict_expired(&mut self, now_ms: i64) {
        self.cache.evict_expired(now_ms);
    }

    /// Number of nonces in the in-memory cache.
    pub fn len(&self) -> usize {
        self.cache.len()
    }

    /// `true` when the in-memory cache holds no nonce.
    pub fn is_empty(&self) -> bool {
        self.cache.is_empty()
    }

    /// Number of new nonces waiting for the next persist to the journal.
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

    /// TASK-283: a batch the store refused stays pending for the next tick,
    /// and the next tick, on a store that writes, journals it.
    #[test]
    fn a_refused_batch_stays_pending() {
        let mut tracker = NonceTracker::new();
        tracker.record(n(1), 100);
        tracker.record(n(2), 200);
        let (mut refusing, path) = crate::handlers::read_only_store("nonce-journal");
        assert!(tracker.persist_pending(&mut refusing).is_err());
        let _ = std::fs::remove_file(&path);
        assert_eq!(tracker.pending_len(), 2, "the refused batch was dropped");

        let mut store = min_store::Store::open_in_memory().unwrap();
        tracker.persist_pending(&mut store).unwrap();
        assert_eq!(tracker.pending_len(), 0);
        let journaled = store
            .nonce_journal_load_recent(1_000, DEFAULT_TTL_MS, DEFAULT_CAPACITY)
            .unwrap();
        assert_eq!(journaled, vec![(n(1), 100), (n(2), 200)]);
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

    /// `NONCE-ORDER-GROWS-ON-POST-TTL-REACCEPT`: the cache with a ceiling has a mode
    /// in which the ceiling is never reached — and in it the queue grew without
    /// bound.
    ///
    /// The scene is exactly that: a set slightly SMALLER than the capacity, repeated each TTL.
    /// `seen` is permanently below the ceiling ⇒ the capacity eviction branch never
    /// runs, and the only thing that can grow is `order`. That the scene is exactly
    /// such is asserted by the arm with a separate assert (`len` == the set size),
    /// rather than assumed: otherwise the equality of lengths below could hold
    /// because of eviction, not because of the fix.
    ///
    /// Counterfactual number, stated before the run: without the fix `order` = 9 × 20 = 180
    /// with `seen` = 9.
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
            "execution proof: every repeat must be accepted anew (otherwise the arm did not go \
                through the post-TTL acceptance path)"
        );
        assert_eq!(
            c.len(),
            SET as usize,
            "the capacity ceiling is not engaged in this scene — it is about the queue"
        );
        assert_eq!(
            c.order.len(),
            c.seen.len(),
            "the queue and the map must have the same length"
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
