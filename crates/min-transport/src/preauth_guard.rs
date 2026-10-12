// SPDX-License-Identifier: Apache-2.0
//! DoS-guard layer over [`PreauthReassembler`] (S6-A, slice A2).
//!
//! The pre-Link PQ handshake is assembled BEFORE authentication ⇒ reassembly buffers
//! are allocated for an unauthenticated source. A1 gave structural
//! bounds (clamp total, max-bytes, global max-buffers); A2 adds
//! **source attribution over time** (advisor checkpoint R2/R5):
//!
//! - **per-source cap:** at most `max_per_source` concurrent pending
//!   handshakes per [`TransportAddr`] (directly-connected DoS).
//! - **TTL:** an incomplete buffer lives ≤ `ttl` from the FIRST fragment (not from
//!   the last one) ⇒ a slow-loris drip does not extend the memory lease.
//! - **handshake dedup:** a completed/expired `hs_id` enters `seen`
//!   for `seen_ttl` ⇒ replaying a whole LR does not force repeated ML-KEM work
//!   by the responder (advisor P1-1).
//!
//! Clocks are injected (`now: Instant`) — the layer is pure and deterministically
//! testable; the node loop passes `Instant::now()`. The stateless cookie
//! (anti-amplification against a spoofed source) is the primitive
//! `min_crypto::cookie`; its round trip is woven into the Link SM at A4.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use crate::preauth_frag::{peek_hs_id, FragError, HandshakeId, PreauthReassembler};
use crate::transport::TransportAddr;

/// Default cap on concurrent pending handshakes per source.
pub const DEFAULT_MAX_PER_SOURCE: usize = 4;
/// Default TTL of an incomplete buffer (from the first fragment).
pub const DEFAULT_TTL: Duration = Duration::from_secs(5);
/// Default dedup window for completed/expired hs_ids.
pub const DEFAULT_SEEN_TTL: Duration = Duration::from_secs(30);
/// Default cap on the number of dedup entries (`seen`).
///
/// `PREAUTH-SWEEP-IS-QUADRATIC`: `seen` had a TTL but no cap, and
/// [`PreauthGuard::sweep`] was called on EVERY `receive()` and did a full
/// `retain` over the whole map. A single-fragment handshake completes at once and does not
/// count against `max_per_source` (which counts only pending) — so `seen`
/// grew freely, and the work per packet grew with it. Measurement before the fix:
/// 2000 fragments → 99 ms, 4000 → 421, 8000 → 1725, 16000 → 7436,
/// 32000 → 26992 (doubling N quadruples the time) — inline on the node's main loop.
///
/// The number is a policy, not a reference: RNS has no dedup of pre-auth handshakes
/// at all. 4096 entries at `DEFAULT_SEEN_TTL` = 30 s cover ~136
/// completed handshakes per second, which a civilian node does not do, and
/// cost ~200 KB.
pub const DEFAULT_MAX_SEEN: usize = 4096;

/// Guard layer config.
#[derive(Debug, Clone, Copy)]
pub struct GuardLimits {
    /// Cap on concurrent pending handshakes from one source address.
    pub max_per_source: usize,
    /// Lifetime of an incomplete buffer, counted from its first fragment.
    pub ttl: Duration,
    /// How long a completed or expired `hs_id` stays in the dedup set.
    pub seen_ttl: Duration,
    /// Cap on the number of dedup entries. On overflow the OLDEST one is evicted
    /// — it is also the closest to expiry by `seen_ttl`.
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

/// Result of receiving a fragment through the guard.
#[derive(Debug, PartialEq, Eq)]
pub enum GuardOutcome {
    /// Still waiting for more fragments.
    Pending,
    /// The handshake has been assembled whole.
    Complete(Vec<u8>),
}

/// Guard layer errors.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GuardError {
    /// Fragment shorter than the header (hs_id cannot be read).
    #[error("malformed fragment header")]
    MalformedHeader,
    /// The per-source cap on pending handshakes has been exceeded.
    #[error("per-source pending-handshake cap {0} reached")]
    PerSourceLimit(usize),
    /// `hs_id` has already completed/expired recently — replay rejected.
    #[error("handshake replayed (hs_id in dedup window)")]
    Replayed,
    /// Error of the underlying reassembler (fragment rejected).
    #[error(transparent)]
    Frag(#[from] FragError),
}

#[derive(Debug)]
struct HsMeta {
    source: TransportAddr,
    started: Instant,
}

/// Guard over the reassembler: per-source cap + TTL + handshake dedup.
#[derive(Debug)]
pub struct PreauthGuard {
    reasm: PreauthReassembler,
    /// Live buffers: hs_id → (source, time of the first fragment).
    meta: HashMap<HandshakeId, HsMeta>,
    /// Number of live buffers per source.
    per_source: HashMap<TransportAddr, usize>,
    /// Recently completed/expired hs_ids (dedup).
    seen: HashMap<HandshakeId, Instant>,
    /// The same set in INSERTION order. `seen_ttl` is the same for all entries,
    /// so insertion order = expiry order, and `sweep` removes only
    /// the head of the queue instead of a full pass over the map.
    ///
    /// An entry lives paired with a mark: a repeated insertion of the same `hs_id`
    /// (for example `drop_handshake` on one already seen) leaves a
    /// stale element in the queue, and it is recognised by a mark mismatch — then nothing
    /// is removed from the map.
    seen_order: VecDeque<(HandshakeId, Instant)>,
    limits: GuardLimits,
    /// How many entries `sweep` EXAMINED over the guard's lifetime. An instrument, not a
    /// metric: "work per packet does not grow" and "the path was not executed" are
    /// indistinguishable without a counter of what was examined.
    swept_entries: u64,
}

impl Default for PreauthGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl PreauthGuard {
    /// A guard with the default [`GuardLimits`] over a default reassembler.
    pub fn new() -> Self {
        Self::with_limits(GuardLimits::default(), PreauthReassembler::new())
    }

    /// A guard bounded by `limits` over the given reassembler.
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

    /// Number of live pending buffers (test/metric).
    pub fn pending_count(&self) -> usize {
        self.meta.len()
    }

    /// Number of live dedup entries. Cannot exceed `limits.max_seen`.
    pub fn seen_count(&self) -> usize {
        self.seen.len()
    }

    /// How many entries [`PreauthGuard::sweep`] examined in total.
    /// Grows monotonically; grows LINEARLY with the number of accepted fragments —
    /// this is precisely the cure for `PREAUTH-SWEEP-IS-QUADRATIC`.
    pub fn swept_entries(&self) -> u64 {
        self.swept_entries
    }

    /// Number of pending buffers for a source.
    pub fn pending_for(&self, source: &TransportAddr) -> usize {
        self.per_source.get(source).copied().unwrap_or(0)
    }

    /// Accept one fragment from `source` at time `now`.
    pub fn receive(
        &mut self,
        fragment: &[u8],
        source: TransportAddr,
        now: Instant,
    ) -> Result<GuardOutcome, GuardError> {
        let hs_id = peek_hs_id(fragment).ok_or(GuardError::MalformedHeader)?;

        // TTL pruning before accounting — frees the slots of expired buffers.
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
                // Assembled whole: remove the accounting (if there was a buffer) + dedup.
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

    /// Forcibly remove a handshake (Link teardown / successful auth in A4).
    pub fn drop_handshake(&mut self, hs_id: &HandshakeId, now: Instant) {
        self.reasm.drop_handshake(hs_id);
        self.untrack(hs_id);
        self.note_seen(*hs_id, now);
    }

    /// Pruning of expired buffers (TTL) and dedup entries (seen_ttl).
    ///
    /// Both halves are bounded from above and do NOT grow with the traffic:
    /// - `meta` lives exactly as long as the buffers the reassembler holds
    ///   (an entry is created only when it accepted a fragment and returned `None`,
    ///   and is removed together with its buffer) ⇒ ≤ `ReassemblerLimits::max_buffers`;
    /// - `seen` is drained from the head of `seen_order` up to the first unexpired
    ///   entry, and the map itself is bounded by `limits.max_seen`.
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
            self.note_seen(hs_id, now); // a late drip of the same hs_id → Replayed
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

    /// Record `hs_id` in the dedup window, holding the `limits.max_seen` cap.
    ///
    /// The oldest entry is evicted — it is also the closest to expiry by
    /// `seen_ttl`. The trade-off is named aloud: under a flood of single-fragment
    /// handshakes a legitimate completed `hs_id` may fall out of the window before
    /// `seen_ttl` and become replayable. This is weaker than the previous promise, but
    /// the previous promise was kept by unbounded memory and quadratic
    /// time on the main loop; the reference has no such window at all.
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

    /// Remove an entry from `seen` if it is the one that stood in the queue.
    /// A mark mismatch means a stale queue element (the same
    /// `hs_id` was recorded again) — it does not touch the map.
    fn forget_seen(&mut self, hs_id: HandshakeId, at: Instant) {
        if self.seen.get(&hs_id) == Some(&at) {
            self.seen.remove(&hs_id);
        }
    }

    /// Remove the metadata + decrement the per-source count.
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

    /// A completed handshake frees its per-source slot + is caught by replay.
    #[test]
    fn complete_frees_slot_and_dedups() {
        let fr = PreauthFragmenter::new(40);
        let frags = fr.fragment([0x11; 16], &[1u8; 100]); // >1 fragment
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
        assert_eq!(g.pending_for(&s), 0); // slot freed
        assert_eq!(g.pending_count(), 0);

        // replay of the first fragment of the same hs_id → Replayed
        assert_eq!(g.receive(&frags[0], s, t0), Err(GuardError::Replayed));
    }

    /// Per-source cap: the (max+1)-th concurrent handshake is rejected;
    /// another source is not affected.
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

        // 2 different hs_ids (one START fragment each) from one source
        let a = fr.fragment([0x01; 16], &[9u8; 100]);
        let b = fr.fragment([0x02; 16], &[9u8; 100]);
        let c = fr.fragment([0x03; 16], &[9u8; 100]);
        assert_eq!(g.receive(&a[0], s, t0).unwrap(), GuardOutcome::Pending);
        assert_eq!(g.receive(&b[0], s, t0).unwrap(), GuardOutcome::Pending);
        assert_eq!(g.pending_for(&s), 2);

        // the third — rejected
        assert_eq!(g.receive(&c[0], s, t0), Err(GuardError::PerSourceLimit(2)));

        // another source is free
        let s2 = src(2);
        assert_eq!(g.receive(&c[0], s2, t0).unwrap(), GuardOutcome::Pending);
        assert_eq!(g.pending_for(&s2), 1);
    }

    /// TTL: an expired buffer is evicted, freeing its slot; a repeated hs_id
    /// after eviction is caught as a replay (seen).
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

        // after 6 s — another hs_id: sweep evicts the expired one, the slot is free
        let t6 = t0 + Duration::from_secs(6);
        let b = fr.fragment([0x02; 16], &[9u8; 100]);
        assert_eq!(g.receive(&b[0], s, t6).unwrap(), GuardOutcome::Pending);
        assert_eq!(g.pending_for(&s), 1); // old one left, new one took the slot
        assert_eq!(g.pending_count(), 1);

        // the evicted hs_id is now in seen → replay rejected
        assert_eq!(g.receive(&a[1], s, t6), Err(GuardError::Replayed));
    }

    /// A seen entry expires by seen_ttl → the same hs_id is accepted again.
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

        // a single-fragment handshake completes at once → into seen
        let one = fr.fragment([0x07; 16], &[3u8; 10]); // 10B < payload 20 → 1 fragment
        assert_eq!(one.len(), 1);
        assert!(matches!(
            g.receive(&one[0], s, t0).unwrap(),
            GuardOutcome::Complete(_)
        ));
        assert_eq!(g.receive(&one[0], s, t0), Err(GuardError::Replayed));

        // after 31 s seen has expired → accepted again (Complete)
        let t31 = t0 + Duration::from_secs(31);
        assert!(matches!(
            g.receive(&one[0], s, t31).unwrap(),
            GuardOutcome::Complete(_)
        ));
    }

    /// Malformed fragment (shorter than the header) → MalformedHeader.
    #[test]
    fn malformed_header_rejected() {
        let mut g = PreauthGuard::new();
        let t0 = Instant::now();
        assert_eq!(
            g.receive(&[0u8; 4], src(1), t0),
            Err(GuardError::MalformedHeader)
        );
    }

    /// Single-fragment handshakes from one source: however many of them
    /// arrive, the dedup window does not grow above the cap, while the work of `sweep` grows
    /// LINEARLY with the number of accepted fragments.
    ///
    /// `PREAUTH-SWEEP-IS-QUADRATIC`. Execution proof — three counts
    /// EXAMINED, not "did not fail": `offered` (fragments submitted),
    /// `completed` (how many times the `GuardOutcome::Complete` path actually ran — it is
    /// the one that puts the entry into `seen`) and `swept_entries()` (how many
    /// entries `sweep` examined). A mismatch between `offered` and `completed`
    /// means fragments were dropped earlier, and the conclusion about `sweep` cannot be read.
    ///
    /// The threshold `swept < 4 * offered` is not a fit to the fact but a class boundary:
    /// for a quadratic scene the same number is `offered^2 / 2`, that is, at
    /// N = 4000 it differs from the threshold by three orders of magnitude.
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
            assert_eq!(frags.len(), 1, "scene — single-fragment handshake");
            if matches!(
                g.receive(&frags[0], s, t0).unwrap(),
                GuardOutcome::Complete(_)
            ) {
                completed += 1;
            }
        }

        assert_eq!(
            completed, offered,
            "the Complete path executed on each fragment: {completed} of {offered}"
        );
        assert_eq!(
            g.pending_for(&s),
            0,
            "a single-fragment handshake does not occupy a pending slot — \
             exactly why max_per_source does not catch it"
        );
        assert!(
            g.swept_entries() < 4 * u64::from(offered),
            "sweep examined {} entries for {offered} fragments — this is not a line",
            g.swept_entries()
        );
        assert!(
            g.seen_count() <= 512,
            "dedup window {} with ceiling 512",
            g.seen_count()
        );
    }

    /// Control on the same scene: below the cap the window is not cut, that is,
    /// the discriminator is the cap, not anything else in the rig.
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
        assert_eq!(
            g.seen_count(),
            512,
            "nothing evicted up to exactly the ceiling"
        );

        // And the very first hs_id is still caught as a replay.
        let mut first = [0u8; 16];
        first[..4].copy_from_slice(&0u32.to_be_bytes());
        let frags = fr.fragment(first, &[3u8; 10]);
        assert_eq!(g.receive(&frags[0], s, t0), Err(GuardError::Replayed));
    }

    /// drop_handshake removes the accounting and records into seen.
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
