// SPDX-License-Identifier: Apache-2.0
//! `LINK-BUDGET-PRODUCT`: a global ceiling on the declared bytes of incoming
//! Resources **on top of** the per-Link `MAX_INCOMING_BYTES`.
//!
//! The two per-Link caps (`MAX_INCOMING_RESOURCES` on the count, `MAX_INCOMING_BYTES`
//! on bytes) are sound separately, but their PRODUCT times `MAX_RESPONDER_LINKS`
//! Links = 2 GiB of declared bodies and 154.9 MiB of markup (measured:
//! `tests/link_markup_budget.rs`, `tests/link_budget_reachability.rs`),
//! reachable with 256 packets of 94 B. Neither of the two caps may be lowered — they are
//! derived from independent quantities (`DEFAULT_MAX_QUEUE_BYTES_PER_DEST` and
//! the age of flood sessions); their product is wrong, and it had no guard.
//! This ceiling is the third one, in a third dimension.
//!
//! # Why `level` is a field and not a walk
//!
//! Summing `Σ incoming_declared_bytes()` over all Links on every declaration would
//! mean 256 × up to 144 receivers on EVERY ADV — trading a memory DoS for a CPU one.
//! Hence `level` is incremental, O(1) per packet. The price is that the field
//! may drift from the map; the guard is [`GlobalRxBudget::reconcile`], which
//! on `watchdog_tick` (1/s, O(links) — acceptable) checks `level` against the
//! actual sum and raises `drift`. Zero `drift` on all arms of the measurement is
//! the proof that the field did not lie.
//!
//! # Responder links against `cap`, initiator links against the headroom
//!
//! Responder (unsolicited) Links are admitted against `cap` and the rate, by the
//! same argument by which `MAX_RESPONDER_LINKS` counts only them. Initiator
//! Links are opened by our own code, but nothing bounds their number, and the
//! peer may advertise on them too: TASK-328 measured 64 initiator Links holding
//! 64 advertisements against a `cap` of four (`tests/resource_budget_initiator_links.rs`).
//! So they are admitted against [`INITIATOR_CEILING_FACTOR`] × `cap` of the
//! same `level`, occupancy only. A responder flood stops at `cap` and leaves a
//! whole `cap` to the node's own transfers — it cannot starve our mail sync —
//! and the rate stays a responder-only axis, so our own pulls are not throttled.

/// The default of the global ceiling: [`crate::config::DEFAULT_MAX_QUEUE_BYTES`] =
/// 64 MiB. An anchor, not an arbitrary choice: accepting AT ONCE more declared bytes
/// than the node is even prepared to STORE (`max_queue_bytes`) is pointless for the
/// propagation role. Both design boundaries are met: the honest peak measured
/// ≤ 16 MiB (three `propagation_*` scenes, `accepted` ≤ 16 with bodies
/// ≤ 1 MiB), while 64 MiB declared ⇒ ≈ 4.7 MiB of markup — phone-friendly.
pub const DEFAULT_MAX_INCOMING_BYTES_GLOBAL: usize = 64 * 1024 * 1024;

/// The refill window of the token bucket: over this many seconds a full `cap` burst
/// is absorbed again. An anchor for the default rate, not an arbitrary choice — "a full
/// bucket recovers in a minute".
pub const REFILL_WINDOW_SECS: u64 = 64;

/// The default absorption rate of declared bytes, bytes/s
/// (`PROP-TRANSFER-LIMITS-UNPORTED`, the cumulative half): `cap` per
/// [`REFILL_WINDOW_SECS`] = **1 MiB/s**. Above the honest peak (≤ 16 MiB across the whole
/// scene within seconds — the three `propagation_*` scenes), but finite: a flood of repeated
/// syncs is limited by this rate, not unbounded. `0` — the rate is lifted.
pub const DEFAULT_MAX_INCOMING_BYTES_PER_SEC: u64 =
    DEFAULT_MAX_INCOMING_BYTES_GLOBAL as u64 / REFILL_WINDOW_SECS;

/// The node ceiling for initiator Links, in multiples of `cap`: the responder
/// share (`cap`) plus one more `cap` that only the node's own Links can use.
pub const INITIATOR_CEILING_FACTOR: usize = 2;

/// The global budget of declared bytes of the node's incoming Resources: a token bucket.
///
/// Two exhaustions — **simultaneous** (memory) and **cumulative** (rate) —
/// one mechanism:
/// - `level` = the sum of declared bytes of LIVE receivers; the ceiling `cap`
///   bounds the instantaneous occupancy (RAM). Grows on accept, falls on
///   assembly / cancel / timeout / death of a Link.
/// - `tokens` = the rate bucket, capacity `cap` (burst), refilled at `refill_bps`
///   bytes/s. Admission SPENDS tokens by the declared size; assembly does **not**
///   return them — that is why repeated completed transfers no longer let a peer pull
///   N × 8 MiB in a row (`incoming_declared_bytes` stops being purely
///   simultaneous not because it was rewritten, but because a level with refill sits atop it
///   (the bucket).
///
/// `cap == 0` — the ceiling is lifted (counterfactual arm of the measurement, emergency switch).
/// `refill_bps == 0` — the rate is lifted (counterfactual of the cumulative arm): what remains is
/// the pure occupancy behaviour of step 2. The default CANNOT be "lifted" on either axis:
/// Android lives on `Config::default()`, and a zero there would mean "on the
/// phone there is no protection".
#[derive(Debug, Clone, Copy)]
pub struct GlobalRxBudget {
    level: usize,
    cap: usize,
    drift: u64,
    refill_bps: u64,
    tokens: f64,
    last_refill: f64,
}

impl GlobalRxBudget {
    /// A budget with a ceiling `cap` bytes and the rate lifted; `0` — no ceiling.
    pub fn new(cap: usize) -> Self {
        Self::with_refill(cap, 0)
    }

    /// A budget with an occupancy ceiling `cap` and a refill rate `refill_bps`
    /// bytes/s (`0` — the rate is lifted). The bucket starts full (`cap` tokens) —
    /// the node boots ready to absorb a burst.
    pub fn with_refill(cap: usize, refill_bps: u64) -> Self {
        Self {
            level: 0,
            cap,
            drift: 0,
            refill_bps,
            tokens: cap as f64,
            last_refill: 0.0,
        }
    }

    /// A budget without a ceiling. For the sans-io tests of the per-Link layer and for the delegate
    /// [`crate::resource_session::ResourceLinkContext::on_link_packet`], where
    /// the global ceiling is not considered.
    pub fn unlimited() -> Self {
        Self::new(0)
    }

    /// Whether the occupancy ceiling is lifted.
    pub fn is_unlimited(&self) -> bool {
        self.cap == 0
    }

    /// Refill the rate bucket by the monotonic clock `now` (lazily, on access).
    /// No-op when the rate is lifted. Tokens never exceed `cap` (burst).
    pub fn refill(&mut self, now: f64) {
        if self.refill_bps == 0 {
            return;
        }
        let elapsed = (now - self.last_refill).max(0.0);
        self.tokens = (self.tokens + elapsed * self.refill_bps as f64).min(self.cap as f64);
        self.last_refill = now;
    }

    /// Whether the budget would admit a further `bytes` declared bytes on BOTH axes: occupancy
    /// (`level + bytes <= cap`) AND rate (`tokens >= bytes`). Does NOT mutate;
    /// the refill is a separate [`Self::refill`] before the check. It spends the
    /// actual delta of the map via [`Self::apply_delta`] only after `route`.
    pub fn can_admit(&self, bytes: usize) -> bool {
        self.occupancy_ok(bytes) && self.rate_ok(bytes)
    }

    /// Whether an initiator Link may take a further `bytes` declared bytes:
    /// occupancy only, against [`INITIATOR_CEILING_FACTOR`] × `cap`. Does NOT mutate.
    pub fn can_admit_initiated(&self, bytes: usize) -> bool {
        self.is_unlimited()
            || self.level.saturating_add(bytes) <= self.cap.saturating_mul(INITIATOR_CEILING_FACTOR)
    }

    fn occupancy_ok(&self, bytes: usize) -> bool {
        self.is_unlimited() || self.level.saturating_add(bytes) <= self.cap
    }

    fn rate_ok(&self, bytes: usize) -> bool {
        self.refill_bps == 0 || self.tokens >= bytes as f64
    }

    /// Apply a signed delta of declared bytes (accept grows it, assembly /
    /// cancel / timeout shrink it). Saturates rather than overflowing.
    /// A positive delta = a new admission ⇒ SPENDS rate tokens by the same
    /// amount; a negative one (returning occupancy) does NOT return tokens —
    /// this is where the cumulative ceiling lies.
    pub fn apply_delta(&mut self, delta: i64) {
        if delta >= 0 {
            self.level = self.level.saturating_add(delta as usize);
            if self.refill_bps != 0 {
                self.tokens = (self.tokens - delta as f64).max(0.0);
            }
        } else {
            self.level = self.level.saturating_sub(delta.unsigned_abs() as usize);
        }
    }

    /// Release `bytes` (the death of a whole Link — outside the `route` path).
    pub fn release(&mut self, bytes: usize) {
        self.level = self.level.saturating_sub(bytes);
    }

    /// The current sum of declared bytes. O(1); the peak is handled by `fetch_max` over
    /// this value on the caller's side.
    pub fn level(&self) -> usize {
        self.level
    }

    /// The occupancy ceiling (`0` — lifted).
    pub fn cap(&self) -> usize {
        self.cap
    }

    /// Refill rate, bytes/s (`0` — lifted).
    pub fn refill_bps(&self) -> u64 {
        self.refill_bps
    }

    /// The current remaining rate tokens (burst capacity = `cap`).
    pub fn tokens(&self) -> f64 {
        self.tokens
    }

    /// How many times `level` diverged from the fact (the field's honesty guard).
    pub fn drift(&self) -> u64 {
        self.drift
    }

    /// Check `level` against the actual sum over the map. On divergence —
    /// correct it to the fact and raise `drift`. Returns `true` if it
    /// diverged. Called on `watchdog_tick`, where the map is fully visible.
    pub fn reconcile(&mut self, actual: usize) -> bool {
        if self.level != actual {
            self.level = actual;
            self.drift += 1;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlimited_admits_everything() {
        let b = GlobalRxBudget::unlimited();
        assert!(b.can_admit(usize::MAX));
        assert!(b.is_unlimited());
    }

    #[test]
    fn cap_admits_up_to_the_edge_and_refuses_past_it() {
        let mut b = GlobalRxBudget::new(1000);
        assert!(b.can_admit(1000));
        b.apply_delta(600);
        assert!(b.can_admit(400), "600 + 400 = 1000 = exactly at the edge");
        assert!(!b.can_admit(401), "600 + 401 > 1000");
        b.apply_delta(400);
        assert!(!b.can_admit(1), "budget full");
    }

    #[test]
    fn delta_and_release_are_symmetric_and_saturate() {
        let mut b = GlobalRxBudget::new(1000);
        b.apply_delta(700);
        b.apply_delta(-300);
        assert_eq!(b.level(), 400);
        b.release(1000); // more than there is — saturation, not a panic
        assert_eq!(b.level(), 0);
    }

    #[test]
    fn reconcile_flags_and_corrects_drift() {
        let mut b = GlobalRxBudget::new(1000);
        b.apply_delta(500);
        assert!(!b.reconcile(500), "matched — drift does not grow");
        assert_eq!(b.drift(), 0);
        assert!(b.reconcile(480), "diverged by 20");
        assert_eq!(b.level(), 480, "corrected to the fact");
        assert_eq!(b.drift(), 1);
    }

    #[test]
    fn refill_disabled_never_touches_rate() {
        // Counterfactual of the cumulative arm: refill_bps = 0 ⇒ pure occupancy.
        let mut b = GlobalRxBudget::new(1000); // rate lifted
        for _ in 0..100 {
            assert!(b.can_admit(1000), "occupancy free — always admits");
            b.apply_delta(1000); // admission
            b.apply_delta(-1000); // assembly frees occupancy
        }
        // 100 completed transfers of 1000 B passed — and that is the hole.
    }

    #[test]
    fn rate_bucket_stops_repeats_even_when_occupancy_is_free() {
        // A bucket: cap = burst = 2000, rate 100 B/s. Occupancy is released every time
        // by assembly, but the rate tokens are not.
        let mut b = GlobalRxBudget::with_refill(2000, 100);
        b.refill(0.0);
        assert!(b.can_admit(1000), "burst free");
        b.apply_delta(1000); // tokens 2000→1000, occupancy 1000
        b.apply_delta(-1000); // assembly: occupancy 0, tokens REMAINED 1000
        assert_eq!(b.level(), 0, "occupancy released");
        assert_eq!(b.tokens(), 1000.0, "but rate tokens did not come back");
        b.refill(0.0); // no time has passed — does not refill
        assert!(b.can_admit(1000), "the second still fits (burst)");
        b.apply_delta(1000);
        b.apply_delta(-1000);
        assert_eq!(b.tokens(), 0.0, "bucket empty");
        b.refill(0.0);
        assert!(
            !b.can_admit(1000),
            "the third is refused by the rate even though occupancy is 0 — the accumulation hole \
                is closed"
        );
    }

    #[test]
    fn rate_bucket_refills_over_time_and_resumes() {
        let mut b = GlobalRxBudget::with_refill(2000, 100);
        b.refill(0.0);
        b.apply_delta(2000); // bucket to zero
        b.apply_delta(-2000);
        assert_eq!(b.tokens(), 0.0);
        b.refill(5.0); // 5 s × 100 B/s = 500 tokens
        assert_eq!(b.tokens(), 500.0);
        assert!(b.can_admit(500), "refilled by exactly 500");
        assert!(!b.can_admit(501), "but no more");
        b.refill(1_000.0); // lots of time — but not above cap (burst)
        assert_eq!(b.tokens(), 2000.0, "bucket ceiling = cap");
    }
}
