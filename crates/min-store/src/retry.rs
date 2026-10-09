// SPDX-License-Identifier: Apache-2.0
//! Adaptive retry policy for Outbox.
//!
//! Pure function: the input is the number of failed attempts, the output is the Duration until
//! the next attempt (or None = exhausted, mark as dead).
//!
//! Wiring: on mark_failed the caller computes `next_attempt_at_ms = now_ms + backoff_ms`
//! and passes it to `outbox_mark_failed(Some(...))`. None → `outbox_mark_failed(None)`.
//!
//! `next_backoff(attempt)`: `attempt >= MAX_ATTEMPTS` → `None` (mark dead);
//! otherwise exponential `BASE * 2^(attempt-1)` clamped at `MAX`, plus jitter
//! (against a thundering herd after a restart). The tests below validate all 4 properties.

use std::time::Duration;

use rand::RngExt;

/// Base interval: the first retry comes ~BASE after the first failure.
pub const BASE: Duration = Duration::from_secs(30);

/// Upper bound of the interval.
pub const MAX: Duration = Duration::from_secs(60 * 60);

/// Jitter span.
pub const JITTER: Duration = Duration::from_secs(10);

/// Number of attempts made before giving up (including the first). After `MAX_ATTEMPTS`
/// failures the item is marked dead and has to be resurrected manually.
pub const MAX_ATTEMPTS: u32 = 10;

/// Backoff until the next attempt.
///
/// `attempt` is the number of failed attempts so far (1 = first failure).
pub fn next_backoff(attempt: u32) -> Option<Duration> {
    if attempt >= MAX_ATTEMPTS {
        return None;
    }
    // Exponential: BASE * 2^(attempt-1), clamped at MAX. saturating_sub guards
    // against attempt=0 (not part of the contract, but we do not panic). .min(20) caps the
    // shift at 2^20 ≈ 1M; beyond that the clamp to MAX applies anyway.
    let shift = attempt.saturating_sub(1).min(20);
    let exp = BASE.saturating_mul(1u32 << shift);
    let capped = exp.min(MAX);
    // Symmetric jitter: capped ± JITTER/2.
    let span_ms = JITTER.as_millis() as u64;
    let offset_ms = rand::rng().random_range(0..span_ms);
    let final_ms = capped.as_millis() as u64 + offset_ms - span_ms / 2;
    Some(Duration::from_millis(final_ms))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returns_none_at_or_above_max_attempts() {
        assert!(next_backoff(MAX_ATTEMPTS).is_none());
        assert!(next_backoff(MAX_ATTEMPTS + 5).is_none());
    }

    #[test]
    fn grows_exponentially_on_average() {
        // Average over 50 runs so that jitter does not produce a false positive.
        fn avg(attempt: u32) -> u64 {
            (0..50)
                .map(|_| next_backoff(attempt).unwrap().as_millis() as u64)
                .sum::<u64>()
                / 50
        }
        let a1 = avg(1);
        let a2 = avg(2);
        let a3 = avg(3);
        assert!(a2 > a1, "a2={} must be > a1={}", a2, a1);
        assert!(a3 > a2, "a3={} must be > a2={}", a3, a2);
    }

    #[test]
    fn capped_at_max_plus_jitter() {
        for attempt in 1..MAX_ATTEMPTS {
            let d = next_backoff(attempt).unwrap();
            assert!(
                d <= MAX + JITTER,
                "attempt={}: {:?} > MAX+JITTER ({:?})",
                attempt,
                d,
                MAX + JITTER
            );
        }
    }

    #[test]
    fn has_jitter() {
        // The same attempt must yield different values (with high probability).
        let samples: Vec<u64> = (0..20)
            .map(|_| next_backoff(3).unwrap().as_millis() as u64)
            .collect();
        let unique: std::collections::HashSet<_> = samples.iter().collect();
        assert!(
            unique.len() > 1,
            "no jitter detected: all 20 samples == {}",
            samples[0]
        );
    }
}
