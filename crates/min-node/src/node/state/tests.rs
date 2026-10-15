// SPDX-License-Identifier: Apache-2.0
use super::*;

const BASE: Duration = Duration::from_secs(240);

#[test]
fn a_self_announce_interval_stays_within_its_jitter() {
    let jitter = BASE.as_millis() as u64 * SELF_ANNOUNCE_JITTER_PERCENT / 100;
    let base = BASE.as_millis() as u64;
    assert_eq!(self_announce_next_ms(BASE, 0), base - jitter);
    assert_eq!(self_announce_next_ms(BASE, jitter), base);
    assert_eq!(self_announce_next_ms(BASE, 2 * jitter), base + jitter);
    // A draw outside the span is clamped, not trusted.
    assert_eq!(self_announce_next_ms(BASE, u64::MAX), base + jitter);
}
