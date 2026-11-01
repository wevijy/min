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

#[test]
fn the_first_self_announce_lands_inside_the_start_window() {
    let window = SELF_ANNOUNCE_START_WINDOW.as_millis() as u64;
    assert_eq!(self_announce_first_ms(0), 0);
    assert_eq!(self_announce_first_ms(window), window);
    // A draw outside the window is clamped, not trusted.
    assert_eq!(self_announce_first_ms(u64::MAX), window);
}

#[test]
fn the_start_window_draw_follows_the_seed_and_spreads_over_the_window() {
    let window = SELF_ANNOUNCE_START_WINDOW.as_millis() as u64;
    let draw = |seed: u64| self_announce_first_roll(&mut StdRng::seed_from_u64(seed));
    assert_eq!(draw(7), draw(7), "one seed, one start");
    let starts: Vec<u64> = (0..64).map(draw).collect();
    let (lo, hi) = (*starts.iter().min().unwrap(), *starts.iter().max().unwrap());
    assert!(hi <= window, "a start past the window: {hi} ms");
    assert!(
        lo < window / 4 && hi > 3 * window / 4,
        "64 seeds started within [{lo}..{hi}] ms of a {window} ms window"
    );
}

/// TASK-379: messages composed within one millisecond get distinct wire
/// timestamps, and the stamp rejoins the clock once the clock is ahead.
#[tokio::test(start_paused = true)]
async fn wire_timestamps_never_repeat_within_a_millisecond() {
    let clock = Clock::virtual_paused(1_700_000_000_000);
    let mut wire = WireClock::default();
    let burst: Vec<f64> = (0..3).map(|_| wire.next(clock)).collect();
    assert_eq!(burst[0], clock.unix_secs_f64(), "the first is the clock");
    assert!(
        burst.windows(2).all(|w| w[1] > w[0]),
        "strictly increasing: {burst:?}"
    );
    let later = Clock::virtual_paused(1_700_000_001_000);
    assert_eq!(wire.next(later), later.unix_secs_f64());
}

/// TASK-379 class: group stamps share the wire clock, in milliseconds.
#[tokio::test(start_paused = true)]
async fn group_stamps_never_repeat_within_a_millisecond() {
    let clock = Clock::virtual_paused(1_700_000_000_000);
    let mut wire = WireClock::default();
    let burst: Vec<i64> = (0..3).map(|_| wire.next_ms(clock)).collect();
    assert_eq!(
        burst,
        [1_700_000_000_000, 1_700_000_000_001, 1_700_000_000_002]
    );
}
