// SPDX-License-Identifier: Apache-2.0
//! Virtual clock of the simulator.
//!
//! Built on `tokio::time::Instant`. Under `#[tokio::test(start_paused = true)]`
//! the tokio clock is already paused and deterministic (it advances only when a timer fires
//! or on `tokio::time::advance`) — `VirtualClock` does not duplicate its own
//! event queue, but merely converts it into a monotonic `now_ms` for metrics and
//! `SimNet` schedules. A manual advance ("move manually" in SIM-1 terms
//! task) is not needed for S1: the only consumer (`SimNet::schedule_delivery`)
//! uses `tokio::time::sleep` directly, which under a paused clock
//! is equivalent to manually advancing the event queue.

use tokio::time::Instant;

/// Granularity of the virtual clock under `#[tokio::test(start_paused = true)]`,
/// µs.
///
/// **Measured, not derived** (`quantises_sub_millisecond_sleeps` below): tokio
/// advances paused time in whole milliseconds, so a `sleep` shorter
/// than a millisecond wakes at the nearest millisecond boundary, and several
/// different sub-millisecond delays wake AT THE SAME moment.
///
/// The constant exists so that the medium model can ask itself
/// whether its contention window is representable on this clock
/// ([`crate::MediumModel::contention_below_clock_tick`]) — without this question
/// the collisions of `wifi_adhoc` were published for four months as a CSMA property, though
/// they were a quantisation artifact (`SIM-COLLISIONS-ARE-A-CLOCK-TICK-ARTIFACT`).
pub const VIRTUAL_CLOCK_TICK_US: u64 = 1_000;

/// Monotonic virtual clock counting milliseconds from the moment of
/// creation (`start()`).
#[derive(Debug, Clone)]
pub struct VirtualClock {
    epoch: Instant,
}

impl VirtualClock {
    /// Create the clock from the current tokio time (paused under `start_paused = true`,
    /// otherwise — the real wall clock).
    pub fn start() -> Self {
        Self {
            epoch: Instant::now(),
        }
    }

    /// How many virtual milliseconds have passed since `start()`.
    pub fn now_ms(&self) -> u64 {
        Instant::now()
            .saturating_duration_since(self.epoch)
            .as_millis() as u64
    }

    /// The same in microseconds. Needed by the medium model (P1): the airtime of a frame
    /// on fast channels is fractions of a millisecond (100 B at 20 Mbit/s = 40 µs),
    /// and rounding to ms would turn channel occupancy into zero.
    pub fn now_us(&self) -> u64 {
        Instant::now()
            .saturating_duration_since(self.epoch)
            .as_micros() as u64
    }
}

impl Default for VirtualClock {
    fn default() -> Self {
        Self::start()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// Instrument for [`VIRTUAL_CLOCK_TICK_US`]: sub-millisecond delays
    /// collapse into TWO moments in time, not sixteen.
    ///
    /// The arm exercises exactly the path where the CSMA backoff sits
    /// (`SimNet::carrier_sense` sleeps
    /// `tokio::time::sleep(Duration::from_micros(..))`), and checks both
    /// outcomes named before the run: delays within a tick are indistinguishable,
    /// delays larger than a tick are distinguishable. Without the second half the test
    /// would stay green on clocks that do not advance at all.
    ///
    /// **Measurement 2026-09-01 corrected the prediction.** Expected "all four
    /// delays wake at one moment", got `[0, 1000, 1000,
    /// 1000]` µs: a zero sleep does not advance the clock at all, while any NON-zero
    /// sub-tick sleep jumps exactly one tick. For `wifi_adhoc` (`cw_min = 16`,
    /// `slot_us = 9`) this means the whole contention window gives **two**
    /// distinguishable start moments instead of sixteen, and 15 draws out of 16 fall
    /// into the later one.
    #[tokio::test(start_paused = true)]
    async fn quantises_sub_millisecond_sleeps() {
        async fn wake_at_us(sleep_us: u64) -> u64 {
            let clock = VirtualClock::start();
            tokio::time::sleep(Duration::from_micros(sleep_us)).await;
            clock.now_us()
        }

        // The whole initial contention window of `wifi_adhoc`: cw_min = 16, slot = 9 µs,
        // i.e. delay = k × 9 µs for k ∈ 0..16.
        let window_us: Vec<u64> = (0..16u64).map(|slots| slots * 9).collect();
        let mut woke_at = Vec::new();
        for us in &window_us {
            woke_at.push(wake_at_us(*us).await);
        }
        let mut distinct: Vec<u64> = woke_at.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(
            distinct,
            vec![0, VIRTUAL_CLOCK_TICK_US],
            "окно конкуренции {window_us:?} мкс обязано схлопнуться ровно в два \
             момента (нулевой розыгрыш и тик), получено {woke_at:?}"
        );
        assert_eq!(
            woke_at.iter().filter(|t| **t == 0).count(),
            1,
            "не двигает часы только нулевая отсрочка: {woke_at:?}"
        );

        // Second half: beyond the tick the clock distinguishes delays normally —
        // so the first half is about quantisation, not about a stopped clock.
        let mut over_tick = Vec::new();
        for us in [1_000u64, 9_000, 90_000] {
            over_tick.push(wake_at_us(us).await);
        }
        assert!(
            over_tick.windows(2).all(|w| w[0] < w[1]),
            "надтиковые отсрочки обязаны различаться: {over_tick:?}"
        );
    }
}
