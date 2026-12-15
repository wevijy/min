// SPDX-License-Identifier: Apache-2.0
//! SIM-1 S1b: injectable time source of the node.
//!
//! The node must not call `std::time::Instant::now()` / `SystemTime::now()`
//! directly: under the simulator (`min-sim`, tokio `start_paused`) real clocks
//! break determinism: node_loop timers advance on virtual time, while
//! inline `now()` follows wall time. `Clock` provides both axes from one source:
//!
//! - **mono** ([`Clock::now`]) — monotonic `std::time::Instant`. In
//!   [`Clock::real`] these are the system clock; in [`Clock::virtual_paused`] —
//!   `tokio::time::Instant::now().into_std()`, i.e. the virtual time of the paused
//!   runtime (tokio with `test-util` fabricates consistent `Instant`s).
//!   The type at call sites stays `std::time::Instant` — sans-io core and
//!   structs do not change. Invariant: under Virtual ALL node mono values must
//!   originate from `clock.now()` (a raw `Instant::now()` gives an incomparable
//!   scale).
//! - **wall** ([`Clock::unix_ms`] / [`Clock::unix_secs_f64`] /
//!   [`Clock::system_now`]) — Unix time for LXMF ts / store GC / event ts.
//!   Under Virtual = `wall_epoch + virtual elapsed` — deterministic and
//!   identical for all nodes of one scenario.
//!
//! `Clock` is `Copy`; it lives as a field in `NodeContext` and is passed by value
//! into structs/helpers that need time outside the loop level.

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Time source of the node (mono + wall). See the module docs.
#[derive(Debug, Clone, Copy)]
pub struct Clock(ClockKind);

#[derive(Debug, Clone, Copy)]
enum ClockKind {
    /// System clock (prod/CLI/FFI).
    Real,
    /// Virtual clock of the simulator: mono = tokio paused time, wall =
    /// `wall_epoch_ms` + virtual elapsed since creation.
    Virtual {
        wall_epoch_ms: u64,
        mono_epoch: tokio::time::Instant,
        /// TASK-170: how far this node's wall clock is off the scene's, in
        /// ms ([`Clock::with_wall_shift`]); `None` — on time.
        wall_shift: Option<&'static AtomicI64>,
    },
}

impl Clock {
    /// Real system clock — the default for all production paths.
    pub fn real() -> Self {
        Clock(ClockKind::Real)
    }

    /// Virtual clock on top of a paused tokio runtime (`test-util`).
    ///
    /// Captures the current `tokio::time::Instant` as the zero point of the wall axis.
    /// Call it INSIDE the scenario's runtime (min-sim harness) — otherwise the zero
    /// point will not match the virtual scale of the nodes.
    ///
    /// # Panics
    /// Outside a paused runtime (TASK-543): there `tokio::time::Instant::now()`
    /// is the wall clock, and the "virtual" clock would drift between two
    /// readings by however long the machine took — a test comparing them
    /// fails under load. A plain `#[test]` takes
    /// `#[tokio::test(start_paused = true)]`.
    pub fn virtual_paused(wall_epoch_ms: u64) -> Self {
        let mono_epoch = tokio::time::Instant::now();
        assert!(
            time_stands_still(mono_epoch),
            "Clock::virtual_paused needs a paused tokio runtime \
             (#[tokio::test(start_paused = true)]): outside one it follows the wall clock"
        );
        Clock(ClockKind::Virtual {
            wall_epoch_ms,
            mono_epoch,
            wall_shift: None,
        })
    }

    /// The same virtual clock with a wall axis `shift` ms off the scene's:
    /// a node whose clock is wrong (TASK-170 §3.0, the owner's clock went
    /// back). The shift is read on every call, so the scene moves the clock
    /// while the node runs; mono time is untouched, as a wall clock set by
    /// hand does not move the monotonic one.
    ///
    /// # Panics
    /// On [`Clock::real`]: system time is not ours to shift.
    pub fn with_wall_shift(self, shift: &'static AtomicI64) -> Self {
        match self.0 {
            ClockKind::Real => panic!("a wall shift exists only on the virtual clock"),
            ClockKind::Virtual {
                wall_epoch_ms,
                mono_epoch,
                ..
            } => Clock(ClockKind::Virtual {
                wall_epoch_ms,
                mono_epoch,
                wall_shift: Some(shift),
            }),
        }
    }

    /// Monotonic 'now'. Type `std::time::Instant`, so as not to change the
    /// sans-io signatures; under Virtual the value is fabricated by the paused
    /// tokio clock and is comparable only with other values from `Clock`.
    pub fn now(&self) -> Instant {
        match self.0 {
            ClockKind::Real => Instant::now(),
            ClockKind::Virtual { .. } => tokio::time::Instant::now().into_std(),
        }
    }

    /// Wall time: milliseconds since the Unix epoch.
    pub fn unix_ms(&self) -> u64 {
        match self.0 {
            ClockKind::Real => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or(Duration::ZERO)
                .as_millis() as u64,
            ClockKind::Virtual {
                wall_epoch_ms,
                mono_epoch,
                wall_shift,
            } => {
                let elapsed = tokio::time::Instant::now().duration_since(mono_epoch);
                let scene = wall_epoch_ms + elapsed.as_millis() as u64;
                let shift = wall_shift.map_or(0, |s| s.load(Ordering::Relaxed));
                scene.saturating_add_signed(shift)
            }
        }
    }

    /// Wall time: whole seconds since the Unix epoch (truncated).
    pub fn unix_secs(&self) -> u64 {
        self.unix_ms() / 1000
    }

    /// Wall time: seconds since the Unix epoch as `f64` (LXMF timestamp format).
    pub fn unix_secs_f64(&self) -> f64 {
        self.unix_ms() as f64 / 1000.0
    }

    /// Wall time: milliseconds since the Unix epoch as `i64` — the store column format
    /// (`min_store::now_ms()`-compatible; received_at / TTL deadline / last_seen).
    pub fn unix_ms_i64(&self) -> i64 {
        self.unix_ms() as i64
    }

    /// Wall time as `SystemTime` — for APIs that require the system type
    /// (store GC cutoff etc.). Under Virtual = `UNIX_EPOCH + unix_ms`.
    pub fn system_now(&self) -> SystemTime {
        match self.0 {
            ClockKind::Real => SystemTime::now(),
            ClockKind::Virtual { .. } => UNIX_EPOCH + Duration::from_millis(self.unix_ms()),
        }
    }
}

/// TASK-543: how many reads [`time_stands_still`] takes. Paused tokio time
/// does not move between reads at all; the wall clock (nanosecond
/// resolution, tens of nanoseconds a read) moves within two, and this many
/// leave it a few microseconds to show it.
const PAUSE_PROBE_READS: usize = 1_000;

/// TASK-543: whether tokio time is paused here. tokio has no query for it;
/// paused time stands still until advanced, any other time runs on, so
/// `first` is read again until it moves or the probe is spent.
pub(crate) fn time_stands_still(first: tokio::time::Instant) -> bool {
    (0..PAUSE_PROBE_READS).all(|_| tokio::time::Instant::now() == first)
}

impl Default for Clock {
    fn default() -> Self {
        Clock::real()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_clock_axes_are_sane() {
        let clock = Clock::real();
        let wall_before = SystemTime::now();
        let ms = clock.unix_ms();
        assert!(
            ms > 1_500_000_000_000,
            "unix_ms does not look like an epoch: {ms}"
        );
        let sys = clock.system_now();
        assert!(sys >= wall_before - Duration::from_secs(1));
        // mono is monotonic
        let a = clock.now();
        let b = clock.now();
        assert!(b >= a);
    }

    #[tokio::test(start_paused = true)]
    async fn virtual_clock_follows_paused_time() {
        let clock = Clock::virtual_paused(1_000_000);
        let t0 = clock.now();
        let ms0 = clock.unix_ms();
        assert_eq!(ms0, 1_000_000);

        tokio::time::advance(Duration::from_millis(2500)).await;

        let t1 = clock.now();
        assert_eq!(t1.duration_since(t0), Duration::from_millis(2500));
        assert_eq!(clock.unix_ms(), 1_002_500);
        assert!(
            (clock.unix_secs_f64() - 1002.5).abs() < 1e-9,
            "unix_secs_f64 = {}",
            clock.unix_secs_f64()
        );
        assert_eq!(
            clock
                .system_now()
                .duration_since(UNIX_EPOCH)
                .expect("post-epoch"),
            Duration::from_millis(1_002_500)
        );
    }

    /// TASK-543: outside a paused runtime `tokio::time::Instant::now()` is the
    /// wall clock, so a "virtual" clock made there moves by however long a
    /// loaded machine takes between two of its reads, and a test that compares
    /// two readings fails now and then. It refuses to be made there: with no
    /// runtime, and in a runtime that runs in real time. A paused runtime is
    /// the live control.
    #[test]
    fn virtual_paused_needs_a_paused_runtime() {
        let make = || std::panic::catch_unwind(|| Clock::virtual_paused(1_000_000)).is_ok();
        let runtime = |paused: bool| {
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .start_paused(paused)
                .build()
                .expect("runtime")
        };
        let no_runtime = make();
        let real_time = runtime(false).block_on(async { make() });
        let paused = runtime(true).block_on(async { make() });
        assert_eq!(
            (no_runtime, real_time, paused),
            (false, false, true),
            "(no runtime, a real-time runtime, a paused runtime): made or refused"
        );
    }

    /// TASK-170 (m″): a shifted wall axis follows the shift as it changes,
    /// both ways, and leaves mono time alone.
    #[tokio::test(start_paused = true)]
    async fn a_wall_shift_moves_the_wall_axis_only() {
        static SHIFT: AtomicI64 = AtomicI64::new(3_000);
        let clock = Clock::virtual_paused(1_000_000).with_wall_shift(&SHIFT);
        let t0 = clock.now();
        assert_eq!(clock.unix_ms(), 1_003_000);

        SHIFT.store(-500_000, Ordering::Relaxed);
        tokio::time::advance(Duration::from_millis(1_000)).await;
        assert_eq!(clock.unix_ms(), 501_000);
        assert_eq!(clock.now().duration_since(t0), Duration::from_millis(1_000));
        assert_eq!(
            clock
                .system_now()
                .duration_since(UNIX_EPOCH)
                .expect("post-epoch"),
            Duration::from_millis(501_000)
        );

        SHIFT.store(-2_000_000, Ordering::Relaxed);
        assert_eq!(clock.unix_ms(), 0, "the wall axis stops at the epoch");
    }
}
