// SPDX-License-Identifier: Apache-2.0
//! SIM-1 S1b: инжектируемый источник времени узла.
//!
//! Узел не должен звать `std::time::Instant::now()` / `SystemTime::now()`
//! напрямую: под симулятором (`min-sim`, tokio `start_paused`) реальные часы
//! ломают детерминизм — таймеры node_loop едут по виртуальному времени, а
//! inline-`now()` по wall-времени. `Clock` даёт обе оси из одного источника:
//!
//! - **mono** ([`Clock::now`]) — монотонное `std::time::Instant`. В
//!   [`Clock::real`] это системные часы; в [`Clock::virtual_paused`] —
//!   `tokio::time::Instant::now().into_std()`, т.е. виртуальное время paused
//!   runtime'а (tokio с `test-util` фабрикует консистентные `Instant`'ы).
//!   Тип на call-сайтах остаётся `std::time::Instant` — sans-io ядра и
//!   структуры не меняются. Инвариант: под Virtual ВСЕ mono-значения узла
//!   обязаны происходить из `clock.now()` (сырой `Instant::now()` даст
//!   несравнимую шкалу).
//! - **wall** ([`Clock::unix_ms`] / [`Clock::unix_secs_f64`] /
//!   [`Clock::system_now`]) — Unix-время для LXMF-ts / store-GC / event-ts.
//!   Под Virtual = `wall_epoch + виртуальный elapsed` — детерминировано и
//!   одинаково для всех узлов одного сценария.
//!
//! `Clock` — `Copy`; живёт полем в `NodeContext` и передаётся по значению в
//! структуры/хелперы, которым нужно время вне loop-уровня.

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Источник времени узла (mono + wall). См. модульную доку.
#[derive(Debug, Clone, Copy)]
pub struct Clock(ClockKind);

#[derive(Debug, Clone, Copy)]
enum ClockKind {
    /// Системные часы (прод/CLI/FFI).
    Real,
    /// Виртуальные часы симулятора: mono = tokio paused-time, wall =
    /// `wall_epoch_ms` + виртуальный elapsed от момента создания.
    Virtual {
        wall_epoch_ms: u64,
        mono_epoch: tokio::time::Instant,
        /// TASK-170: how far this node's wall clock is off the scene's, in
        /// ms ([`Clock::with_wall_shift`]); `None` — on time.
        wall_shift: Option<&'static AtomicI64>,
    },
}

impl Clock {
    /// Реальные системные часы — дефолт для всех прод-путей.
    pub fn real() -> Self {
        Clock(ClockKind::Real)
    }

    /// Виртуальные часы поверх paused tokio-runtime (`test-util`).
    ///
    /// Захватывает текущий `tokio::time::Instant` как нулевую точку wall-оси.
    /// Звать ИЗНУТРИ runtime'а сценария (harness min-sim) — иначе нулевая
    /// точка не совпадёт с виртуальной шкалой узлов.
    pub fn virtual_paused(wall_epoch_ms: u64) -> Self {
        Clock(ClockKind::Virtual {
            wall_epoch_ms,
            mono_epoch: tokio::time::Instant::now(),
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

    /// Монотонное «сейчас». Тип — `std::time::Instant`, чтобы не менять
    /// sans-io сигнатуры; под Virtual значение фабрикуется paused-clock'ом
    /// tokio и сравнимо только с другими значениями из `Clock`.
    pub fn now(&self) -> Instant {
        match self.0 {
            ClockKind::Real => Instant::now(),
            ClockKind::Virtual { .. } => tokio::time::Instant::now().into_std(),
        }
    }

    /// Wall-время: миллисекунды Unix-эпохи.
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

    /// Wall-время: секунды Unix-эпохи как `f64` (формат LXMF-timestamp).
    pub fn unix_secs_f64(&self) -> f64 {
        self.unix_ms() as f64 / 1000.0
    }

    /// Wall-время: миллисекунды Unix-эпохи как `i64` — формат store-колонок
    /// (`min_store::now_ms()`-совместим; received_at/TTL-deadline/last_seen).
    pub fn unix_ms_i64(&self) -> i64 {
        self.unix_ms() as i64
    }

    /// Wall-время как `SystemTime` — для API, требующих системный тип
    /// (store-GC cutoff и т.п.). Под Virtual = `UNIX_EPOCH + unix_ms`.
    pub fn system_now(&self) -> SystemTime {
        match self.0 {
            ClockKind::Real => SystemTime::now(),
            ClockKind::Virtual { .. } => UNIX_EPOCH + Duration::from_millis(self.unix_ms()),
        }
    }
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
        assert!(ms > 1_500_000_000_000, "unix_ms не похож на эпоху: {ms}");
        let sys = clock.system_now();
        assert!(sys >= wall_before - Duration::from_secs(1));
        // mono монотонен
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

    /// TASK-170 (м″): a shifted wall axis follows the shift as it changes,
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
