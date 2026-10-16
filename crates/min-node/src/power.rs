// SPDX-License-Identifier: Apache-2.0
//! `TRANSPORT-BATTERY-AWARE`: gentle-relay power gate.
//!
//! Pure-logic, sans-io (mirrors `relay.rs`): no sockets, no tokio, no FFI.
//! `node_loop` reads the verdict via [`should_relay`] at the same call sites
//! that already gate on `TransportMode::Off`.
//!
//! # What this gates
//!
//! When a node has a battery source ([`Platform::HasBattery`]), relay is
//! additionally conditioned on `(charging ∨ battery > 50%) ∧ Wi-Fi` — the
//! "gentle relay" mode: don't drain a stranger's phone to carry the mesh's
//! traffic. This is independent of `TransportMode` — `TRANSPORT-AUTO-NO-
//! BATTERY-GATE` kept `"auto"` a bare parse-time alias of `"on"` with no
//! battery condition baked into the enum; this module adds the condition as
//! a second, orthogonal gate evaluated at relay time, not at config-parse
//! time.
//!
//! # Unknown / stale state — fail-closed (decision 2026-09-14)
//!
//! A reading is pushed from Android (`NodeCommand::SetPowerState`, sourced
//! from `BatteryManager` + `ConnectivityManager`) and ages out after
//! `stale_after`: no reading yet, or the last one older than that, both read
//! as "unknown" and refuse relay. The alternative (fail-open on unknown) was
//! rejected — it is exactly a "safe fallback that zeroes out the
//! mechanism": a silent app in the background would relay unconditionally
//! forever.
//!
//! # `Platform::NoBattery` is not "unknown" — it is "not applicable"
//!
//! A Linux server/desktop node never has a battery source to push readings
//! from. Defaulting such a node to `HasBattery` would make it permanently
//! "unknown" (nothing ever calls [`PowerState::update`]) and therefore
//! permanently fail-closed — silently breaking relay on every non-Android
//! node. `Platform::NoBattery` is a distinct, explicit state instead:
//! "always available for relay", majorized by "on the wire permanently" the
//! same way a plugged-in node majorizes a battery condition. It is not a
//! `config.toml` key (see [`Platform`]) — a text file cannot know what
//! hardware it runs on; the platform that embeds this crate sets it.

use std::time::{Duration, Instant};

use crate::config::TransportMode;

/// Where a node's power state comes from. Not `Deserialize`d from
/// `config.toml` — this is a fact about the binary embedding `min-node`, not
/// a user preference. `min-ffi::finalize_start` forces `HasBattery` on every
/// Android node; `min-cli` and every other caller (tests, `min-sim`) get the
/// safe default, `NoBattery`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Platform {
    /// No battery source exists (Linux desktop/server, CLI, tests). The
    /// gentle-relay gate never applies; relay follows `TransportMode` alone.
    #[default]
    NoBattery,
    /// A battery reading applies and can go stale. Android.
    HasBattery,
}

/// One pushed reading (`NodeCommand::SetPowerState`, sourced from Android's
/// `BatteryManager` + `ConnectivityManager`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatteryReading {
    /// The battery is charging.
    pub charging: bool,
    /// 0..=100. Values outside that range (impossible from `BatteryManager`)
    /// are not rejected — `> 50` reads the same either way, and there is no
    /// scenario to guard against here.
    pub battery_percent: u8,
    /// The device is connected to Wi-Fi.
    pub on_wifi: bool,
}

/// Runtime power state — loop-local in `NodeLoopState` (mirrors
/// `background_delivery`/`background_resend`: mutated only by
/// `NodeCommand::SetPowerState`, read only at the relay gate).
#[derive(Debug, Clone)]
pub struct PowerState {
    platform: Platform,
    last_reading: Option<BatteryReading>,
    updated_at: Instant,
}

impl PowerState {
    /// `now` seeds `updated_at` so a freshly booted `HasBattery` node reads
    /// as merely "no reading yet" (fail-closed via `last_reading == None`),
    /// not as "stale relative to a bogus epoch".
    pub fn new(platform: Platform, now: Instant) -> Self {
        Self {
            platform,
            last_reading: None,
            updated_at: now,
        }
    }

    /// Record a fresh reading. `now` — `Clock::now()`, never a raw
    /// `Instant::now()` (node code must stay comparable under `min-sim`'s
    /// virtual clock). Returns the reading it replaces.
    pub fn update(&mut self, reading: BatteryReading, now: Instant) -> Option<BatteryReading> {
        self.updated_at = now;
        self.last_reading.replace(reading)
    }

    /// The gentle-relay verdict: does the current power state permit relay?
    /// `stale_after` — `PowerConfig::stale_after_mins`, how long a reading
    /// stays valid without a refresh.
    pub fn allows_relay(&self, now: Instant, stale_after: Duration) -> bool {
        match self.platform {
            Platform::NoBattery => true,
            Platform::HasBattery => {
                let Some(reading) = self.last_reading else {
                    return false; // never reported ⇒ unknown ⇒ fail-closed
                };
                if now.saturating_duration_since(self.updated_at) > stale_after {
                    return false; // stale ⇒ unknown ⇒ fail-closed
                }
                (reading.charging || reading.battery_percent > 50) && reading.on_wifi
            }
        }
    }
}

/// Combined relay gate for `node_loop`'s per-packet relay call sites
/// (`node.rs` main receive loop, `recv_announce::on_held_announce_release`).
/// `TransportMode::Off` always wins, unchanged from before this feature
/// existed; `On` additionally defers to [`PowerState::allows_relay`], which
/// is a no-op (`true`) for `Platform::NoBattery`.
pub fn should_relay(
    mode: TransportMode,
    power: &PowerState,
    stale_after: Duration,
    now: Instant,
) -> bool {
    mode != TransportMode::Off && power.allows_relay(now, stale_after)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reading(charging: bool, battery_percent: u8, on_wifi: bool) -> BatteryReading {
        BatteryReading {
            charging,
            battery_percent,
            on_wifi,
        }
    }

    /// No-battery platform relays regardless of readings — never even pushed
    /// one, matching a Linux node that has no `NodeCommand::SetPowerState`
    /// caller at all.
    #[test]
    fn no_battery_platform_always_allows_relay() {
        let now = Instant::now();
        let state = PowerState::new(Platform::NoBattery, now);
        assert!(state.allows_relay(now, Duration::from_secs(1)));
        assert!(state.allows_relay(now + Duration::from_secs(999_999), Duration::from_secs(1)));
    }

    /// A battery-bearing node that has never received a reading is
    /// "unknown", not "assume the best" — fail-closed from boot.
    #[test]
    fn has_battery_with_no_reading_yet_fails_closed() {
        let now = Instant::now();
        let state = PowerState::new(Platform::HasBattery, now);
        assert!(!state.allows_relay(now, Duration::from_secs(300)));
    }

    /// Exhaustive truth table over the three boolean inputs at a fixed
    /// instant (freshness held constant) — the exact `(charging ∨
    /// battery>50%) ∧ wifi` boolean, not an approximation of it.
    #[test]
    fn truth_table_matches_charging_or_battery_and_wifi() {
        let now = Instant::now();
        let stale_after = Duration::from_secs(300);
        for &charging in &[false, true] {
            for &battery_percent in &[10u8, 50, 51, 100] {
                for &on_wifi in &[false, true] {
                    let mut state = PowerState::new(Platform::HasBattery, now);
                    state.update(reading(charging, battery_percent, on_wifi), now);
                    let expected = (charging || battery_percent > 50) && on_wifi;
                    assert_eq!(
                        state.allows_relay(now, stale_after),
                        expected,
                        "charging={charging} battery={battery_percent} wifi={on_wifi}"
                    );
                }
            }
        }
    }

    /// A reading exactly at the staleness boundary is still valid (`<=`,
    /// not `<`); one instant past it reads as unknown.
    #[test]
    fn staleness_boundary_is_inclusive() {
        let now = Instant::now();
        let stale_after = Duration::from_secs(300);
        let mut state = PowerState::new(Platform::HasBattery, now);
        state.update(reading(true, 10, true), now);

        assert!(state.allows_relay(now + stale_after, stale_after));
        assert!(!state.allows_relay(now + stale_after + Duration::from_secs(1), stale_after));
    }

    /// `should_relay` — `Off` refuses regardless of a favorable power
    /// reading; `On` on `NoBattery` relays regardless of the reading (there
    /// is none to check).
    #[test]
    fn should_relay_off_wins_over_power_state() {
        let now = Instant::now();
        let stale_after = Duration::from_secs(300);
        let mut favorable = PowerState::new(Platform::HasBattery, now);
        favorable.update(reading(true, 100, true), now);
        assert!(!should_relay(
            TransportMode::Off,
            &favorable,
            stale_after,
            now
        ));

        let no_battery = PowerState::new(Platform::NoBattery, now);
        assert!(should_relay(
            TransportMode::On,
            &no_battery,
            stale_after,
            now
        ));
    }

    /// `TRANSPORT-BATTERY-AWARE` acceptance bar: not "it works", a counter —
    /// minutes/day relay is active for each named battery scenario. A
    /// virtual clock advances minute by minute over a simulated day;
    /// scenarios that keep pushing readings use the same cadence Android's
    /// service loop pushes at (comfortably inside `stale_after`), so the
    /// counter demonstrates both the gate's steady-state behavior and its
    /// staleness cutoff in one run.
    #[test]
    fn minutes_relay_active_per_day_by_scenario() {
        const MINUTES_PER_DAY: u64 = 24 * 60;
        // Mirrors the Android push cadence (`MinService.POWER_PUSH_INTERVAL_MS`).
        const PUSH_INTERVAL_MINS: u64 = 2;
        const STALE_AFTER_MINS: u64 = 5;
        let stale_after = Duration::from_secs(STALE_AFTER_MINS * 60);
        let epoch = Instant::now();
        let minute = |m: u64| epoch + Duration::from_secs(m * 60);

        // Scenario 1: charging, on Wi-Fi, repushed every minute — relay
        // should be active the full day.
        {
            let mut state = PowerState::new(Platform::HasBattery, epoch);
            let mut active = 0u64;
            for m in 0..MINUTES_PER_DAY {
                if m % PUSH_INTERVAL_MINS == 0 {
                    state.update(reading(true, 20, true), minute(m));
                }
                if state.allows_relay(minute(m), stale_after) {
                    active += 1;
                }
            }
            assert_eq!(active, MINUTES_PER_DAY, "charging + wifi: full day");
        }

        // Scenario 2: not charging, battery > 50%, on Wi-Fi — same as
        // charging, the OR-branch carries it.
        {
            let mut state = PowerState::new(Platform::HasBattery, epoch);
            let mut active = 0u64;
            for m in 0..MINUTES_PER_DAY {
                if m % PUSH_INTERVAL_MINS == 0 {
                    state.update(reading(false, 75, true), minute(m));
                }
                if state.allows_relay(minute(m), stale_after) {
                    active += 1;
                }
            }
            assert_eq!(active, MINUTES_PER_DAY, ">50% unplugged + wifi: full day");
        }

        // Scenario 3: not charging, battery <= 50%, on Wi-Fi — neither
        // OR-branch is satisfied, relay never active.
        {
            let mut state = PowerState::new(Platform::HasBattery, epoch);
            let mut active = 0u64;
            for m in 0..MINUTES_PER_DAY {
                if m % PUSH_INTERVAL_MINS == 0 {
                    state.update(reading(false, 30, true), minute(m));
                }
                if state.allows_relay(minute(m), stale_after) {
                    active += 1;
                }
            }
            assert_eq!(active, 0, "<=50% unplugged: never active");
        }

        // Scenario 4: unknown/stale — one favorable reading at boot, then
        // the channel goes silent for the rest of the day (app backgrounded,
        // push missed). Active only through the staleness window, zero
        // after — demonstrates the fail-closed cutoff, not just its
        // presence.
        {
            let state_reading = reading(true, 100, true);
            let mut state = PowerState::new(Platform::HasBattery, epoch);
            state.update(state_reading, epoch);
            let mut active = 0u64;
            for m in 0..MINUTES_PER_DAY {
                if state.allows_relay(minute(m), stale_after) {
                    active += 1;
                }
            }
            // Active for minutes 0..=STALE_AFTER_MINS inclusive (boundary is
            // inclusive, see `staleness_boundary_is_inclusive`).
            assert_eq!(
                active,
                STALE_AFTER_MINS + 1,
                "stale after one push: active only through the staleness window"
            );
        }

        // Scenario 5: Linux, no battery source — nothing is ever pushed
        // (`update` is never called), and relay is active the full day
        // regardless.
        {
            let state = PowerState::new(Platform::NoBattery, epoch);
            let mut active = 0u64;
            for m in 0..MINUTES_PER_DAY {
                if state.allows_relay(minute(m), stale_after) {
                    active += 1;
                }
            }
            assert_eq!(
                active, MINUTES_PER_DAY,
                "no-battery platform: full day, no pushes"
            );
        }
    }
}
