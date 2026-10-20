// SPDX-License-Identifier: Apache-2.0
//! `TRANSPORT-BATTERY-AWARE`: gentle-relay power gate.
//!
//! Pure-logic, sans-io (mirrors `relay.rs`): no sockets, no tokio, no FFI.
//! `node_loop` reads the verdict via [`relay_egress`] at the same call sites
//! that already gate on `TransportMode::Off`.
//!
//! # What this gates
//!
//! When a node has a battery source ([`Platform::HasBattery`]), relay is
//! additionally conditioned on the battery and, per **egress interface**, on
//! the network (TASK-435, decisions 2026-10-20):
//!
//! - battery: `charging ∨ (¬only_when_charging ∧ battery > threshold)`, both
//!   knobs the user's ([`RelayPrefs`]);
//! - BLE and AutoInterface (the local Wi-Fi/LAN segment): the battery alone;
//! - TCP: also an unmetered network, unless the user allowed metered data.
//!
//! The verdict is the set of interfaces a relayed frame may leave by
//! ([`InterfaceSet`]); a frame sent to several interfaces at once is cut to
//! the admitted ones, each interface judged on its own. Before TASK-435 one
//! condition, `(charging ∨ battery > 50%) ∧ Wi-Fi`, covered every interface,
//! so a phone off Wi-Fi forwarded nothing, BLE → BLE included, and a mesh of
//! phones in the field had no hops.
//!
//! This is independent of `TransportMode` — `TRANSPORT-AUTO-NO-BATTERY-GATE`
//! kept `"auto"` a bare parse-time alias of `"on"` with no battery condition
//! baked into the enum; this module adds the condition as a second,
//! orthogonal gate evaluated at relay time, not at config-parse time.
//!
//! The reading is judged per packet, against the latest push: a phone that
//! moves from Wi-Fi to mobile data stops relaying onto TCP at the next push
//! (Android re-pushes every 2 min), Link traffic through it included — the
//! Link's ends see a silent hop, not a protocol error.
//!
//! # Unknown / stale state — fail-closed (decision 2026-09-14)
//!
//! A reading is pushed from Android (`NodeCommand::SetPowerState`, sourced
//! from `BatteryManager` + `ConnectivityManager`) and ages out after
//! `stale_after`: no reading yet, or the last one older than that, both read
//! as "unknown" and refuse relay on every interface. The alternative
//! (fail-open on unknown) was rejected — it is exactly a "safe fallback that
//! zeroes out the mechanism": a silent app in the background would relay
//! unconditionally forever.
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

use min_transport::{InterfaceKind, InterfaceSet};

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
    /// are not rejected — the threshold comparison reads them the same
    /// either way, and there is no scenario to guard against here.
    pub battery_percent: u8,
    /// The active network is metered — mobile data, a metered Wi-Fi, or no
    /// network at all (Android's `isActiveNetworkMetered`: not knowing reads
    /// as metered, the fail-closed side for TCP).
    pub metered: bool,
}

/// TASK-435: the user's relay conditions (Android "Network" settings),
/// pushed together with each [`BatteryReading`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayPrefs {
    /// Relay only while charging; the battery threshold is then unused.
    pub only_when_charging: bool,
    /// Off the charger, relay while the battery is above this percentage.
    pub min_battery_percent: u8,
    /// Relay onto TCP peers over a metered network too.
    pub tcp_over_metered: bool,
}

/// TASK-435: does the battery condition hold? Interface-independent.
pub fn battery_allows(reading: &BatteryReading, prefs: &RelayPrefs) -> bool {
    reading.charging
        || (!prefs.only_when_charging && reading.battery_percent > prefs.min_battery_percent)
}

/// TASK-435: may a relayed frame leave by an interface of `kind`, given a
/// fresh reading? The policy, as one pure function.
pub fn egress_allowed(reading: &BatteryReading, prefs: &RelayPrefs, kind: InterfaceKind) -> bool {
    if !battery_allows(reading, prefs) {
        return false;
    }
    match kind {
        // A neighbour on the radio or the local segment: no traffic bill.
        InterfaceKind::Ble | InterfaceKind::Auto => true,
        InterfaceKind::Tcp => !reading.metered || prefs.tcp_over_metered,
    }
}

/// TASK-435: the set of interfaces [`egress_allowed`] admits.
pub fn egress_set(reading: &BatteryReading, prefs: &RelayPrefs) -> InterfaceSet {
    InterfaceKind::ALL
        .iter()
        .filter(|kind| egress_allowed(reading, prefs, **kind))
        .fold(InterfaceSet::NONE, |set, kind| set.with(*kind))
}

/// Runtime power state — loop-local in `NodeLoopState` (mirrors
/// `background_delivery`/`background_resend`: mutated only by
/// `NodeCommand::SetPowerState`, read only at the relay gate).
#[derive(Debug, Clone)]
pub struct PowerState {
    platform: Platform,
    last_push: Option<(BatteryReading, RelayPrefs)>,
    updated_at: Instant,
}

impl PowerState {
    /// `now` seeds `updated_at` so a freshly booted `HasBattery` node reads
    /// as merely "no reading yet" (fail-closed via `last_push == None`),
    /// not as "stale relative to a bogus epoch".
    pub fn new(platform: Platform, now: Instant) -> Self {
        Self {
            platform,
            last_push: None,
            updated_at: now,
        }
    }

    /// Record a fresh reading and the prefs it came with. `now` —
    /// `Clock::now()`, never a raw `Instant::now()` (node code must stay
    /// comparable under `min-sim`'s virtual clock). Returns the push it
    /// replaces.
    pub fn update(
        &mut self,
        reading: BatteryReading,
        prefs: RelayPrefs,
        now: Instant,
    ) -> Option<(BatteryReading, RelayPrefs)> {
        self.updated_at = now;
        self.last_push.replace((reading, prefs))
    }

    /// The gentle-relay verdict: the interfaces the current power state lets
    /// a relayed frame leave by. `stale_after` — `PowerConfig::stale_after_mins`,
    /// how long a reading stays valid without a refresh.
    pub fn relay_egress(&self, now: Instant, stale_after: Duration) -> InterfaceSet {
        match self.platform {
            Platform::NoBattery => InterfaceSet::ALL,
            Platform::HasBattery => {
                let Some((reading, prefs)) = self.last_push else {
                    return InterfaceSet::NONE; // never reported ⇒ unknown ⇒ fail-closed
                };
                if now.saturating_duration_since(self.updated_at) > stale_after {
                    return InterfaceSet::NONE; // stale ⇒ unknown ⇒ fail-closed
                }
                egress_set(&reading, &prefs)
            }
        }
    }
}

/// Combined relay gate for `node_loop`'s per-packet relay call sites
/// (`node.rs` main receive loop, `recv_announce::on_held_announce_release`):
/// the interfaces a relayed frame may leave by, empty for "do not relay".
/// `TransportMode::Off` always wins, unchanged from before this feature
/// existed; `On` additionally defers to [`PowerState::relay_egress`], which
/// is every interface for `Platform::NoBattery`.
pub fn relay_egress(
    mode: TransportMode,
    power: &PowerState,
    stale_after: Duration,
    now: Instant,
) -> InterfaceSet {
    if mode == TransportMode::Off {
        return InterfaceSet::NONE;
    }
    power.relay_egress(now, stale_after)
}

#[cfg(test)]
mod tests;
