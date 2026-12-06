// SPDX-License-Identifier: Apache-2.0
use super::*;

/// The defaults Android ships (`MinApp`): off the charger above 50 %, TCP
/// only over an unmetered network.
const DEFAULT_PREFS: RelayPrefs = RelayPrefs {
    only_when_charging: false,
    min_battery_percent: 50,
    tcp_over_metered: false,
};

fn reading(charging: bool, battery_percent: u8, metered: bool) -> BatteryReading {
    BatteryReading {
        charging,
        battery_percent,
        metered,
    }
}

fn fresh(reading: BatteryReading, prefs: RelayPrefs, now: Instant) -> PowerState {
    let mut state = PowerState::new(Platform::HasBattery, now);
    state.update(reading, prefs, now);
    state
}

/// No-battery platform relays on every interface regardless of readings —
/// never even pushed one, matching a Linux node that has no
/// `NodeCommand::SetPowerState` caller at all.
#[test]
fn no_battery_platform_always_allows_every_interface() {
    let now = Instant::now();
    let state = PowerState::new(Platform::NoBattery, now);
    assert_eq!(
        state.relay_egress(now, Duration::from_secs(1)),
        InterfaceSet::ALL
    );
    assert_eq!(
        state.relay_egress(now + Duration::from_secs(999_999), Duration::from_secs(1)),
        InterfaceSet::ALL
    );
}

/// A battery-bearing node that has never received a reading is
/// "unknown", not "assume the best" — fail-closed from boot, on every
/// interface.
#[test]
fn has_battery_with_no_reading_yet_fails_closed() {
    let now = Instant::now();
    let state = PowerState::new(Platform::HasBattery, now);
    assert_eq!(
        state.relay_egress(now, Duration::from_secs(300)),
        InterfaceSet::NONE
    );
}

/// A reading exactly at the staleness boundary is still valid (`<=`,
/// not `<`); one instant past it reads as unknown — on every interface,
/// BLE included, however favourable the last reading was.
#[test]
fn staleness_boundary_is_inclusive_and_closes_every_interface() {
    let now = Instant::now();
    let stale_after = Duration::from_secs(300);
    let state = fresh(reading(true, 100, false), DEFAULT_PREFS, now);

    assert_eq!(
        state.relay_egress(now + stale_after, stale_after),
        InterfaceSet::ALL
    );
    assert_eq!(
        state.relay_egress(now + stale_after + Duration::from_secs(1), stale_after),
        InterfaceSet::NONE
    );
}

/// TASK-435, the arm the task is about: off any Wi-Fi network (metered or
/// no network at all), battery above the threshold — BLE and the local
/// segment relay, TCP does not.
#[test]
fn off_wifi_above_threshold_relays_ble_and_auto_not_tcp() {
    let r = reading(false, 80, true);
    assert!(egress_allowed(&r, &DEFAULT_PREFS, InterfaceKind::Ble));
    assert!(egress_allowed(&r, &DEFAULT_PREFS, InterfaceKind::Auto));
    assert!(!egress_allowed(&r, &DEFAULT_PREFS, InterfaceKind::Tcp));
}

/// The TCP setting opens TCP over metered data, and only TCP is affected.
#[test]
fn tcp_over_metered_setting_opens_tcp_only() {
    let r = reading(false, 80, true);
    let prefs = RelayPrefs {
        tcp_over_metered: true,
        ..DEFAULT_PREFS
    };
    assert_eq!(egress_set(&r, &prefs), InterfaceSet::ALL);
    let unmetered = reading(false, 80, false);
    assert_eq!(
        egress_set(&unmetered, &DEFAULT_PREFS),
        InterfaceSet::ALL,
        "unmetered: TCP needs no setting"
    );
}

/// Below the threshold off the charger nothing relays — the battery
/// condition is interface-independent, TCP setting or not.
#[test]
fn below_threshold_off_charger_relays_nothing() {
    let prefs = RelayPrefs {
        tcp_over_metered: true,
        ..DEFAULT_PREFS
    };
    assert_eq!(
        egress_set(&reading(false, 30, false), &prefs),
        InterfaceSet::NONE
    );
}

/// "Only while charging" ignores the threshold: 100 % off the charger
/// relays nothing, 5 % on the charger relays.
#[test]
fn only_when_charging_ignores_the_threshold() {
    let prefs = RelayPrefs {
        only_when_charging: true,
        ..DEFAULT_PREFS
    };
    assert_eq!(
        egress_set(&reading(false, 100, false), &prefs),
        InterfaceSet::NONE
    );
    assert_eq!(
        egress_set(&reading(true, 5, false), &prefs),
        InterfaceSet::ALL
    );
}

/// The threshold is the user's: the same 60 % relays under 50 and not
/// under 70, and the comparison is strict ("above").
#[test]
fn threshold_comes_from_the_prefs_and_is_strict() {
    let at = |min_battery_percent| RelayPrefs {
        min_battery_percent,
        ..DEFAULT_PREFS
    };
    let r = reading(false, 60, false);
    assert!(battery_allows(&r, &at(50)));
    assert!(!battery_allows(&r, &at(70)));
    assert!(!battery_allows(&reading(false, 50, false), &at(50)));
    assert!(battery_allows(&reading(false, 51, false), &at(50)));
}

/// Exhaustive table over every input of the policy and every interface —
/// the stated formula, not an approximation of it.
#[test]
fn truth_table_matches_the_stated_policy() {
    for charging in [false, true] {
        for battery_percent in [10u8, 30, 31, 50, 51, 70, 71, 100] {
            for metered in [false, true] {
                for only_when_charging in [false, true] {
                    for min_battery_percent in [30u8, 50, 70] {
                        for tcp_over_metered in [false, true] {
                            let r = reading(charging, battery_percent, metered);
                            let prefs = RelayPrefs {
                                only_when_charging,
                                min_battery_percent,
                                tcp_over_metered,
                            };
                            let battery = charging
                                || (!only_when_charging && battery_percent > min_battery_percent);
                            for kind in InterfaceKind::ALL {
                                let network = match kind {
                                    InterfaceKind::Tcp => !metered || tcp_over_metered,
                                    InterfaceKind::Ble | InterfaceKind::Auto => true,
                                };
                                assert_eq!(
                                    egress_allowed(&r, &prefs, kind),
                                    battery && network,
                                    "{r:?} {prefs:?} {kind:?}"
                                );
                                assert_eq!(egress_set(&r, &prefs).admits(kind), battery && network);
                            }
                        }
                    }
                }
            }
        }
    }
}

/// `relay_egress` — `Off` refuses regardless of a favorable power
/// reading; `On` on `NoBattery` relays everywhere (there is no reading to
/// check); `On` on a fresh reading is the policy's set.
#[test]
fn relay_egress_off_wins_over_power_state() {
    let now = Instant::now();
    let stale_after = Duration::from_secs(300);
    let favorable = fresh(reading(true, 100, false), DEFAULT_PREFS, now);
    assert_eq!(
        relay_egress(TransportMode::Off, &favorable, stale_after, now),
        InterfaceSet::NONE
    );
    let no_battery = PowerState::new(Platform::NoBattery, now);
    assert_eq!(
        relay_egress(TransportMode::On, &no_battery, stale_after, now),
        InterfaceSet::ALL
    );
    let metered = fresh(reading(false, 80, true), DEFAULT_PREFS, now);
    assert_eq!(
        relay_egress(TransportMode::On, &metered, stale_after, now),
        InterfaceSet::NONE
            .with(InterfaceKind::Ble)
            .with(InterfaceKind::Auto)
    );
}

/// `TRANSPORT-BATTERY-AWARE` acceptance bar: not "it works", a counter —
/// minutes/day relay is active for each named battery scenario, now per
/// interface. A virtual clock advances minute by minute over a simulated
/// day; scenarios that keep pushing readings use the same cadence
/// Android's service loop pushes at (comfortably inside `stale_after`), so
/// the counter demonstrates both the gate's steady-state behavior and its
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

    // Minutes per interface (Tcp, Auto, Ble) a day of pushes of `r` yields.
    let day = |r: Option<BatteryReading>, platform: Platform| -> [u64; 3] {
        let mut state = PowerState::new(platform, epoch);
        let mut active = [0u64; 3];
        for m in 0..MINUTES_PER_DAY {
            if let Some(r) = r {
                if m % PUSH_INTERVAL_MINS == 0 {
                    state.update(r, DEFAULT_PREFS, minute(m));
                }
            }
            let set = state.relay_egress(minute(m), stale_after);
            for (i, kind) in InterfaceKind::ALL.iter().enumerate() {
                if set.admits(*kind) {
                    active[i] += 1;
                }
            }
        }
        active
    };
    let full = MINUTES_PER_DAY;

    // 1: charging, on Wi-Fi — every interface the full day.
    assert_eq!(
        day(Some(reading(true, 20, false)), Platform::HasBattery),
        [full; 3]
    );
    // 2: > threshold unplugged, on Wi-Fi — the OR-branch carries it.
    assert_eq!(
        day(Some(reading(false, 75, false)), Platform::HasBattery),
        [full; 3]
    );
    // 3: > threshold unplugged, on mobile data — the TASK-435 case: BLE and
    // the local segment the full day, TCP never.
    assert_eq!(
        day(Some(reading(false, 75, true)), Platform::HasBattery),
        [0, full, full]
    );
    // 4: <= threshold unplugged — never, on any interface.
    assert_eq!(
        day(Some(reading(false, 30, false)), Platform::HasBattery),
        [0; 3]
    );
    // 5: Linux, no battery source, nothing ever pushed — the full day.
    assert_eq!(day(None, Platform::NoBattery), [full; 3]);

    // 6: unknown/stale — one favorable reading at boot, then the channel
    // goes silent for the rest of the day. Active only through the
    // staleness window, zero after, on every interface.
    let mut state = PowerState::new(Platform::HasBattery, epoch);
    state.update(reading(true, 100, false), DEFAULT_PREFS, epoch);
    let active = (0..MINUTES_PER_DAY)
        .filter(|m| !state.relay_egress(minute(*m), stale_after).is_empty())
        .count() as u64;
    // Minutes 0..=STALE_AFTER_MINS inclusive (the boundary is inclusive).
    assert_eq!(active, STALE_AFTER_MINS + 1);
}

/// TASK-648: a change of the gate's verdict is reported once, a repeat of
/// it is not. Each transition that switches relay off silently in the field
/// is walked: the first verdict, the battery dropping to the threshold, the
/// reading going stale, the mode turned off.
#[test]
fn a_change_of_the_relay_egress_is_reported() {
    let t0 = Instant::now();
    let stale = Duration::from_secs(300);
    let mut power = PowerState::new(Platform::HasBattery, t0);
    let note = |power: &mut PowerState, mode, now| {
        let verdict = relay_verdict(mode, power, stale, now);
        (verdict, power.note_verdict(verdict))
    };

    let (v, changed) = note(&mut power, TransportMode::On, t0);
    assert_eq!(v, (InterfaceSet::NONE, EgressCause::NoReading));
    assert!(changed, "the first verdict is a change");
    let (_, changed) = note(&mut power, TransportMode::On, t0);
    assert!(!changed, "the same verdict again is not");

    power.update(reading(false, 80, true), DEFAULT_PREFS, t0);
    let (v, changed) = note(&mut power, TransportMode::On, t0);
    assert_eq!(v.1, EgressCause::Battery);
    assert!(
        v.0.admits(InterfaceKind::Ble),
        "80 % off the charger relays BLE"
    );
    assert!(changed, "a reading arrived");

    // Android re-pushes every 2 min; the same verdict stays quiet.
    let t1 = t0 + Duration::from_secs(120);
    power.update(reading(false, 79, true), DEFAULT_PREFS, t1);
    let (_, changed) = note(&mut power, TransportMode::On, t1);
    assert!(
        !changed,
        "a lower percentage above the threshold changes nothing"
    );

    let t2 = t1 + Duration::from_secs(120);
    power.update(reading(false, 50, true), DEFAULT_PREFS, t2);
    let (v, changed) = note(&mut power, TransportMode::On, t2);
    assert_eq!(v, (InterfaceSet::NONE, EgressCause::Battery));
    assert!(changed, "the battery at the threshold switches relay off");

    let t3 = t2 + stale + Duration::from_secs(1);
    let (v, changed) = note(&mut power, TransportMode::On, t3);
    assert_eq!(v, (InterfaceSet::NONE, EgressCause::Stale));
    assert!(
        changed,
        "the cause moved from the battery to a stale reading"
    );

    let (v, changed) = note(&mut power, TransportMode::Off, t3);
    assert_eq!(v, (InterfaceSet::NONE, EgressCause::ModeOff));
    assert!(changed, "relay turned off by the mode");

    let mut server = PowerState::new(Platform::NoBattery, t0);
    let (v, changed) = note(&mut server, TransportMode::On, t0);
    assert_eq!(v, (InterfaceSet::ALL, EgressCause::NoBattery));
    assert!(changed);
}
