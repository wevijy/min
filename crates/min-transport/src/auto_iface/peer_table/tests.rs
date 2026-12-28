// SPDX-License-Identifier: Apache-2.0
use super::super::group::{ANNOUNCE_INTERVAL, MCAST_ECHO_TIMEOUT, PEER_JOB_INTERVAL};
use super::*;

fn alive(addr: &str, scope_id: u32, at: Instant) -> DiscoveryEvent {
    DiscoveryEvent::PeerAlive {
        addr: addr.parse().unwrap(),
        scope_id,
        at,
    }
}

impl TickOutcome {
    /// The carrier change of a table watching ONE interface: none, or one
    /// on interface 0. Anything else fails here instead of being read past.
    fn sole_carrier(&self) -> Option<CarrierEvent> {
        match self.carrier.as_slice() {
            [] => None,
            [(0, event)] => Some(*event),
            other => panic!("a one-interface table reported {other:?}"),
        }
    }
}

fn addresses(peers: &[PeerState]) -> Vec<Ipv6Addr> {
    peers.iter().map(|peer| peer.addr).collect()
}

/// `IFACE-AUTO-MULTI-REMAINDER` (4): each adopted interface has its own
/// echo clock. Two interfaces; after one shared echo only interface 1 keeps
/// echoing. Interface 0 must be reported lost, and only it: with one shared
/// clock the live echo hid the dead interface (scene 5 of
/// `tests/netns_two_ifaces.rs` measured `carrier_lost_warnings=0` with an
/// interface down).
///
/// Execution proof: the arm requires the `Lost` itself, so a detector that
/// never ticks cannot pass it; the absence of interface 1 is read off the
/// same collected list.
#[test]
fn a_live_interface_echo_does_not_hide_a_dead_one() {
    let mut table = PeerTable::for_interfaces(2);
    let t0 = Instant::now();
    table.apply_event(DiscoveryEvent::SelfEcho {
        interface: 0,
        at: t0,
    });

    let mut reported = Vec::new();
    for tick in 0..=4u32 {
        let now = t0 + PEER_JOB_INTERVAL * tick;
        table.apply_event(DiscoveryEvent::SelfEcho {
            interface: 1,
            at: now,
        });
        reported.extend(table.tick(now).carrier);
    }

    assert_eq!(
        reported,
        vec![(0, CarrierEvent::Lost)],
        "the silent interface is lost, the echoing one is not"
    );
}

#[test]
fn first_seen_emits_connected() {
    let mut table = PeerTable::with_default_timings();
    let now = Instant::now();
    let event = table.apply_event(alive("fe80::1", 2, now));
    assert!(matches!(event, Some(PeerEvent::Connected(_))));
    assert_eq!(table.len(), 1);
}

/// `IFACE-AUTO-MULTI-REMAINDER` (1): an entry lives by its OWN interface.
/// The same address heard on another of our interfaces (two NICs on one
/// segment) says nothing about whether the entry's interface still
/// reaches the peer, so it must not keep the entry alive — or a dead
/// interface holds the peer forever (`tests/netns_two_ifaces.rs`, scene 5).
///
/// Control arm on the same timeline: the entry's own interface does keep
/// it, so "expired" below is about the scope, not about the timeout.
#[test]
fn only_the_entrys_own_interface_keeps_it_alive() {
    let timeout = super::super::group::PEERING_TIMEOUT;
    let start = Instant::now();
    let later = start + timeout / 2;
    let past_timeout = start + timeout + Duration::from_secs(1);

    let mut elsewhere = PeerTable::with_default_timings();
    elsewhere.apply_event(alive("fe80::1", 2, start));
    assert!(
        elsewhere.apply_event(alive("fe80::1", 3, later)).is_none(),
        "the address on another interface is not a new peer while the entry lives"
    );
    let outcome = elsewhere.tick(past_timeout);
    assert_eq!(
        addresses(&outcome.disconnected),
        vec!["fe80::1".parse::<Ipv6Addr>().unwrap()],
        "heard only on interface 3, the entry of interface 2 expires"
    );
    match elsewhere.apply_event(alive("fe80::1", 3, past_timeout)) {
        Some(PeerEvent::Connected(state)) => assert_eq!(
            state.scope_id, 3,
            "after expiry the peer is found again on the interface that hears it"
        ),
        other => panic!("expected Connected on scope 3, got {other:?}"),
    }

    let mut own = PeerTable::with_default_timings();
    own.apply_event(alive("fe80::1", 2, start));
    own.apply_event(alive("fe80::1", 2, later));
    assert!(
        own.tick(past_timeout).disconnected.is_empty(),
        "control: refreshed on its own interface, the entry is alive"
    );
}

/// `AUTOIFACE-PEER-TABLE-UNCAPPED`: however many sources the sender names,
/// the table does not grow above the cap, and reverses do not go out to
/// addresses beyond it.
///
/// Execution proof: both quantities are counts of what was EXAMINED, not
/// "did not crash". `offered` counts the events submitted, `Connected` the
/// peers added; their difference must match `rejected()`, otherwise
/// an event was dropped somewhere else and the conclusion cannot be read.
///
/// `TASK-204`: a newcomer now displaces the oldest UNCONFIRMED entry of
/// its scope, so a refusal needs a table with nothing to give up — every
/// entry confirmed by traffic. Each peer below is confirmed on admission.
#[test]
fn the_peer_table_refuses_new_peers_above_the_cap() {
    use super::super::group::MAX_PEERS;

    let mut table = PeerTable::with_default_timings();
    let now = Instant::now();
    let extra = 50usize;

    let mut offered = 0usize;
    let mut connected = 0usize;
    for i in 0..(MAX_PEERS + extra) {
        let addr = format!("fe80::{:x}", i + 1);
        offered += 1;
        if matches!(
            table.apply_event(alive(&addr, 2, now)),
            Some(PeerEvent::Connected(_))
        ) {
            connected += 1;
            assert!(table.confirm(addr.parse().unwrap(), 2));
        }
    }
    assert_eq!(table.evicted(), 0, "a confirmed peer is never displaced");

    assert_eq!(offered, MAX_PEERS + extra, "all scene sources were offered");
    assert_eq!(
        connected, MAX_PEERS,
        "exactly as many were admitted as the ceiling allows"
    );
    assert_eq!(
        table.len(),
        MAX_PEERS,
        "the table does not grow above the ceiling"
    );
    assert_eq!(
        table.rejected(),
        extra as u64,
        "refusals counted: {offered} offered, {connected} admitted"
    );

    // The second half of the harm is reflection: the target of the reverse announce is named by
    // the attacker. There can be no more targets per tick than the cap.
    let outcome = table.tick(now + super::super::group::REVERSE_PEERING_INTERVAL * 2);
    assert!(
        outcome.reverse_targets.len() <= MAX_PEERS,
        "reverse targets {} with ceiling {MAX_PEERS}",
        outcome.reverse_targets.len()
    );
}

/// `TASK-204` (AUTOIFACE-PEER-TABLE-SPOOF): a LAN neighbour names
/// `MAX_PEERS` spoofed link-local sources — the peering hash proves only
/// knowledge of the public default group id — and a real peer that
/// arrives afterwards must still be admitted.
///
/// Execution proof: the newcomer's own `Connected` is required, and the
/// table is read back for its address; the flood is counted as offered.
#[test]
fn a_spoofed_flood_does_not_lock_a_real_newcomer_out() {
    use super::super::group::MAX_PEERS;

    let mut table = PeerTable::with_default_timings();
    let now = Instant::now();
    let mut offered = 0usize;
    for i in 0..MAX_PEERS {
        table.apply_event(alive(&format!("fe80::1:{:x}", i + 1), 2, now));
        offered += 1;
    }
    assert_eq!(offered, MAX_PEERS, "the whole flood was offered");

    let real: Ipv6Addr = "fe80::beef".parse().unwrap();
    let event = table.apply_event(alive("fe80::beef", 2, now));
    assert!(
        matches!(&event, Some(PeerEvent::Connected(state)) if state.addr == real),
        "after {offered} spoofed sources the real newcomer got {event:?}, not Connected"
    );
    assert!(
        table.peers().any(|peer| peer.addr == real),
        "the real newcomer is in the table"
    );
    assert!(table.len() <= MAX_PEERS, "the cap still holds");
}

/// Control on the same scene: below the cap there are no refusals at all —
/// so the discriminator is the cap, and not something else in the bench.
/// Peers are confirmed on admission, as in the arm above.
#[test]
fn below_the_cap_every_peer_is_accepted() {
    use super::super::group::MAX_PEERS;

    let mut table = PeerTable::with_default_timings();
    let now = Instant::now();
    for i in 0..MAX_PEERS {
        let addr = format!("fe80::{:x}", i + 1);
        table.apply_event(alive(&addr, 2, now));
        table.confirm(addr.parse().unwrap(), 2);
    }
    assert_eq!(table.len(), MAX_PEERS);
    assert_eq!(
        table.rejected(),
        0,
        "there must be no refusals up to the ceiling"
    );
    assert_eq!(table.evicted(), 0, "nor any displacement");
}

/// Offer `count` spoofed sources `fe80::<tag>:<n>` on `scope_id`; return
/// how many were admitted. The count is what the arms read, so a flood
/// that silently never ran cannot pass for one that was absorbed.
fn flood(table: &mut PeerTable, tag: u16, scope_id: u32, count: usize, at: Instant) -> usize {
    (0..count)
        .filter(|n| {
            let addr = format!("fe80::{tag:x}:{:x}", n + 1);
            matches!(
                table.apply_event(alive(&addr, scope_id, at)),
                Some(PeerEvent::Connected(_))
            )
        })
        .count()
}

/// `TASK-204`, the second half of the fix: a peer whose traffic was
/// accepted survives a flood that goes on after it. The control on the
/// same scene is the unconfirmed peer next to it, which the flood does
/// displace — so survival is about confirmation, not about the flood
/// being too small to reach it.
#[test]
fn a_peer_confirmed_by_traffic_survives_a_continued_flood() {
    use super::super::group::MAX_PEERS;

    let mut table = PeerTable::with_default_timings();
    let now = Instant::now();
    let real: Ipv6Addr = "fe80::beef".parse().unwrap();
    let idle: Ipv6Addr = "fe80::cafe".parse().unwrap();
    table.apply_event(alive("fe80::beef", 2, now));
    table.apply_event(alive("fe80::cafe", 2, now));
    assert!(table.confirm(real, 2), "the transition to confirmed ran");
    assert!(!table.confirm(real, 2), "and only once");

    let flooded = flood(&mut table, 1, 2, 4 * MAX_PEERS, now);
    assert_eq!(
        flooded,
        4 * MAX_PEERS,
        "every spoofed source got a slot in turn"
    );

    assert!(
        table.peers().any(|peer| peer.addr == real),
        "the confirmed peer was displaced by {flooded} spoofed sources"
    );
    assert!(
        !table.peers().any(|peer| peer.addr == idle),
        "control: the unconfirmed peer next to it is displaced"
    );
    let evicted = addresses(&table.take_evicted());
    assert_eq!(
        evicted.len() as u64,
        table.evicted(),
        "every displacement is reported"
    );
    assert!(
        evicted.contains(&idle),
        "the displaced control is among them"
    );
    assert!(!evicted.contains(&real));
    assert!(table.len() <= MAX_PEERS);
}

/// `TASK-204`, the cap per scope: a flood on one interface churns only
/// that interface's unconfirmed quota. An unconfirmed peer of another
/// interface is neither displaced nor kept out.
#[test]
fn a_flood_on_one_interface_does_not_reach_another() {
    use super::super::group::{MAX_PEERS, MAX_UNCONFIRMED_PER_SCOPE};

    let mut table = PeerTable::with_default_timings();
    let now = Instant::now();
    let other: Ipv6Addr = "fe80::3:1".parse().unwrap();
    table.apply_event(alive("fe80::3:1", 3, now));

    let flooded = flood(&mut table, 1, 2, 4 * MAX_PEERS, now);
    assert_eq!(flooded, 4 * MAX_PEERS);
    let on_flooded_scope = table.peers().filter(|peer| peer.scope_id == 2).count();
    assert_eq!(
        on_flooded_scope, MAX_UNCONFIRMED_PER_SCOPE,
        "the flood holds exactly its own scope's quota"
    );

    assert!(
        table.peers().any(|peer| peer.addr == other),
        "the other interface's peer was displaced"
    );
    match table.apply_event(alive("fe80::3:2", 3, now)) {
        Some(PeerEvent::Connected(state)) => assert_eq!(state.scope_id, 3),
        other => panic!("a newcomer on the quiet interface got {other:?}"),
    }
    assert_eq!(table.rejected(), 0);
}

/// `TASK-204`: confirmation is bound to the entry's own interface, like
/// the data gate. The same address on another scope, or one the table
/// does not hold, confirms nothing.
#[test]
fn confirmation_needs_the_entrys_own_interface() {
    let mut table = PeerTable::with_default_timings();
    let now = Instant::now();
    let addr: Ipv6Addr = "fe80::1".parse().unwrap();
    table.apply_event(alive("fe80::1", 2, now));

    assert!(
        !table.confirm(addr, 3),
        "another interface confirms nothing"
    );
    assert!(
        !table.confirm("fe80::2".parse().unwrap(), 2),
        "nor an unknown address"
    );
    assert!(table.confirm(addr, 2), "control: its own interface does");
}

#[test]
fn refresh_returns_none_but_updates_last_heard() {
    let mut table = PeerTable::with_default_timings();
    let t0 = Instant::now();
    let t1 = t0 + Duration::from_secs(1);

    let _ = table.apply_event(alive("fe80::1", 2, t0));
    let second = table.apply_event(alive("fe80::1", 2, t1));
    assert!(second.is_none());

    let state = table.peers().next().unwrap();
    assert_eq!(state.last_heard, t1);
}

/// Our own echo does not add a peer — this is still true and remains
/// verified. What changed is something else: the test used to be called
/// `self_echo_is_ignored` and pinned exactly the defect that
/// `IFACE-AUTO-LIMITS` item 4 removes: the event was DISCARDED entirely. Now it
/// does not add a peer, but is recorded as a sign of a live carrier.
#[test]
fn self_echo_does_not_create_a_peer_but_is_not_discarded() {
    let mut table = PeerTable::with_default_timings();
    let t0 = Instant::now();

    let event = table.apply_event(DiscoveryEvent::SelfEcho {
        interface: 0,
        at: t0,
    });
    assert!(event.is_none(), "our own echo is not a neighbour");
    assert!(table.is_empty());

    // And here is what was missing before: the echo was heard, so the carrier is alive, and
    // after the silence window this becomes `Lost`, not `NeverHeard`.
    let t_silent = t0 + MCAST_ECHO_TIMEOUT + Duration::from_millis(1);
    assert_eq!(
        table.tick(t_silent).sole_carrier(),
        None,
        "the first tick suspects"
    );
    let out = table.tick(t_silent + PEER_JOB_INTERVAL);
    assert_eq!(out.sole_carrier(), Some(CarrierEvent::Lost));
}

/// The outcome item 4 exists for: multicast does not flow at all.
/// It is the only machine evidence of the symptom
/// `FT-net-1-discovery`, and it must differ from `Lost`.
#[test]
fn no_echo_since_start_reports_multicast_blocked_once() {
    let mut table = PeerTable::with_default_timings();
    let t0 = Instant::now();

    // First window — silent: our own echo has not physically had time to return.
    assert_eq!(table.tick(t0).sole_carrier(), None);
    assert_eq!(table.tick(t0 + Duration::from_secs(1)).sole_carrier(), None);

    // The window has passed, no echo at all — but the first such tick only
    // suspects (`IFACE-AUTO-NEVER-HEARD-FALSE-ON-EARLY-ADDR-CHANGE`).
    let suspected = t0 + MCAST_ECHO_TIMEOUT + Duration::from_millis(1);
    assert_eq!(
        table.tick(suspected).sole_carrier(),
        None,
        "the first tick past the window only suspects"
    );
    assert_eq!(
        table.tick(suspected + PEER_JOB_INTERVAL).sole_carrier(),
        Some(CarrierEvent::NeverHeard)
    );
    // ONCE only — otherwise it fills the log every 4 s and a real
    // rare transition becomes invisible.
    assert_eq!(
        table.tick(t0 + Duration::from_secs(60)).sole_carrier(),
        None
    );
}

/// `IFACE-AUTO-NEVER-HEARD-FALSE-ON-EARLY-ADDR-CHANGE`: our own
/// link-local changed in the first announce window, BEFORE the very first echo.
///
/// At this time the echo physically flows but is not recognised: the self-echo filter in
/// `discovery::recv_loop` checks the source against the old value of `watch`.
/// After `PEER_JOB_INTERVAL` the address probe catches up, the echo starts
/// being recognised — and `NeverHeard` must not be emitted even once.
///
/// Execution proof: the arm asserts that the transition into
/// suspicion was PASSED (the first tick past the window returned `None` with
/// `last_self_echo == None`), not that "nothing crashed". Without this
/// a green outcome is indistinguishable from "the branch was never reached".
#[test]
fn an_early_address_change_is_not_reported_as_never_heard() {
    let mut table = PeerTable::with_default_timings();
    let t0 = Instant::now();
    // The first tick sets the window's reference point (`first_tick_at`); without it
    // the count would start from the tick below and the suspicion branch would not run
    // at all — exactly what the control arm caught.
    assert_eq!(table.tick(t0).sole_carrier(), None);

    // The window has passed, the echo was not recognised even once — suspicion.
    let suspected = t0 + MCAST_ECHO_TIMEOUT + Duration::from_millis(1);
    assert_eq!(
        table.tick(suspected).sole_carrier(),
        None,
        "the transition to suspicion happened: the window passed, no echo"
    );

    // The address probe caught up, the echo was recognised — BEFORE the confirming tick.
    let echo = suspected + Duration::from_millis(100);
    table.apply_event(DiscoveryEvent::SelfEcho {
        interface: 0,
        at: echo,
    });

    // The confirming tick arrives, but there is no verdict and there cannot be one.
    assert_eq!(
        table.tick(suspected + PEER_JOB_INTERVAL).sole_carrier(),
        None,
        "false NeverHeard: the echo came back, yet the diagnosis was issued anyway"
    );
    // From here on it is an ordinary live carrier, not "never heard".
    assert_eq!(
        table.tick(echo + Duration::from_secs(1)).sole_carrier(),
        None
    );
}

/// Control on the same scene: without the echo returning, the verdict IS issued.
/// Without this arm, the green previous one would mean "`NeverHeard` was killed", and
/// not "`NeverHeard` is no longer false".
#[test]
fn without_a_returning_echo_the_verdict_still_comes() {
    let mut table = PeerTable::with_default_timings();
    let t0 = Instant::now();
    assert_eq!(table.tick(t0).sole_carrier(), None);
    let suspected = t0 + MCAST_ECHO_TIMEOUT + Duration::from_millis(1);
    assert_eq!(table.tick(suspected).sole_carrier(), None);
    assert_eq!(
        table.tick(suspected + PEER_JOB_INTERVAL).sole_carrier(),
        Some(CarrierEvent::NeverHeard),
        "the discriminator is the returned echo, not a disabled verdict"
    );
}

/// Tripwire on the CONSTANTS for the start window — a pair to
/// `the_confirming_tick_is_what_makes_the_constants_add_up`, which has
/// its own arithmetic (that one about `Lost`, this one about `NeverHeard`).
///
/// The numbers are literals on purpose: binding by constant names would follow
/// their retuning and would not turn red from it.
///
/// What to fix if it turns red: recompute the inequality and, if the margin
/// went negative, add a second confirming tick — do not edit the number.
#[test]
fn the_confirming_tick_covers_an_early_address_change_too() {
    assert_eq!(MCAST_ECHO_TIMEOUT, Duration::from_millis(6500));
    assert_eq!(ANNOUNCE_INTERVAL, Duration::from_millis(1600));
    assert_eq!(PEER_JOB_INTERVAL, Duration::from_secs(4));

    // The SAME ASSUMPTION as in the pair about `Lost`: the address probe latency
    // is taken as zero. A probe lagging longer than the margin returns a false
    // `NeverHeard` — the same defect, only rarer.
    let probe_latency_assumed = Duration::ZERO;

    // Worst case: the address changed at the very end of the first announce window.
    let change_at = ANNOUNCE_INTERVAL;
    // When the echo starts being recognised again after the change.
    let recovered = change_at + PEER_JOB_INTERVAL + probe_latency_assumed + ANNOUNCE_INTERVAL;
    // When the silence is noticed (from start, not from the change — no echo
    // at all, the count runs from the first tick).
    let noticed = MCAST_ECHO_TIMEOUT;
    let confirm_delay = PEER_JOB_INTERVAL;

    assert!(
        noticed < recovered,
        "without confirmation the report falls at {noticed:?}, and the echo              returns at {recovered:?} — exactly the defect that              confirmation exists for"
    );
    assert!(
        noticed + confirm_delay >= recovered,
        "confirmation no longer covers an early address change: we notice              at {noticed:?}, we report after {confirm_delay:?}, and the echo              returns only at {recovered:?}"
    );

    let slack = (noticed + confirm_delay) - recovered;
    assert_eq!(
        slack,
        Duration::from_millis(3300),
        "the margin changed — recompute the probe latency assumption"
    );
}

#[test]
fn carrier_is_lost_then_recovered() {
    let mut table = PeerTable::with_default_timings();
    let t0 = Instant::now();
    table.apply_event(DiscoveryEvent::SelfEcho {
        interface: 0,
        at: t0,
    });

    let t_silent = t0 + MCAST_ECHO_TIMEOUT + Duration::from_millis(1);
    assert_eq!(
        table.tick(t_silent).sole_carrier(),
        None,
        "the first silent tick only suspects"
    );
    let t_lost = t_silent + PEER_JOB_INTERVAL;
    assert_eq!(table.tick(t_lost).sole_carrier(), Some(CarrierEvent::Lost));
    // State unchanged — there must be no second event.
    assert_eq!(
        table.tick(t_lost + Duration::from_secs(4)).sole_carrier(),
        None,
        "the event must be on a TRANSITION, not on every tick"
    );

    let t_back = t_lost + Duration::from_secs(10);
    table.apply_event(DiscoveryEvent::SelfEcho {
        interface: 0,
        at: t_back,
    });
    assert_eq!(
        table.tick(t_back).sole_carrier(),
        Some(CarrierEvent::Recovered)
    );
}

/// Control arm. Without it, a detector that always stays silent, and a detector
/// that always shouts, give the same green result.
#[test]
fn regular_echo_never_reports_a_carrier_problem() {
    let mut table = PeerTable::with_default_timings();
    let t0 = Instant::now();
    // Echo every 4 s (the `PEER_JOB_INTERVAL` period) for one minute.
    for i in 0..15u64 {
        let t = t0 + Duration::from_secs(i * 4);
        table.apply_event(DiscoveryEvent::SelfEcho {
            interface: 0,
            at: t,
        });
        assert_eq!(
            table.tick(t).sole_carrier(),
            None,
            "carrier alive at tick {i}, nothing to complain about"
        );
    }
}

/// `IFACE-AUTO-CARRY-FOUR` item 1, that very scene. Our own
/// link-local address changed — our echo stopped being recognised, then started again.
/// The numbers are taken at the worst phase, not picked at random:
///
/// * echo at 0, address change at 1.6 (the echo aged by `ANNOUNCE_INTERVAL`)
/// * tick at 6.6 — the silence already exceeds `MCAST_ECHO_TIMEOUT`, and this is a FALSE
///   the carrier is intact, we simply have a different address
/// * the echo is recognised again at 7.2 = 1.6 + `PEER_JOB_INTERVAL` +
///   `ANNOUNCE_INTERVAL` (the refresh task noticed, the announce went out with the new
///   token)
/// * the confirming tick at 10.6 sees an echo aged 3.4 s, so there is nothing to report
///   (no false alarm)
///
/// Remove the confirmation — the tick at 6.6 would report `Lost`, and the person would go
/// looking for a firewall that is not there.
#[test]
fn an_address_change_does_not_read_as_a_lost_carrier() {
    let mut table = PeerTable::with_default_timings();
    let t0 = Instant::now();
    table.apply_event(DiscoveryEvent::SelfEcho {
        interface: 0,
        at: t0,
    });

    let suspect_at = t0 + Duration::from_millis(6600);
    assert!(
        suspect_at.duration_since(t0) > MCAST_ECHO_TIMEOUT,
        "the scene must REACH the seam: without this the test is green by oversight"
    );
    assert_eq!(
        table.tick(suspect_at).sole_carrier(),
        None,
        "silence noticed, but the address may have changed — the report is premature"
    );

    // The refresh task noticed the change, the announce went out with the new token, the echo
    // is recognised again.
    let echo_back = t0 + Duration::from_millis(7200);
    table.apply_event(DiscoveryEvent::SelfEcho {
        interface: 0,
        at: echo_back,
    });

    assert_eq!(
        table.tick(suspect_at + PEER_JOB_INTERVAL).sole_carrier(),
        None,
        "the echo returned before confirmation — the carrier was not lost"
    );
}

/// Control arm for the previous one: the same scene, but the echo does NOT return.
/// Without it, a "confirmation" that never reports would be
/// indistinguishable from a correct one.
#[test]
fn a_carrier_that_stays_silent_is_still_reported_one_tick_later() {
    let mut table = PeerTable::with_default_timings();
    let t0 = Instant::now();
    table.apply_event(DiscoveryEvent::SelfEcho {
        interface: 0,
        at: t0,
    });

    let suspect_at = t0 + Duration::from_millis(6600);
    assert_eq!(table.tick(suspect_at).sole_carrier(), None);
    assert_eq!(
        table.tick(suspect_at + PEER_JOB_INTERVAL).sole_carrier(),
        Some(CarrierEvent::Lost),
        "the echo never returned — this is a real loss, and it must be named"
    );
}

/// Suspicion must not accumulate. Otherwise, after the very first loss
/// and recovery, the next one would be reported from ONE tick — that is, exactly the
/// defect we are fixing, only every other time.
#[test]
fn the_suspicion_does_not_survive_a_recovery() {
    let mut table = PeerTable::with_default_timings();
    let t0 = Instant::now();
    table.apply_event(DiscoveryEvent::SelfEcho {
        interface: 0,
        at: t0,
    });

    let first = t0 + Duration::from_millis(6600);
    assert_eq!(table.tick(first).sole_carrier(), None);
    assert_eq!(
        table.tick(first + PEER_JOB_INTERVAL).sole_carrier(),
        Some(CarrierEvent::Lost)
    );

    let back = first + Duration::from_secs(20);
    table.apply_event(DiscoveryEvent::SelfEcho {
        interface: 0,
        at: back,
    });
    assert_eq!(
        table.tick(back).sole_carrier(),
        Some(CarrierEvent::Recovered)
    );

    // The second loss must again cost two ticks.
    let second = back + MCAST_ECHO_TIMEOUT + Duration::from_millis(100);
    assert_eq!(
        table.tick(second).sole_carrier(),
        None,
        "the suspicion survived recovery — reported a second time from the same tick"
    );
    assert_eq!(
        table.tick(second + PEER_JOB_INTERVAL).sole_carrier(),
        Some(CarrierEvent::Lost)
    );
}

/// The second half of the same pair; its absence was caught by a counter-factual: the arm
/// "suspicion is not cleared by a returning echo" passed acceptance as green.
/// The path through `Lost → Recovered` was covered; the path "suspected, the echo
/// came back" was not, yet the state after it is exactly the same: suspicion
/// left alive. The next silence is then reported from ONE tick,
/// that is, the defect being fixed returns every other time.
#[test]
fn the_suspicion_does_not_survive_a_returning_echo() {
    let mut table = PeerTable::with_default_timings();
    let t0 = Instant::now();
    table.apply_event(DiscoveryEvent::SelfEcho {
        interface: 0,
        at: t0,
    });

    // Address change: suspicion arose and was cleared by the returning echo.
    assert_eq!(
        table.tick(t0 + Duration::from_millis(6600)).sole_carrier(),
        None
    );
    let echo_back = t0 + Duration::from_millis(7200);
    table.apply_event(DiscoveryEvent::SelfEcho {
        interface: 0,
        at: echo_back,
    });
    assert_eq!(
        table.tick(t0 + Duration::from_millis(10600)).sole_carrier(),
        None
    );

    // Now the carrier is genuinely lost — and this again costs two ticks.
    let silent = echo_back + MCAST_ECHO_TIMEOUT + Duration::from_millis(100);
    assert_eq!(
        table.tick(silent).sole_carrier(),
        None,
        "the suspicion survived the clearing — the next silence was reported from one tick"
    );
    assert_eq!(
        table.tick(silent + PEER_JOB_INTERVAL).sole_carrier(),
        Some(CarrierEvent::Lost)
    );
}

/// Tripwire on the CONSTANTS, not on the mechanism.
///
/// The scene above checks the behaviour with today's numbers. But the confirmation
/// saves not "always" but as long as the ratio holds, and it holds with
/// a margin of 3.3 s that is not recorded anywhere else. The numbers here are literals
/// ON PURPOSE: binding by constant names would follow their retuning and
/// would not turn red from it — this is the same class as "the guard watches the wrong
/// pair".
///
/// What to fix if it turns red: recompute the inequality and, if the margin went
/// negative, add a second confirming tick — do not edit the number here.
#[test]
fn the_confirming_tick_is_what_makes_the_constants_add_up() {
    assert_eq!(MCAST_ECHO_TIMEOUT, Duration::from_millis(6500));
    assert_eq!(ANNOUNCE_INTERVAL, Duration::from_millis(1600));
    assert_eq!(PEER_JOB_INTERVAL, Duration::from_secs(4));

    // Address probe latency. It is a term NOT for elegance: the ticker in
    // `spawn_address_refresh` is `MissedTickBehavior::Delay`, and the probe itself
    // is a netlink round-trip via `spawn_blocking`, so the boundary
    // for detecting a new address = the interval PLUS this. The value is taken as
    // zero, and this is an ASSUMPTION, not a measurement: netlink on a live machine
    // answers within fractions of a millisecond, but under load the blocking thread pool
    // may delay the call for a long time. The margin below is the difference with this term,
    // not a constant; a probe lagging longer than the margin returns a false `Lost`
    // — the same defect, only rarer and not reproducible.
    let probe_latency_assumed = Duration::ZERO;

    // When the silence will be noticed after the address change.
    let noticed = MCAST_ECHO_TIMEOUT - ANNOUNCE_INTERVAL;
    // When the echo starts being recognised again: address probe + announce with the new token.
    let recovered = PEER_JOB_INTERVAL + probe_latency_assumed + ANNOUNCE_INTERVAL;
    // One confirming peer_jobs tick.
    let confirm_delay = PEER_JOB_INTERVAL;

    assert!(
        noticed + confirm_delay >= recovered,
        "confirmation no longer covers the address-change window: we notice in \
             {noticed:?}, we report after {confirm_delay:?}, and the echo returns \
             only at {recovered:?}"
    );
    assert!(
        noticed < recovered,
        "without confirmation the report falls at {noticed:?}, and the echo returns \
             at {recovered:?} — exactly the defect that confirmation exists for"
    );

    // The margin is named as a number, not a word: the next reader must see
    // exactly how much there is and what it is shared with.
    let slack = (noticed + confirm_delay) - recovered;
    assert_eq!(
        slack,
        Duration::from_millis(3300),
        "the margin changed — recompute the probe latency assumption"
    );
}

#[test]
fn tick_drops_expired_peers() {
    let mut table = PeerTable::new(Duration::from_secs(22), Duration::from_millis(5200));
    let t0 = Instant::now();
    let _ = table.apply_event(alive("fe80::1", 2, t0));

    // Before the timeout — the peer is alive.
    let outcome = table.tick(t0 + Duration::from_secs(10));
    assert!(outcome.disconnected.is_empty());
    assert_eq!(table.len(), 1);

    // After 23s — the peer has expired.
    let outcome = table.tick(t0 + Duration::from_secs(23));
    assert_eq!(outcome.disconnected.len(), 1);
    assert_eq!(
        outcome.disconnected[0].addr,
        "fe80::1".parse::<Ipv6Addr>().unwrap()
    );
    assert!(table.is_empty());
}

#[test]
fn tick_does_not_reverse_immediately_after_first_seen() {
    let mut table = PeerTable::new(Duration::from_secs(22), Duration::from_millis(5200));
    let t0 = Instant::now();
    let _ = table.apply_event(alive("fe80::1", 2, t0));

    // Right after first-seen the reverse must not go out (fictitious last_reverse_sent=t0).
    let outcome = table.tick(t0);
    assert!(
        outcome.reverse_targets.is_empty(),
        "{:?}",
        outcome.reverse_targets
    );

    // After 3 seconds — still too early.
    let outcome = table.tick(t0 + Duration::from_secs(3));
    assert!(outcome.reverse_targets.is_empty());

    // After 6 seconds — time to reverse.
    let outcome = table.tick(t0 + Duration::from_secs(6));
    assert_eq!(outcome.reverse_targets.len(), 1);
    assert_eq!(
        outcome.reverse_targets[0].0,
        "fe80::1".parse::<Ipv6Addr>().unwrap()
    );
    assert_eq!(outcome.reverse_targets[0].1, 2);
}

#[test]
fn mark_reverse_sent_postpones_next_reverse() {
    let mut table = PeerTable::new(Duration::from_secs(22), Duration::from_millis(5200));
    let t0 = Instant::now();
    let _ = table.apply_event(alive("fe80::1", 2, t0));

    // t0+6s → reverse ready.
    let t_reverse = t0 + Duration::from_secs(6);
    let outcome = table.tick(t_reverse);
    assert_eq!(outcome.reverse_targets.len(), 1);

    // Caller "sent" → mark it.
    table.mark_reverse_sent("fe80::1".parse().unwrap(), t_reverse);

    // After 3 more seconds — too early for the next one.
    let outcome = table.tick(t_reverse + Duration::from_secs(3));
    assert!(outcome.reverse_targets.is_empty());

    // After 6 more seconds — time again.
    let outcome = table.tick(t_reverse + Duration::from_secs(6));
    assert_eq!(outcome.reverse_targets.len(), 1);
}

#[test]
fn expired_peer_is_not_in_reverse_targets() {
    let mut table = PeerTable::new(Duration::from_secs(22), Duration::from_millis(5200));
    let t0 = Instant::now();
    let _ = table.apply_event(alive("fe80::1", 2, t0));

    // t0+30s: both expired and formally ready for a reverse — must land only in disconnected.
    let outcome = table.tick(t0 + Duration::from_secs(30));
    assert_eq!(outcome.disconnected.len(), 1);
    assert!(outcome.reverse_targets.is_empty());
}

#[test]
fn two_peers_tracked_independently() {
    let mut table = PeerTable::with_default_timings();
    let t0 = Instant::now();
    let _ = table.apply_event(alive("fe80::1", 2, t0));
    let _ = table.apply_event(alive("fe80::2", 2, t0 + Duration::from_secs(1)));
    assert_eq!(table.len(), 2);

    // The first went silent, the second keeps being heard.
    let t1 = t0 + Duration::from_secs(10);
    let _ = table.apply_event(alive("fe80::2", 2, t1));

    let outcome = table.tick(t0 + Duration::from_secs(25));
    assert_eq!(
        addresses(&outcome.disconnected),
        vec!["fe80::1".parse::<Ipv6Addr>().unwrap()]
    );
    assert_eq!(table.len(), 1);
}

/// TASK-857: the app's "listens over Wi-Fi" follows the carrier verdicts —
/// down from `Lost` to `Recovered`, and from `NeverHeard` to the first echo;
/// up before any verdict. The tick sequence is the one of
/// `carrier_is_lost_then_recovered`, so the verdicts themselves are known.
#[test]
fn carrier_up_follows_the_carrier_verdicts() {
    let mut table = PeerTable::with_default_timings();
    let t0 = Instant::now();
    assert!(table.carrier_up(), "no verdict yet: not called deaf");
    table.apply_event(DiscoveryEvent::SelfEcho {
        interface: 0,
        at: t0,
    });
    let t_silent = t0 + MCAST_ECHO_TIMEOUT + Duration::from_millis(1);
    assert_eq!(table.tick(t_silent).sole_carrier(), None);
    assert!(table.carrier_up(), "a suspicion is not a verdict");
    let t_lost = t_silent + PEER_JOB_INTERVAL;
    assert_eq!(table.tick(t_lost).sole_carrier(), Some(CarrierEvent::Lost));
    assert!(!table.carrier_up(), "the carrier was reported lost");

    let t_back = t_lost + Duration::from_secs(10);
    table.apply_event(DiscoveryEvent::SelfEcho {
        interface: 0,
        at: t_back,
    });
    assert_eq!(
        table.tick(t_back).sole_carrier(),
        Some(CarrierEvent::Recovered)
    );
    assert!(table.carrier_up(), "the carrier was reported back");
}

/// TASK-857: `NeverHeard` is down too, and the first echo after it brings
/// the carrier up with no further event (the detector reports none).
#[test]
fn carrier_up_is_down_while_never_heard() {
    let mut table = PeerTable::with_default_timings();
    let t0 = Instant::now();
    assert_eq!(table.tick(t0).sole_carrier(), None);
    let suspected = t0 + MCAST_ECHO_TIMEOUT + Duration::from_millis(1);
    assert_eq!(table.tick(suspected).sole_carrier(), None);
    assert!(table.carrier_up());
    assert_eq!(
        table.tick(suspected + PEER_JOB_INTERVAL).sole_carrier(),
        Some(CarrierEvent::NeverHeard)
    );
    assert!(!table.carrier_up(), "never heard is not listening");

    let echo = suspected + PEER_JOB_INTERVAL + Duration::from_secs(1);
    table.apply_event(DiscoveryEvent::SelfEcho {
        interface: 0,
        at: echo,
    });
    assert!(table.carrier_up(), "an echo is heard now");
}

/// TASK-857: with two interfaces, one live interface is enough to listen;
/// both lost is not listening.
#[test]
fn carrier_up_needs_one_live_interface() {
    let mut table = PeerTable::for_interfaces(2);
    let t0 = Instant::now();
    for interface in 0..2 {
        table.apply_event(DiscoveryEvent::SelfEcho { interface, at: t0 });
    }
    let t_silent = t0 + MCAST_ECHO_TIMEOUT + Duration::from_millis(1);
    table.apply_event(DiscoveryEvent::SelfEcho {
        interface: 1,
        at: t_silent,
    });
    table.tick(t_silent);
    let t_lost = t_silent + PEER_JOB_INTERVAL;
    table.apply_event(DiscoveryEvent::SelfEcho {
        interface: 1,
        at: t_lost,
    });
    assert_eq!(table.tick(t_lost).carrier, vec![(0, CarrierEvent::Lost)]);
    assert!(table.carrier_up(), "interface 1 still hears itself");

    let t_both = t_lost + MCAST_ECHO_TIMEOUT + Duration::from_millis(1);
    table.tick(t_both);
    assert_eq!(
        table.tick(t_both + PEER_JOB_INTERVAL).carrier,
        vec![(1, CarrierEvent::Lost)]
    );
    assert!(!table.carrier_up(), "both interfaces lost");
}
