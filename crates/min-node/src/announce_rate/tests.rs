// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::config::DEFAULT_ANNOUNCE_CAPACITY_BPS as DEFAULT_CAPACITY_BPS;

const DEFAULT_WINDOW: Duration = Duration::from_secs(crate::config::DEFAULT_ANNOUNCE_WINDOW_SECS);

/// A6: the numbers in the tests below are in units of a REAL card. Before A5 here
/// stood "announce ~ 240 B", which understated it twice even then (the real
/// was 7008 B); after the slim it is **187 B** (golden vector 175 B of packet +
/// 12 B of profile v2). A test calibration that diverged from the wire guards
/// not what actually travels.
const ANNOUNCE_WIRE_BYTES: u64 = 187;

fn limiter() -> AnnounceRateLimiter {
    // 1 Mbps * 2% / 60s window = 150_000 bytes per window ⇒ ~800 cards.
    AnnounceRateLimiter::new(DEFAULT_CAPACITY_BPS, 2.0, DEFAULT_WINDOW)
}

#[test]
fn empty_state_can_send_normal_announce() {
    let mut l = limiter();
    assert!(l.can_send(Instant::now(), ANNOUNCE_WIRE_BYTES));
}

#[test]
fn many_small_sends_eventually_block() {
    let mut l = limiter();
    let t0 = Instant::now();
    // Window budget = 1 Mbit/s × 2% × 60 s / 8 = 150_000 B ⇒ ~802 cards.
    // Send 700 — it must pass (under the cap).
    for i in 0..700 {
        assert!(
            l.can_send(t0 + Duration::from_millis(i), ANNOUNCE_WIRE_BYTES),
            "i={i}"
        );
        l.record_sent(t0 + Duration::from_millis(i), ANNOUNCE_WIRE_BYTES);
    }
    // Next — past the gap.
    let bytes_in_window = l.bytes_in_window(t0 + Duration::from_millis(700));
    assert!(bytes_in_window > 100_000, "{bytes_in_window}");
}

#[test]
fn samples_expire_after_window() {
    let mut l = limiter();
    let t0 = Instant::now();
    for i in 0..600 {
        l.record_sent(t0 + Duration::from_millis(i), ANNOUNCE_WIRE_BYTES);
    }
    // After DEFAULT_WINDOW + 1s all samples must expire.
    let later = t0 + DEFAULT_WINDOW + Duration::from_secs(1);
    assert_eq!(l.bytes_in_window(later), 0);
    // And we can send again without limits.
    assert!(l.can_send(later, ANNOUNCE_WIRE_BYTES));
}

#[test]
fn rate_cap_blocks_huge_burst() {
    let mut l = limiter();
    let t0 = Instant::now();
    // Burst of 10 MB in one packet — more than capacity * cap_percent => false.
    assert!(!l.can_send(t0, 10_000_000));
}

#[test]
fn low_bitrate_link_blocks_normal_announce() {
    // LoRa-style: 9600 bit/s, 2% = 192 bit/s = 24 B/s = 1440 B/min.
    // A slim card (187 B) fits seven times; the eighth no longer does.
    let mut l = AnnounceRateLimiter::new(9600, 2.0, DEFAULT_WINDOW);
    let t0 = Instant::now();
    for i in 0..7 {
        assert!(l.can_send(t0 + Duration::from_millis(i * 100), ANNOUNCE_WIRE_BYTES));
        l.record_sent(t0 + Duration::from_millis(i * 100), ANNOUNCE_WIRE_BYTES);
    }
    // The eighth would exceed 1440 B / 60 s — refusal.
    assert!(!l.can_send(t0 + Duration::from_secs(1), ANNOUNCE_WIRE_BYTES));
}

// ─── SEC-10 carry: IncomingPerSourceLimiter ─────────────────────────────

fn ip(octet: u8) -> TransportAddr {
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    TransportAddr::Tcp(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(192, 168, 0, octet),
        5000,
    )))
}

/// An author (destination_hash) with a unique number — so that the tests
/// of the per-neighbour axis do not hit the originator cap.
fn dst(n: u8) -> [u8; ADDRESS_LEN] {
    [n; ADDRESS_LEN]
}

/// The real stream of ONE GENUINE card: admission, then crediting the author —
/// exactly what `node_loop` does (`node.rs`: `allow` before relay,
/// `charge_originator` inside `if let Some(outcome) =
/// handle_incoming_announce`, i.e. after `verify()`).
///
/// The arms about the AUTHOR cap call this helper, not a bare `allow`: the cap
/// counts the verified, and running it through a bare admission would mean
/// guarding the wrong mechanism (`ANNOUNCE-LIMITER-KEYED-ON-ATTACKER-CHOSEN-ADDR`).
fn admit_verified(
    l: &mut IncomingPerSourceLimiter,
    from: TransportAddr,
    author: [u8; ADDRESS_LEN],
    now: Instant,
) -> bool {
    if l.allow(from, author, now) {
        l.charge_originator(author, now);
        true
    } else {
        false
    }
}

/// with_caps with a roomy originator axis (we test the neighbour axis).
fn neighbor_limiter(cap: u32, window: Duration, max_sources: usize) -> IncomingPerSourceLimiter {
    IncomingPerSourceLimiter::with_caps(cap, u32::MAX, window, max_sources, 4096)
}

#[test]
fn sec10_per_source_blocks_after_capacity() {
    let mut l = neighbor_limiter(3, Duration::from_secs(60), 16);
    let t0 = Instant::now();
    assert!(l.allow(ip(1), dst(1), t0));
    assert!(l.allow(ip(1), dst(2), t0));
    assert!(l.allow(ip(1), dst(3), t0));
    // Number 4 from the same source in the same window — refused.
    assert!(!l.allow(ip(1), dst(4), t0));
}

#[test]
fn sec10_per_source_isolates_sources() {
    // One source must not take another's budget.
    let mut l = neighbor_limiter(2, Duration::from_secs(60), 16);
    let t0 = Instant::now();
    assert!(l.allow(ip(1), dst(1), t0));
    assert!(l.allow(ip(1), dst(2), t0));
    assert!(!l.allow(ip(1), dst(3), t0));
    // ip(2) is fresh, with its own budget:
    assert!(l.allow(ip(2), dst(4), t0));
    assert!(l.allow(ip(2), dst(5), t0));
    assert!(!l.allow(ip(2), dst(6), t0));
}

#[test]
fn sec10_per_source_window_resets() {
    let window = Duration::from_secs(60);
    let mut l = neighbor_limiter(2, window, 16);
    let t0 = Instant::now();
    assert!(l.allow(ip(1), dst(1), t0));
    assert!(l.allow(ip(1), dst(2), t0));
    assert!(!l.allow(ip(1), dst(3), t0));
    // After the window — the count resets.
    assert!(l.allow(ip(1), dst(4), t0 + window + Duration::from_secs(1)));
}

#[test]
fn sec10_per_source_lru_evicts_oldest_when_full() {
    let mut l = neighbor_limiter(10, Duration::from_secs(60), 2);
    let t0 = Instant::now();
    // 2 sources have taken the cap.
    assert!(l.allow(ip(1), dst(1), t0));
    assert!(l.allow(ip(2), dst(2), t0 + Duration::from_secs(1)));
    assert_eq!(l.tracked_sources(), 2);
    // The third source triggers LRU-evict of ip(1) (smallest window_start).
    assert!(l.allow(ip(3), dst(3), t0 + Duration::from_secs(2)));
    assert_eq!(l.tracked_sources(), 2);
    // ip(1) was evicted ⇒ if it returns, it is counted from scratch.
    assert!(l.allow(ip(1), dst(4), t0 + Duration::from_secs(3)));
}

// ─── SIM-FIND-5: hybrid originator axis ───────────────────────────────

#[test]
fn hybrid_many_originators_one_neighbor_all_pass() {
    // line-12 shape: 12 authors × 6 announces via ONE neighbour per window.
    // With the former per-neighbour cap=10, only 10 of 72 passed.
    let mut l = IncomingPerSourceLimiter::new();
    let t0 = Instant::now();
    let mut admitted = 0;
    for round in 0..6u8 {
        for author in 0..12u8 {
            if l.allow(
                ip(1),
                dst(author),
                t0 + Duration::from_secs(round as u64 * 10),
            ) {
                admitted += 1;
            }
        }
    }
    assert_eq!(admitted, 72, "all legitimate multi-hop announces pass");
}

#[test]
fn hybrid_single_originator_capped() {
    // One author hits PER_ORIGINATOR_ANNOUNCE_CAPACITY,
    // even when the neighbour axis is far from its cap.
    let mut l = IncomingPerSourceLimiter::new();
    let t0 = Instant::now();
    for _ in 0..PER_ORIGINATOR_ANNOUNCE_CAPACITY {
        assert!(admit_verified(&mut l, ip(1), dst(7), t0));
    }
    assert!(
        !admit_verified(&mut l, ip(1), dst(7), t0),
        "the 11th from the same author is rejected"
    );
    // Another author via the same neighbour — passes.
    assert!(admit_verified(&mut l, ip(1), dst(8), t0));
}

#[test]
fn hybrid_originator_cap_is_global_across_neighbors() {
    // Copies of one author via k neighbours do NOT give k×cap (anti-relay-
    // amplification): the key is global.
    let mut l = IncomingPerSourceLimiter::with_caps(100, 4, Duration::from_secs(60), 16, 16);
    let t0 = Instant::now();
    assert!(admit_verified(&mut l, ip(1), dst(7), t0));
    assert!(admit_verified(&mut l, ip(2), dst(7), t0));
    assert!(admit_verified(&mut l, ip(3), dst(7), t0));
    assert!(admit_verified(&mut l, ip(1), dst(7), t0));
    assert!(
        !admit_verified(&mut l, ip(2), dst(7), t0),
        "the author's 5th copy summed across all neighbours is rejected"
    );
}

#[test]
fn hybrid_forged_dest_flood_capped_by_neighbor_cap() {
    // A flood with invented dest_hash does not get around the external per-neighbour cap.
    let mut l = IncomingPerSourceLimiter::new();
    let t0 = Instant::now();
    let mut admitted = 0u32;
    for i in 0..=PER_NEIGHBOR_ANNOUNCE_CAPACITY {
        if l.allow(
            ip(1),
            dst((i % 250) as u8),
            t0 + Duration::from_millis(i as u64),
        ) {
            admitted += 1;
        }
    }
    assert_eq!(
        admitted, PER_NEIGHBOR_ANNOUNCE_CAPACITY,
        "the 129th (over the cap) is rejected"
    );
}

#[test]
fn hybrid_denial_does_not_burn_other_axis_budget() {
    // A refusal on the originator axis does NOT increment the neighbour budget.
    let mut l = IncomingPerSourceLimiter::with_caps(2, 1, Duration::from_secs(60), 16, 16);
    let t0 = Instant::now();
    assert!(admit_verified(&mut l, ip(1), dst(7), t0));
    // dst(7) exhausted → refusal; the neighbour budget must remain 1/2.
    assert!(!admit_verified(&mut l, ip(1), dst(7), t0));
    assert!(!admit_verified(&mut l, ip(1), dst(7), t0));
    // The second admission from the neighbour is still available (another author).
    assert!(admit_verified(&mut l, ip(1), dst(8), t0));
}

#[test]
fn hybrid_originator_window_resets() {
    let window = Duration::from_secs(60);
    let mut l = IncomingPerSourceLimiter::with_caps(100, 2, window, 16, 16);
    let t0 = Instant::now();
    assert!(admit_verified(&mut l, ip(1), dst(7), t0));
    assert!(admit_verified(&mut l, ip(1), dst(7), t0));
    assert!(!admit_verified(&mut l, ip(1), dst(7), t0));
    assert!(admit_verified(
        &mut l,
        ip(1),
        dst(7),
        t0 + window + Duration::from_secs(1)
    ));
}

#[test]
fn hybrid_originator_map_lru_bounded() {
    let mut l = IncomingPerSourceLimiter::with_caps(u32::MAX, 10, Duration::from_secs(60), 16, 2);
    let t0 = Instant::now();
    assert!(admit_verified(&mut l, ip(1), dst(1), t0));
    assert!(admit_verified(
        &mut l,
        ip(1),
        dst(2),
        t0 + Duration::from_secs(1)
    ));
    assert_eq!(l.tracked_originators(), 2);
    // A third author → LRU-evict of dst(1).
    assert!(admit_verified(
        &mut l,
        ip(1),
        dst(3),
        t0 + Duration::from_secs(2)
    ));
    assert_eq!(l.tracked_originators(), 2);
}

/// `ANNOUNCE-LIMITER-KEYED-ON-ATTACKER-CHOSEN-ADDR`, acceptance: forgeries with
/// the victim's address do not spend its budget.
///
/// Measurement BEFORE the fix (arm C, `announce_limiter_forged_originator`): of 30
/// forgeries the limiter admitted exactly 10 — that is, the whole author budget
/// burned — and the victim's genuine card was then DROPPED for 60 s.
#[test]
fn a_forged_flood_does_not_burn_the_victims_author_budget() {
    let mut l = IncomingPerSourceLimiter::new();
    let t0 = Instant::now();
    let victim = dst(0x7E);

    // The forgeries come from CHANGING sources: the external axis never fires,
    // its bucket is new every time.
    let forgeries = PER_ORIGINATOR_ANNOUNCE_CAPACITY * 3;
    let mut admitted = 0u32;
    for i in 0..forgeries {
        if l.allow(ip((i % 250) as u8), victim, t0) {
            admitted += 1;
        }
        // verify() of the forgery fails ⇒ `charge_originator` is not called.
    }
    // Evidence of execution: the forgeries DID reach admission and were not screened
    // out earlier by the external axis — otherwise the arm would be green past the mechanism.
    assert_eq!(
        admitted, forgeries,
        "all forgeries must pass admission: verify cuts them, not the victim's budget"
    );

    // The effect for which it all exists: the victim's genuine card from an honest
    // neighbour passes and is credited to it.
    assert!(
        admit_verified(&mut l, ip(200), victim, t0),
        "the victim's card must pass after the forgery flood"
    );
    assert_eq!(
        l.tracked_originators(),
        1,
        "exactly one — the verified one — must appear in the author map"
    );
}

/// The reverse half, without which the fix is indistinguishable from "the author axis
/// was removed": a VERIFIED author still hits its own cap.
#[test]
fn the_author_cap_still_bites_for_verified_announces() {
    let mut l = IncomingPerSourceLimiter::new();
    let t0 = Instant::now();
    for i in 0..PER_ORIGINATOR_ANNOUNCE_CAPACITY {
        assert!(
            admit_verified(&mut l, ip((i % 250) as u8), dst(7), t0),
            "card {i} of the verified author must pass"
        );
    }
    assert!(
        !l.allow(ip(200), dst(7), t0),
        "an author who exhausted the window is cut BEFORE verify — the cap is live"
    );
    // And it is global across neighbours: a change of source does not get around it.
    assert!(!l.allow(ip(201), dst(7), t0));
}

/// The second half of the same defect: a claimed address no longer opens a
/// bucket. Otherwise a flow of invented authors from `MAX_TRACKED_ORIGINATORS` would
/// evict the real ones by LRU, and the cap would stop counting where it is needed.
#[test]
fn a_forged_flood_does_not_populate_the_author_map() {
    let mut l = IncomingPerSourceLimiter::with_caps(u32::MAX, 10, Duration::from_secs(60), 16, 2);
    let t0 = Instant::now();
    for i in 0..50u32 {
        assert!(
            l.allow(ip(1), dst((i % 250) as u8), t0),
            "admission does not depend on the claimed author"
        );
    }
    assert_eq!(
        l.tracked_originators(),
        0,
        "no author bucket is created by a claim"
    );
}

/// `ANNOUNCE-CAP-BANDWIDTH`, acceptance "nothing changes on the default":
/// a transport that does not know its bandwidth must leave the config value
/// untouched. Today ALL production transports answer this way, so this is
/// the behaviour of the whole fleet, not an edge case.
#[test]
fn unknown_transport_capacity_leaves_the_config_value_untouched() {
    assert_eq!(
        effective_capacity_bps(None, DEFAULT_CAPACITY_BPS),
        DEFAULT_CAPACITY_BPS
    );
    assert_eq!(effective_capacity_bps(None, 5_000), 5_000);
}

/// The tighter bound wins, from whichever side it came.
/// Both arms are needed: the rule "the transport outranks" would pass only the first,
/// "the config outranks" only the second, and both would silently allow a budget above
/// one of the declared ceilings.
#[test]
fn the_narrower_bound_wins_from_either_side() {
    assert_eq!(
        effective_capacity_bps(Some(5_000), DEFAULT_CAPACITY_BPS),
        5_000,
        "a slow interface does not get noisy under a generous config"
    );
    assert_eq!(
        effective_capacity_bps(Some(DEFAULT_CAPACITY_BPS), 5_000),
        5_000,
        "a fast interface does not override the operator's ban"
    );
}

/// Degenerate input: zero bandwidth. We check not "nicely" but that the budget does not
/// become GREATER than zero — otherwise "the interface is silent" would turn into
/// permission to send.
#[test]
fn zero_capacity_is_not_widened() {
    assert_eq!(effective_capacity_bps(Some(0), DEFAULT_CAPACITY_BPS), 0);
    assert_eq!(effective_capacity_bps(None, 0), 0);
}

/// `ANNOUNCE-RATE-CAP-ACCEPTS-NEGATIVE-AND-NAN`, the half "what exactly
/// breaks". The measurement is taken here with the real type, not a probe on `rustc`:
/// `cap_bps = (capacity * percent / 100.0) as u64`, the `f64 → u64` cast
/// in Rust is **saturating**, so a negative percentage and `NaN` give exactly
/// `0`, and with a zero ceiling `can_send` is falsely false for ANY real card
/// (187 B in a 60 s window = 24 bps > 0). The node stops announcing itself at all.
///
/// The arm stays green after the fix as well: it guards the arithmetic
/// of the limiter, not the loader. The config must cut off such a percentage
/// (`Config::validate_numeric`) — here it is proven WHY.
#[test]
fn negative_or_nan_cap_percent_silences_the_node() {
    let control = limiter().can_send(Instant::now(), ANNOUNCE_WIRE_BYTES);
    assert!(control, "control: at 2% the real card passes");

    for percent in [-1.0f32, f32::NAN] {
        let mut l = AnnounceRateLimiter::new(DEFAULT_CAPACITY_BPS, percent, DEFAULT_WINDOW);
        assert!(
            !l.can_send(Instant::now(), ANNOUNCE_WIRE_BYTES),
            "percent={percent}: the card must be cut by a zero ceiling"
        );
    }
}

// ─── ANNOUNCE-LIMITER-DROPS-INSTEAD-OF-HOLDING: AnnounceVerifyBudget ────

/// Control: WITHOUT a node-wide budget, the per-neighbour axis alone lets
/// admitted verify work scale linearly with how many distinct transport
/// addresses the attacker presents — each address gets its own,
/// independent `PER_NEIGHBOR_ANNOUNCE_CAPACITY`.
#[test]
fn without_a_global_budget_the_neighbor_axis_alone_scales_with_address_count() {
    let mut l = neighbor_limiter(
        PER_NEIGHBOR_ANNOUNCE_CAPACITY,
        PER_SOURCE_ANNOUNCE_WINDOW,
        4096,
    );
    let t0 = Instant::now();
    let addresses: u8 = 8;
    let mut admitted = 0u32;
    for addr in 0..addresses {
        for author in 0..PER_NEIGHBOR_ANNOUNCE_CAPACITY {
            if l.allow(ip(addr), dst((author % 250) as u8), t0) {
                admitted += 1;
            }
        }
    }
    assert_eq!(
        admitted,
        u32::from(addresses) * PER_NEIGHBOR_ANNOUNCE_CAPACITY,
        "8 addresses give exactly 8x the ceiling of one — along this axis total spend is not \
                bounded"
    );
}

/// Treatment: WITH the global budget consulted alongside the per-source
/// gate, the same 8-address flood (1024 admits without a ceiling) is
/// capped at [`ANNOUNCE_VERIFY_BUDGET_CAPACITY`] regardless of how the
/// traffic is spread across addresses.
#[test]
fn a_global_verify_budget_caps_admits_across_however_many_neighbor_addresses() {
    let mut l = neighbor_limiter(
        PER_NEIGHBOR_ANNOUNCE_CAPACITY,
        PER_SOURCE_ANNOUNCE_WINDOW,
        4096,
    );
    let mut budget =
        AnnounceVerifyBudget::new(ANNOUNCE_VERIFY_BUDGET_CAPACITY, PER_SOURCE_ANNOUNCE_WINDOW);
    let t0 = Instant::now();
    let addresses: u8 = 8; // 8 × 128 = 1024, well above the 512 budget ceiling
    let mut admitted = 0u32;
    for addr in 0..addresses {
        for author in 0..PER_NEIGHBOR_ANNOUNCE_CAPACITY {
            if l.allow(ip(addr), dst((author % 250) as u8), t0) && budget.try_consume(t0) {
                admitted += 1;
            }
        }
    }
    assert_eq!(
        admitted, ANNOUNCE_VERIFY_BUDGET_CAPACITY,
        "8 addresses (without the ceiling they would give 1024) still hit the node-wide \
                ceiling"
    );
}

#[test]
fn verify_budget_resets_after_the_window() {
    let mut budget = AnnounceVerifyBudget::new(2, Duration::from_secs(60));
    let t0 = Instant::now();
    assert!(budget.try_consume(t0));
    assert!(budget.try_consume(t0));
    assert!(
        !budget.try_consume(t0),
        "ceiling exhausted within the window"
    );
    assert!(
        budget.try_consume(t0 + Duration::from_secs(61)),
        "window expired — counter reset"
    );
}

fn path_asker(n: u8) -> TransportAddr {
    TransportAddr::Udp {
        addr: std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, n.into()),
        scope_id: 1,
    }
}

/// TASK-908 AC#1: over Wi-Fi one ask comes as four copies. Fifteen seconds
/// apart, all four asks of a minute are answered, and so is the tenth.
#[test]
fn copies_of_one_path_request_are_one_ask() {
    let mut l = PathAnswerLimiter::new();
    let t0 = Instant::now();
    for ask in 0..PER_ORIGINATOR_ANNOUNCE_CAPACITY as u8 {
        for copy in 0..4 {
            assert!(
                l.admit(
                    path_asker(copy),
                    [1; ADDRESS_LEN],
                    [ask; TAG_LEN],
                    PATH_ANSWERS_PER_ASK_DIRECT,
                    t0 + Duration::from_secs(ask.into()),
                ),
                "ask {ask}, copy {copy}"
            );
        }
    }
    assert!(!l.admit(
        path_asker(0),
        [1; ADDRESS_LEN],
        [99; TAG_LEN],
        PATH_ANSWERS_PER_ASK_DIRECT,
        t0 + Duration::from_secs(20),
    ));
}

/// TASK-908 AC#2: the tag is anybody's to repeat. From 200 addresses it buys
/// four direct answers or one broadcast, and with fresh tags as well one
/// address of ours gives 40 or 10 answers in a window.
#[test]
fn a_replayed_path_request_tag_buys_a_bounded_number_of_answers() {
    let t0 = Instant::now();
    for (per_ask, one_tag, many_tags) in [
        (PATH_ANSWERS_PER_ASK_DIRECT, 4, 40),
        (PATH_ANSWERS_PER_ASK_BROADCAST, 1, 10),
    ] {
        let flood = |tags: u8| {
            let mut l = PathAnswerLimiter::new();
            (0..tags)
                .flat_map(|tag| (0..200).map(move |from| (tag, from)))
                .filter(|&(tag, from)| {
                    l.admit(
                        path_asker(from),
                        [1; ADDRESS_LEN],
                        [tag; TAG_LEN],
                        per_ask,
                        t0,
                    )
                })
                .count()
        };
        assert_eq!(flood(1), one_tag);
        assert_eq!(flood(50), many_tags);
    }
}

/// An ask is remembered for one window only.
#[test]
fn a_path_request_tag_is_forgotten_after_the_window() {
    let mut l = PathAnswerLimiter::new();
    let t0 = Instant::now();
    let mut admit = |tag: u8, at: Duration| {
        l.admit(
            path_asker(1),
            [1; ADDRESS_LEN],
            [tag; TAG_LEN],
            PATH_ANSWERS_PER_ASK_BROADCAST,
            t0 + at,
        )
    };
    assert!(admit(1, Duration::ZERO));
    assert!(!admit(1, PER_SOURCE_ANNOUNCE_WINDOW));
    assert!(admit(
        2,
        PER_SOURCE_ANNOUNCE_WINDOW + Duration::from_secs(1)
    ));
    assert!(admit(
        1,
        PER_SOURCE_ANNOUNCE_WINDOW + Duration::from_secs(1)
    ));
    assert_eq!(l.asks.len(), 2);
}
