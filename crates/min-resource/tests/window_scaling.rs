// SPDX-License-Identifier: Apache-2.0
//! MEASUREMENT: what an unpriced window round of the receiver costs.
//!
//! Not "the tests are green", but numbers on ONE scene: how many window rounds and
//! how many part transmissions the assembly of a resource of a given size costs, with
//! the ceiling tiering and without it.
//!
//! Two measurements, two control arms, and each arm switches off EXACTLY one
//! lever:
//!   * `PKT-F3` (lossless scene, [`transfer`]) — the receiver is not given a clock
//!     at all (`on_part`/`take_request` instead of `*_at`), so no single
//!     round is priced and the ceiling stays at its starting value
//!     [`WINDOW_MAX_SLOW`];
//!   * `RES-TICK-UNPRICED-ROUND` (lossy scene, [`lossy_transfer`]) — the clock is
//!     supplied everywhere EXCEPT the re-request on part timeout: its REQ
//!     is re-issued by the clockless `take_request`, which literally
//!     reproduces the previous `tick`.
//!
//! The scene is a link model, not a mock: a REQ costs `latency`, each part costs
//! `len/rate` seconds. The round speed the receiver measures is therefore
//! equal to the scene's throughput, not to an invented number.

use min_packet::resource::{unpack_resource_hmu, unpack_resource_req, ResourceAdvertisement};
use min_resource::consts::{
    FAST_RATE_THRESHOLD, PART_RTX_TIMEOUT, RATE_FAST, RATE_VERY_SLOW, SDU,
    VERY_SLOW_RATE_THRESHOLD, WINDOW_MAX_FAST, WINDOW_MAX_SLOW, WINDOW_MAX_VERY_SLOW, WINDOW_MIN,
};
use min_resource::receiver::{AssembleOutcome, PartOutcome, ResourceReceiver, RxTick};
use min_resource::sender::{ResourceSender, SenderError};

/// The scene's throughput is far above [`RATE_FAST`] (6250 B/s).
const RATE_LINK_FAST: f64 = 50_000.0;
/// ...and below [`RATE_VERY_SLOW`] (250 B/s) — the "very slow link" scene.
const RATE_LINK_VERY_SLOW: f64 = 120.0;
/// Delivery latency of a REQ to the sender, s.
const LATENCY: f64 = 0.01;

/// Outcome of one transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Transfer {
    /// Window rounds = how many times the receiver asked for the next batch.
    rounds: usize,
    /// Part transmissions = how many parts actually crossed the link.
    parts_sent: usize,
    /// Window ceiling at the moment of assembly.
    window_max: usize,
}

/// Deterministic scene: incompressible payload of exactly `target_parts`
/// parts plus a ready sender/receiver pair.
///
/// The payload is returned because the acceptance of each scene is a byte-exact
/// comparison of the assembled resource against it, not "assemble did not fail".
fn scene(target_parts: usize) -> (Vec<u8>, ResourceSender, ResourceReceiver) {
    let payload: Vec<u8> = {
        // stream = prefix_random(4) + payload ⇒ choose the length to fit the parts.
        let len = target_parts * SDU - 4;
        let mut s: u32 = 0x9E3779B9;
        (0..len)
            .map(|_| {
                s = s.wrapping_mul(1664525).wrapping_add(1013904223);
                (s >> 24) as u8
            })
            .collect()
    };

    // collision guard: deterministic choice of resource_random.
    let (sender, adv) = (0u8..32)
        .find_map(|seed| {
            match ResourceSender::new(
                &payload,
                &payload,
                false,
                &[0xA1, 0xA2, 0xA3, 0xA4],
                &[seed, 0x5A, 0xC3, 0x0F],
                SDU,
                None,
                |b| b.to_vec(),
            ) {
                Ok(pair) => Some(pair),
                Err(SenderError::MapHashCollision) => None,
                Err(e) => panic!("sender::new: {e:?}"),
            }
        })
        .expect("collision-free resource_random");

    let wire = ResourceAdvertisement::unpack(&adv.pack(0)).expect("unpack adv");
    let rx = ResourceReceiver::accept(&wire, SDU).expect("accept");
    assert_eq!(
        rx.parts().1,
        target_parts,
        "scene must yield exactly {target_parts} parts"
    );
    (payload, sender, rx)
}

/// Run a full resource assembly of `target_parts` parts.
/// `adaptive` — whether to feed the receiver a clock (the "after" / "before" arm).
fn transfer(target_parts: usize, rate: f64, adaptive: bool) -> Transfer {
    let (payload, mut sender, mut rx) = scene(target_parts);

    let mut now = 0.0f64;
    let (mut rounds, mut parts_sent) = (0usize, 0usize);
    for _ in 0..100_000 {
        now += LATENCY; //         now += LATENCY; // the REQ travels to the sender
        let req_bytes = if adaptive {
            rx.take_request_at(now)
        } else {
            rx.take_request()
        };
        let Some(req_bytes) = req_bytes else { break };
        rounds += 1;
        let req = unpack_resource_req(&req_bytes).expect("decode REQ");
        let act = sender.on_request(&req);
        if let Some(hmu) = &act.hmu {
            let (_h, seg, hm) = unpack_resource_hmu(hmu).expect("hmu");
            rx.on_hashmap_update(seg, &hm);
        }
        let mut ready = false;
        for p in &act.parts {
            now += p.len() as f64 / rate; // the part occupies the air
            parts_sent += 1;
            let outcome = if adaptive {
                rx.on_part_at(p, now)
            } else {
                rx.on_part(p)
            };
            if outcome == PartOutcome::ReadyToAssemble {
                ready = true;
            }
        }
        if ready {
            let window_max = rx.window().1;
            match rx.assemble(|s| Some(s.to_vec())).expect("assemble") {
                AssembleOutcome::Complete(a) => {
                    assert_eq!(a.data, payload, "transfer must be byte-exact");
                    return Transfer {
                        rounds,
                        parts_sent,
                        window_max,
                    };
                }
                AssembleOutcome::Corrupt => panic!("corrupt"),
            }
        }
    }
    panic!("transfer did not converge: rounds={rounds} parts={parts_sent}");
}

/// `PKT-F3`, backlog premise: "a bundle = 17 parts, the rounds hit exactly
/// this window". **Refuted by measurement.**
///
/// With 17 parts the ceiling does not bind at all: the window grows by +1 per round
/// (4,5,6,7) and the resource ends before it reaches 10. Both arms give
/// the same number of rounds. The bottleneck of short resources is the RAMP
/// of the window, not its ceiling: raising the ceiling does not speed up
/// the PQ first-contact bundle by a single round.
///
/// TASK-793 (doubling until the first loss): 4 → 3 rounds, windows 4,8,5;
/// the ceiling still does not bind.
#[test]
fn seventeen_parts_never_touch_the_ceiling() {
    let before = transfer(17, RATE_LINK_FAST, false);
    let after = transfer(17, RATE_LINK_FAST, true);

    assert_eq!(before.rounds, 3, "17 parts = 3 rounds (window 4,8,5)");
    assert_eq!(
        (after.rounds, after.parts_sent),
        (before.rounds, before.parts_sent),
        "with 17 parts tiering must have a ZERO delta: {before:?} vs {after:?}"
    );
    assert_eq!(before.parts_sent, 17, "no extra transfers in any arm");
}

/// `PKT-F3`: where the ceiling actually binds. The ramp 4,5,…,10
/// uses up 49 parts in 7 rounds; everything beyond that goes at 10 per
/// round, and this is where freezing the ceiling costs rounds.
#[test]
fn the_ceiling_binds_only_past_fifty_parts() {
    let before = transfer(400, RATE_LINK_FAST, false);
    let after = transfer(400, RATE_LINK_FAST, true);

    assert_eq!(
        before.window_max, WINDOW_MAX_SLOW,
        "'before' arm: the slow ceiling"
    );
    assert_eq!(after.window_max, WINDOW_MAX_FAST, "'after' arm: ceiling 75");
    assert!(
        after.rounds < before.rounds,
        "raising the ceiling must cut rounds: {before:?} vs {after:?}"
    );
    // The scene's numbers — the report quotes them. TASK-793 (doubling
    // until the first loss): the ramp to the ceiling is shorter, 45 → 44.
    // TASK-796 (slow ceiling 20, not 10): the "before" arm's ceiling is 20,
    // 44 → 24.
    assert_eq!((before.rounds, before.parts_sent), (24, 400));
    // TASK-793: the "after" arm doubles up to the raised ceiling, 27 → 12.
    // TASK-796: the tier fires at 2 fast rounds, not 4, 12 → 10.
    assert_eq!((after.rounds, after.parts_sent), (10, 400));
}

/// `PKT-F3`, second half of the acceptance: the safeguard is not removed.
///
/// On a very slow link the ceiling MUST come DOWN to
/// [`WINDOW_MAX_VERY_SLOW`] (4), not only grow. Otherwise the fix would be
/// one-sided: "the window is always larger" is not adaptation.
#[test]
fn a_very_slow_link_lowers_the_ceiling_instead() {
    let after = transfer(400, RATE_LINK_VERY_SLOW, true);
    assert_eq!(
        after.window_max, WINDOW_MAX_VERY_SLOW,
        "a slow link must lower the ceiling, not raise it"
    );
    // Lowering is not a write to a field: the window does not go above the ceiling.
    let before = transfer(400, RATE_LINK_VERY_SLOW, false);
    assert!(
        after.rounds > before.rounds,
        "a lowered ceiling must COST rounds (otherwise it affects nothing): {before:?} vs {after:?}"
    );
    // TASK-793 (doubling until the first loss): (45, 103) → (44, 102), one
    // round fewer on the ramp in each arm.
    // TASK-796 (slow ceiling 20, not 10): the "before" arm 44 → 24.
    assert_eq!((before.rounds, after.rounds), (24, 102));
}

/// `PKT-F17` G5, and at the same time the safeguard for `PKT-F3`: a raised
/// ceiling MUST be able to come back down when the link starts losing.
///
/// Scene: a fast link brings the ceiling to [`WINDOW_MAX_FAST`], after which
/// the connection disappears entirely. Each `tick` without progress is one loss.
/// Without the compression branch the receiver would keep asking for 75 parts per round
/// on a link that no longer answers.
#[test]
fn a_raised_ceiling_comes_back_down_under_loss() {
    // Bring the receiver to the fast tier on a real transfer.
    let (_payload, mut sender, mut rx) = scene(400);

    let mut now = 0.0f64;
    // Run exactly until the ceiling rises, then cut the link.
    while rx.window().1 != WINDOW_MAX_FAST {
        now += LATENCY;
        let Some(req) = rx.take_request_at(now) else {
            panic!("the transfer ended before the ceiling was raised")
        };
        let act = sender.on_request(&unpack_resource_req(&req).expect("REQ"));
        if let Some(hmu) = &act.hmu {
            let (_h, seg, hm) = unpack_resource_hmu(hmu).expect("hmu");
            rx.on_hashmap_update(seg, &hm);
        }
        for p in &act.parts {
            now += p.len() as f64 / RATE_LINK_FAST;
            rx.on_part_at(p, now);
        }
        assert!(now < 1e6, "the ceiling never rose");
    }
    let (window_at_peak, ceiling_at_peak) = rx.window();
    assert_eq!(ceiling_at_peak, WINDOW_MAX_FAST);

    // The link dropped: tick through silence windows, delivering nothing.
    let mut shrinks = 0;
    for _ in 0..10 {
        now += PART_RTX_TIMEOUT + 0.5;
        if rx.tick(now) == RxTick::Failed {
            break;
        }
        shrinks += 1;
    }
    let (window_after, ceiling_after) = rx.window();
    assert!(shrinks >= 5, "at least several silence windows are needed");
    assert!(
        ceiling_after < ceiling_at_peak,
        "the ceiling must go down under loss: {ceiling_at_peak} -> {ceiling_after}"
    );
    assert!(
        window_after < window_at_peak,
        "the window must shrink under loss: {window_at_peak} -> {window_after}"
    );
    // Double ceiling step (`Resource.py:617-620`): for each fired
    // window step the ceiling makes TWO, while the slack is wider than WINDOW_FLEXIBILITY.
    assert_eq!(
        ceiling_at_peak - ceiling_after,
        2 * (window_at_peak - window_after),
        "the ceiling must fall twice as fast as the window"
    );
    // Measured: 75 -> 69 and 8 -> 5. The shrink hits `window_min` (RNS gates
    // the whole branch by `window > window_min`), so of 10 silence windows
    // only 3 fired — the rest moved nothing.
    // TASK-793 (doubling until the first loss): the window at the peak is
    // 10, not 8.
    // TASK-796 (slow ceiling 20): the window doubles to 16 before the tier.
    assert_eq!((window_at_peak, ceiling_at_peak), (16, WINDOW_MAX_FAST));
    // TASK-793: from the window of 10 the shrinks fire six times, not three:
    // 10 -> 4 and 75 -> 63 (was 8 -> 5 and 75 -> 69).
    // TASK-796 (slow ceiling 20): from the window of 16, 16 -> 7 and
    // 75 -> 57.
    assert_eq!((window_after, ceiling_after), (7, 57));
}

// ───────────── RES-TICK-UNPRICED-ROUND: lossy scene ──────────────
//
// `tick` issued the part-timeout re-request via the clockless `take_request`,
// although `now` was already in its parameter. The cost, as it seemed from the code,
// "one unpriced round after each timeout". The measurement below
// showed the cost is different and larger: on a losing link the normal path
// `on_part → NeedRequest` does NOT fire AT ALL (a lost part keeps
// `outstanding_parts > 0`), only the re-request closes the round — and
// the unpriced ones turned out to be not "extra" rounds but all of them.

/// Every third transmission is lost. A bad but real mesh link; here
/// it shows what the restored tiering turns into on the air.
const DROP_ONE_IN_THREE: usize = 3;
/// Every fourth. The scene's threshold: the starting window is [`WINDOW`] = 4 parts,
/// so at this share EVERY full round loses a part and closes
/// only on timeout. Not a "tuned" number, but the one at which the mechanism
/// either works or is entirely dead.
const DROP_ONE_IN_FOUR: usize = 4;
/// Every ninth. Losses are already few, some rounds arrive whole, and
/// tiering reaches the threshold even without a clock in `tick` — a scene where the fix
/// changes only the MOMENT the safeguard fires.
const DROP_ONE_IN_NINE: usize = 9;
/// "No losses" — the scene's control arm: `usize::MAX` divides no
/// reachable transmission number.
const DROP_NONE: usize = usize::MAX;

/// Margin above the part timeout: the `tick` deadline must certainly expire.
const TICK_SLACK: f64 = 0.5;
/// Ceiling after which the scene considers the transfer hung. Since TASK-437 the
/// scene needs ONE window per timeout round: the part timeout runs from the last
/// part stored (`last_activity`, `Resource.py:832`), so the first expired window
/// already re-requests. Before it the first window only saw the progress and re-armed
/// the deadline, and the pins `silence_windows` below were 2 per timeout round
/// (+1 from the second consecutive retry, `RES-RETRY-NO-BACKOFF`). The value here
/// is a certain margin, not a number the measurement depends on.
const MAX_SILENCE_WINDOWS: usize = 4;

/// Size of the lossy scene: the whole hashmap must fit into one
/// advertisement (`HASHMAP_MAX_LEN` = 74 hashes). Otherwise HMU rounds appear,
/// and on them the control arm below stops being exact — the clockless
/// REQ re-issue would hit the already raised `waiting_for_hmu`.
const LOSSY_PARTS: usize = 60;

/// Outcome of one transfer over a losing link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LossyTransfer {
    /// Total REQs issued by the receiver (normal + by part timeout).
    rounds: usize,
    /// Of these, issued by `tick` on part timeout — exactly the rounds whose cost
    /// the fix returns to pricing.
    timeout_rounds: usize,
    /// Part transmissions on the air, including lost ones: the air is paid for both.
    parts_sent: usize,
    /// Silence windows (`PART_RTX_TIMEOUT` each) paid by the scene. The most
    /// expensive item: one window — 6.5 s of silent air.
    silence_windows: usize,
    /// Window ceiling at the moment of assembly.
    window_max: usize,
    /// `(fast_rate_rounds, very_slow_rate_rounds)` at the moment of assembly —
    /// how many rounds were actually PRICED. Discriminator: the ceiling on a
    /// losing link is also moved by the loss shrink, so from one
    /// `window_max` one cannot tell whether a round was paid or skipped.
    rate_rounds: (usize, usize),
}

/// Full assembly over a link that loses every `drop_every`-th transmission.
///
/// `priced_tick` — the "after" arm: `tick` issues the REQ with the clock, as now.
/// `false` — the control arm: the same REQ is re-issued by the clockless
/// [`ResourceReceiver::take_request`], which literally restores the previous
/// `tick` (it called exactly that, and `tick` did nothing else differently).
/// The byte equality of both issues is checked in place — the arms must
/// differ ONLY in the clock.
fn lossy_transfer(rate: f64, drop_every: usize, priced_tick: bool) -> LossyTransfer {
    let (payload, mut sender, mut rx) = scene(LOSSY_PARTS);

    let mut now = 0.0f64;
    let (mut rounds, mut timeout_rounds) = (0usize, 0usize);
    let (mut parts_sent, mut silence_windows) = (0usize, 0usize);

    // The clock starts WHEN the REQ is issued, and only then does the REQ travel:
    // in RNS `req_sent` is when the receiver handed out the request, not when
    // the sender received it, so the measured round must include the REQ's flight.
    // Both scene paths (normal and timeout) keep this order, otherwise
    // a timeout round would be measured as LATENCY longer than a normal one —
    // exactly the quantity that the tier thresholds compare.
    let mut pending = rx.take_request_at(now);
    now += LATENCY;

    for _ in 0..100_000 {
        let Some(req) = pending.take() else { break };
        rounds += 1;
        let act = sender.on_request(&unpack_resource_req(&req).expect("decode REQ"));
        assert!(
            act.hmu.is_none(),
            "the scene must fit the hashmap into the advertisement: on the HMU round the control arm stops being exact"
        );

        let (mut ready, mut need_request) = (false, false);
        for p in &act.parts {
            now += p.len() as f64 / rate; // the part occupies the air, lost ones too
            parts_sent += 1;
            // The loss is deterministic: the running transmission number (= `parts_sent`,
            // lost and re-sent ones count alike). A running count, not
            // a "part number": the same part then is not lost twice
            // in a row and the scene does not hit `MAX_RETRIES`.
            if parts_sent % drop_every == 0 {
                continue; //                 continue; // lost on the air
            }
            match rx.on_part_at(p, now) {
                PartOutcome::ReadyToAssemble => ready = true,
                PartOutcome::NeedRequest => need_request = true,
                _ => {}
            }
        }

        if ready {
            let window_max = rx.window().1;
            let rate_rounds = rx.rate_rounds();
            match rx.assemble(|s| Some(s.to_vec())).expect("assemble") {
                AssembleOutcome::Complete(a) => {
                    assert_eq!(a.data, payload, "transfer must be byte-exact");
                    return LossyTransfer {
                        rounds,
                        timeout_rounds,
                        parts_sent,
                        silence_windows,
                        window_max,
                        rate_rounds,
                    };
                }
                AssembleOutcome::Corrupt => panic!("corrupt"),
            }
        }

        if need_request {
            pending = rx.take_request_at(now);
            now += LATENCY;
            continue;
        }

        // The round did not close: a part was lost, `outstanding_parts` did not reach
        // zero, and the normal path `on_part → NeedRequest` is silent. The only one
        // to issue the next REQ is the part timeout.
        for _ in 0..MAX_SILENCE_WINDOWS {
            now += PART_RTX_TIMEOUT + TICK_SLACK;
            silence_windows += 1;
            match rx.tick(now) {
                RxTick::Idle => continue,
                RxTick::Failed => panic!("the scene need not fail: {rounds} rounds"),
                RxTick::Request(priced) => {
                    timeout_rounds += 1;
                    let out = if priced_tick {
                        priced
                    } else {
                        let unpriced = rx
                            .take_request()
                            .expect("a clockless re-issue must give the same REQ");
                        assert_eq!(
                            unpriced, priced,
                            "the arms must differ ONLY in clocks, not in REQ content"
                        );
                        unpriced
                    };
                    pending = Some(out);
                    now += LATENCY;
                    break;
                }
            }
        }
        assert!(
            pending.is_some(),
            "part timeout issued no re-request within {MAX_SILENCE_WINDOWS} silence windows"
        );
    }
    panic!("transfer did not converge: rounds={rounds} parts={parts_sent}");
}

/// `RES-TICK-UNPRICED-ROUND`, control arm: where there are NO part timeouts,
/// the fix must be a zero delta.
///
/// A lossless scene closes every round by the normal `on_part → NeedRequest`,
/// `tick` is never called — and both arms must match entirely, down to
/// the last transmission and the pricing counters. Otherwise the measurements below measure
/// not the clock in `tick`, but the scene itself.
///
/// What this test does **NOT** check: `priced_tick` is read only inside
/// the `RxTick::Request` branch, and that is unreachable here, so both arms are one
/// and the same execution, and `before == after` would not fail under any edit
/// of `tick`. The test's content is the two gates above it: `timeout_rounds == 0` and
/// `silence_windows == 0` prove that the scene does not enter the tick path.
/// This cannot be counted as coverage of the "with clock / without clock" difference.
#[test]
fn without_losses_the_clocked_tick_changes_nothing() {
    let before = lossy_transfer(RATE_LINK_VERY_SLOW, DROP_NONE, false);
    let after = lossy_transfer(RATE_LINK_VERY_SLOW, DROP_NONE, true);

    assert_eq!(
        before.timeout_rounds, 0,
        "without loss there are no part timeouts"
    );
    assert_eq!(before.silence_windows, 0, "nor are there silence windows");
    assert_eq!(before, after, "zero delta: {before:?} vs {after:?}");
    // TASK-793 (doubling until the first loss): 15 → 14 rounds.
    assert_eq!(
        (before.rounds, before.parts_sent),
        (14, LOSSY_PARTS),
        "lossless scene: 60 parts in 14 rounds, no extra transfers"
    );
}

/// `RES-TICK-UNPRICED-ROUND`, the essence of the finding — and the **refutation of its
/// own premise**.
///
/// The code implied "one unpriced round after each
/// timeout". Measurement: with the loss of every fourth transmission EVERY full
/// round loses a part (the starting window is 4 parts), only the timeout re-request closes
/// the round, and the "before" arm prices **zero** rounds out of
/// 39. Not an "undercount" but a fully dead mechanism: both tier branches
/// (`WINDOW_MAX_FAST` and `WINDOW_MAX_VERY_SLOW`) never ran on a losing link,
/// and the ceiling ground down by the loss shrink alone —
/// to `window_min` (2) at both speeds.
///
/// The honest second half: tiering is **restored, but here it buys nothing
/// **— rounds and transmissions in both arms match exactly. At
/// this share of losses the window is bounded by the losses, not the ceiling.
#[test]
fn a_quarter_of_losses_left_the_tiering_dead() {
    let fast_before = lossy_transfer(RATE_LINK_FAST, DROP_ONE_IN_FOUR, false);
    let fast_after = lossy_transfer(RATE_LINK_FAST, DROP_ONE_IN_FOUR, true);
    let slow_before = lossy_transfer(RATE_LINK_VERY_SLOW, DROP_ONE_IN_FOUR, false);
    let slow_after = lossy_transfer(RATE_LINK_VERY_SLOW, DROP_ONE_IN_FOUR, true);

    // The scene must consist of timeout rounds — otherwise there is nothing to measure.
    assert_eq!(
        (fast_before.rounds, fast_before.timeout_rounds),
        (39, 20),
        "20 of 39 rounds are closed by a re-request on timeout"
    );

    // Discriminator: how many rounds were actually paid.
    assert_eq!(
        (fast_before.rate_rounds, slow_before.rate_rounds),
        ((0, 0), (0, 0)),
        "'before' arm: ZERO rounds billed — tiering is dead at both speeds"
    );
    assert_eq!(
        fast_after.rate_rounds,
        (FAST_RATE_THRESHOLD, 0),
        "'after' arm: the fast tier makes up its own round quota"
    );
    assert_eq!(
        slow_after.rate_rounds,
        (0, VERY_SLOW_RATE_THRESHOLD),
        "and the slow one — its own"
    );

    // Consequence for the ceiling: 2 (one loss shrink) against the real tier.
    // TASK-796 (the tier at 2 fast rounds): the after arm's 45 → 41.
    assert_eq!(
        (fast_before.window_max, fast_after.window_max),
        (WINDOW_MIN, 41)
    );
    assert_eq!(
        (slow_before.window_max, slow_after.window_max),
        (WINDOW_MIN, WINDOW_MIN),
        "on a slow link the tier lowers the ceiling to where the loss had already ground it"
    );

    // But the air on this scene does NOT get cheaper: a pin of the negative result.
    //
    // And this pin answers exactly for its premise. The loss here is set by a share
    // of transmissions (`parts_sent % drop_every`) and does NOT depend on the window size,
    // so "the cost is the same" means "on a scene with losses independent of the window
    // losses", and not "raising the ceiling under loss is free". The real
    // risk — loss growing with the number of parts in flight (congestion, air collisions),
    // — is not modelled by this scene and is not refuted by it.
    //
    // Silence windows on the fast and slow links may differ by one, and this
    // is NOT about tiering: within each speed the "before" and "after" arms match.
    // Cause — `RES-RETRY-NO-BACKOFF`: the driver step in the scene is fixed
    // (`PART_RTX_TIMEOUT + TICK_SLACK`, slack 0.5 s), and the window of each next
    // unanswered attempt is longer than the previous by `PER_RETRY_DELAY` (the same
    // 0.5 s), so from the second consecutive retry one step no longer suffices.
    // Before the back-off the step always covered the window, and both speeds gave 39.
    // TASK-437 (part timeout from the last part stored): 40 / 39 -> 21 / 21 —
    // one window per timeout round instead of two; 20 timeout rounds unchanged.
    //
    // TASK-440 (part deadline from the measured rate, `Resource.py:599-604`): the
    // cost relation is now the timeout rounds, which are what "the same cost"
    // was about — equal in every arm. Silence windows of the slow "after" arm
    // 21 -> 23: on 120 B/s the RNS deadline for one outstanding part is
    // 2 x ~3.45 s (one part at the measured rate) + 0.25 s, about 7.15 s,
    // longer than the scene step of 6.5 s, and it grows with the parts
    // outstanding, i.e. with the arm's window. The "before"
    // arm prices no round, so it keeps the RTT-derived timeout and its 21.
    for (link, before, after, silence) in [
        ("fast", fast_before, fast_after, (21usize, 21usize)),
        ("slow", slow_before, slow_after, (21, 23)),
    ] {
        for (arm, windows) in [(before, silence.0), (after, silence.1)] {
            assert_eq!(
                (arm.rounds, arm.timeout_rounds, arm.parts_sent),
                (39, 20, 81),
                "the scene's cost ({link}) is the same in both arms: {arm:?}"
            );
            assert_eq!(
                arm.silence_windows, windows,
                "silence windows ({link}) follow the RNS part deadline: {arm:?}"
            );
        }
    }
}

/// `RES-TICK-UNPRICED-ROUND`, where the restored tiering **pays**: the same
/// fast link, but a third lost.
///
/// Here the window has time to grow enough that the ceiling starts to bind, and
/// the raised ceiling cuts not the rounds (equal in number) but the air itself: nine
/// transmissions and three silence windows. A silence window is [`PART_RTX_TIMEOUT`]
/// + the scene's margin, i.e. ≈20 s of silence per assembly of 60 parts.
///
/// ⚠️ Silence-window numbers re-measured after `RES-RETRY-NO-BACKOFF` (74→76, 59→70):
/// the retry window now grows by `PER_RETRY_DELAY` per attempt, and the driver step
/// in the scene sometimes covers it in two passes instead of one. The direction
/// of the finding did not change — the restored tier still CUTS the windows.
///
/// ⚠️ Re-measured again after TASK-437 (76→39, 70→36): the part timeout runs from
/// the last part stored, so a timeout round costs one window instead of two. The
/// direction is the same — the restored tier still cuts the windows.
///
/// ⚠️ TASK-738 regression (a whole round raises a ceiling a loss lowered):
/// the "before" arm's ceiling climbs back on its whole rounds too, and it now
/// spends what the "after" arm does — 115 → 106 transmissions, 39 → 36
/// silence windows. On this scene the tier's own saving is gone: the climb
/// gives the unpriced arm what the tier gave the priced one.
#[test]
fn a_lossy_fast_link_turns_the_restored_tier_into_air() {
    let before = lossy_transfer(RATE_LINK_FAST, DROP_ONE_IN_THREE, false);
    let after = lossy_transfer(RATE_LINK_FAST, DROP_ONE_IN_THREE, true);

    assert_eq!(
        before.rate_rounds,
        (0, 0),
        "the 'before' arm again pays nothing"
    );
    assert_eq!(after.rate_rounds, (FAST_RATE_THRESHOLD, 0));

    assert_eq!(
        (before.parts_sent, after.parts_sent),
        (106, 106),
        "transmissions on air: equal (TASK-738 regression: the before arm's 115 -> 106)"
    );
    assert_eq!(
        (before.silence_windows, after.silence_windows),
        (36, 36),
        "part-timeout windows: equal (TASK-738 regression: the before arm's 39 -> 36)"
    );
    assert_eq!(
        (before.rounds, after.rounds),
        (58, 58),
        "rounds are equal — the saving goes into transmissions, not REQs"
    );
    // TASK-796 (the tier at 2 fast rounds): the after arm's 37 → 33.
    assert_eq!((before.window_max, after.window_max), (WINDOW_MIN, 33));
}

/// `RES-TICK-UNPRICED-ROUND`, the reverse side and a **valid negative
/// result**: on a very slow link the fix does not speed up, it COSTS.
///
/// Losses are few here (every ninth), some rounds arrive whole, and
/// the "before" arm reaches [`VERY_SLOW_RATE_THRESHOLD`] even without the clock in
/// `tick` — the pricing counters are identical in both arms. The fix changes
/// only the MOMENT: with the clock the safeguard fires earlier, the window
/// is pressed to [`WINDOW_MAX_VERY_SLOW`] for most of the transfer, and
/// the assembly costs **+11 rounds at the same +2 transmissions**.
///
/// This is neither a regression nor a gain: the scene models the air but not the congestion,
/// for which the safeguard exists, so it has nothing to reward it with.
/// The fix's gain lives on the fast link (the test above); here its cost is pinned
/// so that the next reader does not "fix" it back.
///
/// ⚠️ TASK-738 regression (a whole round raises a ceiling a loss lowered,
/// until the very slow tier fires): the "before" arm's ceiling climbs back
/// between its losses, its rounds are larger, and it prices one very slow
/// round, not two, so it no longer reaches the threshold — 19 → 15 rounds,
/// 68 → 67 transmissions, 10 → 8 silence windows. The "after" arm fires the
/// tier, which stops the climb, and is unchanged. The fuse now costs +15
/// rounds, not +11.
///
/// TASK-793 (doubling until the first loss): the "before" arm's first
/// rounds are larger again, it prices two very slow rounds and fires the
/// fuse on the same round as the clocked arm. The two arms are one
/// transfer: 19 rounds, 70 transmissions, 5 timeout rounds, 8 silence
/// windows each. The fuse's cost in this scene is now zero; the name keeps
/// the history.
#[test]
fn a_lossy_slow_link_pays_for_the_fuse_in_rounds() {
    let before = lossy_transfer(RATE_LINK_VERY_SLOW, DROP_ONE_IN_NINE, false);
    let after = lossy_transfer(RATE_LINK_VERY_SLOW, DROP_ONE_IN_NINE, true);

    // TASK-793 (doubling until the first loss): the "before" arm's rounds
    // are larger again and it prices two very slow rounds, so both arms
    // reach the threshold, as before the TASK-738 regression.
    assert_eq!(
        (before.rate_rounds, after.rate_rounds),
        ((0, VERY_SLOW_RATE_THRESHOLD), (0, VERY_SLOW_RATE_THRESHOLD)),
        "both arms reach the threshold"
    );
    assert_eq!((before.rounds, after.rounds), (19, 19), "rounds: equal");
    assert_eq!(
        (before.parts_sent, after.parts_sent),
        (70, 70),
        "transmissions: equal"
    );
    assert_eq!(
        (before.timeout_rounds, after.timeout_rounds),
        (5, 5),
        "timeout rounds are equal"
    );
    // TASK-440: (8, 8) -> (10, 12). Both arms price rounds here, so both wait
    // the RNS part deadline (`Resource.py:599-604`): on 120 B/s it is
    // 2 x ~3.45 s (one part at the measured rate) + 0.25 s, about 7.15 s for
    // one outstanding part, longer than the scene step of 6.5 s, and it grows
    // with the parts outstanding, i.e. with
    // the arm's window. Equal windows were a property of the fixed timeout;
    // the cause the test is about is the timeout rounds above.
    // TASK-793: (8, 12) -> (8, 8), the arms' windows are the same.
    assert_eq!(
        (before.silence_windows, after.silence_windows),
        (8, 8),
        "silence windows follow the RNS part deadline, which grows with the window"
    );
    assert_eq!(before, after, "TASK-793: the two arms are one transfer");
}

// The scenes tell the tiers apart by their speed, not by tuning the thresholds: the fast
// scene is certainly above `RATE_FAST`, the slow one below `RATE_VERY_SLOW`.
// Compile-time, so the scene cannot drift into "explaining itself".
const _: () = assert!(RATE_LINK_FAST > RATE_FAST * 4.0);
const _: () = assert!(RATE_LINK_VERY_SLOW < RATE_VERY_SLOW);

// ───────────── TASK-738 regression: a ceiling the losses took ─────────────
//
// A round's rate is its bytes over the time from the request to its last part,
// the round trip included. A round of `WINDOW_MIN` parts on a link whose round
// trip is longer than `WINDOW_MIN × part / RATE_FAST` (about 140 ms for two
// parts) therefore never counts as fast, however fast the link carries parts.
// Losses lower the ceiling a step at a time, and the fast tier was the only
// way back up. A ceiling the losses brought to the floor before the tier fired
// stayed there for the rest of the transfer: in `link_mtu_reroute_sim` a
// 1198-part pull over a BLE relay asked two parts a round for 190 s, every
// round priced at 6169 B/s against 6250.

/// The scene's round trip: a REQ out and the round's first part back, s.
/// Two parts a round are below [`RATE_FAST`] on it, three above.
const RELAY_ROUND_TRIP: f64 = 0.15;

/// The rounds that lose their first part, counted from 1. Found by trying
/// schedules: this one brings the window and its ceiling to the floor with
/// fast rounds counted short of the tier, as the BLE relay trace had them
/// (`fast=2` of 4); sparser ones leave the ceiling at 3 or let the tier fire
/// first. TASK-796 (the tier at 2 fast rounds): `[1, 2, 6, 8, 9, 10, 11]`
/// let the tier fire, so the schedule was searched again over the subsets
/// of rounds 1–12 (69 of 4095 floor the ceiling short of the tier) and
/// `[1, 2, 4, 6, 9, 10, 11]` taken. TASK-796 (slow ceiling 20, not 10):
/// that one leaves the ceiling at 8, and no subset of rounds 1–20 with 8–14
/// losses floors it short of the tier. A loss shrinks only a window above the floor, and a
/// whole floor-sized round, slow on this round trip, lifts the window back
/// a part: losses on every other round walk the ceiling down two at a time
/// with no fast round counted, until it meets the window at 3; two losses
/// in a row then take both to the floor.
const LOSSY_ROUNDS: [usize; 12] = [1, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 21];

/// What a transfer whose early losses floored the ceiling cost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Recovery {
    /// The lowest ceiling the transfer saw.
    lowest_ceiling: usize,
    /// The fast rounds counted when the losses stopped.
    fast_rounds_at_last_loss: usize,
    /// Rounds asked after the last loss.
    clean_rounds: usize,
    /// The ceiling at assembly.
    window_max: usize,
}

/// A transfer over a link of [`RATE_LINK_FAST`] and [`RELAY_ROUND_TRIP`] that
/// loses the first part of each of [`LOSSY_ROUNDS`] and nothing else.
fn floored_then_clean() -> Recovery {
    floored_then_clean_by(&LOSSY_ROUNDS)
}

/// [`floored_then_clean`] with `lossy` for the rounds that lose.
fn floored_then_clean_by(lossy: &[usize]) -> Recovery {
    let (payload, mut sender, mut rx) = scene(LOSSY_PARTS);
    let mut now = 0.0f64;
    let mut pending = rx.take_request_at(now);
    now += RELAY_ROUND_TRIP;
    let mut rounds = 0usize;
    let mut lowest_ceiling = rx.window().1;
    let mut fast_rounds_at_last_loss = 0;
    let mut clean_rounds = 0;
    let last_lossy = lossy[lossy.len() - 1];
    for _ in 0..100_000 {
        let Some(req) = pending.take() else { break };
        rounds += 1;
        if rounds > last_lossy {
            clean_rounds += 1;
        }
        let act = sender.on_request(&unpack_resource_req(&req).expect("decode REQ"));
        assert!(act.hmu.is_none(), "the hashmap fits the advertisement");
        let (mut ready, mut need_request) = (false, false);
        for (i, p) in act.parts.iter().enumerate() {
            now += p.len() as f64 / RATE_LINK_FAST;
            if i == 0 && lossy.contains(&rounds) {
                fast_rounds_at_last_loss = rx.rate_rounds().0;
                continue;
            }
            match rx.on_part_at(p, now) {
                PartOutcome::ReadyToAssemble => ready = true,
                PartOutcome::NeedRequest => need_request = true,
                _ => {}
            }
        }
        lowest_ceiling = lowest_ceiling.min(rx.window().1);
        if ready {
            let window_max = rx.window().1;
            match rx.assemble(|s| Some(s.to_vec())).expect("assemble") {
                AssembleOutcome::Complete(a) => {
                    assert_eq!(a.data, payload, "transfer must be byte-exact");
                    return Recovery {
                        lowest_ceiling,
                        fast_rounds_at_last_loss,
                        clean_rounds,
                        window_max,
                    };
                }
                AssembleOutcome::Corrupt => panic!("corrupt"),
            }
        }
        if need_request {
            pending = rx.take_request_at(now);
            now += RELAY_ROUND_TRIP;
            continue;
        }
        for _ in 0..MAX_SILENCE_WINDOWS {
            now += PART_RTX_TIMEOUT + TICK_SLACK;
            match rx.tick(now) {
                RxTick::Idle => continue,
                RxTick::Failed => panic!("the scene need not fail"),
                RxTick::Request(req) => {
                    pending = Some(req);
                    now += RELAY_ROUND_TRIP;
                    break;
                }
            }
        }
        assert!(pending.is_some(), "the part timeout asked again");
    }
    panic!("transfer did not converge: rounds={rounds}");
}

/// TASK-738 regression: a ceiling the losses brought to the floor climbs back
/// once the link stops losing, a step per whole round, though a round of the
/// floor's size is not fast on a long round trip.
#[test]
fn a_floored_ceiling_climbs_back_on_whole_rounds() {
    let r = floored_then_clean();
    // The scene: the losses floored the ceiling before the fast tier fired.
    assert_eq!(
        r.lowest_ceiling, WINDOW_MIN,
        "the ceiling hit the floor: {r:?}"
    );
    assert!(
        r.fast_rounds_at_last_loss < FAST_RATE_THRESHOLD,
        "the fast tier had not fired when the losses stopped: {r:?}"
    );
    assert!(
        r.window_max > WINDOW_MIN,
        "the ceiling left the floor once the losses stopped: {r:?}"
    );
    // Measured: the rest of the transfer took 8 rounds; with the ceiling
    // held at the floor it took 22, two parts a round. TASK-796 (the tier
    // at 2 fast rounds, the new loss schedule): 9; slow ceiling 20 and its
    // loss schedule: 8.
    assert_eq!(r.clean_rounds, 8, "rounds after the last loss: {r:?}");
}

// The scene is the knife edge the regression sat on: a floor-sized round is
// below the fast rate on this round trip, a round one part larger above it.
const _: () = assert!(
    (WINDOW_MIN * SDU) as f64 / (RELAY_ROUND_TRIP + (WINDOW_MIN * SDU) as f64 / RATE_LINK_FAST)
        < RATE_FAST
);
const _: () = assert!(
    ((WINDOW_MIN + 1) * SDU) as f64
        / (RELAY_ROUND_TRIP + ((WINDOW_MIN + 1) * SDU) as f64 / RATE_LINK_FAST)
        > RATE_FAST
);

// ───────── TASK-738 regression: a ceiling lowered after the fast tier ─────────
//
// Once the fast tier fired, a ceiling the losses lowered climbs back towards
// `WINDOW_MAX_FAST`, not only to `WINDOW_MAX_SLOW`: the tier sets how high the
// climb may go.

/// Parts of the scene: enough rounds for the fast tier to fire, for the
/// losses to bring the ceiling down to the window, and for the climb after.
const FAST_CLIMB_PARTS: usize = 1500;

/// Rounds before the losses: the fast tier fires on the last of them, at a
/// window of 8, so the losses can take the ceiling below
/// [`WINDOW_MAX_SLOW`]. TASK-793: the first of them loses a part (see
/// `priming`), so one more round leads.
const FAST_CLIMB_CLEAN_LEAD: usize = FAST_RATE_THRESHOLD + 1;

/// Rounds after the lead that alternate a lost first part and a whole
/// round: each pair takes the ceiling down by up to two and leaves the
/// window where it was, until the ceiling meets the window.
const FAST_CLIMB_LOSSY_SPAN: usize = 80;

/// The ceiling over a transfer on [`RATE_LINK_FAST`]: lowest after the
/// losses, and at assembly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FastClimb {
    /// The fast rounds counted when the losses began.
    fast_rounds_at_first_loss: usize,
    /// The lowest ceiling once the losses began.
    lowest_ceiling: usize,
    /// The ceiling at assembly.
    window_max: usize,
}

/// A transfer of [`FAST_CLIMB_PARTS`] over [`RATE_LINK_FAST`]: whole rounds
/// for [`FAST_CLIMB_CLEAN_LEAD`], then over [`FAST_CLIMB_LOSSY_SPAN`] every
/// other round loses its first part, then whole rounds to the end.
fn fast_tier_then_losses() -> FastClimb {
    let (payload, mut sender, mut rx) = scene(FAST_CLIMB_PARTS);
    let mut now = 0.0f64;
    let mut pending = rx.take_request_at(now);
    now += LATENCY;
    let mut rounds = 0usize;
    let mut fast_rounds_at_first_loss = None;
    let mut lowest_ceiling = usize::MAX;
    let loss_end = FAST_CLIMB_CLEAN_LEAD + FAST_CLIMB_LOSSY_SPAN;
    for _ in 0..100_000 {
        let Some(req) = pending.take() else { break };
        rounds += 1;
        let lossy = rounds > FAST_CLIMB_CLEAN_LEAD
            && rounds <= loss_end
            && (rounds - FAST_CLIMB_CLEAN_LEAD) % 2 == 1;
        // TASK-793: the first round loses a part too, so the window climbs
        // by one a round, not by doubling, and stands at 8 when the fast
        // tier fires, as the scene was built for.
        let priming = rounds == 1;
        let act = sender.on_request(&unpack_resource_req(&req).expect("decode REQ"));
        if let Some(hmu) = &act.hmu {
            let (_h, seg, hm) = unpack_resource_hmu(hmu).expect("hmu");
            rx.on_hashmap_update(seg, &hm);
        }
        let (mut ready, mut need_request) = (false, false);
        for (i, p) in act.parts.iter().enumerate() {
            now += p.len() as f64 / RATE_LINK_FAST;
            if lossy && i == 0 {
                fast_rounds_at_first_loss.get_or_insert(rx.rate_rounds().0);
                continue;
            }
            if priming && i == 1 {
                continue;
            }
            match rx.on_part_at(p, now) {
                PartOutcome::ReadyToAssemble => ready = true,
                PartOutcome::NeedRequest => need_request = true,
                _ => {}
            }
        }
        if rounds > FAST_CLIMB_CLEAN_LEAD {
            lowest_ceiling = lowest_ceiling.min(rx.window().1);
        }
        if ready {
            let window_max = rx.window().1;
            match rx.assemble(|s| Some(s.to_vec())).expect("assemble") {
                AssembleOutcome::Complete(a) => {
                    assert_eq!(a.data, payload, "transfer must be byte-exact");
                    return FastClimb {
                        fast_rounds_at_first_loss: fast_rounds_at_first_loss
                            .expect("the scene lost parts"),
                        lowest_ceiling,
                        window_max,
                    };
                }
                AssembleOutcome::Corrupt => panic!("corrupt"),
            }
        }
        if need_request || act.hmu.is_some() {
            pending = rx.take_request_at(now);
            now += LATENCY;
            if pending.is_some() {
                continue;
            }
        }
        for _ in 0..MAX_SILENCE_WINDOWS {
            now += PART_RTX_TIMEOUT + TICK_SLACK;
            match rx.tick(now) {
                RxTick::Idle => continue,
                RxTick::Failed => panic!("the scene need not fail"),
                RxTick::Request(req) => {
                    pending = Some(req);
                    now += LATENCY;
                    break;
                }
            }
        }
        assert!(pending.is_some(), "the receiver asked again");
    }
    panic!("transfer did not converge: rounds={rounds}");
}

/// TASK-738 regression: a ceiling the losses lowered below
/// [`WINDOW_MAX_SLOW`] after the fast tier fired climbs back past it on whole
/// rounds, towards [`WINDOW_MAX_FAST`].
#[test]
fn a_ceiling_lowered_after_the_fast_tier_climbs_past_the_slow_one() {
    let r = fast_tier_then_losses();
    // The scene: the tier fired before the losses, and they took the
    // ceiling below the slow tier's.
    assert_eq!(
        r.fast_rounds_at_first_loss, FAST_RATE_THRESHOLD,
        "the fast tier fired before the losses: {r:?}"
    );
    assert!(
        r.lowest_ceiling < WINDOW_MAX_SLOW,
        "the losses took the ceiling below the slow tier's: {r:?}"
    );
    assert!(
        r.window_max > WINDOW_MAX_SLOW,
        "the ceiling climbed past the slow tier's: {r:?}"
    );
    // Measured: from 8 back to 55 by assembly. TASK-796 (the tier at 2 fast
    // rounds): from 7 back to 57.
    assert_eq!((r.lowest_ceiling, r.window_max), (7, 57), "{r:?}");
}

/// TASK-791: a fast 400-part transfer, the receiver's window capped at `cap`
/// or not, losing the `lose`-th transmission once if given. Returns the
/// parts the sender put out for each REQ, in order, and the highest window
/// ceiling the receiver reached.
fn rounds_of(cap: Option<usize>, lose: Option<usize>) -> (Vec<usize>, usize) {
    let (rounds, _, ceiling) = rounds_and_windows_of(cap, lose);
    (rounds, ceiling)
}

/// [`rounds_of`], with the receiver's window after each round as well.
fn rounds_and_windows_of(
    cap: Option<usize>,
    lose: Option<usize>,
) -> (Vec<usize>, Vec<usize>, usize) {
    let (payload, mut sender, mut rx) = scene(400);
    if let Some(cap) = cap {
        rx.set_window_cap(cap);
    }
    let (mut now, mut sent, mut ceiling) = (0.0f64, 0usize, rx.window().1);
    let mut rounds = Vec::new();
    let mut windows = Vec::new();
    for _ in 0..100_000 {
        now += LATENCY;
        let Some(req_bytes) = rx.take_request_at(now) else {
            break;
        };
        let req = unpack_resource_req(&req_bytes).expect("decode REQ");
        let act = sender.on_request(&req);
        if let Some(hmu) = &act.hmu {
            let (_h, seg, hm) = unpack_resource_hmu(hmu).expect("hmu");
            rx.on_hashmap_update(seg, &hm);
        }
        rounds.push(act.parts.len());
        let mut ready = false;
        for p in &act.parts {
            now += p.len() as f64 / RATE_LINK_FAST;
            sent += 1;
            if lose == Some(sent) {
                continue;
            }
            ready |= rx.on_part_at(p, now) == PartOutcome::ReadyToAssemble;
            ceiling = ceiling.max(rx.window().1);
        }
        windows.push(rx.window().0);
        if ready {
            match rx.assemble(|s| Some(s.to_vec())).expect("assemble") {
                AssembleOutcome::Complete(a) => assert_eq!(a.data, payload),
                AssembleOutcome::Corrupt => panic!("corrupt"),
            }
            return (rounds, windows, ceiling);
        }
    }
    panic!("transfer did not converge");
}

/// TASK-791 AC#1: a receiver capped at the path's transmit queue never asks
/// for more parts at once than the queue holds, and its ceiling, the fast
/// tier's included, stays at the cap. The uncapped arm is the live control:
/// the same transfer climbs past the cap, so the bound is the cap's doing.
#[test]
fn a_capped_window_never_passes_the_queue() {
    const CAP: usize = 16;
    let (free, free_ceiling) = rounds_of(None, None);
    let free_widest = free.iter().copied().max().unwrap_or(0);
    assert!(
        free_widest > CAP && free_ceiling == WINDOW_MAX_FAST,
        "control: uncapped climbs past {CAP}: widest {free_widest}, ceiling {free_ceiling}"
    );
    let (capped, ceiling) = rounds_of(Some(CAP), None);
    let widest = capped.iter().copied().max().unwrap_or(0);
    assert!(
        widest <= CAP && ceiling <= CAP,
        "capped at {CAP}: widest round {widest}, ceiling {ceiling}"
    );
}

/// TASK-793 AC#1: until the first loss a whole round doubles the window
/// (4, then 8), up to the ceiling and never past the cap; from the first
/// loss on, a round adds at most one part to the receiver's window. The
/// arm losing one transmission in the third round is the counterpart:
/// doubling stops at the loss. Parts per request are not the window: a
/// request at the end of a hashmap segment asks for what is left of it.
#[test]
fn the_window_doubles_until_the_first_loss_and_not_past_the_cap() {
    use min_resource::consts::WINDOW;
    const CAP: usize = 16;
    let (rounds, _) = rounds_of(Some(CAP), None);
    assert_eq!(
        rounds[..2],
        [WINDOW, 2 * WINDOW],
        "a clean round doubles the window: {rounds:?}"
    );
    assert!(
        rounds.iter().all(|&r| r <= CAP),
        "never past the cap {CAP}: {rounds:?}"
    );

    // The third round (after 4 + 8 parts) loses its third part.
    let lose = 2 * WINDOW + WINDOW + 3;
    let (rounds, windows, _) = rounds_and_windows_of(Some(CAP), Some(lose));
    assert_eq!(rounds[..2], [WINDOW, 2 * WINDOW], "{rounds:?}");
    let after_loss = &windows[2..];
    assert!(
        after_loss.windows(2).all(|w| w[1] <= w[0] + 1),
        "after the first loss a round adds at most one part: {windows:?}"
    );
}
