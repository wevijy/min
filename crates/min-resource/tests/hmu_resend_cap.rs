// SPDX-License-Identifier: Apache-2.0
//! `RESOURCE-HMU-RESERVE-UNBOUNDED`: the hashmap-update (HMU) tail
//! of `RESOURCE-RESERVE-UNBOUNDED`. Two halves, measured separately, because
//! each candidate fix closes only one of them:
//!
//!   * TIME — `last_map_hash` moves `receiver_min_consecutive_height` both
//!     ways, and a move used to count as progress, so a Link key holder
//!     alternating two `last_map_hash` values kept the `MAX_RETRIES` fuse
//!     disarmed for as long as it liked
//!     ([`alternating_last_map_hash_no_longer_disarms_the_fuse`]);
//!   * NUMBER — every REQ asking for more hashmap got an HMU, with no count.
//!     The time fuse counts silence WINDOWS, not REQs, so even an armed fuse
//!     let the replay rate set the HMU egress
//!     ([`alternating_hmu_requests_are_served_at_most_the_resend_cap`]).
//!
//! The ARQ side of the same path — an honest receiver re-asking for a lost HMU
//! — is measured by a link model in the style of `part_resend_cap.rs`, now
//! with a multi-segment resource, lost HMUs, and BOTH sides ticked as
//! `min-node` does: the time half touches the sender's fuse, and an arm that
//! never ticks the sender could not see it kill an honest transfer.
//!
//! `RESOURCE-SENDER-FUSE-KILLS-HONEST-UNDER-LOSS` uses the same
//! model from the other side: a re-served part is progress for the receiver
//! and silence for the sender, so under loss the sender's fuse can fire while
//! the receiver is still receiving
//! ([`a_receiver_whose_floor_rises_is_not_abandoned_by_the_sender`]). The
//! signal the fix counts has an attack side of its own
//! ([`alternating_part_requests_do_not_disarm_the_fuse`]), and the sweeps at
//! 20% and 10% loss guard against a fix that costs deliveries.

use std::collections::VecDeque;

use min_packet::resource::{
    unpack_resource_hmu, unpack_resource_req, ResourceAdvertisement, ResourceReq,
};
use min_packet::{HASHMAP_MAX_LEN, MAPHASH_LEN};
use min_resource::consts::{retry_extra_wait, MAX_RETRIES, PART_RTX_TIMEOUT, SDU};
use min_resource::hash::map_hash;
use min_resource::receiver::{AssembleOutcome, PartOutcome, ResourceReceiver, RxTick};
use min_resource::sender::{ResourceSender, SenderError, TxTick};

/// Driver step between ticks: covers the LONGEST silence window of the cycle,
/// so every tick lands past its deadline and the scene never stalls on its own
/// grid (same as `part_resend_cap.rs`).
fn step() -> f64 {
    PART_RTX_TIMEOUT + retry_extra_wait(MAX_RETRIES) + 0.5
}

/// Serves of one HMU segment an honest receiver can ask for within one
/// silence streak: the exhausted REQ itself (after which `waiting_for_hmu`
/// blocks every further REQ) plus one re-request per silent window from its
/// `tick`, `MAX_RETRIES` windows before it gives up (`receiver.rs`).
const HONEST_STREAK_SERVES: usize = 1 + MAX_RETRIES as usize;

/// Parts in every scene here: four hashmap segments — 0..74 travels in the
/// ADV, 74..148 and 148..222 are full HMUs, 222..240 a short last one.
const PARTS: usize = 240;

/// Deterministic incompressible payload of exactly `parts` parts, plus the
/// sender and its in-memory advertisement (`m` carries the WHOLE hashmap; the
/// receiver gets only segment 0 through `pack(0)`, like on the wire).
fn scene(parts: usize) -> (Vec<u8>, ResourceSender, ResourceAdvertisement) {
    // stream = prefix_random(4) + payload.
    let len = parts * SDU - 4;
    let mut s: u32 = 0x5EED_0119;
    let payload: Vec<u8> = (0..len)
        .map(|_| {
            s = s.wrapping_mul(1664525).wrapping_add(1013904223);
            (s >> 24) as u8
        })
        .collect();
    let (sender, adv) = (0u8..32)
        .find_map(|seed| {
            match ResourceSender::new(
                &payload,
                &payload,
                false,
                &[0xA1, 0xA2, 0xA3, 0xA4],
                &[seed, 0x19, 0x01, 0x19],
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
    assert_eq!(
        adv.n as usize, parts,
        "scene must have exactly {parts} parts"
    );
    (payload, sender, adv)
}

/// The `map_hash` of part `index`, taken from the sender's full hashmap.
fn hash_at(adv: &ResourceAdvertisement, index: usize) -> [u8; MAPHASH_LEN] {
    let mut mh = [0u8; MAPHASH_LEN];
    mh.copy_from_slice(&adv.m[index * MAPHASH_LEN..(index + 1) * MAPHASH_LEN]);
    mh
}

/// A REQ that asks only for the continuation after part `last_index`.
fn hmu_request(adv: &ResourceAdvertisement, last_index: usize) -> ResourceReq {
    ResourceReq {
        wants_more_hashmap: true,
        last_map_hash: Some(hash_at(adv, last_index)),
        hash: adv.h.clone(),
        requested_hashes: Vec::new(),
    }
}

/// REQ A: last hash of segment 0 → continuation = segment 1, height 0.
/// REQ B: last hash of segment 1 → continuation = segment 2, height 72.
/// Alternated, they move the height 0 → 72 → 0 → 72 …
fn alternating_pair(adv: &ResourceAdvertisement) -> [ResourceReq; 2] {
    [
        hmu_request(adv, HASHMAP_MAX_LEN - 1),
        hmu_request(adv, 2 * HASHMAP_MAX_LEN - 1),
    ]
}

/// Windows the attack is allowed to run before the arm gives up on the fuse.
const HORIZON_WINDOWS: usize = 100;

/// The TIME half: one A and one B per silence window. Nothing new is asked
/// for — no part, no hashmap segment past the two already served — so the
/// sender must treat the peer as silent and fire its fuse like for any other
/// silent peer: one arming tick plus `MAX_RETRIES + 1` silent windows.
///
/// Before the fix every A/B cycle moved the height, the move counted as
/// progress, and the sender stayed alive for the whole horizon (the
/// `RESOURCE-RESERVE-UNBOUNDED` probe: 100 windows, 200 HMU, 66 600 B).
#[test]
fn alternating_last_map_hash_no_longer_disarms_the_fuse() {
    let (_payload, mut sender, adv) = scene(PARTS);
    let pair = alternating_pair(&adv);

    let mut now = 0.0f64;
    let (mut windows, mut requests, mut hmus, mut hmu_bytes) = (0usize, 0usize, 0usize, 0usize);
    let mut failed = false;
    for _ in 0..HORIZON_WINDOWS {
        for req in &pair {
            let act = sender.on_request(req);
            requests += 1;
            if let Some(h) = &act.hmu {
                hmus += 1;
                hmu_bytes += h.len();
            }
        }
        windows += 1;
        if sender.tick(now) == TxTick::Failed {
            failed = true;
            break;
        }
        now += step();
    }

    assert_eq!(
        requests,
        2 * windows,
        "proof of execution: every REQ reached the sender"
    );
    assert!(
        hmus >= 2,
        "proof of execution: the pair is a working HMU request ({hmus} HMU)"
    );
    assert!(
        failed,
        "alternating last_map_hash kept the sender alive for {windows} windows \
         ({hmus} HMU, {hmu_bytes} B, {requests} REQs); a silent peer is failed after \
         {} windows",
        MAX_RETRIES as usize + 2
    );
    assert_eq!(
        windows,
        MAX_RETRIES as usize + 2,
        "the fuse fires on the same window as for any silent peer: one arming tick \
         plus MAX_RETRIES + 1 silent windows"
    );
}

/// Replays per silence window in the NUMBER half. Sixty per ~6 s window is
/// 10 REQ/s, far below what a Link carries (as in `part_resend_cap.rs`).
const REPLAYS_PER_WINDOW: usize = 60;

/// The NUMBER half: the same A/B pair, sixty REQs per window, until the fuse
/// fires or the horizon ends. Each hashmap segment is served exactly as often
/// as an honest receiver can ask for it within one streak, and not once more.
///
/// Before the fix every REQ got an HMU, so the count was the replay rate times
/// the lifetime — and the lifetime itself was unbounded (the TIME half).
#[test]
fn alternating_hmu_requests_are_served_at_most_the_resend_cap() {
    let (_payload, mut sender, adv) = scene(PARTS);
    let pair = alternating_pair(&adv);

    let mut now = 0.0f64;
    let (mut windows, mut requests, mut hmu_bytes) = (0usize, 0usize, 0usize);
    let mut serves = [0usize; 4];
    for _ in 0..HORIZON_WINDOWS {
        for i in 0..REPLAYS_PER_WINDOW {
            let act = sender.on_request(&pair[i % 2]);
            requests += 1;
            if let Some(h) = &act.hmu {
                let (_hash, seg, _map) = unpack_resource_hmu(h).expect("decode HMU");
                serves[seg as usize] += 1;
                hmu_bytes += h.len();
            }
        }
        windows += 1;
        if sender.tick(now) == TxTick::Failed {
            break;
        }
        now += step();
    }

    assert_eq!(
        requests,
        windows * REPLAYS_PER_WINDOW,
        "proof of execution: every replay reached the sender"
    );
    let total: usize = serves.iter().sum();
    assert_eq!(
        (serves[1], serves[2]),
        (HONEST_STREAK_SERVES, HONEST_STREAK_SERVES),
        "HMU served {total} times ({hmu_bytes} B for {requests} REQs over {windows} windows, \
         per segment {serves:?}); an honest receiver asks for one segment at most \
         {HONEST_STREAK_SERVES} times"
    );
    assert_eq!(
        (serves[0], serves[3]),
        (0, 0),
        "only the two asked-for segments are served"
    );
    // A full segment is 74 hashes: 32 B hash + msgpack [segment, bin16(296)].
    assert_eq!(
        hmu_bytes,
        2 * HONEST_STREAK_SERVES * 333,
        "HMU egress is bounded by the cap, not by the replay rate"
    );
}

/// One honest transfer over a lossy link.
#[derive(Debug)]
struct Run {
    completed: bool,
    /// The sender's own fuse fired first (both sides are ticked).
    sender_failed: bool,
    /// Silence windows the driver stepped through before the run ended.
    windows: usize,
    /// `KnockProof`s the sender issued (each is delivered like a part).
    knocks: usize,
    /// How many times the sender served each part (lost serves included).
    part_serves: Vec<usize>,
    /// How many times the sender served each hashmap segment.
    hmu_serves: Vec<usize>,
}

/// Index of a served part, found the way the receiver finds it: by `map_hash`.
fn index_of(adv: &ResourceAdvertisement, part: &[u8]) -> usize {
    let mh = map_hash(part, &adv.r);
    adv.m
        .chunks_exact(MAPHASH_LEN)
        .position(|c| c == mh)
        .expect("served part is in the hashmap")
}

/// What the link drops. Each closure answers for one packet.
struct Losses<R, P, H> {
    req: R,
    /// `(part index, serve number of that part)`.
    part: P,
    /// `(segment, serve number of that segment)`.
    hmu: H,
}

/// Full honest transfer of `parts` parts. The receiver starts with segment 0
/// only and has to pull every other segment by HMU. Packets of one response
/// are handled in `min-node` order: parts first, then the HMU, and a delivered
/// HMU is followed by `take_request_at` exactly as `resource_session::on_hmu`
/// does. When no REQ is left, time advances by one window and BOTH sides tick,
/// receiver first (`resource_session::tick` walks `incoming` before
/// `outgoing`); a sender knock is delivered like any part.
fn transfer<R, P, H>(parts: usize, mut loss: Losses<R, P, H>) -> Run
where
    R: FnMut() -> bool,
    P: FnMut(usize, usize) -> bool,
    H: FnMut(usize, usize) -> bool,
{
    let (payload, mut sender, adv) = scene(parts);
    let wire = ResourceAdvertisement::unpack(&adv.pack(0)).expect("unpack adv");
    let mut rx = ResourceReceiver::accept(&wire, SDU).expect("accept");
    let mut run = Run {
        completed: false,
        sender_failed: false,
        windows: 0,
        knocks: 0,
        part_serves: vec![0usize; parts],
        hmu_serves: vec![0usize; parts.div_ceil(HASHMAP_MAX_LEN)],
    };
    let mut now = 0.0f64;
    let mut pending: VecDeque<Vec<u8>> = rx.take_request_at(now).into_iter().collect();
    let assembled = |rx: &mut ResourceReceiver| -> bool {
        match rx.assemble(|s| Some(s.to_vec())).expect("assemble") {
            AssembleOutcome::Complete(a) => {
                assert_eq!(a.data, payload, "transfer must be byte-exact");
                true
            }
            AssembleOutcome::Corrupt => panic!("corrupt"),
        }
    };

    for _ in 0..100_000 {
        while let Some(req) = pending.pop_front() {
            if (loss.req)() {
                continue;
            }
            let act = sender.on_request(&unpack_resource_req(&req).expect("decode REQ"));
            let mut ready = false;
            for p in &act.parts {
                let i = index_of(&adv, p);
                run.part_serves[i] += 1;
                if (loss.part)(i, run.part_serves[i]) {
                    continue;
                }
                match rx.on_part_at(p, now) {
                    PartOutcome::ReadyToAssemble => ready = true,
                    PartOutcome::NeedRequest => pending.extend(rx.take_request_at(now)),
                    _ => {}
                }
            }
            if ready && assembled(&mut rx) {
                run.completed = true;
                return run;
            }
            if let Some(h) = &act.hmu {
                let (_hash, seg, map) = unpack_resource_hmu(h).expect("decode HMU");
                let seg = seg as usize;
                run.hmu_serves[seg] += 1;
                if !(loss.hmu)(seg, run.hmu_serves[seg]) {
                    rx.on_hashmap_update(seg as u64, &map);
                    pending.extend(rx.take_request_at(now));
                }
            }
        }
        // Round did not close: only the timeouts move the transfer on.
        for _ in 0..(3 * HONEST_STREAK_SERVES) {
            now += step();
            run.windows += 1;
            match rx.tick(now) {
                RxTick::Idle => {}
                RxTick::Request(r) => pending.push_back(r),
                RxTick::Failed => return run,
            }
            match sender.tick(now) {
                TxTick::Failed => {
                    run.sender_failed = true;
                    return run;
                }
                TxTick::KnockProof(p) => {
                    run.knocks += 1;
                    let i = index_of(&adv, &p);
                    if !(loss.part)(i, run.part_serves[i])
                        && rx.on_part_at(&p, now) == PartOutcome::ReadyToAssemble
                        && assembled(&mut rx)
                    {
                        run.completed = true;
                        return run;
                    }
                }
                TxTick::Idle | TxTick::Readvertise => {}
            }
            if !pending.is_empty() {
                break;
            }
        }
        assert!(
            !pending.is_empty(),
            "receiver neither re-requested nor failed"
        );
    }
    panic!("transfer loop exhausted");
}

/// Segment whose HMU the edge scene drops: a full middle one.
const VICTIM_SEGMENT: usize = 2;

/// The ARQ half, at the exact edge: the HMU of one segment lost on every serve
/// the receiver's own fuse allows — the exhausted REQ and `MAX_RETRIES`
/// re-requests — except the last one still arrives, and the transfer
/// completes with the sender's fuse ticking alongside.
///
/// The second arm pins the PREMISE the cap is derived from: one more loss and
/// the honest receiver gives up by itself, having asked for that segment
/// exactly `1 + MAX_RETRIES` times. Both arms hold with and without the cap; a
/// cap one lower turns the first arm red.
#[test]
fn an_hmu_lost_on_every_retry_the_receiver_allows_still_arrives() {
    let drops = MAX_RETRIES as usize;
    let edge = transfer(
        PARTS,
        Losses {
            req: || false,
            part: |_, _| false,
            hmu: |seg, n| seg == VICTIM_SEGMENT && n <= drops,
        },
    );
    assert!(
        edge.completed,
        "HMU of segment {VICTIM_SEGMENT} lost {drops} times, delivered on serve {}: the \
         transfer must complete (sender failed: {}, HMU serves per segment {:?})",
        drops + 1,
        edge.sender_failed,
        edge.hmu_serves
    );
    assert_eq!(
        edge.hmu_serves,
        vec![0, 1, HONEST_STREAK_SERVES, 1],
        "proof of execution: the victim segment was served on every retry the fuse \
         allows, the others once"
    );

    let beyond = transfer(
        PARTS,
        Losses {
            req: || false,
            part: |_, _| false,
            hmu: |seg, n| seg == VICTIM_SEGMENT && n <= drops + 1,
        },
    );
    assert!(
        !beyond.completed && !beyond.sender_failed,
        "one loss past the receiver's fuse must fail the RECEIVER by itself (completed: {}, \
         sender failed: {})",
        beyond.completed,
        beyond.sender_failed
    );
    assert_eq!(
        beyond.hmu_serves[VICTIM_SEGMENT], HONEST_STREAK_SERVES,
        "premise: an honest receiver asks for one segment at most {HONEST_STREAK_SERVES} \
         times within one streak"
    );
}

/// Seeds in every random-loss sweep.
const SWEEP_SEEDS: u64 = 200;

/// Deterministic per-seed loss source (xorshift64*) dropping `per_mille` of
/// the packets it is asked about.
struct Loss {
    state: u64,
    per_mille: u64,
}

impl Loss {
    fn lost(&mut self) -> bool {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D) % 1000 < self.per_mille
    }
}

/// Sweep totals over [`SWEEP_SEEDS`] honest transfers.
#[derive(Debug, PartialEq, Eq)]
struct Sweep {
    completed: usize,
    sender_failed: usize,
    max_part_serves: usize,
    part_serves: usize,
    max_hmu_serves: usize,
    hmu_serves: usize,
    knocks: usize,
}

/// [`SWEEP_SEEDS`] transfers of a resource that needs three HMUs, with
/// `per_mille` loss on every part, REQ and HMU.
fn sweep(per_mille: u64) -> Sweep {
    let mut sweep = Sweep {
        completed: 0,
        sender_failed: 0,
        max_part_serves: 0,
        part_serves: 0,
        max_hmu_serves: 0,
        hmu_serves: 0,
        knocks: 0,
    };
    for seed in 0..SWEEP_SEEDS {
        let loss = std::cell::RefCell::new(Loss {
            state: 0x9E37_79B9_7F4A_7C15 ^ (seed + 1),
            per_mille,
        });
        let run = transfer(
            PARTS,
            Losses {
                req: || loss.borrow_mut().lost(),
                part: |_, _| loss.borrow_mut().lost(),
                hmu: |_, _| loss.borrow_mut().lost(),
            },
        );
        sweep.completed += usize::from(run.completed);
        sweep.sender_failed += usize::from(run.sender_failed);
        sweep.max_part_serves = sweep
            .max_part_serves
            .max(run.part_serves.iter().copied().max().unwrap_or(0));
        sweep.part_serves += run.part_serves.iter().sum::<usize>();
        sweep.max_hmu_serves = sweep
            .max_hmu_serves
            .max(run.hmu_serves.iter().copied().max().unwrap_or(0));
        sweep.hmu_serves += run.hmu_serves.iter().sum::<usize>();
        sweep.knocks += run.knocks;
    }
    assert!(
        sweep.hmu_serves > SWEEP_SEEDS as usize * 3,
        "proof of execution: HMUs were re-served ({sweep:?})"
    );
    assert!(
        sweep.max_hmu_serves < HONEST_STREAK_SERVES,
        "an honest segment needed {} serves: the cap would bind honest traffic",
        sweep.max_hmu_serves
    );
    sweep
}

/// The ARQ half, statistically: 40% loss on every part, REQ and HMU — far
/// heavier than any preset, so that the same HMU is lost several times in a
/// row. The deepest honest HMU repeat stays well under the 17 the cap allows,
/// and the numbers are pinned: a cap that never binds leaves the transcript
/// unchanged.
///
/// The sweep sees both halves of the HMU fix going too far. HMU cap 0:
/// 29 of 200 complete. Height rises not counted as progress at all: 164
/// complete, 20 sender-fuse failures — a rise after lost REQs is real honest
/// progress.
///
/// The sender-fuse fix counts a rise of the REQ floor as progress too: 168 → 170
/// complete, 16 → 14 sender failures (seeds 32 and 147 rescued, no seed
/// lost). The other 14: four die in `ADVERTISED` (no REQ ever arrived,
/// `MAX_ADV_RETRIES`); in the other ten the receiver re-asked the same floor
/// for the whole streak, so no REQ content could tell the sender it was
/// alive. More part serves and knocks follow from the rescued transfers.
///
/// TASK-437 (the receiver's part timeout runs from the last part stored,
/// `Resource.py:832`): 170 → 176 complete, 14 → 7 sender failures. The receiver
/// now re-asks on the first window after a round instead of the second, so the
/// sender's fuse sees half the silent windows per lost round; more part and HMU
/// serves follow from the rescued transfers, 178 → 139 knocks from the shorter
/// silences. The deepest part and HMU repeats (13, 11) are unchanged.
///
/// TASK-738 regression (a whole round raises a ceiling a loss lowered): 176 →
/// 178 complete, 7 → 5 sender failures; 91 599 → 87 756 part serves, 945 →
/// 887 HMU serves, the deepest HMU repeat 11 → 8, 139 → 153 knocks.
///
/// TASK-793 (doubling until the first loss): completions unchanged at 178,
/// sender failures 5 → 6, 87 756 → 87 537 part serves, 887 → 883 HMU
/// serves, 153 → 158 knocks; the deepest repeats unchanged.
///
/// TASK-796 (slow ceiling 20, not 10): 87 537 → 87 515 part serves, 883 →
/// 887 HMU serves; completions, failures, knocks and the deepest repeats
/// unchanged.
#[test]
fn heavy_random_loss_stays_under_the_hmu_resend_cap() {
    assert_eq!(
        sweep(400),
        Sweep {
            completed: 178,
            sender_failed: 6,
            max_part_serves: 13,
            part_serves: 87_515,
            max_hmu_serves: 8,
            hmu_serves: 887,
            knocks: 158,
        },
        "sweep at 40% loss"
    );
}

/// `RESOURCE-SENDER-FUSE-KILLS-HONEST-UNDER-LOSS`, lighter loss:
/// 20% and 10%. Nothing may be lost to the sender's fuse here, before or after
/// any change to it — these arms exist to catch a fix that costs deliveries.
///
/// The REQ-floor signal changes one number here: 49 → 47 knocks at 10%.
/// A knock goes out only in a silent `AWAITING_PROOF` window, and the floor
/// signal changes nothing but what counts as silence; every delivery and part
/// serve is unchanged.
///
/// TASK-437, the early re-request (a round's last part in, a hole before it
/// passed by two parts): at 10% one part serve fewer and 47 → 39 knocks —
/// the resource's last round no longer waits a part timeout behind such a
/// hole, so the sender spends fewer silent windows awaiting the proof. The
/// 20% arm and every delivery, sender failure and HMU serve are unchanged.
///
/// TASK-437, the part timeout from the last part stored: at 20% 25 part serves
/// more (66 095 → 66 120, 0.04 %) and 72 → 33 knocks; at 10% 13 more
/// (55 268 → 55 281) and 39 → 4 knocks. Every
/// delivery, sender failure and HMU serve is unchanged.
///
/// TASK-738 regression (a whole round raises a ceiling a loss lowered): at
/// 20% 66 120 → 63 034 part serves, the deepest part repeat 8 → 7, 767 → 745
/// HMU serves, 33 → 41 knocks; at 10% 55 281 → 54 129 part serves, 663 → 668
/// HMU serves, 4 → 11 knocks. Every delivery and sender failure is unchanged.
///
/// TASK-793 (doubling until the first loss): at 20% 63 034 → 62 918 part
/// serves, 745 → 750 HMU serves, 41 → 52 knocks; at 10% 54 129 → 54 092
/// part serves, 668 → 662 HMU serves, 11 → 13 knocks. Every delivery,
/// sender failure and deepest repeat is unchanged.
///
/// TASK-796 (slow ceiling 20, not 10): at 20% 62 918 → 62 929 part serves,
/// 750 → 748 HMU serves, 52 → 54 knocks; at 10% 54 092 → 54 037 part
/// serves, 662 → 667 HMU serves, 13 → 5 knocks. Every delivery, sender
/// failure and deepest repeat is unchanged.
#[test]
fn lighter_random_loss_delivers_everything() {
    assert_eq!(
        sweep(200),
        Sweep {
            completed: 200,
            sender_failed: 0,
            max_part_serves: 7,
            part_serves: 62_929,
            max_hmu_serves: 5,
            hmu_serves: 748,
            knocks: 54,
        },
        "sweep at 20% loss"
    );
    assert_eq!(
        sweep(100),
        Sweep {
            completed: 200,
            sender_failed: 0,
            max_part_serves: 6,
            part_serves: 54_037,
            max_hmu_serves: 3,
            hmu_serves: 667,
            knocks: 5,
        },
        "sweep at 10% loss"
    );
}

/// Parts in the scripted scene: one ADV map, no HMU, and more parts than the
/// first REQ asks for, so the sender stays in `TRANSFERRING` (no proof knocks).
const SCRIPT_PARTS: usize = 8;

/// Receiver REQs the link drops in the scripted scene, by the order the
/// receiver sends them in. Every other REQ arrives.
const SCRIPT_LOST_REQS: [usize; 14] = [1, 2, 3, 4, 6, 9, 10, 11, 12, 15, 16, 17, 18, 19];

/// Scripted: an honest receiver that keeps RECEIVING is abandoned
/// by the sender. The first 17 windows are seed 32 of the 40% sweep, replayed
/// as a script: parts 0, 1, 2 are lost on the first serve and 3 arrives; part
/// 0 arrives on window 6, part 1 on window 15 (both re-serves), part 2 is
/// still missing. REQs 15..19 are lost as well, and part 2 arrives on its
/// sixth serve, window 23. The receiver is never silent for more than 9
/// windows in a row, so its own fuse never comes close.
///
/// The sender saw nothing new after the first REQ: every later part is a
/// re-serve, so its fuse counted all of it as silence and fired on window 18
/// (`f4e0349c`..`03982619`). What it could see is the REQ floor: [0, 1],
/// then [1, 2] from window 9, then [2] from window 17. With the floor rise
/// counted, the fuse re-arms on windows 9 and 17 and the transfer completes.
///
/// The scene also tells the floor apart from more time: REQs 15..19 are lost,
/// so the sender outlives the python-rns `SENDER_GRACE_TIME` (one extra
/// window here) only through the floor.
///
/// TASK-437: 23 → 21 windows with the same serves and REQs — the receiver's part
/// timeout runs from the last part stored, so two of its re-requests come one
/// window earlier. The floor is still what keeps the sender alive: with the
/// floor rise not counted the sender gives up on window 18, as before.
#[test]
fn a_receiver_whose_floor_rises_is_not_abandoned_by_the_sender() {
    let mut reqs = 0usize;
    let run = transfer(
        SCRIPT_PARTS,
        Losses {
            req: || {
                reqs += 1;
                SCRIPT_LOST_REQS.contains(&(reqs - 1))
            },
            part: |i, n| (i == 0 && n == 1) || (i == 1 && n <= 4) || (i == 2 && n <= 5),
            hmu: |_, _| false,
        },
    );
    assert!(
        run.completed,
        "the sender gave up (sender failed: {}) after {} windows; the receiver was still \
         receiving (part serves {:?})",
        run.sender_failed, run.windows, run.part_serves
    );
    assert_eq!(
        (run.part_serves.as_slice(), reqs, run.windows),
        (&[2, 5, 6, 1, 1, 1, 1, 1][..], 23, 21),
        "proof of execution: the script ran as designed"
    );
}

/// The attack side of the same signal: a Link key holder that has
/// pulled parts once and then alternates two REQs, each leaving out what the
/// other asks for, must not keep the sender alive. Whatever the sender counts
/// as the receiver's progress may count once per part, not once per REQ —
/// otherwise this is the TIME-half alternation again, with parts instead of
/// `last_map_hash`.
#[test]
fn alternating_part_requests_do_not_disarm_the_fuse() {
    let (_payload, mut sender, adv) = scene(60);
    let ask = |range: std::ops::Range<usize>| ResourceReq {
        wants_more_hashmap: false,
        last_map_hash: None,
        hash: adv.h.clone(),
        requested_hashes: adv.m[range.start * MAPHASH_LEN..range.end * MAPHASH_LEN].to_vec(),
    };
    let (pull, left, right) = (ask(0..17), ask(0..8), ask(8..17));

    assert_eq!(
        sender.on_request(&pull).parts.len(),
        17,
        "scene: first pull"
    );
    let mut now = 0.0f64;
    let (mut windows, mut failed) = (0usize, false);
    for _ in 0..HORIZON_WINDOWS {
        sender.on_request(&left);
        sender.on_request(&right);
        windows += 1;
        if sender.tick(now) == TxTick::Failed {
            failed = true;
            break;
        }
        now += step();
    }
    assert!(
        failed,
        "alternating two part REQs kept the sender alive for {windows} windows"
    );
    assert_eq!(
        windows,
        MAX_RETRIES as usize + 2,
        "the fuse fires on the same window as for any silent peer"
    );
}
