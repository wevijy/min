// SPDX-License-Identifier: Apache-2.0
//! `RESOURCE-RESERVE-UNBOUNDED`: how many times the sender serves
//! the SAME part again, and whether honest transfers under loss still fit
//! under that ceiling.
//!
//! Two sides of one number, and both are measured here:
//!   * the DoS side — a Link key holder replays one REQ and gets the parts
//!     back every time ([`one_replayed_request_is_served_at_most_the_resend_cap`]);
//!   * the ARQ side — the very same repeat path is how genuine loss heals
//!     ([`a_part_lost_on_every_retry_the_receiver_allows_still_arrives`],
//!     [`heavy_random_loss_stays_under_the_resend_cap`]). A ceiling that is
//!     too tight breaks lossy links silently, and that regression costs more
//!     than the amplification.
//!
//! The scene is a link model, not a mock: the honest receiver issues its own
//! REQs, the driver loses parts and REQs, and only the receiver's `tick` asks
//! for a lost part again — exactly the path a real driver takes.

use min_packet::resource::{unpack_resource_req, ResourceAdvertisement, ResourceReq};
use min_packet::MAPHASH_LEN;
use min_resource::consts::{retry_extra_wait, MAX_RETRIES, PART_RTX_TIMEOUT, SDU};
use min_resource::hash::map_hash;
use min_resource::receiver::{AssembleOutcome, PartOutcome, ResourceReceiver, RxTick};
use min_resource::sender::{ResourceSender, SenderError, TxTick};

/// Driver step between ticks: covers the LONGEST silence window of the cycle
/// (the window grows by `PER_RETRY_DELAY` per retry), so every tick lands past
/// its deadline and the scene never stalls on its own grid.
fn step() -> f64 {
    PART_RTX_TIMEOUT + retry_extra_wait(MAX_RETRIES) + 0.5
}

/// Serves an honest receiver can ask for within one streak of silence: the
/// original request plus one re-request per silent window, `MAX_RETRIES`
/// windows before it gives up (`receiver.rs`, `tick`).
const HONEST_STREAK_SERVES: usize = 1 + MAX_RETRIES as usize;

/// Deterministic incompressible payload of exactly `parts` parts, plus the
/// sender and its full advertisement (`m` carries the whole hashmap).
fn scene(parts: usize) -> (Vec<u8>, ResourceSender, ResourceAdvertisement) {
    // stream = prefix_random(4) + payload.
    let len = parts * SDU - 4;
    let mut s: u32 = 0x5EED_0118;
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
                &[seed, 0x18, 0x01, 0x18],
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

/// The receiver as the wire delivers it: advertisement packed and unpacked.
fn receiver_for(adv: &ResourceAdvertisement) -> ResourceReceiver {
    let wire = ResourceAdvertisement::unpack(&adv.pack(0)).expect("unpack adv");
    ResourceReceiver::accept(&wire, SDU).expect("accept")
}

/// Index of a served part, found the way the receiver finds it: by `map_hash`.
fn index_of(adv: &ResourceAdvertisement, part: &[u8]) -> usize {
    let mh = map_hash(part, &adv.r);
    adv.m
        .chunks_exact(MAPHASH_LEN)
        .position(|c| c == mh)
        .expect("served part is in the hashmap")
}

/// One transfer over a lossy link.
struct Run {
    completed: bool,
    /// How many times the sender served each part (lost serves included).
    serves: Vec<usize>,
}

/// Full honest transfer. `lose_req()` / `lose_part(index, serve_no)` decide
/// what the link drops; the receiver alone recovers, through its `tick`.
fn transfer(
    parts: usize,
    mut lose_req: impl FnMut() -> bool,
    mut lose_part: impl FnMut(usize, usize) -> bool,
) -> Run {
    let (payload, mut sender, adv) = scene(parts);
    let mut rx = receiver_for(&adv);
    let mut serves = vec![0usize; parts];
    let mut now = 0.0f64;
    let mut pending = rx.take_request_at(now);

    for _ in 0..100_000 {
        if let Some(req) = pending.take() {
            if !lose_req() {
                let act = sender.on_request(&unpack_resource_req(&req).expect("decode REQ"));
                assert!(act.hmu.is_none(), "scene must fit the hashmap into the ADV");
                let (mut ready, mut need_request) = (false, false);
                for p in &act.parts {
                    let i = index_of(&adv, p);
                    serves[i] += 1;
                    if lose_part(i, serves[i]) {
                        continue;
                    }
                    match rx.on_part_at(p, now) {
                        PartOutcome::ReadyToAssemble => ready = true,
                        PartOutcome::NeedRequest => need_request = true,
                        _ => {}
                    }
                }
                if ready {
                    match rx.assemble(|s| Some(s.to_vec())).expect("assemble") {
                        AssembleOutcome::Complete(a) => {
                            assert_eq!(a.data, payload, "transfer must be byte-exact");
                            return Run {
                                completed: true,
                                serves,
                            };
                        }
                        AssembleOutcome::Corrupt => panic!("corrupt"),
                    }
                }
                if need_request {
                    pending = rx.take_request_at(now);
                    continue;
                }
            }
        }
        // Round did not close: only the part timeout issues the next REQ.
        for _ in 0..(3 * HONEST_STREAK_SERVES) {
            now += step();
            match rx.tick(now) {
                RxTick::Idle => continue,
                RxTick::Request(r) => {
                    pending = Some(r);
                    break;
                }
                RxTick::Failed => {
                    return Run {
                        completed: false,
                        serves,
                    }
                }
            }
        }
        assert!(
            pending.is_some(),
            "receiver neither re-requested nor failed"
        );
    }
    panic!("transfer loop exhausted");
}

/// The task's own example: a REQ of 17 hashes pulls 17 parts back.
const ASKED: usize = 17;

/// Replays of the same REQ inside ONE silence window — the time fuse cannot
/// see them, it only counts windows. Sixty per 6 s window is 10 REQ/s, far
/// below what a Link can carry.
const REPLAYS_PER_WINDOW: usize = 60;

/// The DoS half: one REQ replayed by a key holder is served in full exactly
/// as many times as an honest receiver could ever ask within one silence
/// streak, and not once more.
///
/// Before the fix every replay was served; only the `MAX_RETRIES` time fuse
/// ended it, and that fuse counts windows, not REQs — so the served bytes grew
/// with the replay rate, without bound, for the whole ~170 s horizon.
#[test]
fn one_replayed_request_is_served_at_most_the_resend_cap() {
    let (_payload, mut sender, adv) = scene(60);
    let req = ResourceReq {
        wants_more_hashmap: false,
        last_map_hash: None,
        hash: adv.h.clone(),
        requested_hashes: adv.m[..ASKED * MAPHASH_LEN].to_vec(),
    };

    let mut now = 0.0f64;
    let (mut replays, mut windows, mut full_serves, mut served_bytes) = (0usize, 0, 0, 0);
    let mut failed = false;
    for _ in 0..(MAX_RETRIES as usize + 4) {
        for _ in 0..REPLAYS_PER_WINDOW {
            let act = sender.on_request(&req);
            replays += 1;
            served_bytes += act.parts.iter().map(Vec::len).sum::<usize>();
            match act.parts.len() {
                ASKED => full_serves += 1,
                0 => {}
                n => panic!(
                    "partial serve of {n} parts: all {ASKED} were asked equally often, \
                     so a per-part cap must cut them all at once"
                ),
            }
        }
        windows += 1;
        if sender.tick(now) == TxTick::Failed {
            failed = true;
            break;
        }
        now += step();
    }

    assert!(
        failed,
        "the time fuse must still fire: {windows} windows, {replays} replays"
    );
    assert_eq!(
        replays,
        windows * REPLAYS_PER_WINDOW,
        "proof of execution: every replay reached the sender"
    );
    assert_eq!(
        full_serves,
        HONEST_STREAK_SERVES,
        "one REQ served in full {full_serves} times ({served_bytes} B for {} B asked, \
         {replays} replays over {windows} windows); an honest receiver can ask at most \
         {HONEST_STREAK_SERVES} times",
        ASKED * SDU
    );
    assert_eq!(
        served_bytes,
        HONEST_STREAK_SERVES * ASKED * SDU,
        "egress of the replayed REQ is bounded by the cap, not by the replay rate"
    );
}

/// Part dropped by the edge scene: in the middle, neither first nor last.
const VICTIM: usize = 5;
/// Parts in the edge scene: fits one ADV hashmap, several windows long.
const EDGE_PARTS: usize = 20;

/// The ARQ half, at the exact edge: a part lost on every serve the receiver's
/// own fuse allows — the first one and `MAX_RETRIES` re-requests — except the
/// last one still arrives.
///
/// The second arm pins the PREMISE the cap is derived from: one more loss and
/// the honest receiver gives up by itself, having asked for the part exactly
/// `1 + MAX_RETRIES` times. It never asks for an 18th serve within one streak,
/// so a cap at `MAX_RETRIES` re-serves cannot fail it there. Both arms hold
/// with and without the cap; a cap one lower turns the first arm red.
#[test]
fn a_part_lost_on_every_retry_the_receiver_allows_still_arrives() {
    let drops = MAX_RETRIES as usize;
    let edge = transfer(EDGE_PARTS, || false, |i, n| i == VICTIM && n <= drops);
    assert!(
        edge.completed,
        "part {VICTIM} lost {drops} times, delivered on serve {}: the transfer must \
         complete (served {} times)",
        drops + 1,
        edge.serves[VICTIM]
    );
    assert_eq!(
        edge.serves[VICTIM], HONEST_STREAK_SERVES,
        "proof of execution: the victim was served on every retry the fuse allows"
    );

    let beyond = transfer(EDGE_PARTS, || false, |i, n| i == VICTIM && n <= drops + 1);
    assert!(
        !beyond.completed,
        "one loss past the receiver's fuse must fail the receiver by itself"
    );
    assert_eq!(
        beyond.serves[VICTIM], HONEST_STREAK_SERVES,
        "premise: an honest receiver asks for one part at most {HONEST_STREAK_SERVES} \
         times within one streak"
    );
}

/// Seeds in the random-loss sweep.
const SWEEP_SEEDS: u64 = 200;
/// Parts per transfer in the sweep (fits one ADV hashmap).
const SWEEP_PARTS: usize = 60;
/// Loss probability of every part AND every REQ, per mille. Far heavier than
/// any preset (BLE at `p_frag` 0.02 loses ~5.9% of parts) — the sweep exists
/// to make the same part be lost many times in a row.
const SWEEP_LOSS_PER_MILLE: u64 = 400;

/// Deterministic per-seed loss source (xorshift64*).
struct Loss(u64);

impl Loss {
    fn lost(&mut self) -> bool {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D) % 1000 < SWEEP_LOSS_PER_MILLE
    }
}

/// The ARQ half, statistically: 40% loss on every part and every REQ, 200
/// seeds. Numbers are measured on the tree WITHOUT the cap (`ebf4e583`) and
/// pinned: the cap must reproduce them to the unit, because a cap that never
/// binds leaves the whole transcript unchanged.
#[test]
fn heavy_random_loss_stays_under_the_resend_cap() {
    let (mut completed, mut max_serves, mut total_serves) = (0usize, 0usize, 0usize);
    for seed in 0..SWEEP_SEEDS {
        let loss = std::cell::RefCell::new(Loss(0x9E37_79B9_7F4A_7C15 ^ (seed + 1)));
        let run = transfer(
            SWEEP_PARTS,
            || loss.borrow_mut().lost(),
            |_, _| loss.borrow_mut().lost(),
        );
        completed += usize::from(run.completed);
        max_serves = max_serves.max(run.serves.iter().copied().max().unwrap_or(0));
        total_serves += run.serves.iter().sum::<usize>();
    }

    assert!(
        total_serves > SWEEP_SEEDS as usize * SWEEP_PARTS,
        "proof of execution: re-serves happened ({total_serves} serves)"
    );
    assert!(
        max_serves < HONEST_STREAK_SERVES,
        "an honest part needed {max_serves} serves: the cap would bind honest traffic"
    );
    // Measured on `ebf4e583` (no cap): 194 of 200 complete — the six others
    // die of the RECEIVER's own fuse, cap or no cap — and the deepest honest
    // repeat is 12 serves of one part (11 re-serves), under the 17 the cap
    // allows. The margin is real but not wide at this loss rate.
    //
    // TASK-738 regression (a whole round raises a ceiling a loss lowered):
    // 23 929 → 23 101 serves; completions and the deepest repeat unchanged.
    // TASK-793 (doubling until the first loss): 23 101 → 23 053 serves;
    // completions and the deepest repeat unchanged.
    // TASK-796 (slow ceiling 20, not 10): 23 053 → 23 046 serves;
    // completions and the deepest repeat unchanged.
    assert_eq!(
        (completed, max_serves, total_serves),
        (194, 12, 23_046),
        "sweep measured on the uncapped tree must be reproduced exactly"
    );
}
