// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::receiver::{AssembleOutcome, PartOutcome, ResourceReceiver};
use min_packet::resource::unpack_resource_req;

fn identity(b: &[u8]) -> Vec<u8> {
    b.to_vec()
}

/// Sans-io sender↔R2-receiver end-to-end round-trip (the pattern of
/// Buffer 60 KB). Driver loop: receiver REQ → sender parts/HMU → …
/// → receiver parts/HMU → … → assemble → proof → sender COMPLETE.
fn roundtrip(payload: &[u8], compressed: bool, stream: &[u8]) {
    let sdu = crate::consts::SDU; // the working sdu of a Min↔Min Link
    let prefix_r = [0xA1u8, 0xA2, 0xA3, 0xA4];
    // collision guard: pick resource_random (driver retry, as
    // python regenerate `:457-460`) — deterministically.
    let mut sender = None;
    let mut adv = None;
    for seed in 0u8..16 {
        let rr = [seed, 0x5A, 0xC3, 0x0F];
        match ResourceSender::new(
            payload, stream, compressed, &prefix_r, &rr, sdu, None, identity,
        ) {
            Ok((s, a)) => {
                sender = Some(s);
                adv = Some(a);
                break;
            }
            Err(SenderError::MapHashCollision) => continue,
            Err(e) => panic!("sender::new: {e:?}"),
        }
    }
    let mut sender = sender.expect("no collision-free resource_random in 16 tries");
    let adv = adv.unwrap();

    // Faithful wire path: the advertisement travels as `pack(0)` (only the
    // segment-0 hashmap = the first HASHMAP_MAX_LEN hashes) → `unpack`
    // → `accept`. This tests the R1 codec end-to-end AND starts the
    // real HMU-continuation handshake (the receiver does NOT have the whole
    // map at once). Passing the in-memory `adv` (m=full) would be
    // unrealistic and would mask the HMU path.
    let wire = ResourceAdvertisement::unpack(&adv.pack(0)).expect("unpack adv");
    let mut rx = ResourceReceiver::accept(&wire, sdu).expect("accept");

    let mut assembled = None;
    for _round in 0..2_000_000 {
        let Some(req_bytes) = rx.take_request() else {
            break;
        };
        let req = unpack_resource_req(&req_bytes).expect("decode REQ");
        let act = sender.on_request(&req);
        if let Some(hmu) = &act.hmu {
            // driver: unpack the HMU → receiver.on_hashmap_update
            let (_h, seg, hm) = min_packet::resource::unpack_resource_hmu(hmu).expect("hmu");
            rx.on_hashmap_update(seg, &hm);
        }
        let mut ready = false;
        for p in &act.parts {
            if rx.on_part(p) == PartOutcome::ReadyToAssemble {
                ready = true;
            }
        }
        if ready {
            match rx.assemble(|s| Some(s.to_vec())).expect("assemble") {
                AssembleOutcome::Complete(a) => {
                    assembled = Some(a);
                    break;
                }
                AssembleOutcome::Corrupt => panic!("corrupt round-trip"),
            }
        }
    }
    let a = assembled.expect("transfer did not converge (loop exhausted)");
    assert_eq!(a.data, payload, "round-trip payload byte-exact");
    // proof → sender COMPLETE
    assert!(sender.on_proof(&a.proof_payload), "proof must validate");
    assert!(sender.is_complete());
    assert_eq!(sender.progress(), 1.0);
}

#[test]
fn roundtrip_small_single_adv() {
    let payload: Vec<u8> = (0..500u32).map(|x| (x % 251) as u8).collect();
    roundtrip(&payload, false, &payload);
}

#[test]
fn roundtrip_1mb_hmu_continuation() {
    // 1 MB → ~2433 parts ≫ HASHMAP_MAX_LEN(74) ⇒ dozens of HMU
    // continuations (advisor: "internal round-trip 1 MB,
    // pattern Buffer 60 KB"). A LCG "random" payload (incompressible,
    // one logical section, ≤ MAX_EFFICIENT_SIZE).
    let mut payload = vec![0u8; 1_000_000];
    let mut s: u32 = 0x12345678;
    for b in payload.iter_mut() {
        s = s.wrapping_mul(1664525).wrapping_add(1013904223);
        *b = (s >> 24) as u8;
    }
    roundtrip(&payload, false, &payload);
}

/// RESOURCE-RETRY: the peer is silent (no REQ at all / the proof was lost) →
/// `tick` exhausts `MAX_RETRIES` and marks the send as failed
/// (`TxTick::Failed` + `is_failed`). Removes the eternal hang
/// `AWAITING_PROOF`.
#[test]
fn sender_tick_fails_when_peer_silent() {
    let payload: Vec<u8> = (0..300u32).map(|x| (x % 251) as u8).collect();
    let prefix_r = [0xA1u8, 0xA2, 0xA3, 0xA4];
    let mut sender = None;
    for seed in 0u8..16 {
        let rr = [seed, 0x5A, 0xC3, 0x0F];
        if let Ok((s, _a)) = ResourceSender::new(
            &payload,
            &payload,
            false,
            &prefix_r,
            &rr,
            crate::consts::SDU,
            None,
            identity,
        ) {
            sender = Some(s);
            break;
        }
    }
    let mut sender = sender.expect("collision-free sender");
    let mut now = 0.0;
    let mut failed = false;
    for _ in 0..(crate::consts::MAX_RETRIES as usize + 3) {
        if sender.tick(now) == TxTick::Failed {
            failed = true;
            break;
        }
        now += crate::consts::PART_RTX_TIMEOUT + 0.5;
    }
    assert!(failed, "sender must fail when the peer is silent");
    assert!(sender.is_failed());
    // Idempotency: any further tick stays Idle (no repeated Failed).
    assert_eq!(sender.tick(now + 100.0), TxTick::Idle);
}

/// AUDIT-4: `FAILED` is terminal. A late REQ does not revive the
/// transfer (the driver already reported `Failed` upward), and a late
/// proof does not turn it into `COMPLETE`.
#[test]
fn a_failed_sender_stays_failed() {
    let payload: Vec<u8> = (0..300u32).map(|x| (x % 251) as u8).collect();
    let prefix_r = [0xA1u8, 0xA2, 0xA3, 0xA4];
    let mut sender = (0u8..16)
        .find_map(|seed| {
            ResourceSender::new(
                &payload,
                &payload,
                false,
                &prefix_r,
                &[seed, 0x5A, 0xC3, 0x0F],
                crate::consts::SDU,
                None,
                identity,
            )
            .ok()
            .map(|(s, _a)| s)
        })
        .expect("collision-free sender");
    let mut now = 0.0;
    while sender.tick(now) != TxTick::Failed {
        now += crate::consts::PART_RTX_TIMEOUT + 0.5;
    }
    let req = min_packet::resource::ResourceReq {
        wants_more_hashmap: false,
        last_map_hash: None,
        hash: sender.hash.clone(),
        requested_hashes: sender.parts[0].map_hash.to_vec(),
    };
    let actions = sender.on_request(&req);
    assert!(actions.parts.is_empty(), "a failed transfer serves nothing");
    assert!(sender.is_failed());
    let mut proof = vec![0u8; 32];
    proof.extend_from_slice(&sender.expected_proof);
    assert!(!sender.on_proof(&proof));
    assert!(sender.is_failed());
    assert!(!sender.is_complete());
}

/// Multi-part scene: a sender + a receiver that accepted the advertisement.
/// The payload is definitely larger than the window, so after the first REQ there remain
/// parts not yet handed out (the transfer does NOT go to `AWAITING_PROOF`).
fn multipart_scene() -> (ResourceSender, ResourceReceiver) {
    use min_packet::resource::ResourceAdvertisement;
    // >= COLLISION_GUARD_SIZE parts: the scene must reach the guard band,
    // otherwise there is nothing to tell the window ceiling apart by.
    let mut payload = vec![0u8; 130_000];
    let mut st: u32 = 0x0C0FFEE1;
    for b in payload.iter_mut() {
        st = st.wrapping_mul(1664525).wrapping_add(1013904223);
        *b = (st >> 24) as u8;
    }
    let mut built = None;
    for seed in 0u8..16 {
        if let Ok(pair) = ResourceSender::new(
            &payload,
            &payload,
            false,
            &[0xA1, 0xA2, 0xA3, 0xA4],
            &[seed, 0x5A, 0xC3, 0x0F],
            crate::consts::SDU,
            None,
            identity,
        ) {
            built = Some(pair);
            break;
        }
    }
    let (sender, adv) = built.expect("collision-free sender");
    let wire = ResourceAdvertisement::unpack(&adv.pack(0)).expect("unpack adv");
    let rx = ResourceReceiver::accept(&wire, crate::consts::SDU).expect("accept");
    (sender, rx)
}

/// `RES-REQ-REPLAY-AMPLIFIES-EGRESS`, first half: **repeating the same
/// REQ no longer moves the failure clock.**
///
/// Earlier, `progress_marker` grew on every REQ, `tick` saw the growth and zeroed
/// `tick_retries` ⇒ repeating a REQ cancelled the `MAX_RETRIES` safeguard, and the
/// sender lived (and answered with parts) for an unbounded time.
///
/// The control arm below is a receiver that MOVES: it must survive the same horizon,
/// otherwise the test would guard "any activity", not "absence of progress".
#[test]
fn a_replayed_request_no_longer_disarms_the_retry_fuse() {
    let (mut sender, mut rx) = multipart_scene();
    let req_bytes = rx.take_request().expect("first REQ");
    let req = unpack_resource_req(&req_bytes).expect("decode REQ");

    // The first REQ is real progress: the parts go out for the first time.
    let first = sender.on_request(&req);
    assert!(!first.parts.is_empty(), "first REQ must return the parts");
    assert!(!first.awaiting_proof, "resource not delivered in full");

    // After that, the BYTE-FOR-BYTE same REQ in every silence window.
    let mut now = 0.0f64;
    let mut replays = 0usize;
    let mut replay_egress = 0usize;
    let mut failed = false;
    for _ in 0..(MAX_RETRIES as usize + 4) {
        let act = sender.on_request(&req);
        replays += 1;
        replay_egress += act.parts.iter().map(|p| p.len()).sum::<usize>();
        if sender.tick(now) == TxTick::Failed {
            failed = true;
            break;
        }
        // The silence window grows (`RES-SENDER-WINDOWS-CONSTANT-TOO`), so
        // the step is taken by the LONGEST window of the cycle, not by the base one:
        // with the base one, the tick would stop reaching the deadline from the third attempt
        // and the arm would turn red on its own grid, not on the safeguard.
        now += PART_RTX_TIMEOUT + retry_extra_wait(MAX_RETRIES) + 0.5;
    }
    assert!(
        failed,
        "a repeated REQ must leave the fuse armed (replays {replays}, up to {now} s)"
    );
    assert!(
        replays >= MAX_RETRIES as usize,
        "execution note: path traversed {replays} times, not skipped"
    );
    // The amplification remains (ARQ is like that by nature), but it is BOUNDED
    // by the failure horizon, not unbounded.
    assert!(
        replay_egress > 0,
        "a repeat is still served: this is the normal loss recovery"
    );

    // ── Control arm: a receiver that moves lives on. ──
    let (mut sender, mut rx) = multipart_scene();
    let mut now = 0.0f64;
    let mut rounds = 0usize;
    for _ in 0..(MAX_RETRIES as usize + 4) {
        let Some(bytes) = rx.take_request() else {
            break;
        };
        let req = unpack_resource_req(&bytes).expect("decode REQ");
        let act = sender.on_request(&req);
        for p in &act.parts {
            rx.on_part(p);
        }
        if let Some(hmu) = act.hmu {
            let (_h, seg, map) =
                min_packet::resource::unpack_resource_hmu(&hmu).expect("decode HMU");
            rx.on_hashmap_update(seg, &map);
        }
        rounds += 1;
        assert_ne!(
            sender.tick(now),
            TxTick::Failed,
            "a live transfer must not fall over at {now} s (round {rounds})"
        );
        now += PART_RTX_TIMEOUT + 0.5;
        if act.awaiting_proof {
            break;
        }
    }
    assert!(
        rounds >= 2,
        "execution note: control arm went through {rounds} rounds"
    );
}

/// `RES-REQ-REPLAY-AMPLIFIES-EGRESS`, second half: **the response to one
/// REQ is bounded by the receiver's window, not by the guard band.**
///
/// Backlog measurement: 929 B REQ → 92 736 B of response = 224 parts, the whole
/// `COLLISION_GUARD_SIZE` band. An honest receiver never asks for that much —
/// its window is clamped to `WINDOW_MAX` = 75.
#[test]
fn one_request_cannot_pull_more_than_the_window() {
    let (mut sender, _rx) = multipart_scene();

    // A hostile REQ: the whole guard band at once. The hashes come from the sender's own
    // map — otherwise the request would match nothing and the scene
    // would distinguish nothing.
    let greedy: Vec<u8> = sender.hashmap[..COLLISION_GUARD_SIZE * MAPHASH_LEN].to_vec();
    let asked = greedy.len() / MAPHASH_LEN;
    assert_eq!(
        asked, COLLISION_GUARD_SIZE,
        "scene: we request the whole band"
    );

    let act = sender.on_request(&ResourceReq {
        wants_more_hashmap: false,
        last_map_hash: None,
        hash: sender.hash.clone(),
        requested_hashes: greedy,
    });
    assert!(
        act.parts.len() <= WINDOW_MAX,
        "answer of {} parts to request {asked}: window {WINDOW_MAX} did not hold",
        act.parts.len()
    );
    assert_eq!(
        act.parts.len(),
        WINDOW_MAX,
        "and it must be exactly the window: less would mean the scene did not reach the ceiling"
    );
    // Discriminator: before the fix the same request pulled the whole band. The check
    // is compile-time — the quantities are constant, and an arm without the inequality
    // would guard nothing.
    const _: () = assert!(COLLISION_GUARD_SIZE > WINDOW_MAX);
}

/// A sender that has handed out ALL parts (`AWAITING_PROOF`), with a knock cap
/// `cap`. One part (payload < SDU) — a `map_hash` collision is impossible,
/// so `resource_random` is fixed.
fn sender_awaiting_proof(cap: u32) -> ResourceSender {
    use min_packet::resource::ResourceAdvertisement;
    let payload: Vec<u8> = (0..300u32).map(|x| (x % 251) as u8).collect();
    let (mut sender, adv) = ResourceSender::new(
        &payload,
        &payload,
        false,
        &[0xA1, 0xA2, 0xA3, 0xA4],
        &[0x11, 0x5A, 0xC3, 0x0F],
        crate::consts::SDU,
        None,
        identity,
    )
    .expect("sender::new");
    sender.set_proof_knock_cap(cap);
    let wire = ResourceAdvertisement::unpack(&adv.pack(0)).expect("unpack adv");
    let mut rx = ResourceReceiver::accept(&wire, crate::consts::SDU).expect("accept");
    let req = unpack_resource_req(&rx.take_request().expect("first REQ")).expect("decode REQ");
    let act = sender.on_request(&req);
    assert!(act.awaiting_proof, "one part ⇒ AWAITING_PROOF immediately");
    sender
}

/// `PKT-F1`: the cost of a lost `RESOURCE_PRF` — and the fact that knocking does not change it.
///
/// The pin is on a NUMBER, not on "long": with a driver whose period is
/// `Resource.WATCHDOG_MAX_SLEEP` (1 s), a sender that has handed out all parts
/// declares failure at **174 s**. All that time the receiver ALREADY holds
/// the data.
///
/// ⚠️ The number is recounted, not adjusted: before `RES-SENDER-WINDOWS-
/// CONSTANT-TOO` the silence windows were constant and gave
/// `(MAX_RETRIES+1) * PART_RTX_TIMEOUT` = 102 s; now each next one is
/// longer by `PER_RETRY_DELAY`, and the continuous ideal is `102 + MAX_EXTRA_WAIT`
/// = 170 s. The measured 174 s is the ideal plus rounding to the driver's
/// grid: the deadlines of odd attempts fall on half a second, while the tick
/// runs once a second. Therefore the pin is double: a literal tripwire and the frame
/// `[ideal, ideal + MAX_RETRIES * WATCHDOG_MAX_SLEEP)`, which explains the
/// difference. The earlier estimate said "≈96 s" = `MAX_RETRIES * PART_RTX_TIMEOUT`, without
/// the first window.
///
/// The second half of the test is the counterfactual invariant: knocks ride INSIDE the same
/// silence windows, so the failure moment must coincide with the `cap = 0` arm.
/// If they diverge, the "enabled vs disabled" measurement would be measuring two
/// changes at once.
#[test]
fn knocks_ride_inside_the_same_silence_windows() {
    /// The failure second and the number of knocks on the way, with a tick once a second.
    fn death_at(cap: u32) -> (f64, usize) {
        let mut sender = sender_awaiting_proof(cap);
        let mut knocks = 0usize;
        let mut now = 0.0f64;
        for _ in 0..1000 {
            match sender.tick(now) {
                TxTick::Failed => return (now, knocks),
                TxTick::KnockProof(part) => {
                    assert!(!part.is_empty(), "a knock is a part, not a dummy");
                    knocks += 1;
                }
                TxTick::Readvertise => panic!("in AWAITING_PROOF a repeated ADV is pointless"),
                TxTick::Idle => {}
            }
            now += crate::consts::WATCHDOG_MAX_SLEEP;
        }
        panic!("the sender did not fail within 1000 ticks");
    }

    let (off_at, off_knocks) = death_at(0);
    let (on_at, on_knocks) = death_at(crate::consts::MAX_PROOF_KNOCKS);

    assert_eq!(
        off_knocks, 0,
        "cap=0 — the mechanism is absent entirely (counterfactual)"
    );
    assert_eq!(
        on_knocks,
        crate::consts::MAX_PROOF_KNOCKS as usize,
        "knocks exactly at the ceiling"
    );
    assert_eq!(
        on_at, off_at,
        "a knock must not shift the moment of refusal — otherwise the measurement measures two edits"
    );
    let ideal =
        crate::consts::PART_RTX_TIMEOUT * (MAX_RETRIES + 1) as f64 + crate::consts::MAX_EXTRA_WAIT;
    assert_eq!(
        ideal, 170.0,
        "continuous ideal: silence windows plus their rollback"
    );
    assert_eq!(
        off_at, 174.0,
        "the cost of a one-off proof on the driver grid"
    );
    assert!(
        ideal <= off_at && off_at < ideal + MAX_RETRIES as f64 * crate::consts::WATCHDOG_MAX_SLEEP,
        "{off_at} must be the ideal {ideal} plus rounding to the grid, no more"
    );
}

/// `PKT-F1`: the knock is the LAST part, and it is the same from knock to
/// knock. The receiver side rests on exactly this: it keeps the `map_hash`
/// of exactly one part, not the whole map.
#[test]
fn knock_is_always_the_last_part() {
    let mut sender = sender_awaiting_proof(crate::consts::MAX_PROOF_KNOCKS);
    let expected = sender.parts.last().expect("part is present").data.clone();
    let mut now = 0.0f64;
    let mut seen = 0usize;
    while seen < crate::consts::MAX_PROOF_KNOCKS as usize {
        if let TxTick::KnockProof(part) = sender.tick(now) {
            assert_eq!(part, expected, "knocking with the last part");
            seen += 1;
        }
        now += crate::consts::WATCHDOG_MAX_SLEEP;
        assert!(now < 1000.0, "knocks did not arrive");
    }
}

/// `RES-SENDER-WINDOWS-CONSTANT-TOO`: the SENDER's silence windows grow —
/// like the receiver's (`RES-RETRY-NO-BACKOFF`, `receiver.rs:883`).
///
/// The measurement is on the MECHANISM (the length of each window), not on the total
/// failure moment: the total also depends on the driver's grid, and a red arm
/// on it would not tell "the windows do not grow" from "the tick is coarser than the window".
/// The `PKT-F1` knocks here are just an observable mark of the window start: they
/// ride INSIDE the silence windows and have no timers of their own.
///
/// BEFORE the fix all three windows were `PART_RTX_TIMEOUT` = 6.0 s;
/// AFTER — 6.5 / 7.0 / 7.5 s.
#[test]
fn sender_silence_windows_back_off_like_the_receiver() {
    /// Driver step. It divides both [`crate::consts::PART_RTX_TIMEOUT`] (6.0) and
    /// [`crate::consts::PER_RETRY_DELAY`] (0.5) ⇒ the tick lands exactly on
    /// the deadline, and the measurement does not depend on the grid.
    const STEP: f64 = 0.5;

    let mut sender = sender_awaiting_proof(crate::consts::MAX_PROOF_KNOCKS);
    let mut knock_at: Vec<f64> = Vec::new();
    let mut now = 0.0f64;
    let mut ticks = 0usize;
    while knock_at.len() < crate::consts::MAX_PROOF_KNOCKS as usize {
        if let TxTick::KnockProof(_) = sender.tick(now) {
            knock_at.push(now);
        }
        now += STEP;
        ticks += 1;
        assert!(
            ticks < 1000,
            "the sender did not knock out within 1000 ticks"
        );
    }
    assert_eq!(
        knock_at.len(),
        crate::consts::MAX_PROOF_KNOCKS as usize,
        "execution note: marks removed {} over {ticks} ticks",
        knock_at.len()
    );

    let windows: Vec<f64> = knock_at.windows(2).map(|w| w[1] - w[0]).collect();
    let expected: Vec<f64> = (1..crate::consts::MAX_PROOF_KNOCKS)
        .map(|r| crate::consts::PART_RTX_TIMEOUT + crate::consts::retry_extra_wait(r))
        .collect();
    assert_eq!(
        windows, expected,
        "each next window is longer than the previous one by PER_RETRY_DELAY"
    );
    // Control: constant windows would give exactly [6.0, 6.0, 6.0] — the arm
    // must tell them apart, otherwise it would be green before the fix too.
    assert_ne!(
        windows,
        vec![crate::consts::PART_RTX_TIMEOUT; windows.len()],
        "discriminator alive: windows are not constant"
    );
}

/// TASK-378: a sender nobody has asked yet, and the advertisement times of a
/// silent peer: each `Readvertise` and the tick of `Failed`, ticking every
/// 0.25 s.
fn advertised_sender_silence(cap: Option<u32>) -> (Vec<f64>, f64) {
    const STEP: f64 = 0.25;
    let payload: Vec<u8> = (0..300u32).map(|x| (x % 251) as u8).collect();
    let (mut sender, _adv) = (0u8..16)
        .find_map(|seed| {
            ResourceSender::new(
                &payload,
                &payload,
                false,
                &[0xA1, 0xA2, 0xA3, 0xA4],
                &[seed, 0x5A, 0xC3, 0x0F],
                crate::consts::SDU,
                None,
                identity,
            )
            .ok()
        })
        .expect("collision-free sender");
    if let Some(cap) = cap {
        sender.set_adv_retry_cap(cap);
    }
    let mut readvertised = Vec::new();
    let mut now = 0.0f64;
    for _ in 0..4000 {
        match sender.tick(now) {
            TxTick::Failed => return (readvertised, now),
            TxTick::Readvertise => readvertised.push(now),
            TxTick::Idle => {}
            TxTick::KnockProof(_) => panic!("an unasked sender has nothing to knock with"),
        }
        now += STEP;
    }
    panic!("the sender did not fail within 4000 ticks");
}

/// TASK-378: an ordinary transfer gives up its advertisement exactly as
/// before — `MAX_ADV_RETRIES` repeats at a constant window, as `Resource.py`
/// does — whatever an upgrade raises its own cap to.
#[test]
fn an_ordinary_sender_gives_up_after_the_rns_advertisement_retries() {
    let (repeats, failed_at) = advertised_sender_silence(None);
    assert_eq!(repeats.len(), crate::consts::MAX_ADV_RETRIES as usize);
    let windows: Vec<f64> = repeats.windows(2).map(|w| w[1] - w[0]).collect();
    assert!(
        windows
            .iter()
            .all(|w| *w == crate::consts::PART_RTX_TIMEOUT),
        "constant windows: {windows:?}"
    );
    assert_eq!(
        failed_at - repeats[repeats.len() - 1],
        crate::consts::PART_RTX_TIMEOUT
    );
}

/// TASK-378: a raised cap keeps the advertisement going past the RNS four,
/// and each window past them backs off by `retry_extra_wait`, like the
/// transfer's own silence windows; the first four stay constant.
#[test]
fn a_raised_advertisement_cap_backs_off_past_the_rns_retries() {
    let cap = crate::consts::MAX_RETRIES;
    let (repeats, failed_at) = advertised_sender_silence(Some(cap));
    assert_eq!(repeats.len(), cap as usize);
    let mut marks = repeats.clone();
    marks.push(failed_at);
    let windows: Vec<f64> = marks.windows(2).map(|w| w[1] - w[0]).collect();
    let expected: Vec<f64> = (1..=cap)
        .map(|n| {
            let extra = if n > crate::consts::MAX_ADV_RETRIES {
                crate::consts::retry_extra_wait(n)
            } else {
                0.0
            };
            crate::consts::PART_RTX_TIMEOUT + extra
        })
        .collect();
    assert_eq!(windows, expected);
}

/// TASK-464: `stats` counts the parts and every serve past a part's first.
/// The control is the first request, which serves without a resend.
#[test]
fn stats_count_parts_and_resends() {
    let (mut sender, mut rx) = multipart_scene();
    let req = unpack_resource_req(&rx.take_request().expect("first REQ")).expect("decode REQ");
    let served = sender.on_request(&req).parts.len();
    assert!(served > 0, "the first REQ serves parts");
    let first = sender.stats();
    assert!(first.parts > served, "{first:?}");
    assert_eq!(first.resends, 0, "{first:?}");
    let again = sender.on_request(&req).parts.len();
    assert_eq!(sender.stats().resends, again as u64);
    assert_eq!(again, served, "the replay serves the same parts once more");
}
