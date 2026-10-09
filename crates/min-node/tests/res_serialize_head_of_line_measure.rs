// SPDX-License-Identifier: Apache-2.0
//! `RES-OUTGOING-NOT-SERIALIZED` measurement (not a permanent regression test):
//! the direct price of head-of-line blocking on `ResourceLinkContext` if one
//! Link ever carries BOTH a large tracked transfer (body/attachment) and a
//! small untracked transfer (a reply shape with a PQ bundle, ANNOUNCE-A3b) —
//! under the lever `min_node::resource_session::set_serialize_outgoing_measurement`.
//!
//! # Why NOT through `min-sim` (see `crates/min-sim/tests/
//! res_serialize_contention_sim.rs`, diagnostics there as well)
//!
//! A run of the full `min-sim` scene with the first contact of two nodes showed: the ADV
//! of the bundle reply (`ANNOUNCE-A3b`, `start_send_untracked`) and the ADV of the LXMF body
//! (`start_send_tracked`/`via_resource`) NEVER share one
//! `ResourceLinkContext` at first contact — architecturally. The bundle fetch
//! opens its OWN separate "classic" Link (`node.rs`, doc of
//! `initiate_bundle_pull`: "chicken-and-egg does not create" — ML-KEM/ratchet are not yet
//! there, and the body travels over a ratchet session, for which the bundle is precisely needed).
//! Link IDs are cryptographically distinct (each handshake's ephemeral keys),
//! so `state.resource_links.get_mut(&link_id)` in the A3b handler
//! (node.rs, ~7259) physically cannot find an rctx with a foreign body inside — on
//! THIS specific path (first contact) the collision from the backlog row is
//! UNREACHABLE; the lever there never fires (in the diagnostics of the sim scene
//! `RES-SERIALIZE` never fired once under `serialize=true`).
//!
//! This does NOT close `RES-OUTGOING-NOT-SERIALIZED` as a whole: `.entry(link_id)
//! .or_insert_with(...)` reuse of ONE Link for SEVERAL outgoing
//! Resources does occur at other sites (`PKT-F12-mtu-policy`
//! node.rs:11114, mail-sync `PKT-F10d G1` node.rs:12508+) — there several
//! tracked/delivery transfers DO share one `outgoing`. This file
//! measures precisely THAT form of collision directly on `ResourceLinkContext` — at
//! the same layer the code sees it, without racing for whether `min-sim` will assemble
//! a scene where two real Link handshakes coincide by `link_id` (they never
//! coincide — the id is ephemeral).
//!
//! # Method
//! One `ResourceLinkContext` (`a`, Initiator) holds BOTH transfers to `b`
//! (Responder): first the large tracked body (32 KiB, as `PKT-F12-mtu-policy`
//! really runs attachments), then — right after it, WITHOUT waiting — a small
//! untracked message (300 B, the same order of magnitude as the real reply
//! A3b: the scene `res_serialize_contention_sim.rs` measured the bundle-reply ADV at
//! 191–468 B). It is run until BOTH sides are assembled on `b`; `step` is a synthetic
//! counter of packet exchanges (not virtual ms — the comparison of modes
//! is relative; absolute seconds mean nothing here).
#![allow(clippy::print_stdout)]

use min_node::events::LinkRole;
use min_node::resource_session::{
    set_serialize_outgoing_measurement, OutPacket, ResourceLinkContext,
};
use std::collections::VecDeque;

const DK: [u8; 64] = [0x91u8; 64];
const LINK_ID: [u8; 16] = [0x2Du8; 16];

/// An incompressible body — as in `resource_budget_is_cumulative.rs`, so that
/// the declared size is not collapsed by bz2 and the transfer really is multi-part.
fn incompressible(len: usize, seed: u32) -> Vec<u8> {
    let mut v = vec![0u8; len];
    let mut s = seed;
    for x in v.iter_mut() {
        s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *x = (s >> 24) as u8;
    }
    v
}

struct Outcome {
    /// Synthetic step at which `b` assembled the small transfer (`None` —
    /// not assembled within `MAX_STEPS`, the scene is broken).
    small_done_at: Option<u32>,
    /// Synthetic step at which `b` assembled the large transfer.
    large_done_at: Option<u32>,
    /// Final step (when both sides fell silent — both transfers converged).
    total_steps: u32,
}

const MAX_STEPS: u32 = 200_000;

fn run(serialize: bool) -> Outcome {
    set_serialize_outgoing_measurement(serialize);
    let mut a = ResourceLinkContext::new(DK, LINK_ID, LinkRole::Initiator);
    let mut b = ResourceLinkContext::new(DK, LINK_ID, LinkRole::Responder);

    let large = incompressible(32_768, 0xA11C_E000);
    let small = incompressible(300, 0xB0DE_11E5);

    // The large tracked transfer goes out first (like an LXMF body on send).
    let adv_large = a
        .start_send_tracked(&large, &[1, 1, 1, 1], &[2, 2, 2, 2], "large".to_string(), 1)
        .expect("start_send_tracked (large)")
        .expect("the large one cannot be deferred — outgoing is empty at the start");

    // The small untracked transfer — RIGHT after it, the same Link, `outgoing` already
    // occupied by the large one. Under `serialize=false` (today) it goes out in parallel
    // (`Some`); under `serialize=true` it is queued (`None`).
    let adv_small_now = a
        .start_send_untracked(&small, &[3, 3, 3, 3], &[4, 4, 4, 4])
        .expect("start_send_untracked (small)");
    assert_eq!(
        adv_small_now.is_none(),
        serialize,
        "queued⇔serialize: with serialize=false the small one must go out at once, with serialize=true it must queue"
    );

    let mut to_b: VecDeque<OutPacket> = VecDeque::from([adv_large]);
    if let Some(adv_small) = adv_small_now {
        to_b.push_back(adv_small);
    }
    let mut to_a: VecDeque<OutPacket> = VecDeque::new();

    let mut small_done_at = None;
    let mut large_done_at = None;
    let mut step = 0u32;
    let now = || 0.0f64; // synthetic clock — see the file's doc

    loop {
        if step >= MAX_STEPS {
            panic!("the scene did not converge in {MAX_STEPS} steps (serialize={serialize})");
        }
        step += 1;

        let mut progressed = false;
        if let Some((ctx, p)) = to_b.pop_front() {
            progressed = true;
            let r = b.on_link_packet(ctx, &p, now());
            if let Some(data) = r.completed_lxmf {
                if data.len() == small.len() && small_done_at.is_none() {
                    small_done_at = Some(step);
                } else if data.len() == large.len() && large_done_at.is_none() {
                    large_done_at = Some(step);
                }
            }
            to_a.extend(r.sends);
        }
        if let Some((ctx, p)) = to_a.pop_front() {
            progressed = true;
            let r = a.on_link_packet(ctx, &p, now());
            to_b.extend(r.sends);
        }

        // Tick both sides each step — only here does a deferred transfer under serialize
        // get re-launched (`ResourceLinkContext::tick`).
        let ta = a.tick(now());
        let tb = b.tick(now());
        if !ta.sends.is_empty() || !tb.sends.is_empty() {
            progressed = true;
        }
        to_b.extend(ta.sends);
        to_a.extend(tb.sends);

        if small_done_at.is_some() && large_done_at.is_some() && to_a.is_empty() && to_b.is_empty()
        {
            break;
        }
        if !progressed && to_a.is_empty() && to_b.is_empty() {
            // Both queues are empty and the tick gave nothing — the scene stalled. If both
            // transfers are already assembled, this is the normal completion (the check above
            // should have caught it first); otherwise — a hang.
            if small_done_at.is_none() || large_done_at.is_none() {
                panic!(
                    "the exchange stalled (step={step}): small_done={:?} large_done={:?} (serialize={serialize})",
                    small_done_at, large_done_at
                );
            }
            break;
        }
    }

    set_serialize_outgoing_measurement(false);
    Outcome {
        small_done_at,
        large_done_at,
        total_steps: step,
    }
}

/// The `RES-OUTGOING-NOT-SERIALIZED` measurement itself: the price of head-of-line
/// blocking for a small transfer queued behind a large one on
/// ONE Link. No verdict is issued — the numbers are for the decision
/// (`RES-OUTGOING-NOT-SERIALIZED`).
#[test]
fn measure_small_send_queued_behind_large_send() {
    let parallel = run(false);
    let serialize = run(true);

    println!("=== RES-OUTGOING-NOT-SERIALIZED: head-of-line на ResourceLinkContext ===");
    println!(
        "parallel (сегодня, рычаг off):  small_done_at={:?} large_done_at={:?} total_steps={}",
        parallel.small_done_at, parallel.large_done_at, parallel.total_steps
    );
    println!(
        "serialize N=1 (рычаг on):       small_done_at={:?} large_done_at={:?} total_steps={}",
        serialize.small_done_at, serialize.large_done_at, serialize.total_steps
    );
    if let (Some(sp), Some(ss)) = (parallel.small_done_at, serialize.small_done_at) {
        println!(
            "малая передача (форма PQ-бандл-ответа): под serialize собралась позже на {} шагов ({sp} → {ss})",
            ss.saturating_sub(sp)
        );
    }
    if let (Some(lp), Some(ls)) = (parallel.large_done_at, serialize.large_done_at) {
        println!(
            "большая передача (тело): под serialize собралась {} на {} шагов ({lp} → {ls})",
            if ls <= lp {
                "раньше/так же"
            } else {
                "позже"
            },
            ls.abs_diff(lp)
        );
    }
    println!(
        "суммарный обмен до сборки ОБЕИХ: parallel={} шагов, serialize={} шагов (Δ={})",
        parallel.total_steps,
        serialize.total_steps,
        serialize.total_steps as i64 - parallel.total_steps as i64
    );

    assert!(
        parallel.small_done_at.is_some() && parallel.large_done_at.is_some(),
        "parallel: both transfers must assemble"
    );
    assert!(
        serialize.small_done_at.is_some() && serialize.large_done_at.is_some(),
        "serialize: both transfers must assemble (regression safety: the queue must not lose a transfer)"
    );
}
