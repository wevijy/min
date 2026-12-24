// SPDX-License-Identifier: Apache-2.0
//! `RES-OUTGOING-NOT-SERIALIZED` measurement (not a permanent regression test):
//! a check on a realistic min-sim scene: does the "first contact"
//! of two nodes" (LXMF body 32 KB + counter pull of the PQ bundle) reproduce the very
//! collision the backlog line fears: a large tracked transfer and
//! a small untracked reply (`start_send_untracked`, ANNOUNCE-A3b) on ONE
//! `ResourceLinkContext`.
//!
//! # Result: NEGATIVE, and that by itself is a measurement
//!
//! No: at first contact the collision is NOT reproduced, because the body and
//! the bundle reply travel over DIFFERENT Links. `dump_full_causal_order_diagnostic`
//! prints the full chronology: it shows node 0 raises Link 0→1 for
//! its body; node 1, not knowing node 0, raises ITS OWN separate Link 1→0
//! for the bundle request (`initiate_bundle_pull` → "raise a classic Link",
//! `crates/min-node/src/node.rs` doc at `ANNOUNCE-A3b`: "chicken-and-egg does not
//! create" — ML-KEM/ratchet for the body are not ready yet, and the bundle carries exactly them
//! ). The Link ID is a hash of the ephemeral handshake keys; two different
//! handshakes will NEVER match it. The reply to PqBundleReq
//! (`state.resource_links.get_mut(&link_id)`, node.rs ~7259) looks up the rctx by
//! link_id on which the request ARRIVED, i.e. by node 1's Link, where the body
//! is absent and never will be. The lever `set_serialize_outgoing_measurement` in
//! `measure_serialize_outgoing_head_of_line_cost` below honestly does NOT fire
//! even once (the numbers differ by units of ms: round-alignment jitter,
//! not an effect of the lever): node 0's `outgoing` on the bundle-reply Link is always empty,
//! because the body was never there.
//!
//! The direct measurement of the collision's cost is not here: `.entry(link_id)
//! `.or_insert_with(...)` reuse of ONE Link by several outgoing
//! Resources really happens at other sites (`PKT-F12-mtu-policy`,
//! mail-sync `PKT-F10d G1`): there several tracked/delivery transfers share
//! one `outgoing`. This form is measured directly on `ResourceLinkContext`,
//! with no race over whether the Link IDs of two independent handshakes match (they do not
//! match): `crates/min-node/tests/res_serialize_head_of_line_measure.rs`.
//! The numbers from there: under `serialize=true` a small transfer that joined the queue
//! behind a large one waits almost until the end of the large one (step 7 →
//! 84 of 84 at `serialize=false`/`true` respectively, a synthetic
//! exchange scale): that is, the head-of-line blocking cost that the
//! backlog line fears is real on a PATH where the Link is really shared, just NOT
//! on the "first contact + bundle" path.
//!
//! Printing to stdout is the purpose of the file (a measurement bench, run by hand:
//! `cargo test -p min-sim --test res_serialize_contention_sim -- --ignored --nocapture
//! --test-threads=1`). The two printing tests are `#[ignore]` (TASK-307 T-2):
//! they check nothing, and the gate only paid for their runs. `--test-threads=1` is mandatory: the lever is a process-wide
//! `AtomicBool` (see the doc of `set_serialize_outgoing_measurement`: global
//! on purpose, not a field on 12 constructors in `node.rs`), and a parallel test
//! in this same binary would read someone else's mode.
#![allow(clippy::print_stdout)]

use min_node::resource_session::set_serialize_outgoing_measurement;
use min_sim::{
    load_scenario_str, run_once, PktCtx, PktOutcome, RunOnceArgs, TraceEvent, TraceLevel,
};

const SCENARIO: &str = include_str!("../scenarios/res_serialize_contention.toml");

struct ModeResult {
    /// `t` (virtual ms) of all ARRIVED `ResourceAdv` 0→1, ascending: one from
    /// the body, one from the bundle reply, but on DIFFERENT Links (see the file doc):
    /// from the fact itself, "which one in order", membership cannot be restored,
    /// so it is printed as raw numbers.
    adv_0_to_1_ms: Vec<u64>,
    /// Node 0's re-advertisements: an arrived ADV that repeats a transfer.
    readvertised_0: u64,
    /// How many times node 1 requested someone else's bundle: the scene must give 1.
    bundle_pulls: u64,
    /// Median e2e latency of the workload message (body), virtual ms.
    p50_ms: Option<u64>,
    delivered: u64,
    sent: u64,
}

fn run_mode(serialize: bool) -> ModeResult {
    set_serialize_outgoing_measurement(serialize);
    let loaded = load_scenario_str(SCENARIO).expect("scenario parses");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    let out = runtime
        .block_on(run_once(RunOnceArgs {
            loaded: &loaded,
            trace: TraceLevel::Packets,
        }))
        .expect("run");
    set_serialize_outgoing_measurement(false);

    let mut adv_0_to_1_ms = Vec::new();
    for rec in &out.trace {
        if let TraceEvent::Pkt {
            from: 0,
            to: 1,
            ctx: Some(PktCtx::ResourceAdv),
            outcome: PktOutcome::Ok,
            ..
        } = &rec.event
        {
            adv_0_to_1_ms.push(rec.t);
        }
    }
    adv_0_to_1_ms.sort_unstable();

    let bundle_pulls = out
        .summary
        .node_metrics
        .iter()
        .map(|m| m.pq_bundle_pull_started)
        .sum();
    let readvertised_0 = out.summary.node_metrics[0].resource_tx_readvertised;
    let e2e = out.summary.e2e;
    ModeResult {
        adv_0_to_1_ms,
        readvertised_0,
        bundle_pulls,
        p50_ms: e2e
            .as_ref()
            .and_then(|e| e.latency.as_ref())
            .map(|l| l.p50_ms),
        delivered: e2e.as_ref().map(|e| e.delivered).unwrap_or(0),
        sent: e2e.as_ref().map(|e| e.sent).unwrap_or(0),
    }
}

/// The scene must reproduce the situation (not the collision itself: see the file doc):
/// exactly one bundle pull (node 1 → node 0), five `ResourceAdv` 0→1
/// (body + PQ-handshake stages over the Link, on different Links). If the scene
/// stops giving this, the numbers below are about a different situation.
///
/// **The number of 0→1 announcements grew 2 → 5, by the decision of 2026-09-15
/// (`RELAY-DOES-NOT-CHECK-MTU`, design R): the PQ handshake over the Link now
/// itself travels via a Resource** (it was one monolithic reply with the bundle, it became
/// several Resource transfers at the handshake stage), not just the body and
/// the final reply with the bundle. The conclusion of the file header ("body and bundle reply
/// travel"
/// over DIFFERENT Links, the collision is NOT reproduced") is not overturned by this growth:
/// `measure_serialize_outgoing_head_of_line_cost` below, re-run on
/// the same scene, gives the same 5 timestamps as at `serialize=false`, and as at
/// `serialize=true`: the lever still does not fire, all five still
/// are on DIFFERENT Links.
///
/// **5 → 7 (`LINK-PQ-DELIVERY-LEGS` step 3, §16.5 D5):** the chat Link now
/// upgrades before its BUNDLE, and its upgrade adds two transfers 0→1 — M1
/// and M3 (M2 goes 1→0, M4 is a raw packet). Counted since then are the
/// advertisements that **arrived**, not those sent: the upgrade shifted every
/// later packet in the medium's loss sequence, and the BUNDLE_REQUEST's ADV
/// became the lost one (`61095 Loss`, re-advertised at `63034`). A lost and
/// re-advertised ADV is one transfer, and which packet the medium drops moves
/// with every packet added ahead of it.
///
/// **Pulls 1 → 0:** M3 of the chat upgrade proves node 0 to node
/// 1, which now keeps that identity, so node 1 no longer pulls node 0's
/// bundle on a Link of its own. The header's finding only gets stronger: on
/// first contact there is no bundle reply left to collide with. The count of
/// arrived ADVs 0→1 stayed seven (measured); why the missing bundle reply did
/// not lower it — the medium's shifted loss sequence, as above — is
/// `UNCONFIRMED`.
///
/// **7 → 6 (TASK-350):** the seventh was the body sent twice — two 468 B
/// ADVs at 64 039 and 64 048 ms. Node 1's announce redrove the queued row to
/// 'now', the session flush sent it and left that deadline, and the delivery
/// tick sent the body again. With the send restarting the ACK window the
/// body goes once; the scene's bytes fell 131 845 → 90 836.
///
/// **Six arrivals → five transfers (`BLE-CROWD-COLLISIONS`):** one of the six
/// was a re-advertisement — node 0's `resource_tx_readvertised = 1`, a second
/// 187 B ADV at 61 052 ms. With the self-announce shifted the scene's timing
/// moved and no ADV is repeated: five arrivals, no re-advertisement. The
/// counterfactual arm (shift set to zero, same binary) gave the old six and
/// the one re-advertisement back. Counted since then are transfers — arrived
/// ADVs minus re-advertisements, five in both arms — so which packet the
/// timing makes repeat no longer moves the number.
///
/// **5 → 4 (TASK-366):** the handshake no longer carries a PQXDH of its own,
/// so BUNDLE_REQUEST is 41 B and goes as one raw packet, not a Resource. The
/// four left are the body, the WELCOME and the upgrade's M1 and M3 (arrived
/// at 60 173, 60 676, 62 492 and 63 039 ms, none re-advertised).
///
/// **TCP → BLE addresses (TASK-772):** on BLE addresses seed 9 loses node
/// 1's RESPONSE_AND_KP, and the recovery used to add a copy of the WELCOME
/// (TASK-754). With a stage that crossed the other side's in flight no
/// longer answered, the recovery costs no copy, and the count is four here
/// as on TCP addresses (60 174, 61 811, 63 575 and 67 039 ms, none
/// re-advertised).
#[test]
fn scene_reproduces_first_contact_traffic() {
    let r = run_mode(false);
    assert_eq!(
        r.bundle_pulls, 0,
        "TASK-149: M3 proves node 0 to node 1, so no bundle pull is expected; the scene gave {}",
        r.bundle_pulls
    );
    let transfers = r.adv_0_to_1_ms.len() as u64 - r.readvertised_0;
    assert_eq!(
        transfers,
        4,
        "expected exactly four ResourceAdv transfers 0→1 (body + WELCOME + upgrade M1 and M3), but the scene gave {transfers}: arrived {:?}, re-advertised {}",
        r.adv_0_to_1_ms,
        r.readvertised_0
    );
    assert_eq!(
        r.sent, 1,
        "the scene is built for one workload send (period_ms > duration_ms)"
    );
}

/// The scene's `[medium]` as written: BLE timing and loss, BLE addresses.
const MEDIUM_BLE_EDGES: &str = "[medium]\npreset = \"ble\"\nedge_kind = \"ble\"\n";

/// The scene's seed as written.
const SCENE_SEED: &str = "\nseed = 9\n";

/// TASK-793: a seed on which node 1 loses its RESPONSE once.
const LOST_RESPONSE_SEED: &str = "\nseed = 9\n";

/// TASK-754 → TASK-772: on BLE addresses seed 9 loses node 1's
/// RESPONSE_AND_KP (425 B, `Loss` at 62 252 ms), and the recovery must not
/// send the WELCOME twice. (The name is TASK-754's, whose criterion names
/// this test; what it pins has turned over.) The copy came from two
/// stages that crossed the other side's in flight (a probe on the
/// registry's clock, TASK-772 notes):
///
/// 1. node 1's RESPONSE timer re-sent the RESPONSE (arrived 63 541 ms), and
///    node 0's BUNDLE_REQUEST retransmit, sent before that could arrive,
///    was answered 34 ms later with the stored RESPONSE (63 570 ms);
/// 2. node 0 took the first RESPONSE, sent its WELCOME (ADV 183 B at
///    63 577 ms), and read the second one, which left node 1 before the
///    WELCOME could reach it, as "the peer has no WELCOME" (SIM-FIND-6):
///    a second WELCOME Resource of the same size (63 606 ms).
///
/// Now a copy that lands inside the stage's retransmit window is not
/// answered. The test goes red if the copy comes back, or if the loss
/// draw moves off the RESPONSE (then the scene no longer exercises the
/// recovery: re-trace with `dump_full_causal_order_diagnostic`).
///
/// TASK-793 (the Resource window doubles until the first loss) moved the
/// loss draw: on seed 9 node 1 loses no ratchet packet any more. Over
/// seeds 1-60 two lose node 1's 425 B RESPONSE once (22 at 63 795 ms, 45
/// at 61 442 ms); this test runs the scene on seed 22, the rest of the
/// file stays on 9.
///
/// TASK-871 (a clock after the nearby exchange) moved it again: over seeds
/// 1-60 six lose that RESPONSE once (9, 16, 24, 30, 55, 58); this test runs
/// on 9 (62 102 ms). On 16 a second loss makes the RESPONSE come twice.
#[test]
fn ble_addresses_add_a_welcome_copy_after_a_lost_response() {
    assert_eq!(SCENARIO.matches(MEDIUM_BLE_EDGES).count(), 1);
    assert_eq!(SCENARIO.matches(SCENE_SEED).count(), 1);
    let scenario = SCENARIO.replace(SCENE_SEED, LOST_RESPONSE_SEED);
    set_serialize_outgoing_measurement(false);
    let loaded = load_scenario_str(&scenario).expect("scenario parses");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    let out = runtime
        .block_on(run_once(RunOnceArgs {
            loaded: &loaded,
            trace: TraceLevel::Packets,
        }))
        .expect("run");

    // (t, bytes) of the arrived ADVs 0→1; t of node 1's ratchet packets.
    let mut adv = Vec::new();
    let mut ratchet_lost = Vec::new();
    let mut ratchet_arrived = Vec::new();
    for rec in &out.trace {
        match &rec.event {
            TraceEvent::Pkt {
                from: 0,
                to: 1,
                ctx: Some(PktCtx::ResourceAdv),
                outcome: PktOutcome::Ok,
                bytes,
                ..
            } => adv.push((rec.t, *bytes)),
            TraceEvent::Pkt {
                from: 1,
                to: 0,
                ctx: Some(PktCtx::Ratchet),
                outcome,
                ..
            } => match outcome {
                PktOutcome::Ok => ratchet_arrived.push(rec.t),
                _ => ratchet_lost.push(rec.t),
            },
            _ => {}
        }
    }
    adv.sort_unstable();
    assert_eq!(
        ratchet_lost.len(),
        1,
        "the scene must lose one ratchet packet of node 1 (its RESPONSE), \
         or it no longer exercises the recovery: lost {ratchet_lost:?}"
    );
    let lost = ratchet_lost[0];
    let copies: Vec<_> = adv
        .windows(2)
        .filter(|w| w[0].1 == w[1].1 && w[0].0 > lost)
        .collect();
    assert!(
        copies.is_empty(),
        "a same-size pair of ADVs after the loss at {lost} ms is a WELCOME copy: {adv:?}"
    );
    let welcome = adv
        .iter()
        .find(|(t, _)| *t > lost)
        .expect("a WELCOME after the loss")
        .0;
    let answers = ratchet_arrived
        .iter()
        .filter(|t| (lost..welcome).contains(t))
        .count();
    assert_eq!(
        answers, 1,
        "expected one RESPONSE between the loss at {lost} ms and the WELCOME at \
         {welcome} ms: arrived {ratchet_arrived:?}"
    );
}

/// Chronology of Resource*/PqBundleReq/Ratchet/LinkRequest events: the direct
/// proof of the file's finding: the body's `ResourceAdv` and the bundle's `ResourceAdv`
/// travel over different Links (visible from the `LinkRequest`/`LinkProof` pair BEFORE
/// each: two independent handshakes, 0→1 and 1→0).
#[test]
#[ignore = "measurement of closed TASK-25: cargo test -p min-sim --test res_serialize_contention_sim -- --ignored --nocapture --test-threads=1"]
fn dump_full_causal_order_diagnostic() {
    set_serialize_outgoing_measurement(false);
    let loaded = load_scenario_str(SCENARIO).expect("scenario parses");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    let out = runtime
        .block_on(run_once(RunOnceArgs {
            loaded: &loaded,
            trace: TraceLevel::Packets,
        }))
        .expect("run");
    println!("=== full timeline (parallel/default) ===");
    for rec in &out.trace {
        if let TraceEvent::Pkt {
            from,
            to,
            bytes,
            outcome,
            ctx: Some(ctx),
            ..
        } = &rec.event
        {
            // ResourcePart/ResourceHmu/Announce: bulk noise (dozens
            // pieces for a 76-part body / 5 s self-announce), they do not settle the causal
            // picture.
            if matches!(
                ctx,
                PktCtx::ResourcePart | PktCtx::ResourceHmu | PktCtx::Announce
            ) {
                continue;
            }
            println!(
                "t={:>7} {}→{} {:>5}B {:?} ctx={:?}",
                rec.t, from, to, bytes, outcome, ctx
            );
        }
    }
}

/// `RES-OUTGOING-NOT-SERIALIZED` the measurement itself: run BOTH modes on
/// an identical scene. The expected (and found) result: the numbers do NOT
/// diverge: see the file doc for why this is a correct negative result,
/// not a broken lever. The verdict "which mode is better" is not given here:
/// the decision belongs to the user (`RES-OUTGOING-NOT-SERIALIZED`).
#[test]
#[ignore = "measurement of closed TASK-25: cargo test -p min-sim --test res_serialize_contention_sim -- --ignored --nocapture --test-threads=1"]
fn measure_serialize_outgoing_head_of_line_cost() {
    let parallel = run_mode(false);
    let serialize = run_mode(true);

    println!("=== RES-OUTGOING-NOT-SERIALIZED measurement (first contact) ===");
    println!(
        "parallel (today, lever off):  ADV 0→1 = {:?} ms; body delivered={}/{} p50={:?} ms",
        parallel.adv_0_to_1_ms, parallel.delivered, parallel.sent, parallel.p50_ms
    );
    println!(
        "serialize N=1 (lever on):       ADV 0→1 = {:?} ms; body delivered={}/{} p50={:?} ms",
        serialize.adv_0_to_1_ms, serialize.delivered, serialize.sent, serialize.p50_ms
    );
    println!(
        "expectation: the numbers MATCH (± jitter) — body and bundle reply on different Links, \
         the lever cannot work here (see the file doc and \
         crates/min-node/tests/res_serialize_head_of_line_measure.rs for the direct measurement)"
    );
}
