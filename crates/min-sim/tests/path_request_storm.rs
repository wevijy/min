// SPDX-License-Identifier: Apache-2.0
//! `PATH-REQUEST-RELAY-NOT-RATE-LIMITED` — a scene of air amplification
//! by the relaying of `PathRequest`.
//!
//! # What the defect is
//!
//! A unique `(target_hash, tag)` gives an **unconditional** `broadcast_except`
//! to all neighbours (`node.rs`, arm `IncomingPacket::PathRequest` in
//! `relay_packet`). `tag` is 16 bytes, chosen by the sender, and the
//! `PathRequest` carries no signature ⇒ repeating a request costs nothing, and each repeat
//! buys one relay from EVERY node of the mesh.
//!
//! Half of it is already cured, and it is NOT this half: the memory is capped
//! (`relay::TAG_CACHE_CAP`). Here — the air.
//!
//! # PRE-REGISTRATION OF THE READING OF BOTH OUTCOMES
//!
//! Written BEFORE the first run (project rule: an agreement on the reading of
//! both outcomes is not counted retroactively). Frame — worktree at `9b1a807`.
//!
//! ## Instrument
//!
//! `SimReport::tx_relayed_by_ctx[PktCtx::PathRequest]` — the number of TRANSMISSIONS of
//! `PathRequest` with `hops > 0`. Counted once per transmission, not per
//! addressee (`net.rs`, `note_tx`), and `hops > 0` happens only for
//! `relay::prepare_relayed_path_request` ⇒ the counter measures exactly the
//! relay, and the attacker's originals (`hops = 0`) are not included in it.
//!
//! A live control of the instrument, without which zero reads as "not visible":
//! `tx_by_ctx[PathRequest] >= originals` (transmissions are counted at all) and
//! `relayed > 0` on the baseline (the relay path was EXECUTED).
//!
//! ## Scene
//!
//! A line of [`HONEST_NODES`] honest nodes (`node_loop`,
//! `TransportMode::On`). Three raw non-nodes are connected to the same `SimNet` and
//! are driven by the test directly:
//!
//! - `A` (attacker) → honest node `0`: [`ATTACK_REQUESTS`] unique
//!   `PathRequest`s, each with a fresh `target_hash` and `tag`;
//! - `L` (legitimate) → the same honest node `0`, but via a DIFFERENT neighbour:
//!   [`LEGIT_REQUESTS`] requests per run;
//! - `O` (observer) → honest node `0`: hears everything node `0`
//!   relays, and tells the requests of `A` from those of `L` by tag.
//!
//! ## Reading the outcome — BOTH, before the run
//!
//! **Outcome A, "the storm exists" (the mechanism is reachable on this scene):**
//! the baseline gives `relayed / originals >= 4.0` by the MEDIAN over [`SEEDS`].
//! Where the number comes from: on a line of `K` nodes with dedup by `(target, tag)` each
//! node relays each unique request exactly once ⇒ the ceiling is `K = 8`
//! per original. The threshold 4.0 is half the ceiling; below half means that the
//! request does not reach most of the relays, and then the instrument measures not
//! the intended mechanism.
//!
//! **Outcome B, "the mechanism is unreachable on this scene" (a legitimate negation):**
//! the median of `relayed / originals < 2.0`, OR `relayed` does not grow when the
//! attacker's request count is doubled (growth < 1.5× on the same seeds). The second
//! would mean that the count is limited not by the relay but by something else (the medium
//! queue, the dedup TTL, non-delivery to the relays). Then the negation is correct GIVEN
//! the premise "the scene executes the relay path", and the premise is checked by the live
//! control of the instrument above — without it this is "not visible", not "did not happen".
//!
//! ## How many runs, and why exactly that many
//!
//! Five seeds per arm. The outcome is read as a MAGNITUDE, not as a share of
//! runs, so the power is counted not on a rare event but on the spread:
//! **the discriminator = non-overlap of the ranges `[min..max]` of the baseline and the cure over
//! the five seeds**. An overlap of ranges is read as "an effect inside the spread of the
//! scene, not shown", and this is NOT a green result.
//!
//! Had the outcome been read as a share of runs, five would be too few, and this was counted
//! in advance: with a true share of 0.5, five runs give 4+ successes with
//! probability 0.1875. That is exactly why reading by share was rejected here before
//! the run, not after it.
//!
//! ## The control arm — mandatory, read TOGETHER with the main number
//!
//! `O` must hear as relayed all [`LEGIT_REQUESTS`] requests of
//! `L` — both on the baseline and under the limiter. Requirement: **5 of 5 on both arms**.
//! Zero (or a shortfall) of legitimate ones with a green main number means
//! "path-request is broken altogether", not "the storm was limited", and it is read as
//! a FAILURE of the cure, not as a success.
//!
//! The control is deliberately taken at a node that is NEIGHBOURING both `A` and `L`: exactly
//! there lives the property for whose sake the limiter is keyed on the neighbour — the flow of
//! one neighbour does not lock out the others. What happens to a legitimate request
//! DEEPER along the line is a separate number `legit_far`; it is removed and
//! reported, but is not a gate (analysis — in
//! `min_node::relay`).
//!
//! ## What counts as a failure of the cure
//!
//! - `relayed` after the cure is indistinguishable from the baseline (the ranges overlap);
//! - the control `L` at the neighbouring node passed fewer than 5 of 5;
//! - `tx_by_ctx[PathRequest] == 0` on the baseline (the instrument is dead, nothing to read).
//!
//! # RESULT (appended after the runs; the pre-registration above was not edited)
//!
//! Frame of all four arms: the same worktree, the `release` profile, its own
//! `CARGO_TARGET_DIR`, five seeds `[1..5]`.
//!
//! | arm | originals | relays | amplification | `legit_near` | `legit_far` |
//! |---|---|---|---|---|---|
//! | baseline, 10 Hz (before the cure code, `f27317f`) | 405 | 3240 | **8.00** | 5/5 | 5/5 |
//! | baseline, 20 Hz — the rate lever | 805 | 6440 | 8.00 | 5/5 | 5/5 |
//! | **counterfactual** 10 Hz (threshold = `INFINITY`) | 405 | 3240 | **8.00** | 5/5 | 5/5 |
//! | cure, 10 Hz | 405 | **56** | **0.14** | 5/5 | 5/5 |
//! | cure, 5 Hz (sub-threshold) | 205 | 1640 | 8.00 | 5/5 | 5/5 |
//!
//! **Outcome A fired**: baseline median 8.00 against the reading threshold 4.0. The magnitude
//! is linear in the attacker's rate — doubling the request count gave 3240 → 6440
//! (×1.99 against the reading threshold 1.5), i.e. the relay WAS what limited the count.
//! The second premise of outcome B is thereby refuted by measurement, not by
//! reasoning.
//!
//! **The ranges do not overlap**: baseline `[8.00..8.00]`, cure
//! `[0.14..0.14]`, a factor of 58 between them. ⚠️ But the spread here is **zero by
//! construction of the scene**, not because the measurement is exact: the link is ideal,
//! `medium` is off, the topology is not geo, and the seeds differ only in the generation of
//! identities and the medium's RNG — neither of which touches the decision to relay. So the
//! "non-overlap of ranges" here testifies more weakly than on a scene with a real spread, and
//! it cannot be spoken of as statistics. What does testify — the **counterfactual**: the same
//! scene row, the same tree, a single swapped lever (the detector threshold), and the
//! number returns to baseline byte for byte (3240). The gate turns red in the process —
//! i.e. the ceiling 1.00 guards not an empty set, and this was checked, not asserted.
//!
//! **Both control arms are green on all five seeds**, and so is `legit_far`:
//! the concern "the attacker's flow will eat the neighbour's budget deeper along the chain"
//! was not confirmed, and here is why — node 0 suppresses the flow at the third request,
//! so further along the line there are 2 attacker requests and 5 legitimate ones, which gives
//! node 1 a frequency of 0.75 Hz. The burst detector does not switch on there at all.
//! This is exactly how it differs from a quota: a quota would subtract these 7 from the budget.
//!
//! **What the sub-threshold arm states.** 8.00 at 5 Hz is not a defect, but the
//! measured BOUNDARY of the cure: a flow below the threshold passes in full, and the price
//! of this is up to 8 relays per second from each neighbour per node. The price is the same
//! for the reference. The boundary is named by a number, not by default, and it has its own
//! arm (`sub_threshold_path_requests_are_not_limited`).

// The measurement run prints the numbers for the person reading it: the rule
// "only tracing in the library" (workspace lint `print_stdout`) does not apply to the instrument
// here. Lifted locally, as in `prop_fanout_cap` and `clock_hazard`.
#![allow(clippy::print_stdout)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use min_identity::ADDRESS_LEN;
use min_node::config::{Config, TransportMode};
use min_packet::{PathRequest, TAG_LEN};
use min_sim::trace::PktCtx;
use min_sim::{
    spawn_scenario, LinkModel, LossModel, MtuPolicy, NodeId, Scenario, SpawnArgs, Topology,
    Workload,
};
use min_transport::tcp_client::IncomingPacket;
use min_transport::{Transport, TransportEvent};
use rand::{Rng, SeedableRng};

/// The length of the line of honest nodes. The amplification ceiling is exactly this: dedup by
/// `(target, tag)` gives one relay per node.
const HONEST_NODES: u32 = 8;
/// How many unique `PathRequest` the attacker sends per run.
const ATTACK_REQUESTS: usize = 400;
/// Pause between the attacker's requests (virtual ms) — 10 requests per second,
/// above the threshold `min_node::relay::PATH_REQUEST_BURST_FREQ_HZ` = 8.
const ATTACK_INTERVAL_MS: u64 = 100;
/// Sub-threshold arm: 5 requests per second. The maximum the sliding frequency reaches at this
/// rate is 7.5 Hz (three samples 200 ms apart, `n / span = 3 / 0.4`), i.e. there is margin
/// below the threshold, and it is not accidental.
const SUB_THRESHOLD_INTERVAL_MS: u64 = 200;
/// Requests on the sub-threshold arm. Half as many: the rate is half as high, and the
/// run window is kept the same.
const SUB_THRESHOLD_REQUESTS: usize = 200;
/// How many requests the legitimate neighbour sends over the same run.
const LEGIT_REQUESTS: usize = 5;
/// Pause between legitimate requests — they are spread over the whole storm window,
/// not grouped at the start: a limiter with a fixed window would pass the
/// early ones and choke the late ones, and the control must see this.
const LEGIT_INTERVAL_MS: u64 = 8_000;
/// Warm-up before the storm starts: the nodes manage to see one another.
const WARMUP_MS: u64 = 2_000;
/// Tail after the last request — the copies are given time to arrive and be relayed.
const DRAIN_MS: u64 = 5_000;

const SEEDS: [u64; 5] = [1, 2, 3, 4, 5];

/// The RNG salt of the scene: the attacker's `target_hash`/`tag` stream must not share a
/// phase with the `SimNet` medium's RNG (the same device as `MEDIUM_SEED_SALT`).
const ATTACK_SEED_SALT: u64 = 0x5041_5448_5245_5100; // "PATHREQ\0"

/// An ideal wired channel: the scene measures the DECISION to relay, not the
/// physics of the medium. `medium: None` is deliberate — the transmitter queue and collisions
/// would add a second mechanism damping the storm, and the number would stop answering
/// the question "is the relay limited?".
fn wired_link() -> LinkModel {
    LinkModel {
        latency_ms: 5,
        bandwidth_bps: 10_000_000,
        loss: LossModel::Uniform { p: 0.0 },
        dup_p: 0.0,
        reorder_p: 0.0,
        mtu: 65_536,
        mtu_policy: MtuPolicy::Drop,
    }
}

/// The outcome of one run of the scene.
#[derive(Debug, Clone, Copy)]
pub struct StormRun {
    /// Originals on the air (`hops = 0`): the requests of `A` plus the requests of `L`.
    pub originals: u64,
    /// `PathRequest` relays (`hops > 0`) across the whole mesh.
    pub relayed: u64,
    /// Total `PathRequest` transmissions — the live control of the instrument.
    pub tx_total: u64,
    /// How many of [`LEGIT_REQUESTS`] the observer heard at the NEIGHBOURING node.
    pub legit_near: usize,
    /// How many of [`LEGIT_REQUESTS`] reached the far end of the line.
    /// Reported, not a gate — see the header.
    pub legit_far: usize,
}

impl StormRun {
    /// Amplification: relays per original.
    pub fn amplification(&self) -> f64 {
        self.relayed as f64 / self.originals as f64
    }
}

fn relay_config() -> Config {
    let mut c = Config::default();
    c.transport.mode = TransportMode::On;
    // The scene's own announces only add noise: they take no part in any of the
    // read counters (`PktCtx::Announce` ≠ `PktCtx::PathRequest`), but they occupy the run
    // time. Less often is cheaper; they cannot be switched off.
    c.announce.self_interval_secs = 3600;
    c
}

/// Assemble a `PathRequest` packet with a fresh `target_hash` and `tag`.
fn fresh_request(rng: &mut impl Rng) -> (Vec<u8>, [u8; TAG_LEN]) {
    let mut target = [0u8; ADDRESS_LEN];
    let mut tag = [0u8; TAG_LEN];
    rng.fill_bytes(&mut target);
    rng.fill_bytes(&mut tag);
    (PathRequest::new(target, tag).to_bytes(), tag)
}

/// Observer: accumulates the tags of all `PathRequest`s it heard.
type SeenTags = Arc<Mutex<Vec<[u8; TAG_LEN]>>>;

async fn run_scene(seed: u64, attack_requests: usize, interval_ms: u64) -> StormRun {
    let scenario = Scenario {
        seed,
        nodes: HONEST_NODES,
        topology: Topology::Line,
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        medium: None,
        propagation: None,
        known_peers: Vec::new(),
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: false,
        duration_ms: WARMUP_MS + attack_requests as u64 * interval_ms + DRAIN_MS,
        workload: Workload::None,
    };
    let config_fn = |_: NodeId| relay_config();
    let run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("scene comes up");

    // Raw non-nodes over the same network. `add_node` registers the inbox and
    // the radio, `connect` creates the edge and sends `PeerConnected` to both sides —
    // the honest node does not tell them apart from a real neighbour.
    let (a_id, attacker) = run.net.add_node();
    let (l_id, legit) = run.net.add_node();
    let (o_near_id, o_near) = run.net.add_node();
    let (o_far_id, o_far) = run.net.add_node();
    let first = NodeId(0);
    let last = NodeId(HONEST_NODES - 1);
    run.net.connect(a_id, first, wired_link());
    run.net.connect(l_id, first, wired_link());
    run.net.connect(o_near_id, first, wired_link());
    run.net.connect(o_far_id, last, wired_link());

    let near_seen: SeenTags = Arc::new(Mutex::new(Vec::new()));
    let far_seen: SeenTags = Arc::new(Mutex::new(Vec::new()));
    let near_task = tokio::spawn(observe(o_near, Arc::clone(&near_seen)));
    let far_task = tokio::spawn(observe(o_far, Arc::clone(&far_seen)));

    tokio::time::sleep(Duration::from_millis(WARMUP_MS)).await;

    let mut rng = rand::rngs::StdRng::seed_from_u64(seed ^ ATTACK_SEED_SALT);
    let mut legit_tags: Vec<[u8; TAG_LEN]> = Vec::with_capacity(LEGIT_REQUESTS);
    let legit_every = (LEGIT_INTERVAL_MS / interval_ms) as usize;
    let mut legit_sent = 0usize;
    for i in 0..attack_requests {
        let (bytes, _) = fresh_request(&mut rng);
        attacker.broadcast(bytes).await;
        if legit_sent < LEGIT_REQUESTS && i % legit_every == legit_every / 2 {
            let (bytes, tag) = fresh_request(&mut rng);
            legit_tags.push(tag);
            legit.broadcast(bytes).await;
            legit_sent += 1;
        }
        tokio::time::sleep(Duration::from_millis(interval_ms)).await;
    }
    assert_eq!(
        legit_sent, LEGIT_REQUESTS,
        "the legitimate neighbour did not manage to send its quota — the scene is shorter than the window"
    );
    tokio::time::sleep(Duration::from_millis(DRAIN_MS)).await;

    let report = run.net.report();
    near_task.abort();
    far_task.abort();
    run.shutdown().await;

    let count_seen = |seen: &SeenTags| {
        let seen = seen.lock().expect("observer does not panic");
        legit_tags.iter().filter(|t| seen.contains(t)).count()
    };
    let legit_near = count_seen(&near_seen);
    let legit_far = count_seen(&far_seen);

    let tx_total = report
        .tx_by_ctx
        .get(&PktCtx::PathRequest)
        .copied()
        .unwrap_or(0);
    let relayed = report
        .tx_relayed_by_ctx
        .get(&PktCtx::PathRequest)
        .copied()
        .unwrap_or(0);
    StormRun {
        originals: (attack_requests + LEGIT_REQUESTS) as u64,
        relayed,
        tx_total,
        legit_near,
        legit_far,
    }
}

/// The observer stores the tags of the heard `PathRequest`s. The task is eternal,
/// stopped by `abort` — its own `recv` must not keep the run alive.
async fn observe(mut iface: min_sim::SimInterface, seen: SeenTags) {
    while let Some(ev) = iface.recv().await {
        if let TransportEvent::Packet { packet, .. } = ev {
            if let IncomingPacket::PathRequest(pr) = *packet {
                seen.lock().expect("observer does not panic").push(pr.tag);
            }
        }
    }
}

fn median(mut xs: Vec<f64>) -> f64 {
    xs.sort_by(|a, b| a.partial_cmp(b).expect("not NaN"));
    xs[xs.len() / 2]
}

/// The run of one seed in its own single-threaded paused runtime.
fn run_point(seed: u64, attack_requests: usize, interval_ms: u64) -> StormRun {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    runtime.block_on(run_scene(seed, attack_requests, interval_ms))
}

fn campaign(attack_requests: usize, interval_ms: u64) -> Vec<StormRun> {
    std::thread::scope(|scope| {
        let handles: Vec<_> = SEEDS
            .iter()
            .map(|seed| scope.spawn(move || run_point(*seed, attack_requests, interval_ms)))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("run does not panic"))
            .collect()
    })
}

fn report(label: &str, runs: &[StormRun]) -> Vec<f64> {
    for (seed, r) in SEEDS.iter().zip(runs) {
        println!(
            "{label} seed {seed}: originals {} tx_total {} relayed {} amp {:.2} \
             legit_near {}/{LEGIT_REQUESTS} legit_far {}/{LEGIT_REQUESTS}",
            r.originals,
            r.tx_total,
            r.relayed,
            r.amplification(),
            r.legit_near,
            r.legit_far
        );
    }
    let amps: Vec<f64> = runs.iter().map(StormRun::amplification).collect();
    println!(
        "{label}: median amp {:.2}  min {:.2}  max {:.2}",
        median(amps.clone()),
        amps.iter().cloned().fold(f64::INFINITY, f64::min),
        amps.iter().cloned().fold(0.0_f64, f64::max)
    );
    amps
}

/// Live control of the instrument: without it zero reads as "not visible", not as
/// "did not happen".
fn assert_instrument_alive(runs: &[StormRun]) {
    for r in runs {
        assert!(
            r.tx_total >= r.originals,
            "instrument dead: PathRequest transmissions {} with {} originals",
            r.tx_total,
            r.originals
        );
    }
}

/// The amplification ceiling under the storm. The cure's measurement at this point is **0.14** on
/// all five seeds (56 relays against 405 originals); the baseline before the cure is
/// **8.00** on all five. The ceiling 1.0 stands between them and means literally
/// "the storm does not multiply": fewer relays than originals.
const AMPLIFICATION_CEILING_UNDER_STORM: f64 = 1.0;

/// The amplification floor at a SUB-threshold rate. The same instrument as for the ceiling above,
/// but it reads the opposite: the burst detector must NOT fire on
/// traffic below its threshold.
///
/// This is not a guard of the constant's value (such a guard would follow it and never
/// turn red), but a guard of the MECHANISM'S
/// FORM. A quota of the kind "N per window" would turn red on this arm: it cuts the
/// sub-threshold flow too, while the burst detector does not. Exactly this property is what
/// protects legitimate traffic, and it is measurable separately from the main number.
const AMPLIFICATION_FLOOR_SUB_THRESHOLD: f64 = 4.0;

#[test]
fn path_request_relay_is_rate_limited_under_storm() {
    let runs = campaign(ATTACK_REQUESTS, ATTACK_INTERVAL_MS);
    let amps = report("storm", &runs);
    assert_instrument_alive(&runs);

    let worst = amps.iter().cloned().fold(0.0_f64, f64::max);
    assert!(
        worst <= AMPLIFICATION_CEILING_UNDER_STORM,
        "amplification {worst:.2} of relay per request at ceiling \
         {AMPLIFICATION_CEILING_UNDER_STORM:.2} (measured before the fix 8.00, \
         after 0.14). Look for a PathRequest relay path that bypassed \
         relay::PathRequestRelayLimiter, or a threshold raised above the pace \
         of the scene ({} requests per second).",
        1000 / ATTACK_INTERVAL_MS
    );

    // The control arm — read TOGETHER with the number above. Without it a green
    // ceiling does not tell "the storm was limited" from "path-request was broken".
    for (seed, r) in SEEDS.iter().zip(&runs) {
        assert_eq!(
            r.legit_near, LEGIT_REQUESTS,
            "seed {seed}: the legitimate neighbour of the same node received \
             {}/{LEGIT_REQUESTS} relays — one neighbour's flow locked \
             the others, i.e. the limiter is keyed not per neighbour",
            r.legit_near
        );
        assert_eq!(
            r.legit_far, LEGIT_REQUESTS,
            "seed {seed}: reached the far end of the line \
             {}/{LEGIT_REQUESTS} legitimate requests",
            r.legit_far
        );
    }
}

/// Sub-threshold rate: the detector does not fire, the relay goes on as before.
///
/// This is the BOUNDARY of the cure, named by a number, not by default: a flow below
/// [`min_node::relay::PATH_REQUEST_BURST_FREQ_HZ`] passes in full, and the price of
/// this is up to the threshold of relays per second from each neighbour. The price is the same
/// for the reference (`RNS Interface.should_ingress_limit_pr`), and the presence of the boundary
/// here is recorded by measurement, not by a promise that it is absent.
#[test]
fn sub_threshold_path_requests_are_not_limited() {
    let runs = campaign(SUB_THRESHOLD_REQUESTS, SUB_THRESHOLD_INTERVAL_MS);
    let amps = report("sub-threshold", &runs);
    assert_instrument_alive(&runs);

    let worst = amps.iter().cloned().fold(f64::INFINITY, f64::min);
    assert!(
        worst >= AMPLIFICATION_FLOOR_SUB_THRESHOLD,
        "amplification {worst:.2} at sub-threshold pace ({} requests per second) \
         with floor {AMPLIFICATION_FLOOR_SUB_THRESHOLD:.2}. The mechanism from \
         the burst detector turned into a quota — it cuts normal traffic too, \
         and exactly that the fix must not do.",
        1000 / SUB_THRESHOLD_INTERVAL_MS
    );
    for r in &runs {
        assert_eq!(r.legit_near, LEGIT_REQUESTS);
        assert_eq!(r.legit_far, LEGIT_REQUESTS);
    }
}
