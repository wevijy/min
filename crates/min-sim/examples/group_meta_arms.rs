// SPDX-License-Identifier: Apache-2.0
//! `GROUP-META-RESOURCE-FANOUT-UNMEASURED`: how many frames a group's
//! metadata costs as a Resource vs. chunking, on a scene of SIX, not on one payload.
//!
//! # Question
//!
//! `ROADMAP.md` v0.1 item 3 says: "Moving group metadata onto
//! Resource-over-Link costs roughly 14× the packets for a six-member group —
//! a calculation, never a measurement". The "14×" figure came from the withdrawn
//! `SIM-GROUP-SCENE` and was never checked. The part 2 measurement
//! (`e622a90`) contradicts it: on ONE payload (signed-wire 3148 B) the Resource
//! gave 9 frames against 16 for chunking, i.e. cheaper, not dearer.
//!
//! # Instrument (exists WITHOUT edits in the node)
//!
//! * **Which arm executed.** Both arms have their own log in `node.rs`: Resource —
//!   `info!` "group metadata went out as a Resource over a raised Link",
//!   chunking — `debug!` "group metadata chunked" with the `parts` field. Both
//!   are read by a `tracing` subscriber, as in `welcome_relay_cost.rs`. Without them
//!   a zero in the arm's frames is indistinguishable from "the arm never executed".
//! * **How many frames went onto the air.** `SummaryJson.transport.tx_by_ctx` —
//!   transmissions per mechanism, counted ONCE PER TRANSMISSION (broadcast = 1),
//!   i.e. exactly "packets", not "deliveries". Chunking lives in `Lxmf`
//!   (`CONTEXT_NONE`), Resource in `resource_*`.
//! * **Fan-out.** The number of meta objects sent by the owner is counted
//!   separately (the burst counter + the number of calls of each arm), so that
//!   the claim "the fan-out shrinks" is checked, not taken on faith.
//!
//! # Pre-registration of the reading (written BEFORE the first run)
//!
//! `K` = frames per ONE meta object in the Resource arm, `S` = the same for chunking.
//! Ratio `Q = K / S`. The `ROADMAP.md` estimate claims `Q ≈ 14`.
//!
//! 1. **`Q >= 7`** (half the estimate and above) ⇒ the "14×" estimate by order of
//!    magnitude is CONFIRMED: Resource is indeed several times dearer, the number in
//!    `ROADMAP.md` may stay, with the multiplier refined by measurement.
//! 2. **`Q <= 2`** ⇒ the "14×" estimate is REFUTED: the gap from 14 is not in the precision
//!    of the multiplier, but in the sign of the claim. The number from `ROADMAP.md` is subject to
//!    withdrawal, and together with it the argument "Resource is too expensive".
//! 3. **`2 < Q < 7`** ⇒ the estimate is overstated, but the direction is right: Resource
//!    is dearer, just not 14 times. The number is replaced by the measured one.
//! 4. **Arm did not execute** (its log counter = 0 on all seeds) ⇒ on this
//!    scene the ratio does NOT EXIST, and this is not zero: `Q` without a denominator or
//!    without a numerator is not a number. The outcome is honest and requires naming WHAT the scene
//!    lacks
//!    for the arm to execute.
//!
//! The thresholds 7 and 2 are named BEFORE the run. They were not tuned to the result: 7 is
//! "the estimate is right at least by half", 2 is "Resource is not dearer than chunking by more
//! than
//! twice", between them is the band "dearer, but not as promised".
//!
//! Separately, the check of the fan-out claim is pre-registered: if the number
//! of meta objects in both arms is the same (`5` invitees × the number of
//! meta objects per invitee), then the fan-out enters `K` and `S` by the same
//! multiplier and cancels in `Q`. If the numbers of meta objects diverge,
//! the backlog line's claim is wrong, and this must be said.
//!
//! # Measurement 2026-09-03 (frame: main tree at `4a0d758`, `min-node` and
//! `min-packet` not edited; three runs, seeds 1..=5 in each)
//!
//! **Reading 2 materialised: the "14×" estimate is REFUTED.** Not by the multiplier —
//! by sign: on this scene Resource is cheaper than chunking, not dearer.
//!
//! | scene | `K` (Resource) | `S` (chunking) | `Q` object | `Q` bytes | `Q` conservative |
//! |---|---|---|---|---|---|
//! | `mesh6-lan`, run 1 | 12.48 | 19.58 | 0.637 | 0.578 | 0.801 |
//! | `mesh6-lan`, runs 2 and 3 | 14.29 | 19.58 | 0.730 | 0.676 | 0.792 |
//! | `mesh6-ble`, run 2 | 16.64 | 19.72 | 0.844 | 0.779 | 0.906 |
//! | `mesh6-ble`, run 3 | 14.99 | 19.66 | 0.763 | 0.689 | 0.933 |
//!
//! The worst of all eight readings — **`Q = 0.933`**, i.e. Resource is not
//! dearer than chunking in ANY. The estimate missed by ~15–24 times and in the other
//! direction.
//!
//! "Conservative" = the same frames divided by COMPLETED transfers
//! (`ResourceProof`), not by started ones: some Resources do not reach the proof
//! (175 of 190 on `lan`, 191 of 205 on `ble`), and dividing by
//! started ones would credit arm R with unsent frames as an asset.
//!
//! **The mechanism of the difference — two chunks, and the run itself prints both:** chunking
//! cuts by `GROUP_META_FRAG_CHUNK_BYTES` = **208 B**, Resource by
//! `LINK_MDU` = **414 B**. Twice: each chunking fragment is an independent
//! signed and encrypted LXMF message, and 167 B of its overhead
//! (`GROUP_META_FRAG_LXMF_OVERHEAD`, `node.rs:13688`) are paid ON EACH
//! fragment, whereas Resource pays them once per transfer. ARQ and
//! proof (`adv` + `req` + `prf` ≈ 4 frames per transfer) do not eat this gain
//! away.
//!
//! **The fan-out claim was checked, not taken on faith, and it is correct.**
//! The counter "burst packets sent by the owner" equals **75 on all four
//! arms with an invitation** — both cold and warm (15 per seed = 3 bursts × 5
//! invitees; `control-nogroup` has no invitation, there it is 0). The fan-out is one and the same
//! in both arms. The cause is structural and visible in the code: the choice of R-or-S sits
//! in ONE `if` INSIDE `send_opportunistic` (`node.rs:14193-14207`), and that
//! is already called once per addressee. The multiplier 5 sits above the fork,
//! i.e. it enters `K` and `S` equally and cancels in `Q`.
//!
//! **What `Q` does NOT include — the cost of raising a 1-1 session.** Arm R by construction
//! requires an Established session (`established_link_id`), and on a cold scene
//! it never executes. The warm-up cost is taken by the control arm
//! (`control-nogroup`, everything except the invitation): `Ratchet` 135 + `Lrrtt` 25 +
//! `LinkRequest` 25 + `LinkProof` 25 = 210 frames over 5 seeds = **8.4 frames
//! per participant**, once. Spread over the 7.6 meta objects that
//! fall to a participant, it adds 1.1 frames per object to arm R:
//! `Q` rises from 0.730 to **0.786** (conservatively, to 0.853). The conclusion does not
//! change on this reading either.
//!
//! # Limits of the measurement
//!
//! * **The scene is warm by construction.** `welcome_relay_mesh6` declares
//!   `workload = "none"`, there are no 1-1 sessions in it, and arm R is unreachable. This is
//!   a zero WITH PROOF OF EXECUTION, not "not visible": `R = 0` on all 20
//!   runs of the cold arms (`S-cold` and `ble-S-cold` × 5 seeds × 2 runs)
//!   with **136 434 node events considered**, and in the same runs
//!   arm S executed 1073 times. The counter "Resource `start_send` did not start"
//!   is also 0 there, i.e. the refusal is not a collision but the absence of a session.
//!   The warm-up (5 1-1 sends of the owner at seconds 20..28)
//!   is the only lever separating arm R from arm S.
//! * **The address book is seeded** (`known_peers`, all 30 pairs) — this is a condition
//!   of ATTRIBUTION, not an ornament: the reply to a PQ-bundle request travels by the same
//!   Resource. With seeding `PqBundleReq = 0` in all arms, and the control
//!   arm gives **0 resource frames**, i.e. all `resource_*` in the warm arm
//!   belong to the meta. No subtraction was needed.
//! * **Both arms are measured in ONE run** of the warm scene (both execute there:
//!   R = 190, S = 120), not on two different scenes.
//! * **The payload of the arms differs by ~8%** (4334 B against 4014 B per object), so
//!   next to `Q` per object there is always `Q` per byte.
//! * `SIM-DET-RNG`: runs of one binary do not coincide, so
//!   three runs are published, not one.
//!
//! # How to run
//!
//! ```text
//! # all five arms
//! # warm arms only
//! ```

// Printing to stdout here is the PURPOSE of the file (example measurement), not a debug
// trace. The rule "only tracing in a library" (workspace lint print_stdout)
// does not apply to it, so it is lifted per-file, not globally.
#![allow(clippy::print_stdout)]

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

use min_sim::trace::PktCtx;
use min_sim::{load_scenario_str, run_once, RunOnceArgs, TraceLevel};

const MESH6: &str = include_str!("../scenarios/welcome_relay_mesh6.toml");

/// Campaign: seeds 1..=5. One random scene is not a result.
const SEEDS: [u64; 5] = [1, 2, 3, 4, 5];

const C_EVENTS: usize = 0;
/// "group metadata went out as a Resource over a raised Link" (`info!`).
const C_RESOURCE_PUSH: usize = 1;
/// "group metadata chunked" (`debug!`), one record = one meta object.
const C_SEGMENTED: usize = 2;
/// Sum of the `parts` field over all chunking records = chunking frames.
const C_SEG_PARTS: usize = 3;
/// "add-burst: one burst packet sent" — how many meta objects in total
/// went into the fan-out.
const C_BURST_SENT: usize = 4;
/// "packet over the size budget" — oversized meta, not cured by either
/// arm (both refused).
const C_OVER_BUDGET: usize = 5;
/// Chunking refused: more parts than the index can hold.
const C_SEG_REFUSED: usize = 6;
/// A chunking fragment is itself over budget (the cure did not happen).
const C_FRAG_OVER: usize = 7;
/// Resource: `start_send` did not start (collision), meta went out by chunking.
const C_RES_FAILED: usize = 8;
/// Sum of `bytes` over the Resource pushes — the payload that arm R carried.
const C_RES_BYTES: usize = 9;
/// Sum of `len` over the chunks — the payload that arm S carried.
const C_SEG_BYTES: usize = 10;
const C_N: usize = 11;

const LABELS: [&str; C_N] = [
    "событий min_node рассмотрено",
    "рука R исполнилась: мета ушла Resource'ом",
    "рука S исполнилась: мета нарезана",
    "  из них кадров нарезки (сумма parts)",
    "пакетов залпа отправлено владельцем",
    "мета за бюджетом, не вылечена ни одной рукой",
    "нарезка отказалась (частей > индекса)",
    "фрагмент нарезки сам за бюджетом",
    "Resource start_send не завёлся",
    "  груз руки R, байт (сумма)",
    "  груз руки S, байт (сумма)",
];

static COUNTERS: [AtomicU64; C_N] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];

fn bump(idx: usize) {
    COUNTERS[idx].fetch_add(1, Ordering::Relaxed);
}

fn add(idx: usize, v: u64) {
    COUNTERS[idx].fetch_add(v, Ordering::Relaxed);
}

fn reset_counters() {
    for c in &COUNTERS {
        c.store(0, Ordering::Relaxed);
    }
}

fn snapshot_counters() -> [u64; C_N] {
    let mut out = [0u64; C_N];
    for (i, c) in COUNTERS.iter().enumerate() {
        out[i] = c.load(Ordering::Relaxed);
    }
    out
}

/// Subscriber counter: the message plus the `parts` field (the number of chunking frames
/// is known only from it — the "chunked" log shows that the arm executed,
/// but not into how many parts).
struct ArmCounter;

#[derive(Default)]
struct Visited {
    message: String,
    parts: Option<u64>,
    /// `len` for chunking, `bytes` for a Resource push — both mean the length
    /// of the signed wire, i.e. the same payload in different arms.
    load: Option<u64>,
}

impl tracing::field::Visit for Visited {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        }
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        match field.name() {
            "parts" => self.parts = Some(value),
            "len" | "bytes" => self.load = Some(value),
            _ => {}
        }
    }

    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        if value >= 0 {
            self.record_u64(field, value as u64);
        }
    }
}

impl tracing::Subscriber for ArmCounter {
    fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
        meta.target().starts_with("min_node")
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(tracing::level_filters::LevelFilter::DEBUG)
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        bump(C_EVENTS);
        let mut v = Visited::default();
        event.record(&mut v);
        let m = v.message.as_str();
        if m.contains("групповая мета ушла Resource'ом") {
            bump(C_RESOURCE_PUSH);
            add(C_RES_BYTES, v.load.unwrap_or(0));
        } else if m.contains("групповая мета нарезана") {
            bump(C_SEGMENTED);
            add(C_SEG_PARTS, v.parts.unwrap_or(0));
            add(C_SEG_BYTES, v.load.unwrap_or(0));
        } else if m.contains("групповая мета не режется") {
            bump(C_SEG_REFUSED);
        } else if m.contains("ФРАГМЕНТ сам за бюджетом") {
            bump(C_FRAG_OVER);
        } else if m.contains("meta start_send failed") {
            bump(C_RES_FAILED);
        } else if m.contains("add-burst: один пакет залпа отправлен") {
            bump(C_BURST_SENT);
        } else if m.contains("opportunistic-пакет за размерным бюджетом") {
            bump(C_OVER_BUDGET);
        }
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// Full mesh on a fast link without a shared medium: two changed items
/// (the link and `[medium]`), everything else the same. The same substitution as in
/// `welcome_relay_cost.rs`: the `mesh6-lan` arm there gives 25 joins of 25,
/// i.e. the mechanism executes in full on it.
fn lan_variant() -> String {
    MESH6
        .replace("[link]\npreset = \"ble\"", "[link]\npreset = \"tcp_lan\"")
        .replace("[medium]\npreset = \"ble\"", "")
}

/// Warm-up: the owner sends each invitee one 1-1 message BEFORE
/// the invitation.
///
/// This is the only lever of arm R: `push_group_meta_via_resource`
/// asks `RatchetRegistry::established_link_id`, i.e. requires
/// **a raised 1-1 MLS session** with the addressee, not merely a Link. The scene
/// `welcome_relay_mesh6` declares `workload = "none"`, so there are no 1-1 sessions in
/// it at all, and arm R is unreachable by construction.
///
/// Timings: messages at seconds 20..28 (announces go from the 5th, the path to
/// this point has converged), the invitation stays at second 60 — the warm-up must
/// finish before it.
fn warm_prelude() -> String {
    let mut out = String::new();
    for (i, member) in (1u32..=5).enumerate() {
        let at = 20_000 + (i as u64) * 2_000;
        let _ = write!(
            out,
            "\n[[schedule]]\nat_ms = {at}\naction = \"send\"\nnode = 0\npeer = {member}\npayload_bytes = 64\n"
        );
    }
    out
}

/// All 30 directed pairs in `known_peers`: the address book is seeded BEFORE the start,
/// i.e. there are no PQ-bundle pulls in the scene at all (as in `meet_then_offline`).
///
/// This is not a scene ornament but an **attribution condition**. The reply to a request
/// for the PQ bundle travels by the same Resource as the meta (`A3b`), so on a scene with
/// pulls the `resource_*` frames belong to two mechanisms at once, and
/// they can be separated only by subtraction. With a seeded book there is nothing to subtract:
/// the `PqBundleReq` counter must be zero, and this is checked, not
/// assumed.
fn known_peers_all() -> String {
    let mut pairs: Vec<String> = Vec::new();
    for who in 0u32..6 {
        for peer in 0u32..6 {
            if who != peer {
                pairs.push(format!("[{who}, {peer}]"));
            }
        }
    }
    format!("known_peers = [{}]\n", pairs.join(", "))
}

/// A scene without an invitation: the same warm-up, the same seed, but no group.
/// Control for attribution: everything it printed in `resource_*` is NOT
/// group meta. The expectation is zero, and the zero here is read together with the
/// node's counter of considered events.
fn strip_group_create(toml_text: &str) -> String {
    let mut out = String::new();
    let mut skipping = false;
    for line in toml_text.lines() {
        if line.trim() == "[[schedule]]" {
            skipping = false;
        }
        if line.trim() == "action = \"group_create\"" {
            skipping = true;
            // Remove the block header already written.
            if let Some(pos) = out.rfind("[[schedule]]") {
                out.truncate(pos);
            }
        }
        if !skipping {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// Build the scene: `mesh6-lan` + seeded book + (optionally) warm-up
/// 1-1 and (optionally) the invitation itself.
///
/// The warm-up is inserted BEFORE `[node_config]`, not at the end of the file: the section
/// `[node_config]` is closed by the first `[[schedule]]` after it, and
/// a warm-up appended at the tail would carry `self_announce_interval_secs` away together
/// with `known_peers`. Noticed from the `Announce` counter — 35 against 1446 on five
/// seeds, i.e. the control was measuring a DIFFERENT scene.
fn build_scene(warm: bool, with_group: bool, lan: bool) -> String {
    let base = if lan {
        lan_variant()
    } else {
        MESH6.to_string()
    };
    let mut body = base.replace(
        "[node_config]",
        &format!(
            "{}\n[node_config]\n{}",
            warm_prelude_if(warm),
            known_peers_all()
        ),
    );
    if !with_group {
        body = strip_group_create(&body);
    }
    body
}

fn warm_prelude_if(warm: bool) -> String {
    if warm {
        warm_prelude()
    } else {
        String::new()
    }
}

struct ArmRun {
    counters: [u64; C_N],
    tx_by_ctx: std::collections::BTreeMap<PktCtx, u64>,
}

fn run_scene(scenario_toml: &str, seed: u64) -> ArmRun {
    reset_counters();
    let mut loaded = load_scenario_str(scenario_toml).expect("сценарий парсится");
    loaded.scenario.seed = seed;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    let summary = runtime.block_on(async {
        run_once(RunOnceArgs {
            loaded: &loaded,
            trace: TraceLevel::Off,
        })
        .await
        .expect("прогон")
        .summary
    });
    ArmRun {
        counters: snapshot_counters(),
        tx_by_ctx: summary.transport.tx_by_ctx,
    }
}

fn resource_frames(m: &std::collections::BTreeMap<PktCtx, u64>) -> u64 {
    [
        PktCtx::ResourceAdv,
        PktCtx::ResourcePart,
        PktCtx::ResourceReq,
        PktCtx::ResourceHmu,
        PktCtx::ResourceProof,
        PktCtx::ResourceIcl,
        PktCtx::ResourceRcl,
    ]
    .iter()
    .filter_map(|c| m.get(c))
    .sum()
}

fn main() {
    tracing::subscriber::set_global_default(ArmCounter).expect("подписчик ставится один раз");

    // The mechanism of the difference — two different chunks. The numbers are taken by the
    // compiler from the tree,
    // not by the author from memory: a change of address width or AEAD suite recomputes them
    // itself, and the report will not silently turn into a lie.
    println!(
        "чанк нарезки GROUP_META_FRAG_CHUNK_BYTES = {} Б; Resource SDU (LINK_MDU) = {} Б",
        min_node::GROUP_META_FRAG_CHUNK_BYTES,
        min_packet::mtu::LINK_MDU,
    );

    let only: Vec<String> = std::env::args().skip(1).collect();
    let cold = build_scene(false, true, true);
    let warm = build_scene(true, true, true);
    let control = build_scene(true, false, true);
    let ble_cold = build_scene(false, true, false);
    let ble_warm = build_scene(true, true, false);
    let arms: [(&str, &str); 5] = [
        ("S-cold", cold.as_str()),
        ("R-warm", warm.as_str()),
        ("control-nogroup", control.as_str()),
        ("ble-S-cold", ble_cold.as_str()),
        ("ble-R-warm", ble_warm.as_str()),
    ];

    for (arm_name, toml_text) in arms {
        if !only.is_empty() && !only.iter().any(|o| arm_name.contains(o.as_str())) {
            continue;
        }
        println!("\n=== рука {arm_name} ===");
        let mut total = [0u64; C_N];
        let mut ctx_total: std::collections::BTreeMap<PktCtx, u64> = Default::default();
        for seed in SEEDS {
            let run = run_scene(toml_text, seed);
            for (i, v) in run.counters.iter().enumerate() {
                total[i] += v;
            }
            for (k, v) in &run.tx_by_ctx {
                *ctx_total.entry(*k).or_insert(0) += v;
            }
            println!(
                "seed {seed}: R={} S={} (кадров нарезки {}), залп {}, \
                 resource-кадров {}, pq_bundle_req {}",
                run.counters[C_RESOURCE_PUSH],
                run.counters[C_SEGMENTED],
                run.counters[C_SEG_PARTS],
                run.counters[C_BURST_SENT],
                resource_frames(&run.tx_by_ctx),
                run.tx_by_ctx
                    .get(&PktCtx::PqBundleReq)
                    .copied()
                    .unwrap_or(0),
            );
        }
        println!("--- итог руки {arm_name} ({} seed'ов) ---", SEEDS.len());
        for (i, label) in LABELS.iter().enumerate() {
            println!("  {label}: {}", total[i]);
        }
        println!("  --- передач в эфир по механизмам (tx_by_ctx, сумма по seed'ам) ---");
        for (k, v) in &ctx_total {
            println!("    {k:?}: {v}");
        }

        // Proof of execution next to the number: PQ-bundle pulls must be
        // 0, otherwise `resource_*` belongs to two mechanisms and the number
        // below is wrong.
        let pq = ctx_total.get(&PktCtx::PqBundleReq).copied().unwrap_or(0);
        let res = resource_frames(&ctx_total);
        let done = ctx_total.get(&PktCtx::ResourceProof).copied().unwrap_or(0);
        println!("  --- производные ---");
        println!("    подтяжек PQ-бандла (обязано быть 0): {pq}");
        let mut arm_r: Option<(f64, f64, f64)> = None;
        let mut arm_s: Option<(f64, f64)> = None;
        if total[C_RESOURCE_PUSH] > 0 {
            let k = res as f64 / total[C_RESOURCE_PUSH] as f64;
            let bytes = total[C_RES_BYTES] as f64 / total[C_RESOURCE_PUSH] as f64;
            println!("    рука R: {k:.3} кадров на мета-объект, груз {bytes:.0} Б");
            println!("    рука R: {:.4} кадра на 100 Б груза", 100.0 * k / bytes);
            // Not every started Resource reaches the proof. Dividing frames
            // by STARTED transfers understates arm R's cost, so next to it
            // stands the conservative reading: the same frames over COMPLETED
            // transfers (`ResourceProof`). The conclusion must hold on both.
            println!(
                "    завершённых Resource-передач (ResourceProof): {done} из {} заведённых",
                total[C_RESOURCE_PUSH]
            );
            let k_done = if done > 0 {
                let kd = res as f64 / done as f64;
                println!("    рука R (консервативно): {kd:.3} кадров на ЗАВЕРШЁННУЮ передачу");
                kd
            } else {
                f64::NAN
            };
            arm_r = Some((k, bytes, k_done));
        }
        if total[C_SEGMENTED] > 0 {
            let s = total[C_SEG_PARTS] as f64 / total[C_SEGMENTED] as f64;
            let bytes = total[C_SEG_BYTES] as f64 / total[C_SEGMENTED] as f64;
            println!("    рука S: {s:.3} кадров на мета-объект, груз {bytes:.0} Б");
            println!("    рука S: {:.4} кадра на 100 Б груза", 100.0 * s / bytes);
            arm_s = Some((s, bytes));
        }

        // The ratio is computed WITHIN the scene: both arms in one run, the same
        // seeds and one fan-out — otherwise different scenes would be compared.
        // One arm did not execute ⇒ outcome 4 of the pre-registration, not zero.
        println!("  --- отношение Q на этой сцене ---");
        match (arm_r, arm_s) {
            (Some((kr, br, kd)), Some((ks, bs))) => {
                println!("    Q (кадров на объект) = {:.3}", kr / ks);
                println!("    Q (кадров на байт)   = {:.3}", (kr / br) / (ks / bs));
                if kd.is_finite() {
                    println!("    Q консервативно (объект) = {:.3}", kd / ks);
                    println!(
                        "    Q консервативно (байт)   = {:.3}",
                        (kd / br) / (ks / bs)
                    );
                }
                println!("    оценка ROADMAP.md    = 14.000");
            }
            _ => println!("    обе руки на одной сцене не исполнились — Q не существует"),
        }
    }
}
