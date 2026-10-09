// SPDX-License-Identifier: Apache-2.0
//! `WELCOME-RELAY-COST`: the baseline arm of the price of narrowing Welcome relays.
//!
//! # Question
//!
//! The backlog names the price as narrowing the set of Welcome relays from "any group
//! member" to "the owner and admins", but does not measure the price. The price exists
//! exactly to the extent that Welcome today arrives NOT as a direct copy from the owner, but
//! as a copy from an already-joined member: a narrow set takes such deliveries away
//! and replaces them with waiting for a retry (`F6 S3`, tick 60 s) or with a failure.
//!
//! # Instrument (exists WITHOUT edits to the node)
//!
//! * **Who delivered.** `accept_welcome` puts the sender of the accepted
//!   Welcome as the first element of `NodeEvent::GroupCreated::members`
//!   (`source_hash`, then me, then the owner from the binding), and dedup
//!   (`WELCOME_DEDUP_TTL_MS`) guarantees that the FIRST copy to arrive is the one counted.
//!   If it matches the owner's address, the owner delivered; if it matches a member's
//!   address, a relay delivered.
//! * **Whether the mechanism ran at all.** A member's forward is logged
//!   (`node.rs`, arm 4b), and so are its refusals. The counters are read by a `tracing`
//!   subscriber — without them, zero relay deliveries is indistinguishable from "the arm
//!   never ran".
//!
//! # Pre-registration of the reading (written BEFORE the first run)
//!
//! `R` = the share of joins whose accepted Welcome did NOT come from the owner.
//! The denominator is the joins that actually took place (up to 5 per seed × 5
//! seeds = 25).
//!
//! 1. `forwarded == 0` in all three scenes ⇒ the simulator does not execute Welcome
//!    forwarding by a member, there is no instrument, the number `R` does not exist.
//! 2. `forwarded > 0` and `R >= 0.10` (≥ 3 of 25) ⇒ narrowing takes the winning copy
//!    away from a noticeable share of joins — a reason to revisit
//!    the design.
//! 3. `forwarded > 0` and `R < 0.10` ⇒ on these scenes narrowing is free.
//!    Power: `0 of 25` excludes a true `R >= 0.114` at the 95% level
//!    (0.886^25 = 0.048) and does NOT exclude `R` below ~11%.
//!
//! The threshold 0.10 was named before the run, and is as arbitrary as any threshold;
//! it was not tuned to the result.
//!
//! The pre-registration was written for THREE arms (`mesh6-lan`, `mesh6-ble`,
//! `line6-loss10`). Two chain arms (`line6-loss02`, `line6-loss00`)
//! were added AFTER `line6-loss10` gave zero joins: with an empty
//! denominator `R` does not exist, and the arm answers none of the
//! pre-registered outcomes. The reading rule did not change in this —
//! the threshold 0.10 is the same; only the scene calibration was changed to one where the
//! mechanism is reachable at all. The lossless arm (`line6-loss00`) was added as a counterfactual:
//! it separates "zero due to losses" from "zero due to the chain itself".
//!
//! # Measurement 2026-09-02 (frame: worktree at `b383226`, separate target directory)
//!
//! Five arms, seeds 1..=5, denominator 25 = 5 invited × 5 seeds.
//! The only lever of the chain is loss per hop; topology, group size,
//! timings, announce interval and the absence of group traffic are fixed.
//!
//! | arm | joins/25 | owner | relay | R | forwards | dedup drops |
//! |---|---|---|---|---|---|---|
//! | `mesh6-lan` full mesh, tcp_lan, no `[medium]` | 25 | 25 | 0 | 0.000 | 120 | 125 |
//! | `mesh6-ble` full mesh, ble + `[medium] ble`    |  3 |  3 | 0 | 0.000 |   0 |   0 |
//! | `line6-loss10` chain, 10%/hop                  |  0 |  0 | 0 |  n/a |   0 |   0 |
//! | `line6-loss02` chain, 2%/hop, run 1            | 18 | 10 | 8 | **0.444** |  39 |  10 |
//! | `line6-loss02` same, run 2                     | 19 | 10 | 9 | **0.474** |  45 |  20 |
//! | `line6-loss00` chain, no loss                  | 25 | 25 | 0 | 0.000 | 120 | 125 |
//!
//! **The price of narrowing is not zero, and this is reading 2 of the pre-registration.** On a
//! chain with 2% loss per hop, 8 joins out of 18 (run 1) and 9 out of 19 (run 2) arrived by
//! a member's copy, not the owner's — `R = 0.444` and `0.474` against the threshold
//! 0.10. The runs are pooled as two independent measurements: 17 of 37,
//! `P(X >= 17 | n = 37, p = 0.10) = 2.2e-08`, lower 95% bound
//! `R >= 0.318`.
//!
//! Two runs of ONE binary on the SAME seeds gave different numbers (18 against
//! 19 joins) — the scene is not deterministic from run to run
//! (`SIM-DET-RNG`, the header of `tests/group_scene.rs` says the same). Therefore the
//! value `R` is published as a pair of runs, not as one number.
//!
//! Read `R` as an **upper bound** on the loss from narrowing: the owner keeps the retry
//! `F6 S3` (tick 60 s), and he would have pushed some of these joins through himself.
//! There is no way to separate pushed-through from lost until narrowing is built.
//!
//! **Where the price is zero, and why.** Both lossless arms (`mesh6-lan`,
//! `line6-loss00`) give `R = 0.000` with 120 executed forwards and 125
//! copies dropped by dedup: the mechanism works, but the owner's direct copy
//! always wins the race. There, narrowing is pure saving of air (4.8 extra
//! Welcome copies per join). Power: `0 of 25` excludes a true
//! `R >= 0.114` at 95%, below ~11% it does not exclude. The binomial treatment here is
//! optimistic and is named as such: five joins within one seed share the scene and are
//! not independent trials, so the real interval is wider than the computed one.
//!
//! **The `mesh6-ble` arm says NOTHING about the price, and this is not zero.** Joined:
//! 3 of 25, 0 forwards with 75 packets of the owner's burst sent: the burst does not
//! reach the members, so there is no one to relay. With a true `R`
//! of 0.444, seeing `0 of 3` is an event of probability 0.17, i.e. the arm is
//! powerless by construction. Its content is different: **on the BLE class of link
//! the delivery of the burst collapses (25/25 on tcp_lan against 3/25 when two
//! items change — the link and `[medium]`). What exactly collapses it — fragmentation
//! (`MtuPolicy::Fragment`, `p_frag = 0.02`), the air, or the queue — this
//! measurement does NOT separate; the instrument to separate them exists
//! (`--trace packets`, `medium.airtime_share_by_ctx_pct`).
//!
//! **Third finding, the mechanism narrows itself.** Relaying may be done not by "any
//! member", but only by one who has ALREADY joined: arm 4b gates the forward by
//! `am_member_of`. The owner, however, counts as a member one to whom Welcome has merely
//! been queued (`GROUP-ADD-MEANS-QUEUED-NOT-JOINED`), so on a
//! lossy network the burst reaches nodes that are not yet members — the counter
//! "forward cancelled: not our group" = 8 on `line6-loss02`, 3 on
//! `mesh6-ble`, 4 on `line6-loss10`. So the set of relays is already noticeably narrower
//! today than "any group member" in the wording of the line.
//!
//! **What this measurement does NOT measure.** The "admin share" axis does not exist
//! in the simulator: the schedule cannot change a role (`NodeCommand::ChangeGroupRole`
//! is not mentioned in `min-sim` even once), and the forward arm on HEAD does not read
//! the role at all — 0 role predicates in the lines `node.rs:1474..1575`. So
//! before the node is edited, a sweep over the admin share would give a flat line
//! BY CONSTRUCTION. The before/after comparison is obtained by repeating these same five arms on
//! the commit with narrowing.
//!
//! # How to run
//!
//! ```text
//! cargo run -p min-sim --example welcome_relay_cost
//! ```

// Printing to stdout here is the PURPOSE of the file (an example measurement), not a debug
// trace. The rule "only tracing in the library" (workspace lint print_stdout)
// does not apply to it, so it is lifted locally, not globally.
#![allow(clippy::print_stdout)]

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use min_node::NodeEvent;
use min_sim::runner::node_config;
use min_sim::{load_scenario_str, spawn_scenario, NodeId, SpawnArgs};

const MESH6: &str = include_str!("../scenarios/welcome_relay_mesh6.toml");
const LINE6: &str = include_str!("../scenarios/welcome_relay_line6.toml");

/// Group owner in all scenes of this measurement.
const OWNER: u32 = 0;
/// Campaign: seeds 1..=5. One random scene is not a result.
const SEEDS: [u64; 5] = [1, 2, 3, 4, 5];

const C_EVENTS: usize = 0;
const C_FORWARDED: usize = 1;
const C_NO_PATH: usize = 2;
const C_FOREIGN_GROUP: usize = 3;
const C_DEDUP_DROP: usize = 4;
const C_BURST_SENT: usize = 5;
const C_JOIN_LOGGED: usize = 6;
const C_N: usize = 7;

const LABELS: [&str; C_N] = [
    "событий min_node рассмотрено",
    "форвардов релея отправлено",
    "форвард отменён: нет пути к новичку",
    "форвард отменён: не наша группа",
    "Welcome отброшен дедупом (лишняя копия)",
    "пакетов залпа отправлено владельцем",
    "вступлений по Welcome (лог узла)",
];

static COUNTERS: [AtomicU64; C_N] = [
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

/// Subscriber-counter: a minimal `Subscriber` without span storage.
///
/// `tracing_subscriber::registry` is not needed here and would be costlier: the spans
/// of the scene do not interest us, only exactly six messages of the node do.
struct ArmCounter;

struct Message(String);

impl tracing::field::Visit for Message {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.0, "{value:?}");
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
        let mut msg = Message(String::new());
        event.record(&mut msg);
        let m = msg.0.as_str();
        // The substrings do not overlap. The "no owner-anchor" bucket left
        // with the anchor itself (`GROUP-BURST-ANCHOR-FROM-RATCHET-TREE`):
        // the relay arm no longer has that refusal to log.
        if m.contains("welcome_relay forwarded as mls_welcome") {
            bump(C_FORWARDED);
        } else if m.contains("welcome_relay forward — no path") {
            bump(C_NO_PATH);
        } else if m.contains("welcome_relay для НЕ-нашей группы") {
            bump(C_FOREIGN_GROUP);
        } else if m.contains("Welcome dedup — already saw recently") {
            bump(C_DEDUP_DROP);
        } else if m.contains("add-burst: один пакет залпа отправлен") {
            bump(C_BURST_SENT);
        } else if m.contains("joined group via Welcome") {
            bump(C_JOIN_LOGGED);
        }
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// One join: who joined, when, and FROM WHOM the accepted Welcome arrived.
#[derive(Debug, Clone)]
struct Join {
    node: u32,
    at_ms: u64,
    via: Option<u32>,
}

struct ArmRun {
    joins: Vec<Join>,
    invite_failed: u32,
    counters: [u64; C_N],
}

/// Full mesh on a fast link without a shared medium: two changed items
/// (link and `[medium]`), everything else the same.
fn lan_variant() -> String {
    MESH6
        .replace("[link]\npreset = \"ble\"", "[link]\npreset = \"tcp_lan\"")
        .replace("[medium]\npreset = \"ble\"", "")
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
    runtime.block_on(async {
        let config_fn = |id: NodeId| node_config(&loaded, id);
        let mut run = spawn_scenario(SpawnArgs {
            scenario: &loaded.scenario,
            config_fn: &config_fn,
        })
        .expect("сцена стартует");
        let dests: Vec<Vec<u8>> = run.nodes.iter().map(|n| n.dest_hash.to_vec()).collect();

        let mut joins: Vec<Join> = Vec::new();
        let mut invite_failed = 0u32;
        let deadline = Duration::from_millis(loaded.scenario.duration_ms);
        let _ = tokio::time::timeout(deadline, async {
            while let Some((who, at, ev)) = run.next_event().await {
                match ev {
                    NodeEvent::GroupCreated { ref members, .. } if who.0 != OWNER => {
                        let via = members
                            .first()
                            .and_then(|src| {
                                dests.iter().position(|d| d.as_slice() == src.as_slice())
                            })
                            .map(|i| i as u32);
                        joins.push(Join {
                            node: who.0,
                            at_ms: at,
                            via,
                        });
                    }
                    NodeEvent::GroupMemberInviteFailed { .. } => invite_failed += 1,
                    _ => {}
                }
            }
        })
        .await;

        ArmRun {
            joins,
            invite_failed,
            counters: snapshot_counters(),
        }
    })
}

/// Loss per hop — the only lever of the chain; everything else is fixed.
fn line_variant(loss_p: &str) -> String {
    LINE6.replace("loss_p = 0.10", &format!("loss_p = {loss_p}"))
}

fn main() {
    tracing::subscriber::set_global_default(ArmCounter).expect("подписчик ставится один раз");

    // Without an argument all arms run; the argument is a substring of the arm name.
    let only: Vec<String> = std::env::args().skip(1).collect();

    let lan = lan_variant();
    let line02 = line_variant("0.02");
    let line00 = line_variant("0.0");
    let arms: [(&str, &str); 5] = [
        ("mesh6-lan", lan.as_str()),
        ("mesh6-ble", MESH6),
        ("line6-loss10", LINE6),
        ("line6-loss02", line02.as_str()),
        ("line6-loss00", line00.as_str()),
    ];

    for (arm_name, toml_text) in arms {
        if !only.is_empty() && !only.iter().any(|o| arm_name.contains(o.as_str())) {
            continue;
        }
        println!("\n=== рука {arm_name} ===");
        let mut total = [0u64; C_N];
        let mut joins_total = 0usize;
        let mut via_owner = 0usize;
        let mut via_member = 0usize;
        let mut via_unknown = 0usize;
        for seed in SEEDS {
            let run = run_scene(toml_text, seed);
            let owner_joins = run.joins.iter().filter(|j| j.via == Some(OWNER)).count();
            let member_joins = run
                .joins
                .iter()
                .filter(|j| matches!(j.via, Some(v) if v != OWNER))
                .count();
            let unknown = run.joins.iter().filter(|j| j.via.is_none()).count();
            joins_total += run.joins.len();
            via_owner += owner_joins;
            via_member += member_joins;
            via_unknown += unknown;
            for (i, v) in run.counters.iter().enumerate() {
                total[i] += v;
            }
            let detail: Vec<String> = run
                .joins
                .iter()
                .map(|j| {
                    let via = match j.via {
                        Some(v) if v == OWNER => "владелец".to_string(),
                        Some(v) => format!("узел {v}"),
                        None => "?".to_string(),
                    };
                    format!("{}<-{} @{}с", j.node, via, j.at_ms / 1000)
                })
                .collect();
            println!(
                "seed {seed}: вступили {}/5 (владелец {owner_joins}, релей {member_joins}, ? {unknown}), \
                 invite_failed {}, форвардов {}, дедуп-дропов {}, нет-пути {} | {}",
                run.joins.len(),
                run.invite_failed,
                run.counters[C_FORWARDED],
                run.counters[C_DEDUP_DROP],
                run.counters[C_NO_PATH],
                detail.join(", "),
            );
        }
        println!("--- итог руки {arm_name} (5 seed'ов) ---");
        println!(
            "вступлений {joins_total} из 25 возможных: владелец {via_owner}, релей-участник \
             {via_member}, неразрешённый источник {via_unknown}"
        );
        let r = if joins_total == 0 {
            f64::NAN
        } else {
            via_member as f64 / joins_total as f64
        };
        println!("R = доля вступлений через релей-участника = {r:.3}");
        for (i, label) in LABELS.iter().enumerate() {
            println!("  {label}: {}", total[i]);
        }
    }
}
