// SPDX-License-Identifier: Apache-2.0
//! `SIM-LINK-LIFECYCLE-SCENE` + `PKT-F6b`: the life cycle of a Link on the wire.
//!
//! What was missing. The `SIM-COVERAGE-MATRIX` measurement (2026-08-02, the table is
//! `docs/sim-coverage-matrix.md`) showed that `keepalive` (0xFA),
//! `link_close` (0xFC) and `lrrtt` (0xFE) were executed by NONE of the 27 scenes.
//! The causes were DIFFERENT, and that matters:
//!
//! - keepalive/teardown — arithmetic of the scene: `KEEPALIVE` = 360 s, teardown
//!   = 725 s, while the longest scene with links was 300 s;
//! - LRRTT — a code defect (`PKT-F6b`): the only call of
//!   `build_lrrtt_packet` sat on the PQ-Link branch, which has no
//!   production entry (`PKT-F4`), so the link RTT was ALWAYS unknown.
//!
//! Measurement of this scene (seed 1, `--trace packets`), which is also the expected layout:
//!
//! | t, ms    | packet       | what it means                                 |
//! |-----------|--------------|-----------------------------------------------|
//! | 5 005     | `lrrtt`      | establish → RTT sent to the peer (`PKT-F6b`)  |
//! | 370 001   | `keepalive`  | initiator's probe (silence ≥ 360 s)           |
//! | 370 003   | `keepalive`  | **the addressee's echo** — the `PKT-F8` send  |
//! | 735 001   | `keepalive`  | probe without a reply (peer left 400 s ago)   |
//! | 1 095 001 | `keepalive`  | third probe, still Active → Stale there       |
//! | 1 100 001 | `link_close` | teardown                                      |
//!
//! **The key number is 1 100 001.** Without the echo, the STALE countdown would run from establish
//! (5 s) and teardown would happen at ~730 s. The 370 s difference is the measured
//! proof that `note_inbound` is refreshed by the keepalive echo.

use std::time::Duration;

use min_node::link::state::{KEEPALIVE, STALE_GRACE, STALE_TIME};
use min_sim::{load_scenario_str, run_once, PktCtx, RunOnceArgs, TraceEvent, TraceLevel};

const SCENARIO: &str = include_str!("../scenarios/link_lifecycle.toml");

/// The addressee node of the scene (line 0—1—2, relay = 1).
const PEER: u32 = 2;

struct Outcome {
    ratio: f64,
    /// Transmissions by mechanism (`summary.transport.tx_by_ctx`).
    tx: std::collections::BTreeMap<PktCtx, u64>,
    /// `(t, from)` of each FIRST transmission of a packet of the given mechanism
    /// (`hops == 0`, i.e. the original, not a relay of a relay node).
    originals: Vec<(u64, PktCtx, u32)>,
    duration_ms: u64,
}

fn run_scene() -> Outcome {
    run_scene_with(|_| {})
}

fn run_scene_with(mutate: impl FnOnce(&mut min_sim::LoadedScenario)) -> Outcome {
    let mut loaded = load_scenario_str(SCENARIO).expect("scenario parses");
    mutate(&mut loaded);
    let duration_ms = loaded.scenario.duration_ms;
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
    let e2e = out.summary.e2e.expect("workload set ⇒ e2e report present");
    let mut originals = Vec::new();
    for rec in &out.trace {
        if let TraceEvent::Pkt {
            from, ctx, hops, ..
        } = rec.event
        {
            if hops == Some(0) {
                if let Some(ctx) = ctx {
                    originals.push((rec.t, ctx, from));
                }
            }
        }
    }
    Outcome {
        ratio: e2e.delivery_ratio,
        tx: out.summary.transport.tx_by_ctx.clone(),
        originals,
        duration_ms,
    }
}

fn count(o: &Outcome, ctx: PktCtx) -> u64 {
    o.tx.get(&ctx).copied().unwrap_or(0)
}

/// First appearance of the mechanism on the air as an original (not a relay).
fn first_at(o: &Outcome, ctx: PktCtx) -> Option<(u64, u32)> {
    o.originals
        .iter()
        .find(|(_, c, _)| *c == ctx)
        .map(|(t, _, from)| (*t, *from))
}

/// A gate against silent shortening of the scene. It checks not "1 200 000 ≥ 1 150 000"
/// (that would be a literal-vs-literal comparison), but that the scene window is larger than the
/// REAL life-cycle budget from `min-node`. If `KEEPALIVE` is raised, it
/// fails here, rather than silently turning the scene back into "the link just lived".
#[test]
fn scene_outlives_the_link_lifecycle_budget() {
    let loaded = load_scenario_str(SCENARIO).expect("scenario parses");
    // Worst case: the probe at the moment the peer leaves ⇒ the STALE countdown starts from the
    // last echo, before which nearly a whole keepalive window could have passed.
    let budget: Duration = KEEPALIVE + STALE_TIME + STALE_GRACE;
    assert!(
        u128::from(loaded.scenario.duration_ms) > budget.as_millis(),
        "scene {} ms does not reach teardown ({} ms budget): keepalive/\
         link_close will stop running again, and nobody will know",
        loaded.scenario.duration_ms,
        budget.as_millis()
    );
}

/// `PKT-F6b`. Before the fix, LRRTT was sent from exactly one place — the PQ-Link branch,
/// which has no production call, so on a live (classical) establish it was never sent,
/// and Resource ARQ everywhere took the constant `ASSUMED_RTT` instead of `2·RTT`. The direct
/// counterfactual: remove the call of `note_and_send_link_rtt` from `node.rs` — the test fails.
#[test]
fn classic_establish_sends_lrrtt() {
    let o = run_scene();
    assert!(
        count(&o, PktCtx::Lrrtt) > 0,
        "LRRTT did not go out: the classic establish again does not tell the peer RTT \
         (PKT-F6b). tx_by_ctx = {:?}",
        o.tx
    );
    let (t, from) = first_at(&o, PktCtx::Lrrtt).expect("present above");
    assert_eq!(
        from, 0,
        "LRRTT must come from the INITIATOR (node 0), not from {from}"
    );
    assert!(
        t < 60_000,
        "LRRTT went out at {t} ms — this is not «right after establish»; \
         so some other path sent it, and the test measures the wrong thing"
    );
}

/// Half of the scene about a live Link: the probe goes out and the **peer answers it**.
/// The echo is not a detail: it is exactly what refreshes `last_inbound`, and the
/// wording of `PKT-F8` ("with a responding peer the Link does not age at all") rests on it.
#[test]
fn keepalive_probe_is_answered_by_the_peer() {
    let o = run_scene();
    assert_eq!(
        o.ratio, 1.0,
        "the scene's message must arrive before the peer leaves"
    );
    assert!(
        count(&o, PktCtx::Keepalive) > 0,
        "keepalive did not fire once — the scene is again shorter than the KEEPALIVE window"
    );
    // The echo is recognised by its source: the probe is sent by the initiator (0),
    // the echo by the addressee (2).
    let echoed = o
        .originals
        .iter()
        .any(|(_, ctx, from)| *ctx == PktCtx::Keepalive && *from == PEER);
    assert!(
        echoed,
        "the addressee did not answer keepalive: no single 0xFA from node \
         {PEER}. Originals: {:?}",
        o.originals
    );
}

/// Second half: the peer left, the probes went unanswered, the Link died by itself.
///
/// What is checked is not only the fact of the teardown, but its MOMENT — it is the measurement
/// of the `PKT-F8` send. The `STALE_TIME` countdown runs from the last inbound, i.e.
/// from the echo (~370 s), not from the establish (~5 s): without the echo the LINKCLOSE
/// would happen
/// at about 730 s.
#[test]
fn unanswered_keepalive_leads_to_teardown_counted_from_the_echo() {
    let o = run_scene();
    assert!(
        count(&o, PktCtx::LinkClose) > 0,
        "teardown did not happen: Link survived ~{} ms of silence, though STALE_TIME = {} ms",
        o.duration_ms,
        STALE_TIME.as_millis()
    );
    let (t, from) = first_at(&o, PktCtx::LinkClose).expect("present above");
    assert_eq!(
        from, 0,
        "LINKCLOSE expected from the initiator (0), came from {from}"
    );
    // Lower bound = "if the echo did NOT refresh last_inbound": establish at
    // ~5 s + 725 s ≈ 730 s. Everything later proves the refresh.
    let without_echo_ms = (STALE_TIME + STALE_GRACE).as_millis() as u64 + 30_000;
    assert!(
        t > without_echo_ms,
        "LINKCLOSE at {t} ms — this counts from establish, not from the echo \
         (boundary {without_echo_ms} ms). So the keepalive echo stopped \
         refreshing last_inbound, and the PKT-F8 premise no longer holds"
    );
}

/// **Counterfactual to the previous test, with exactly one lever in it** — the moment the peer
/// leaves. We remove it BEFORE the first probe: nobody answers, `last_inbound` stays the
/// establish time, and the Link dies at ~730 s instead of ~1100 s.
///
/// Without this arm the claim "370 s of difference came from the echo" would rest on
/// arithmetic in a comment. Here it is measured: the same scene, the same life of the
/// Link, the only difference being whether the peer managed to answer.
#[test]
fn without_the_echo_the_link_dies_370s_earlier() {
    let answered = run_scene();
    let unanswered = run_scene_with(|loaded| {
        for ev in &mut loaded.scenario.schedule {
            // 100 s — clearly before the first probe (~365 s) and after the sending of the
            // message (5 s): the Link manages to come up, the echo does not.
            ev.at_ms = 100_000;
        }
    });

    let no_echo = !unanswered
        .originals
        .iter()
        .any(|(_, ctx, from)| *ctx == PktCtx::Keepalive && *from == PEER);
    assert!(
        no_echo,
        "the peer answered the probe though it left at 100 s — the arm does not isolate the echo: {:?}",
        unanswered.originals
    );

    let (t_answered, _) = first_at(&answered, PktCtx::LinkClose).expect("teardown in the main arm");
    let (t_unanswered, _) =
        first_at(&unanswered, PktCtx::LinkClose).expect("teardown in the counterfactual");
    assert!(
        t_unanswered < t_answered,
        "without echo Link lived no less than with echo ({t_unanswered} versus \
         {t_answered} ms) — so teardown is not counted from last_inbound"
    );
    // The difference must be of the order of the keepalive window, not "a couple of ticks".
    let delta = t_answered - t_unanswered;
    assert!(
        delta >= KEEPALIVE.as_millis() as u64 - 30_000,
        "the echo extended Link's life by only {delta} ms with keepalive window \
         {} ms — this is not a refresh of last_inbound, but a coincidence",
        KEEPALIVE.as_millis()
    );
}
