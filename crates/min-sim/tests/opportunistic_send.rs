// SPDX-License-Identifier: Apache-2.0
//! `SIM-OPPORTUNISTIC-SCENE`: guard of the red line "no silent 1-1 fallback to
//! plaintext".
//!
//! **How this file came to be.** The backlog line said: the context
//! `PktCtx::Lxmf` (LXMF addressed to the destination, not to a `link_id`) equals
//! zero in all 27 scenes, and read it as a coverage hole: "no scene".
//! The premise is right: production builds such a packet (`node.rs:13143` in
//! `resume_pending_send`, the doc block above the function says "no attachments → ordinary
//! opportunistic"), but no scene exercised it.
//!
//! **The fix turned out to be wrong for 1-1.** The schedule learned single send
//! (`ScheduledAction::Send` — it did not exist before, just as `group_create` did not exist
//! until the same day), a scene was written
//! (`scenarios/opportunistic_resume.toml`: send at a moment when the path is
//! known to be absent), and the counter **stayed zero**:
//!
//! | arm | `lxmf` | what went out instead |
//! |---|---|---|
//! | `known_peers = [[0,1]]` (pre-key seeded) | **0** | `link_request` 2, `ratchet` 8,
//! `pq_bundle_req` 1, `resource_part` 5 |
//! | without `known_peers` | **0** | `link_request` 3, `ratchet` 8, **`pq_bundle_req` 3**,
//! `resource_part` 23 |
//!
//! The second arm is a counterfactual to the obvious explanation "the seeded
//! pre-key". Without seeding the node **does not fall back to plaintext**, but pulls
//! the PQ bundle over the air and still goes out secure. So the cause is not the scene
//! preparation but the construction: 1-1 fails closed, as promised by `events.rs:735`
//! ("NO silent opportunistic fallback … an honest `Failed`").
//!
//! **What this test therefore guards.** Not coverage but a property: a message
//! sent before the paths converge must go out secure or not go out
//! at all, but never as plaintext. A silent fallback would be a regression of the red
//! line of the project and is not visible by eye: delivery would even improve.
//!
//! ⚠️ **Zero here is a claim about a mechanism, not "nothing found".**
//! The discriminator is attached as a second half of the check: `link_request > 0`
//! i.e. the scene REACHED the send, rather than silently doing nothing. Without this
//! half the test would be green even on a broken scene: exactly the class "no
//! instrument = false coverage", for which the line was opened.
//!
//! ⚠️ **CORRECTION OF THE SAME DAY, to my own conclusion.** The first revision of this
//! file concluded: "by the call graph the path is reachable, by behaviour it is not".
//! **Wrong.** Measuring all 31 scenes showed that the branch is executed by
//! `group_air_cost` — `lxmf = 28`, plus `proof_lxmf` and `proof_packet` at 15 each.
//! A group message is already encrypted by MLS, so it goes out addressed to the
//! destination, not to a `link_id`, and it does not need a secure Link. The error came
//! from taking "zero in all scenes" from `docs/sim-coverage-matrix.md`,
//! captured 2026-08-02, instead of re-measuring (`SIM-COVERAGE-MATRIX-STALE`).
//!
//! What survived from the conclusion, and what this test therefore guards: **1-1 correspondence
//! in plaintext does not happen** — neither with the seeded pre-key nor without it.
//! The group path is a legitimate user of the same context, and forbidding it
//! is not this test's job; therefore the scene here is exactly 1-1 between two nodes.
//! This is resolved in `min-node`, not by the scene.

use min_sim::trace::PktCtx;
use min_sim::{load_scenario_str, run_once, RunOnceArgs, TraceLevel};

const SCENARIO: &str = include_str!("../scenarios/opportunistic_resume.toml");

/// Run the scene at a given seed; returns `(lxmf, link_request)`.
fn run(seed: u64, toml: &str) -> (u64, u64) {
    let mut loaded = load_scenario_str(toml).expect("scenario parses");
    loaded.scenario.seed = seed;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    let out = runtime.block_on(run_once(RunOnceArgs {
        loaded: &loaded,
        trace: TraceLevel::Off,
    }));
    let tx = &out.expect("run completes").summary.transport.tx_by_ctx;
    (
        tx.get(&PktCtx::Lxmf).copied().unwrap_or(0),
        tx.get(&PktCtx::LinkRequest).copied().unwrap_or(0),
    )
}

/// Three seeds: no spread is expected here (a property, not a percentile), but
/// a single run is not evidence, because `OsRng` in the crypto path gives different
/// bytes, and "zero on one seed" differs from "always zero" only by a repeat.
#[test]
fn one_to_one_send_before_path_never_goes_clear() {
    for seed in [1_u64, 2, 3] {
        let (lxmf, link_request) = run(seed, SCENARIO);

        // First half: the scene reached the send. Without it the zero below
        // would mean "nothing happened", not "did not go out in plaintext".
        assert!(
            link_request > 0,
            "seed {seed}: the scene did not reach sending (link_request = 0) — \
             zero lxmf proves nothing, fix the scene, not the code"
        );

        // Second half: and at the same time not a single plaintext 1-1 packet.
        assert_eq!(
            lxmf, 0,
            "seed {seed}: 1-1 message went in CLEARTEXT \
             ({lxmf} packets with ctx=lxmf, addressed to the destination, not \
             link_id). This is a silent rollback of the fail-closed path — a red line \
             of the project, see events.rs:735"
        );
    }
}
