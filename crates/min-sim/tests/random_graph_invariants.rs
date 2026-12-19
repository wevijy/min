// SPDX-License-Identifier: Apache-2.0
//! TASK-364: random graphs by seed against four invariants (see
//! `min_sim::random_graph`): not lost, not twice, not multiplied, no runaway
//! repeats.
//!
//! The gate runs [`GATE_SEEDS`] against [`GATE_LIMITS`]; the sweep over many
//! seeds is `graph_seed_sweep`, ignored, with the seeds in
//! `MIN_SIM_GRAPH_SEEDS` (`7`, `1-200` or `3,9,12`; a seed may repeat) and
//! the looser [`SWEEP_LIMITS`]. A failed seed prints the command that
//! replays it alone.
//!
//! The numbers below were taken on the tree of TASK-364 (base `7a95d829`),
//! debug, each run on its own paused runtime. Take them again with
//! ```text
//! MIN_SIM_GRAPH_SEEDS=1-60 cargo test -p min-sim --test random_graph_invariants \
//!     -- --ignored --exact graph_seed_sweep --nocapture
//! ```
//! which prints one `seed …` line per run.

// The `seed …` lines and the replay command are the output of the sweep,
// not a debug trace: the print lint is lifted per-file.
#![allow(clippy::print_stderr)]

use std::sync::{Arc, Mutex};

use min_sim::random_graph::{
    check, generate, replay_command, run, Arm, GraphSpec, Limits, Observation, Violation,
};

/// The scene of the gate and of the sweep: eight nodes of mean degree three,
/// loss up to 5 % per edge, three temporary cuts, ten sends.
const SPEC: GraphSpec = GraphSpec {
    nodes: 8,
    mean_degree: 3.0,
    max_loss_p: 0.05,
    cuts: 3,
    sends: 10,
};

/// Seeds of the gate: each held 0 losses in 10 runs, slowest delivery
/// 84 s against the 180 s deadline.
const GATE_SEEDS: [u64; 3] = [2, 5, 6];

/// Ceilings of the gate seeds. Over 30 runs (10 per seed) bytes per hop
/// spanned 36 131..47 992 and the busiest node repeated 38 times. 64 000 B
/// is a third over the worst run, and a doubling of the cheapest run (72 262)
/// lands above it, so a ×2 multiplication turns any of the three seeds red.
/// 60 repeats is 6 per send of ten.
const GATE_LIMITS: Limits = Limits {
    bytes_per_hop: 64_000,
    repeats_per_send: 6,
    repeats_floor: 0,
};

/// Ceilings of the sweep, where a seed is any graph. Over 60 seeds (run with
/// the deadline at 240 s, a minute longer than now) bytes per
/// hop spanned 21 482..70 783 (median 41 270) and the busiest node of a run
/// repeated up to 63 times. The ceilings are twice the worst of them: the
/// sweep looks for a broken invariant on a graph nobody drew, not for a
/// percent of drift.
const SWEEP_LIMITS: Limits = Limits {
    bytes_per_hop: 140_000,
    repeats_per_send: 12,
    repeats_floor: 0,
};

/// TASK-601: the node log a run keeps, so that a red run, rare and seen
/// only in the gate, names its mechanism. Only these targets: the whole
/// `min_node=debug` would be the bulk of the run's time. By hand,
/// `MIN_SIM_RUN_LOG_FILTER` replaces the filter, `MIN_SIM_KEEP_RUN_LOG` keeps
/// the log of a green run too, and `MIN_SIM_PRINT_SCENE` prints the graph,
/// its cuts and its sends.
const RUN_LOG_FILTER: &str = "warn,min_sim=info,min_node::node::delivery=debug,\
    min_node::node::secure_establish=debug,min_node::node::secure_send=debug,\
    min_node::node::path_retry=debug,min_node::node::recv=debug";

/// A log held in memory, shared with the subscriber of one run.
#[derive(Clone, Default)]
struct RunLog(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for RunLog {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("run log").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The run's virtual time, in milliseconds since the runtime started: the
/// wall clock says nothing about a paused runtime.
struct VirtualMs(tokio::time::Instant);

impl tracing_subscriber::fmt::time::FormatTime for VirtualMs {
    fn format_time(&self, w: &mut tracing_subscriber::fmt::format::Writer<'_>) -> std::fmt::Result {
        write!(w, "{:>9}ms", self.0.elapsed().as_millis())
    }
}

/// One seed on a fresh paused runtime, so its virtual clock starts at zero.
fn run_seed(seed: u64, arm: Arm, limits: Limits) -> (Observation, Vec<Violation>) {
    run_scene(seed, None, arm, limits)
}

/// TASK-601: the graph of `seed` under another scene seed, which drives the
/// loss stream and the nodes' seeded jitters but not the graph, its cuts or
/// its sends: one graph, another timeline.
fn run_scene(
    seed: u64,
    scene_seed: Option<u64>,
    arm: Arm,
    limits: Limits,
) -> (Observation, Vec<Violation>) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("runtime");
    let start = rt.block_on(async { tokio::time::Instant::now() });
    let log = RunLog::default();
    let writer = log.clone();
    let filter = std::env::var("MIN_SIM_RUN_LOG_FILTER").unwrap_or_else(|_| RUN_LOG_FILTER.into());
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
        .with_ansi(false)
        .with_timer(VirtualMs(start))
        .with_writer(move || writer.clone())
        .finish();
    let (obs, violations) = tracing::subscriber::with_default(subscriber, || {
        let mut graph = generate(seed, SPEC);
        if let Some(scene_seed) = scene_seed {
            graph.scenario.seed = scene_seed;
        }
        if std::env::var_os("MIN_SIM_PRINT_SCENE").is_some() {
            eprintln!("edges {:?}", graph.scenario.topology);
            eprintln!("schedule {:?}", graph.scenario.schedule);
            eprintln!("sends {:?}", graph.sends);
        }
        let (obs, _report) = rt.block_on(run(&graph, arm)).expect("run");
        let violations = check(&obs, limits);
        (obs, violations)
    });
    // An arm breaks the run on purpose; its red needs no log.
    let broken_on_purpose = format!("{arm:?}") != format!("{:?}", Arm::default());
    let keep_anyway = std::env::var_os("MIN_SIM_KEEP_RUN_LOG").is_some();
    if (!violations.is_empty() && !broken_on_purpose) || keep_anyway {
        keep_red_log(seed, scene_seed, &log);
    }
    (obs, violations)
}

/// TASK-601: the log of a red run goes to a file the failure names.
fn keep_red_log(seed: u64, scene_seed: Option<u64>, log: &RunLog) {
    let scene = scene_seed.map(|s| format!("-scene{s}")).unwrap_or_default();
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "random-graph-red-seed{seed}{scene}-{}.log",
        std::process::id()
    ));
    let bytes = log.0.lock().expect("run log");
    match std::fs::write(&path, &*bytes) {
        Ok(()) => eprintln!("TASK-601: node log of the red run: {}", path.display()),
        Err(e) => eprintln!("TASK-601: node log not written to {}: {e}", path.display()),
    }
}

/// The numbers a seed is judged by, on one line.
fn describe(obs: &Observation) -> String {
    let hops: u64 = obs.sent.iter().map(|s| u64::from(s.hops)).sum();
    let max_latency = obs
        .sent
        .iter()
        .filter_map(|s| {
            obs.deliveries
                .iter()
                .filter(|d| d.id == s.id && d.node == s.plan.to)
                .map(|d| d.at_ms.saturating_sub(s.plan.at_ms))
                .min()
        })
        .max()
        .unwrap_or(0);
    format!(
        "seed {}: sent {} delivered {} max_latency_ms {max_latency} send_bytes {} hops {} \
         bytes/hop {} repeats {:?}",
        obs.seed,
        obs.sent.len(),
        obs.deliveries.len(),
        obs.send_bytes,
        hops,
        obs.send_bytes / hops.max(1),
        obs.repeats,
    )
}

/// What a failed seed needs for reading: the violations, the trail of each
/// lost send, and the command that replays the seed.
fn explain(obs: &Observation, violations: &[Violation]) -> String {
    let mut out = String::new();
    for v in violations {
        out.push_str(&format!("  {v}\n"));
        if let Violation::Lost { id } = v {
            let sent = obs.sent.iter().find(|s| &s.id == id).expect("sent");
            out.push_str(&format!("    {:?} hops {}\n", sent.plan, sent.hops));
            for (_, at, status) in obs.receipts.iter().filter(|r| &r.0 == id) {
                out.push_str(&format!("    receipt at {at} ms: {status}\n"));
            }
        }
    }
    out.push_str(&format!("  replay: {}", replay_command(obs.seed)));
    out
}

#[test]
fn gate_seeds_hold_the_invariants() {
    for seed in GATE_SEEDS {
        let (obs, violations) = run_seed(seed, Arm::default(), GATE_LIMITS);
        eprintln!("{}", describe(&obs));
        assert!(violations.is_empty(), "{}", explain(&obs, &violations));
    }
}

/// Live counterfactual of invariant 2: every send issued twice under one
/// marker reaches the application twice, and the check sees it.
#[test]
fn double_send_turns_duplicate_red() {
    let arm = Arm {
        double_send: true,
        ..Arm::default()
    };
    let (obs, violations) = run_seed(GATE_SEEDS[0], arm, SWEEP_LIMITS);
    eprintln!("{}", describe(&obs));
    assert!(
        violations
            .iter()
            .any(|v| matches!(v, Violation::Duplicate { .. })),
        "{violations:?}"
    );
}

/// Live counterfactual of invariant 1: the recipient of the first send goes
/// offline after the warmup, so that send cannot arrive.
#[test]
fn offline_recipient_turns_lost_red() {
    let arm = Arm {
        drop_first_recipient: true,
        ..Arm::default()
    };
    let (obs, violations) = run_seed(GATE_SEEDS[0], arm, SWEEP_LIMITS);
    eprintln!("{}", describe(&obs));
    assert!(
        violations.contains(&Violation::Lost { id: "rg-0".into() }),
        "{violations:?}"
    );
}

/// Pinned failure of the sweep: seed 24, ten runs. Send `rg-4` (node 2 to
/// node 0, two hops) goes out at 38.8 s, a second before edge 0–3 is cut for
/// ten seconds; in 3 runs of 10 it never arrives: the sender cycles
/// `WaitingForPeer`/`Sending` every 10–60 s for over 240 s, while the
/// recipient counts 7 failed ratchet receives and 1 exhausted ratchet
/// handshake, and Link data is dropped for want of a session (288 times on
/// node 2, 464 on relay 3). The counters are named in the TASK-364 file;
/// this test asserts delivery, not them.
///
/// TASK-371 named the mechanism: the responder dropped its handshake during
/// the cut, proved the late WELCOME and discarded it, and the initiator sat
/// on a one-sided session. On main before the fix 6 of 278 runs were red.
#[test]
fn seed_24_first_contact_survives_a_cut() {
    for run_no in 0..10 {
        let (obs, violations) = run_seed(24, Arm::default(), SWEEP_LIMITS);
        eprintln!("run {run_no}: {}", describe(&obs));
        assert!(violations.is_empty(), "{}", explain(&obs, &violations));
    }
}

/// TASK-601: the same graph under scene seed 290, the one red run of 300
/// scene seeds (`seed_24_scene_seed_sweep`, 1-300). Send `rg-0` (node 7 to
/// node 0, three hops) opens its Link through edge 0–3 while 0–4 is cut.
/// R (node 0) switches at M3 at 39.2 s and its M4 is lost; edge 0–3 is cut
/// from 40 s to 50 s, and the four M4 resends a second apart all die on it.
/// I (node 7) waits in `AwaitDone` for an M4 nobody sends any more, and its
/// chat Link reads "already upgrading" until the 60 s silence deadline
/// fails it at 100 s; the message arrives at 220 s against the 210 s
/// deadline. One scene seed gives one timeline, so this is red or green on
/// every run.
#[test]
fn seed_24_first_contact_survives_an_m4_lost_to_a_cut() {
    let (obs, violations) = run_scene(24, Some(290), Arm::default(), SWEEP_LIMITS);
    eprintln!("{}", describe(&obs));
    assert!(violations.is_empty(), "{}", explain(&obs, &violations));
}

/// Seeds from `MIN_SIM_GRAPH_SEEDS`: `7`, `1-200` or `3,9,12`.
fn sweep_seeds() -> Vec<u64> {
    let spec = std::env::var("MIN_SIM_GRAPH_SEEDS").unwrap_or_else(|_| "1-20".to_string());
    spec.split(',')
        .flat_map(|part| match part.split_once('-') {
            Some((a, b)) => {
                let a: u64 = a.trim().parse().expect("seed");
                let b: u64 = b.trim().parse().expect("seed");
                (a..=b).collect::<Vec<_>>()
            }
            None => vec![part.trim().parse().expect("seed")],
        })
        .collect()
}

#[test]
#[ignore = "sweep: run by hand or at night, seeds in MIN_SIM_GRAPH_SEEDS"]
fn graph_seed_sweep() {
    let mut failed = Vec::new();
    for seed in sweep_seeds() {
        let (obs, violations) = run_seed(seed, Arm::default(), SWEEP_LIMITS);
        eprintln!("{}", describe(&obs));
        if !violations.is_empty() {
            eprintln!("  FAILED\n{}", explain(&obs, &violations));
            failed.push(seed);
        }
    }
    assert!(failed.is_empty(), "failed seeds: {failed:?}");
}

/// TASK-601 probe: graph 24 under the scene seeds of `MIN_SIM_SCENE_SEEDS`
/// (same syntax as the graph seeds), one line per run, red runs keep their log.
#[test]
#[ignore = "probe: run by hand"]
fn seed_24_scene_seed_sweep() {
    let spec = std::env::var("MIN_SIM_SCENE_SEEDS").unwrap_or_else(|_| "1-20".to_string());
    let mut failed = Vec::new();
    for part in spec.split(',') {
        let range = match part.split_once('-') {
            Some((a, b)) => {
                a.trim().parse::<u64>().expect("seed")..=b.trim().parse().expect("seed")
            }
            None => {
                let a = part.trim().parse::<u64>().expect("seed");
                a..=a
            }
        };
        for scene_seed in range {
            let (obs, violations) = run_scene(24, Some(scene_seed), Arm::default(), SWEEP_LIMITS);
            eprintln!("scene {scene_seed}: {}", describe(&obs));
            if !violations.is_empty() {
                eprintln!("  FAILED\n{}", explain(&obs, &violations));
                failed.push(scene_seed);
            }
        }
    }
    assert!(failed.is_empty(), "failed scene seeds: {failed:?}");
}
