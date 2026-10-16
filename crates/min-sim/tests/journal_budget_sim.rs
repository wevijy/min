// SPDX-License-Identifier: Apache-2.0
//! TASK-367: how many lines the bug-report journal takes from an idle node.
//!
//! The journal (`min_ffi::diag`) keeps every `tracing` event at `info` and
//! above, of any target, in two segments of 1 MiB, and promises a week of
//! history. The budget a node may spend is therefore
//! [`JOURNAL_BYTES`] / [`JOURNAL_KEEP_MINUTES`] bytes a minute; divided by the
//! measured bytes of one journal line it is [`LINES_PER_MINUTE_BUDGET`].
//!
//! **Scene.** `nodes` nodes on a full mesh of LAN edges, transport off, no
//! sends: each node hears every other node's self-announce directly, the way
//! phones in one room do. Every node runs the same code on the same edges,
//! so the lines of the whole process divided by `nodes` are one node's.
//!
//! **Instrument.** A counting subscriber installed for the test's thread
//! (the runtime is current-thread), at the journal's level and with no target
//! filter, as `diag_layer` has none. It keeps the count per message so a
//! verdict names which line spends the budget. Its live control is the
//! warm-up: the first announce of each peer is news and must reach it.
//!
//! **Red arm.** Before TASK-367 every received announce, a periodic
//! re-announce included, was an `info` line. Measured 2026-10-17 on
//! `2b497416` with this file: 0.25 lines/min a node with 2 nodes, 2.25 with
//! 10 and 7.25 with 30, against a budget of 1.81. The gate runs the room of
//! 10, which that code fails.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use min_node::config::Config;
use min_sim::{spawn_scenario, LinkModel, NodeId, Scenario, SpawnArgs, Topology, Workload};
use tracing::level_filters::LevelFilter;

/// Bytes the journal keeps: two segments of 1 MiB (`journal.rs`,
/// `SEGMENT_MAX_BYTES`).
const JOURNAL_BYTES: u64 = 2 << 20;

/// History the journal promises: two segments of 84 h (`journal.rs`,
/// `KEEP_MS`), a week.
const JOURNAL_KEEP_MINUTES: u64 = 2 * 84 * 60;

/// Bytes of one journal line, measured on the stand 2026-10-17 (TASK-368
/// idle window, `files/logs/diag.log` of both emulators: 2316 B / 20 lines
/// and 2503 B / 22 lines).
const JOURNAL_LINE_BYTES: u64 = 115;

/// Lines a minute a node may write and still keep a week in the journal.
const LINES_PER_MINUTE_BUDGET: f64 =
    JOURNAL_BYTES as f64 / JOURNAL_KEEP_MINUTES as f64 / JOURNAL_LINE_BYTES as f64;

/// Virtual time measured, after [`WARM_UP`]: five self-announce periods.
const WINDOW: Duration = Duration::from_secs(5 * 240);

/// Start-up lines (identity, transports, first announces) are not idle.
const WARM_UP: Duration = Duration::from_secs(60);

/// Nodes in the room the gate measures.
const GATE_NODES: u32 = 10;

/// Journal lines per message, shared between the subscriber and the test.
#[derive(Clone, Default)]
struct Lines(Arc<Mutex<BTreeMap<String, u64>>>);

impl Lines {
    fn take(&self) -> BTreeMap<String, u64> {
        std::mem::take(&mut *self.0.lock().expect("lock"))
    }
}

#[derive(Default)]
struct MessageOnly {
    message: String,
}

impl tracing::field::Visit for MessageOnly {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        }
    }
}

impl tracing::Subscriber for Lines {
    fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
        *meta.level() <= tracing::Level::INFO
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::INFO)
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut line = MessageOnly::default();
        event.record(&mut line);
        let key = format!("{} {}", event.metadata().target(), line.message);
        *self.0.lock().expect("lock").entry(key).or_default() += 1;
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// What one idle run wrote to the journal.
struct Idle {
    /// Lines per node per minute after the warm-up.
    per_minute: f64,
    /// The lines of the measured window, per message.
    counts: BTreeMap<String, u64>,
    /// Lines of the warm-up: the instrument's live control.
    warm_up_lines: u64,
}

/// Journal lines on an idle full mesh of `nodes`.
async fn idle_lines(nodes: u32) -> Idle {
    let lines = Lines::default();
    let _guard = tracing::subscriber::set_default(lines.clone());
    let scenario = Scenario {
        seed: 1,
        nodes,
        topology: Topology::FullMesh,
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        medium: None,
        propagation: None,
        known_peers: Vec::new(),
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config_fn = |_id: NodeId| Config::default();
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    let drain = async { while run.next_event().await.is_some() {} };
    let _ = tokio::time::timeout(WARM_UP, drain).await;
    let warm_up_lines = lines.take().values().sum();
    let drain = async { while run.next_event().await.is_some() {} };
    let _ = tokio::time::timeout(WINDOW, drain).await;
    let counts = lines.take();
    run.shutdown().await;
    let total: u64 = counts.values().sum();
    let minutes = WINDOW.as_secs_f64() / 60.0;
    Idle {
        per_minute: total as f64 / f64::from(nodes) / minutes,
        counts,
        warm_up_lines,
    }
}

fn top(counts: &BTreeMap<String, u64>) -> String {
    let mut rows: Vec<_> = counts.iter().collect();
    rows.sort_by(|a, b| b.1.cmp(a.1));
    rows.iter()
        .take(8)
        .map(|(k, v)| format!("{v:>6} {k}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// AC#1: a room of idle nodes stays inside the week budget.
#[tokio::test(start_paused = true)]
async fn an_idle_room_keeps_a_week_in_the_journal() {
    let idle = idle_lines(GATE_NODES).await;
    assert!(
        idle.warm_up_lines > 0,
        "the instrument saw no line, not even the first announces"
    );
    assert!(
        idle.per_minute <= LINES_PER_MINUTE_BUDGET,
        "{:.2} lines/min per node, budget {LINES_PER_MINUTE_BUDGET:.2}:\n{}",
        idle.per_minute,
        top(&idle.counts)
    );
}

/// AC#2: the same budget in a room of dozens of nodes. Measurement, not a
/// gate: run with `--ignored --nocapture`.
#[tokio::test(start_paused = true)]
#[allow(clippy::print_stdout)]
#[ignore = "measurement for TASK-367 AC#2"]
async fn journal_lines_grow_with_the_room() {
    for nodes in [2, 10, 30] {
        let idle = idle_lines(nodes).await;
        let days = JOURNAL_BYTES as f64 / (idle.per_minute * JOURNAL_LINE_BYTES as f64) / 1440.0;
        println!(
            "MEASURE nodes={nodes} lines_per_min={:.2} budget={LINES_PER_MINUTE_BUDGET:.2} days={days:.1} warm_up_lines={}\n{}",
            idle.per_minute,
            idle.warm_up_lines,
            top(&idle.counts)
        );
    }
}
