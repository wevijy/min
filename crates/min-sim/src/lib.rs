// SPDX-License-Identifier: Apache-2.0
//! `min-sim` — SIM-1: deterministic protocol simulator for Min.
//!
//! [`SimInterface`] implements `min_transport::Transport` over [`SimNet`] —
//! plugged into `min_node::node_loop::<T: Transport>` one-to-one in place of
//! `ServerHandle`/`AutoInterfaceHandle`, with no edits to `min-node`/`min-transport`.
//!
//! ## Virtual time
//!
//! Delegated to tokio: consumer tests must use
//! `#[tokio::test(start_paused = true)]` **without** `flavor = "multi_thread"`
//! (current-thread runtime — the simulator's determinism requires a single
//! scheduling thread; multi-thread gives a non-deterministic order of
//! task wake-ups). [`VirtualClock`] only reads the paused
//! `tokio::time::Instant`; packet delivery in [`SimNet`] uses
//! `tokio::time::sleep` directly under the same paused clock.
//!
//! S1b: the mono/wall clocks of `min-node` itself are injected through
//! `min_node::Clock` (Virtual = paused tokio time) — time in the simulation
//! is fully virtual.
//!
//! **Invariant of blocking work (SIM-2 P0.5, proven by
//! `tests/clock_hazard.rs`):** any blocking operation on a node's path must
//! go through `tokio::task::spawn_blocking`. Pending `spawn_blocking` work
//! tokio counts it and does not rewind the clock for it (jump exactly 0), but
//! a wake-up from a raw `std::thread::spawn` the runtime does not count as work —
//! the clock jumps to the nearest deadline (in the control run, an hour) and **all delays
//! of the run silently become fiction**. Scale does not amplify the risk: the more
//! nodes, the less often the runtime sits idle. The 2026-08-06 probe confirmed "jump
//! 0" not on one wait but on ~24,000 junctions of blocking work with a
//! single deadline an hour away — exactly 0 ns of leakage.
//!
//! ## Tail latencies must not be published (`SIM-GATE-LOAD-SENSITIVITY`)
//!
//! And this is NOT about the clock: over 132 runs with a fixed seed, `p95` wanders
//! 6.3–48.4 s, while the machine load axis gives nothing (2×2 over 72 runs,
//! `p = 0.97`). The reason is that `p95` sits on the 30-second wall of
//! `PQ_BUNDLE_PULL_TTL`, and which side of it the percentile falls on is decided by
//! the `node.pq_pull_timeout_handshake` counter (0..5 with the same seed —
//! a consequence of the determinism ceiling below). **Publish the counter, not
//! the percentile on a step.** `p50` (39 ms in all 132 runs), delivery and channel
//! occupancy is not affected by this — it sits off the wall. Details and instrument —
//! `tests/clock_hazard.rs`.
//!
//! **Confirmed by a second instrument 2026-08-23** (180 runs with the campaign harness,
//! point `capacity_gate` `nodes=5, Random`, two arms with a counterfactual: quiet
//! `-c 4-11 --jobs 1` against load `-c 4,5 --jobs 3`):
//!
//! - delivery `mean = 0.9944`, **`sd = 0.0041`** (within-seed: 0.0035..0.0045),
//!   `min = 0.9800` out of 180, `max = 1.0000`;
//! - **the load gives nothing**: the median of arm L is even slightly above arm Q
//!   (0.9950 vs 0.9933) — that is, the effect is absent in measurable form, not
//!   weak. Matches `p = 0.97` on the same axis, measured independently;
//! - `0/30` triples below the floor 0.90 in each arm ⇒ frequency below 0.1; more
//!   rarer than this sample could test was not checked;
//! - **the 0.90 floor is 23 σ away from typical** — it is far from noise and will not
//!   turn red without a regression.
//!
//! Hence: **the number "delivery 0.887 under load", which stood for four months
//! in the internal backlog as P1, is unreachable — it is 26 σ below the measured mean
//! and 0.093 below the worst of the 180 runs. The base of the same record (0.990)
//! is confirmed exactly (1.1 σ). Where 0.887 came from is **still
//! unknown**; the conditions of that measurement were not in the record, and they were
//! not replaced by a guess.
//!
//! Bounds of this measurement: campaign harness (the same zeros were recorded
//! separately by the gate, 0/10
//! in quiet and 0/10 under `-c 0,1`), only the point `nodes=5`, debug. Points
//! `(15, Random)` and `(15, Repeating)` were not checked — their floors 0.85 and 0.65 are
//! irrelevant to the disputed number. `topology.mean_degree = 4.0` exactly in
//! all 180 runs (`full_mesh` at `nodes=5`), so the finding about the bias of
//! small seeds with `ble_sparse` does not transfer here.
//!
//! ## Determinism ceiling (SIM-DET-RNG — recorded, not fixed)
//!
//! **TASK-766 (2026-12-15): measured by arms, four sources cured.** On
//! `tests/link_mtu_reroute_sim.rs` one seed now gives the same time and bytes
//! in every run, in a fresh process and repeated in one
//! (`one_seed_gives_the_same_numbers_in_every_run`, seeds 2, 10, 13). What
//! moved the numbers: the delivery backoff's unseeded jitter (now seeded per
//! node from the scene, `OutboxConfig::backoff_seed`), the random arm order
//! of the node loop's `select!` (now `biased`), the `HashMap` order in which
//! the node walks its Links for the receivers' re-requests (now the order the
//! Links were made), and the OS thread finishing blocking work (under paused
//! time it now runs on the runtime thread, `min_node`'s `blocking::spawn`).
//! The crypto `OsRng` was turned off by an arm and moved **no** number: its
//! bytes differ between runs, the scene's times and byte totals do not. The
//! two bullets below are the reading of 2026-08.
//!
//! **TASK-767 (2026-12-15): the rest of the class, each on a scene that
//! meets it** (`tests/same_seed_sweep_sim.rs`): the peer-sync tick shift and
//! the path-request retry jitter are seeded per node from the scene
//! (`PropagationConfig::peer_sync_seed`, `PathfinderConfig::retry_jitter_seed`),
//! the retry tick walks its resolves, and the Resource tick one Link's
//! senders and receivers, in the order they were made; a stamp worked on the
//! blocking pool is taken a fixed virtual millisecond after the hand-off;
//! the harness's own blocking reads of durable stores run as the node's do.
//! `scripts/check-node-rng.py` (gate) keeps a new unseeded draw out of
//! node-side code. Map walks that drive sends have no static check: a scene
//! still meets them first, so the "Consequence for ACCEPTANCE" below holds
//! for a scene until a test shows it deterministic.
//!
//! The residual non-determinism of runs is **not the clock**:
//! - the node's crypto layer pulls `OsRng` (nonces/ephemeral keys; red-line —
//!   not seeded) ⇒ packet bytes and lengths change between runs;
//! - the `HashMap` iteration order in `min-node` changes the send order
//!   ⇒ the seeded loss stream of [`SimNet`] hits different packets.
//!
//! Guarantees pinned by the determinism tests
//! (`tests/topology_sim.rs::same_seed_same_send_plan`): under loss the
//! **send plan** is deterministic — the sequence of pairs
//! `(sender, recipient)` that the workload RNG chooses; on a loss-free
//! scene `sent` and delivery are stable. Bit-exactness of traces is not promised.
//! Full byte-determinism would require a seedable RNG in the crypto path — which is
//! outside the simulator's perimeter.
//!
//! ⚠️ **`SIM-LOSS-FREE-RUNS-ARE-NOT-IDENTICAL`: "loss-free runs are identical
//! fully" — withdrawn, it was false.** Measured 2026-08-31: nine runs
//! (`tcp_lan`, `loss_p = 0.0`, full_mesh 4, seed 7) give identical
//! `sent`/`delivered`/`lost`/`p50`/`p95`, but `transport.bytes_on_wire` is
//! **two different values** (509429 ×7, 514490 ×2, spread 0.99%), and
//! `transport.delivered` is 1613/1616, i.e. the divergence frequency is 2 out of 9.
//! The test that "pinned" this guarantee compared the pair
//! `(sent, delivered)` — both halves on a loss-free scene are nailed down, and the
//! false claim could not have been caught by it. Bytes are now guarded by a BAND
//! (`BYTES_ON_WIRE_SPREAD_CEIL`), not by equality.
//!
//! ⚠️ **`SIM-SENT-IS-ARITHMETIC-NOT-EVIDENCE`: `sent` is not evidence of
//! determinism.** `sent` is incremented exactly once per iteration
//! of the loop with a fixed `period_ms`, so `sent = duration_ms /
//! period_ms` under any RNG: the RNG chooses WHO sends, not HOW MANY. Measured:
//! `ble_crowd`, seeds 1/2/3 × 2 repeats — `sent = 300` in all six
//! (`300000/1000`). The counterfactual "`seed_from_u64` → `from_entropy`" would leave
//! the old assert green; a new arm on the same counterfactual turns red
//! (checked 2026-09-01).
//!
//! **Consequence for ACCEPTANCE of any edits (2026-08-23).** Since the send order
//! is non-deterministic by construction and declared irremovable, **any edit
//! whose acceptance is phrased as "runs became identical" or "the spread
//! disappeared" is unreachable — regardless of what it edits.** Acceptance must
//! rely on a **counter of the mechanism**, not on run reproducibility.
//!
//! This is the same principle as in the section about the wall above
//! ("publish the counter, not the percentile on a step"), only applied to edits rather than
//! to publishing numbers. The concrete case on which it was checked:
//! the hypothesis "inline `spawn_blocking` under `virtual_paused`, to remove the
//! dependence of order on the OS scheduler — the edit would remove ONE source out of two,
//! leaving the `HashMap` order, so there is nothing to build its acceptance ("became
//! deterministic") on. The edit was not made;
//! the analysis is kept internally under the name `SIM-GATE-LOAD-SENSITIVITY`.
//!
//! ## Scope
//!
//! **SIM-1 (S1–S5):** topologies line/ring/star/mesh/graph + per-edge
//! [`LinkOverride`]; harness ([`harness::spawn_scenario`]) — N real
//! `node_loop`s over a single [`SimNet`]; workload ([`Workload::Uniform`]) with
//! e2e metrics ([`LatencyStats`]); radio model (presets, [`geo`],
//! BLE fragmentation, schedule); TOML runner (`examples/run_scenario.rs`) with
//! the [`trace`] contract (`summary.json` + `trace.ndjson`); web viewer and
//! sweep analytics — `viz/` at the repo root (standalone, outside the workspace).
//!
//! **SIM-2 (P0–P2): capacity instrument.** Observability (transmission classes,
//! per-node counters, attribution of non-delivery) → model of the SHARED MEDIUM
//! ([`medium`]: airtime, CSMA, collisions at the receiver, half-duplex,
//! transmitter queue) → comparison tools:
//!
//! - [`campaign`] + `examples/run_campaign.rs` — multi-seed campaign with
//!   a parameter sweep; prints the median AND the spread. **A single run is not
//!   a conclusion by itself:** `OsRng` in the crypto layer (red-line) gives a spread
//!   of delivery in units of percent, i.e. on the order of a typical edit delta.
//! - [`RateScaling`] — `period_ms` per network or per participant: without this
//!   large crowds are measured at a load lowered N times.
//! - [`geo::Layout`] — density generator (a crowd is set by radius, not by a
//!   list of coordinates), the scene depends on the seed.
//! - `tests/capacity_gate.rs` — the capacity-curve floor in a test.
//!
//! What has already been found with this: `SIM-FIND-10` (relay `LinkProof`/`Data`/`Proof`
//! without duplicate suppression ⇒ broadcast storm in a mesh with cycles) and
//! `SIM-FIND-11` (a 31-fragment announce collapses the node-card radius to
//! ~4.7 m and gives a p95 tail of tens of seconds). Details are in the headers of
//! `scenarios/ble_crowd.toml` and `scenarios/ble_sparse.toml`.

#![warn(missing_docs)]

pub mod campaign;
mod clock;
pub(crate) mod geo;
mod group_report;
pub(crate) mod harness;
mod interface;
mod link;
pub(crate) mod medium;
mod net;
mod presets;
pub mod random_graph;
mod report;
pub mod runner;
mod scenario;
pub(crate) mod scenario_file;
pub mod trace;

pub use campaign::{Aggregate, CampaignJson, CampaignPoint, SeedRun, CAMPAIGN_SCHEMA_VERSION};
pub use clock::{VirtualClock, VIRTUAL_CLOCK_TICK_US};
pub use geo::{derive_link, topology_from_positions, DeriveLink, Position, RadioProfile};
pub use group_report::GroupReport;
pub use harness::{
    plain_send_lxmf, spawn_scenario, spawn_scenario_by_bare_address, spawn_scenario_staggered,
    spawn_scenario_unpaired, start_offset_ms, SimNodeHandle, SimRun, SpawnArgs, EDITED_PREFIX,
    SIM_WALL_EPOCH_MS,
};
pub use interface::SimInterface;
pub use link::{LinkModel, LossModel, MtuPolicy};
pub use medium::{EdgeKind, MediumModel, MediumReport};
pub use net::{detection_delay, NodeId, SimNet, UnicastRefusals};
pub use presets::{BLE_FRAG_HEADER, BLE_MTU, LORA_MTU, SLIM_ANNOUNCE_WIRE_BYTES};
pub use report::{LatencyStats, RunReport, SimReport, WorkloadReport};
pub use runner::{met_by_announce, run_once, RunOnce, RunOnceArgs, TraceLevel};
pub use scenario::{
    KnownPeer, LinkOverride, PairSelection, PropagationNodeRole, PropagationRoles, RateScaling,
    Scenario, ScenarioError, ScheduledAction, ScheduledEvent, Topology, Workload,
    DEFAULT_CLOCK_STEP_MS, DEFAULT_DELIVERY_IS_METRIC,
};
pub use scenario_file::{
    load_scenario_str, load_scenario_value, set_toml_path, LoadedScenario, ScenarioFileError,
    SCENARIO_SCHEMA_VERSION,
};
pub use trace::{
    is_delivery_ack, is_session_payload, PktClass, PktCtx, PktOutcome, SummaryJson, TraceEvent,
    TraceRecord, TraceSink, TransportSummary, SCHEMA_VERSION,
};
