// SPDX-License-Identifier: Apache-2.0
//! TASK-364: random topologies by seed, checked against four invariants.
//!
//! A hand-drawn scene answers the question its author thought of; a random
//! graph asks the ones nobody did. [`generate`] builds a connected graph from a
//! seed (a random spanning tree plus random extra edges up to the requested
//! mean degree), gives every edge a random preset and loss, cuts random
//! non-bridge edges for a while, and plans random sends. [`run`] drives the
//! scene, and [`check`] holds the observation against four invariants:
//!
//! 1. **Not lost** — every send reaches its recipient before the deadline:
//!    the graph stays connected at every moment, so a loss is a defect.
//! 2. **Not twice** — the application of the recipient sees each send once.
//! 3. **Not multiplied** — bytes of the send-driven traffic per hop of the
//!    shortest path of a send stay under [`Limits::bytes_per_hop`].
//! 4. **No runaway repeats** — the repeat counters of every node stay under
//!    [`Limits::repeats_per_send`] per send.
//!
//! A failed seed is replayed with one command, which [`replay_command`] prints.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::time::Duration;

use min_node::config::{Config, TransportMode};
use min_node::{MetricsSnapshot, NodeEvent};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

use crate::harness::{marker_payload, parse_marker, plain_send_lxmf, spawn_scenario, SpawnArgs};
use crate::link::{LinkModel, LossModel};
use crate::net::{edge_key, NodeId};
use crate::report::RunReport;
use crate::scenario::{LinkOverride, ScheduledAction, ScheduledEvent, Topology, Workload};
use crate::trace::PktCtx;
use crate::Scenario;

/// Announce convergence before the first send, virtual ms.
pub const WARMUP_MS: u64 = 30_000;
/// Mean gap between two planned sends, virtual ms.
pub const SEND_GAP_MS: u64 = 3_000;
/// How long a send has to arrive, virtual ms from the send. First contact
/// under loss recovers through re-drives tens of seconds apart: over 60
/// seeds, measured with a 240 s deadline, the slowest send that arrived took 96 s (median of the per-seed
/// worst 28 s), so 180 s is the slowest recovery with a margin, and what is
/// still missing at 180 s is stuck, not slow.
pub const DELIVERY_DEADLINE_MS: u64 = 180_000;
/// Self-announce interval of every node, seconds: fast convergence, as the
/// other multi-hop scenes use.
pub const ANNOUNCE_INTERVAL_SECS: u64 = 2;
/// Plaintext size of a send: the marker plus zero padding.
pub const PAYLOAD_BYTES: usize = 128;
/// Shortest and longest cut of an edge, virtual ms.
pub const CUT_MS: std::ops::Range<u64> = 5_000..20_000;
/// Edge presets the generator draws from. BLE and LoRa are left out: without
/// a medium their narrow edges measure the radio model, not the protocol.
pub const EDGE_PRESETS: [&str; 3] = ["tcp_lan", "tcp_wan", "wifi_adhoc"];
/// Gap between a send and its copy in the double-send arm, virtual ms: a
/// second apart, so the copy is a message of its own.
pub const DOUBLE_SEND_GAP_MS: u64 = 2_000;
/// Seed salt of the generator, so a graph seed does not repeat the
/// `SimNet` loss stream, which takes the same seed.
const GRAPH_SEED_SALT: u64 = 0x4752_4150_485f_5249; // "GRAPH_RI"

/// What a random graph is made of.
#[derive(Debug, Clone, Copy)]
pub struct GraphSpec {
    /// Number of nodes.
    pub nodes: u32,
    /// Target mean degree; the spanning tree already gives `2(n-1)/n`.
    pub mean_degree: f64,
    /// Each edge draws its loss uniformly from `0..max_loss_p`.
    pub max_loss_p: f64,
    /// Temporary cuts of non-bridge edges, one at a time.
    pub cuts: u32,
    /// Planned sends between random pairs.
    pub sends: u32,
}

/// One planned send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlannedSend {
    /// Virtual ms from the start of the run.
    pub at_ms: u64,
    /// The sender.
    pub from: NodeId,
    /// The recipient.
    pub to: NodeId,
}

/// A generated scene: the scenario, its sends and the shortest paths.
#[derive(Debug, Clone)]
pub struct RandomGraph {
    /// The seed it was generated from.
    pub seed: u64,
    /// The scenario: topology, per-edge links and the cut schedule.
    pub scenario: Scenario,
    /// Sends in time order.
    pub sends: Vec<PlannedSend>,
    /// Shortest path in hops over the uncut graph, `[from][to]`.
    pub hops: Vec<Vec<u32>>,
}

/// Generate a connected random graph with its cuts and sends from `seed`.
pub fn generate(seed: u64, spec: GraphSpec) -> RandomGraph {
    assert!(spec.nodes >= 2, "a graph needs two nodes");
    let mut rng = StdRng::seed_from_u64(seed ^ GRAPH_SEED_SALT);
    let n = spec.nodes;
    let edges = random_connected_edges(&mut rng, n, spec.mean_degree);
    let link_overrides = edges
        .iter()
        .map(|&(a, b)| LinkOverride {
            a,
            b,
            link: random_link(&mut rng, spec.max_loss_p),
        })
        .collect::<Vec<_>>();
    let links: HashMap<(NodeId, NodeId), LinkModel> = link_overrides
        .iter()
        .map(|ov| (edge_key(ov.a, ov.b), ov.link))
        .collect();

    let send_window_ms = u64::from(spec.sends) * SEND_GAP_MS;
    let mut sends: Vec<PlannedSend> = (0..spec.sends)
        .map(|_| {
            let from = rng.random_range(0..n);
            let mut to = rng.random_range(0..n);
            while to == from {
                to = rng.random_range(0..n);
            }
            PlannedSend {
                at_ms: WARMUP_MS + rng.random_range(0..send_window_ms.max(1)),
                from: NodeId(from),
                to: NodeId(to),
            }
        })
        .collect();
    sends.sort_by_key(|s| s.at_ms);

    let schedule = random_cuts(&mut rng, n, &edges, &links, spec.cuts, send_window_ms);
    let hops = all_pairs_hops(n, &edges);
    let duration_ms = WARMUP_MS + send_window_ms + DELIVERY_DEADLINE_MS;
    RandomGraph {
        seed,
        scenario: Scenario {
            seed,
            nodes: n,
            topology: Topology::Graph { edges },
            link_overrides,
            duration_ms,
            workload: Workload::None,
            schedule,
            ..Scenario::default()
        },
        sends,
        hops,
    }
}

/// A random spanning tree (each node joins a random earlier one, in a random
/// order) plus random extra edges up to `mean_degree`.
fn random_connected_edges(rng: &mut StdRng, n: u32, mean_degree: f64) -> Vec<(NodeId, NodeId)> {
    let mut order: Vec<u32> = (0..n).collect();
    for i in (1..order.len()).rev() {
        order.swap(i, rng.random_range(0..=i));
    }
    let mut edges = Vec::new();
    let mut present = HashSet::new();
    for i in 1..order.len() {
        let a = NodeId(order[i]);
        let b = NodeId(order[rng.random_range(0..i)]);
        present.insert(edge_key(a, b));
        edges.push((a, b));
    }
    let max_edges = (n as usize) * (n as usize - 1) / 2;
    let target =
        ((f64::from(n) * mean_degree / 2.0).round() as usize).clamp(edges.len(), max_edges);
    while edges.len() < target {
        let a = NodeId(rng.random_range(0..n));
        let b = NodeId(rng.random_range(0..n));
        if a != b && present.insert(edge_key(a, b)) {
            edges.push((a, b));
        }
    }
    edges
}

fn random_link(rng: &mut StdRng, max_loss_p: f64) -> LinkModel {
    let preset = EDGE_PRESETS[rng.random_range(0..EDGE_PRESETS.len())];
    let mut link = LinkModel::preset_by_name(preset).expect("listed preset exists");
    let p = if max_loss_p > 0.0 {
        rng.random_range(0.0..max_loss_p)
    } else {
        0.0
    };
    link.loss = LossModel::Uniform { p };
    link
}

/// Cuts of non-bridge edges inside the send window, never two at once, so
/// the graph stays connected at every moment.
fn random_cuts(
    rng: &mut StdRng,
    n: u32,
    edges: &[(NodeId, NodeId)],
    links: &HashMap<(NodeId, NodeId), LinkModel>,
    cuts: u32,
    send_window_ms: u64,
) -> Vec<ScheduledEvent> {
    let cuttable: Vec<(NodeId, NodeId)> = edges
        .iter()
        .copied()
        .filter(|&e| {
            let rest: Vec<_> = edges.iter().copied().filter(|&x| x != e).collect();
            all_pairs_hops(n, &rest)[0].iter().all(|h| *h != u32::MAX)
        })
        .collect();
    let mut schedule = Vec::new();
    if cuttable.is_empty() || cuts == 0 {
        return schedule;
    }
    let slot_ms = send_window_ms / u64::from(cuts);
    for i in 0..u64::from(cuts) {
        let (a, b) = cuttable[rng.random_range(0..cuttable.len())];
        let len = rng.random_range(CUT_MS).min(slot_ms.max(1));
        let start = WARMUP_MS + i * slot_ms + rng.random_range(0..(slot_ms - len).max(1));
        schedule.push(ScheduledEvent {
            at_ms: start,
            action: ScheduledAction::LinkDown { a, b },
        });
        schedule.push(ScheduledEvent {
            at_ms: start + len,
            action: ScheduledAction::LinkUp {
                a,
                b,
                link: links[&edge_key(a, b)],
            },
        });
    }
    schedule
}

/// BFS hop counts between all pairs; `u32::MAX` for an unreachable pair.
fn all_pairs_hops(n: u32, edges: &[(NodeId, NodeId)]) -> Vec<Vec<u32>> {
    let mut adj = vec![Vec::new(); n as usize];
    for &(a, b) in edges {
        adj[a.0 as usize].push(b.0 as usize);
        adj[b.0 as usize].push(a.0 as usize);
    }
    (0..n as usize)
        .map(|src| {
            let mut dist = vec![u32::MAX; n as usize];
            dist[src] = 0;
            let mut queue = VecDeque::from([src]);
            while let Some(u) = queue.pop_front() {
                for &v in &adj[u] {
                    if dist[v] == u32::MAX {
                        dist[v] = dist[u] + 1;
                        queue.push_back(v);
                    }
                }
            }
            dist
        })
        .collect()
}

/// Levers of a run that break it on purpose, for the counterfactual arms.
#[derive(Debug, Clone, Copy, Default)]
pub struct Arm {
    /// Send every message again [`DOUBLE_SEND_GAP_MS`] later, under its own
    /// `send_id` and the same marker: the application of the recipient must
    /// then see the marker twice. A repeat under the SAME `send_id` does not
    /// make a second message (measured: 20 issued, 10 arrived), so it would
    /// leave the invariant green and prove nothing.
    pub double_send: bool,
    /// Take the recipient of the first send offline for the whole run after
    /// the warmup: that send cannot arrive.
    pub drop_first_recipient: bool,
}

/// A send as the run issued it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sent {
    /// The marker the payload carries.
    pub id: String,
    /// The planned send it came from.
    pub plan: PlannedSend,
    /// Shortest path in hops from sender to recipient.
    pub hops: u32,
}

/// A marker the application of a node received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery {
    /// The marker.
    pub id: String,
    /// The node whose application got it.
    pub node: NodeId,
    /// Virtual ms from the start of the run.
    pub at_ms: u64,
}

/// What a run produced, for [`check`].
#[derive(Debug, Clone, Default)]
pub struct Observation {
    /// The seed of the scene.
    pub seed: u64,
    /// Sends in the order issued.
    pub sent: Vec<Sent>,
    /// Every marker an application received, duplicates included.
    pub deliveries: Vec<Delivery>,
    /// Send-driven bytes on the air: every transmission once, all contexts
    /// except the periodic ones ([`is_periodic`]).
    pub send_bytes: u64,
    /// Repeat counters per node ([`repeats`]).
    pub repeats: Vec<u64>,
    /// Send receipts as the senders reported them: marker, virtual ms and
    /// the status, for reading a failed seed.
    pub receipts: Vec<(String, u64, String)>,
}

/// Ceilings of the invariants 3 and 4.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Send-driven bytes per hop of the shortest path of a send.
    pub bytes_per_hop: u64,
    /// Repeats of one node per send of the run, plus [`Limits::repeats_floor`].
    pub repeats_per_send: u64,
    /// Repeats any node may make regardless of the sends.
    pub repeats_floor: u64,
}

/// One broken invariant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Violation {
    /// Invariant 1: the send did not reach its recipient by the deadline.
    Lost {
        /// The marker.
        id: String,
    },
    /// Invariant 2: the recipient's application got the send more than once.
    Duplicate {
        /// The marker.
        id: String,
        /// How many times it arrived.
        copies: usize,
    },
    /// Invariant 3: send-driven traffic over the ceiling.
    Multiplied {
        /// Send-driven bytes per hop of the sends.
        bytes_per_hop: u64,
        /// The ceiling.
        ceiling: u64,
    },
    /// Invariant 4: a node repeated more than the ceiling.
    RunawayRepeats {
        /// The node.
        node: NodeId,
        /// Its repeats.
        repeats: u64,
        /// The ceiling.
        ceiling: u64,
    },
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Violation::Lost { id } => write!(f, "lost: {id} did not arrive by the deadline"),
            Violation::Duplicate { id, copies } => {
                write!(f, "duplicate: {id} reached the application {copies} times")
            }
            Violation::Multiplied {
                bytes_per_hop,
                ceiling,
            } => write!(f, "multiplied: {bytes_per_hop} B per hop > {ceiling}"),
            Violation::RunawayRepeats {
                node,
                repeats,
                ceiling,
            } => write!(
                f,
                "runaway repeats: node {} made {repeats} > {ceiling}",
                node.0
            ),
        }
    }
}

/// Contexts that run on a timer whatever is sent: they are not traffic of a
/// send, and a quiet graph makes them anyway.
pub fn is_periodic(ctx: PktCtx) -> bool {
    matches!(ctx, PktCtx::Announce | PktCtx::Keepalive)
}

/// Repeat counters of a node: transmissions it made again for something
/// already sent once.
pub fn repeats(m: &MetricsSnapshot) -> u64 {
    m.resource_retransmits
        + m.resource_tx_readvertised
        + m.pair_resent
        + m.link_pq_announce_resent
        + m.group_nack_resent
        + m.roster_invite_repeat
}

/// Hold an observation against the four invariants.
pub fn check(obs: &Observation, limits: Limits) -> Vec<Violation> {
    let mut violations = Vec::new();
    let mut copies: HashMap<&str, Vec<u64>> = HashMap::new();
    let recipient: HashMap<&str, NodeId> = obs
        .sent
        .iter()
        .map(|s| (s.id.as_str(), s.plan.to))
        .collect();
    for d in &obs.deliveries {
        if recipient.get(d.id.as_str()) == Some(&d.node) {
            copies.entry(d.id.as_str()).or_default().push(d.at_ms);
        }
    }
    let mut seen = HashSet::new();
    let mut send_hops = 0u64;
    for s in &obs.sent {
        // A double-sent marker is one send: check it once.
        if !seen.insert(s.id.as_str()) {
            continue;
        }
        send_hops += u64::from(s.hops);
        let arrivals = copies.get(s.id.as_str()).map(Vec::as_slice).unwrap_or(&[]);
        let deadline = s.plan.at_ms + DELIVERY_DEADLINE_MS;
        if !arrivals.iter().any(|t| *t <= deadline) {
            violations.push(Violation::Lost { id: s.id.clone() });
        }
        if arrivals.len() > 1 {
            violations.push(Violation::Duplicate {
                id: s.id.clone(),
                copies: arrivals.len(),
            });
        }
    }
    // Per hop of every send, delivered or not: a lost send spent its bytes
    // too, and leaving it out of the divisor would read a loss as a multiplication.
    if let Some(bytes_per_hop) = obs.send_bytes.checked_div(send_hops) {
        if bytes_per_hop > limits.bytes_per_hop {
            violations.push(Violation::Multiplied {
                bytes_per_hop,
                ceiling: limits.bytes_per_hop,
            });
        }
    }
    let ceiling = limits.repeats_floor + limits.repeats_per_send * seen.len() as u64;
    for (i, r) in obs.repeats.iter().enumerate() {
        if *r > ceiling {
            violations.push(Violation::RunawayRepeats {
                node: NodeId(i as u32),
                repeats: *r,
                ceiling,
            });
        }
    }
    violations
}

/// The command that replays one seed of the sweep.
pub fn replay_command(seed: u64) -> String {
    format!(
        "MIN_SIM_GRAPH_SEEDS={seed} cargo test -p min-sim --test random_graph_invariants \
         -- --ignored --exact graph_seed_sweep"
    )
}

/// Node config of a random graph: every node relays, announces fast.
fn graph_node_config() -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = ANNOUNCE_INTERVAL_SECS;
    c.transport.mode = TransportMode::On;
    c
}

/// Drive a generated scene and collect what [`check`] needs.
///
/// The caller owns the runtime: `#[tokio::test(start_paused = true)]` on a
/// current-thread runtime, as every scene of this crate.
pub async fn run(graph: &RandomGraph, arm: Arm) -> anyhow::Result<(Observation, RunReport)> {
    let mut scenario = graph.scenario.clone();
    // TASK-592: the ends of every send know each other through a card, both
    // ways, as contacts in the app do.
    for send in &graph.sends {
        for (who, peer) in [(send.from, send.to), (send.to, send.from)] {
            let known = crate::KnownPeer { who, peer };
            if !scenario.known_peers.contains(&known) {
                scenario.known_peers.push(known);
            }
        }
    }
    if let (true, Some(first)) = (arm.drop_first_recipient, graph.sends.first()) {
        scenario.schedule.push(ScheduledEvent {
            at_ms: WARMUP_MS,
            action: ScheduledAction::NodeOffline { id: first.to },
        });
    }
    let config_fn = |_: NodeId| graph_node_config();
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })?;
    let mut obs = Observation {
        seed: graph.seed,
        ..Observation::default()
    };
    let start = tokio::time::Instant::now();
    // (marker, send_id, plan, issue time): the double-send arm adds a copy
    // under its own send_id a little later, so the node sees two messages.
    let mut issues: Vec<(String, String, PlannedSend, u64)> = Vec::new();
    for (i, plan) in graph.sends.iter().enumerate() {
        let id = format!("rg-{i}");
        issues.push((id.clone(), id.clone(), *plan, plan.at_ms));
        if arm.double_send {
            issues.push((
                id.clone(),
                format!("{id}-again"),
                *plan,
                plan.at_ms + DOUBLE_SEND_GAP_MS,
            ));
        }
    }
    issues.sort_by_key(|(_, _, _, at)| *at);
    for (id, send_id, plan, at_ms) in issues {
        drain_until(&mut run, &mut obs, start + Duration::from_millis(at_ms)).await;
        let cmd = plain_send_lxmf(
            &send_id,
            run.nodes[plan.to.0 as usize].dest_hash,
            marker_payload(&id, PAYLOAD_BYTES),
        );
        run.nodes[plan.from.0 as usize]
            .cmd_tx
            .send(cmd)
            .await
            .map_err(|_| anyhow::anyhow!("cmd channel of node {:?} closed", plan.from))?;
        obs.sent.push(Sent {
            id,
            plan,
            hops: graph.hops[plan.from.0 as usize][plan.to.0 as usize],
        });
    }
    drain_until(
        &mut run,
        &mut obs,
        start + Duration::from_millis(scenario.duration_ms),
    )
    .await;
    let report = run.shutdown().await;
    obs.send_bytes = report
        .transport
        .tx_bytes_by_ctx
        .iter()
        .filter(|(ctx, _)| !is_periodic(**ctx))
        .map(|(_, b)| *b)
        .sum();
    obs.repeats = report.node_metrics.iter().map(repeats).collect();
    Ok((obs, report))
}

async fn drain_until(run: &mut crate::SimRun, obs: &mut Observation, until: tokio::time::Instant) {
    let sleep = tokio::time::sleep_until(until);
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            _ = &mut sleep => return,
            ev = run.next_event() => match ev {
                Some((node, at_ms, NodeEvent::LxmfReceived { content, .. })) => {
                    if let Some(id) = parse_marker(&content) {
                        obs.deliveries.push(Delivery { id: id.to_string(), node, at_ms });
                    }
                }
                Some((_, at_ms, NodeEvent::SendReceipt { send_id, status })) => {
                    obs.receipts.push((send_id, at_ms, format!("{status:?}")));
                }
                Some(_) => {}
                None => return,
            },
        }
    }
}

#[cfg(test)]
mod tests;
