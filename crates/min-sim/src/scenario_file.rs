// SPDX-License-Identifier: Apache-2.0
//! S4: TOML description of a scenario → [`Scenario`]. The schema is versioned
//! (`schema_version = 1`); unknown fields are an error (`deny_unknown_fields`).
//!
//! Example:
//! ```toml
//! schema_version = 1
//! name = "line_convergence"
//! seed = 42
//! nodes = 3
//! duration_ms = 30000
//!
//! [topology]
//! kind = "line"            # direct|line|ring|full_mesh|star|graph|positions
//!
//! [link]
//! preset = "wifi_adhoc"    # base; fields below — point override
//! loss_p = 0.05
//!
//! [medium]                 # P1, optional: shared medium (airtime, CSMA,
//! preset = "ble"           # collisions, queue). Without the section the channel capacity
//! queue_depth = 32         # is infinite and load figures are unreliable.
//!
//! [workload]
//! kind = "uniform"         # none|uniform
//! warmup_ms = 15000
//! period_ms = 2000
//! payload_bytes = 64
//! pairs = "random"         # random|fixed|all_to_one
//! rate = "per_network"     # per_network (default) | per_node — with per_node
//!                          # the period applies to EACH participant, that is,
//!                          # the load grows together with the crowd
//!
//! [radio]                  # only for topology.kind = "positions"
//! max_range_m = 30.0       # audibility range
//! layout = "uniform_disc"  # S3 generator: uniform_disc | grid
//! radius_m = 60.0          # radius of the crowd (for uniform_disc)
//! # positions = [[0,0],…]  # alternative to layout: explicit coordinates
//!
//! [node_config]
//! relay = [1]              # NodeId with TransportMode::On
//! relay_all = false        # all nodes — relay (mesh: otherwise multi-hop
//!                          # delivery in a sparse crowd is impossible)
//! self_announce_interval_secs = 1
//! known_peers = [[0, 2]]   # PKT-F9b: "0 already knows 2" — the address book
//!                          # (hybrid identity + ML-KEM pre-key) is seeded
//!                          # BEFORE the node starts
//!
//! [propagation]            # PKT-F9b, optional: role of the propagation node
//! enabled = true           # false = counterfactual "no node in the scene"
//! node = 1                 # NodeId of the node (my_propagation_dest + enabled)
//! clients = [0]            # whom to write propagation.node_dest_hex into
//! ```
//!
//! Several nodes with peers (`PROP-PEER-SYNC-INSTRUMENT`) — instead of `node` /
//! `clients` a list of roles; one node without peers remains the sugar above:
//! ```toml
//! [propagation]
//! peering = "mutual"       # mutual (default) | one_sided | off — the arm lever
//! [[propagation.nodes]]
//! node = 1
//! clients = [0]
//! peers = [2]              # in config.propagation.peers — the lxmf.propagation address of node 2
//! [[propagation.nodes]]
//! node = 2
//! clients = [3]
//! peers = [1]
//! ```

use serde::Deserialize;

use crate::geo::{layout_positions, topology_from_positions, Layout, Position, RadioProfile};
use crate::link::{LinkModel, LossModel, MtuPolicy};
use crate::medium::MediumModel;
use crate::net::NodeId;
use crate::scenario::{
    KnownPeer, LinkOverride, PairSelection, PropagationNodeRole, PropagationRoles, RateScaling,
    Scenario, ScenarioError, ScheduledAction, ScheduledEvent, Topology, Workload,
    DEFAULT_CLOCK_STEP_MS, DEFAULT_DELIVERY_IS_METRIC,
};
/// Version of the INPUT scenario file schema (`schema_version` in the TOML).
///
/// Deliberately separate from [`crate::trace::SCHEMA_VERSION`] (the version of the output
/// artifacts): extending `summary.json` must not require editing every
/// file in `scenarios/`.
pub const SCENARIO_SCHEMA_VERSION: u32 = 1;

/// Errors of loading a TOML scenario.
#[derive(Debug, thiserror::Error)]
pub enum ScenarioFileError {
    /// The text is not valid TOML or does not fit the file's shape.
    #[error("TOML parse: {0}")]
    Toml(#[from] toml::de::Error),
    /// `schema_version` is not [`SCENARIO_SCHEMA_VERSION`].
    #[error("schema_version {found} is not supported (expected {SCENARIO_SCHEMA_VERSION})")]
    UnsupportedVersion {
        /// The `schema_version` the file declares.
        found: u32,
    },
    /// A link or medium `preset` name that matches no known preset.
    #[error("unknown channel preset: {0}")]
    UnknownPreset(String),
    /// A string-valued option outside its allowed set (e.g. `mtu_policy`).
    #[error("unknown kind: {0}")]
    UnknownKind(String),
    /// Any other inconsistency in the file; the string names it.
    #[error("invalid scenario file: {0}")]
    Invalid(String),
    /// The built scenario failed [`Scenario::validate`].
    #[error(transparent)]
    Scenario(#[from] ScenarioError),
}

/// Result of loading: the scenario + node-config hints for the runner.
#[derive(Debug, Clone)]
pub struct LoadedScenario {
    /// `name` from the TOML.
    pub name: String,
    /// The validated scenario.
    pub scenario: Scenario,
    /// Nodes with `TransportMode::On` (relay).
    pub relays: Vec<u32>,
    /// Interval of self-announce for all nodes (s), if set.
    pub announce_interval_secs: Option<u64>,
    /// PKT-F1: ceiling of knocks on a silent `RESOURCE_PRF`, if set
    /// (`0` = the mechanism is not in the scene).
    pub resource_proof_knocks: Option<u32>,
    /// `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: `[outbox]
    /// `offline_handoff_after_attempts` of the node. The counterfactual arm "offline shoulder for
    /// an already known peer switched off" = a threshold unreachable in the scene.
    pub offline_handoff_after_attempts: Option<u32>,
    /// `DELIVERY-REDRIVE-POLICY`: `[outbox] redrive_on_announce` of the node. Three
    /// arms of one policy, including the counterfactual `off`.
    pub redrive_on_announce: Option<min_node::config::RedriveOnAnnounce>,
    /// `UNLINK-1` (TASK-589): `false` = no node sends a personal announce or
    /// a neighbour card; a destination is found by path request alone.
    pub personal_announce: Option<bool>,
    /// TASK-592: `false` = no node answers a path request for its permanent
    /// delivery address.
    pub answers_permanent: Option<bool>,
    /// TASK-592: `false` = the scene's acquaintances (`known_peers`) hold no
    /// meeting secret, as contacts made by a bare address.
    pub meeting_secrets: Option<bool>,
    /// `PROP-DELIVERY-FANOUT-UNCAPPED`: `[propagation]
    /// max_concurrent_deliveries` of the node. `0` = the counterfactual arm "no ceiling",
    /// that is, the behaviour before the line: N envelopes = N simultaneous `LinkRequest`s.
    pub prop_max_concurrent_deliveries: Option<usize>,
    /// `COLD-START-STALL-UNDER-LOSS`: `[ratchet] handshake_fail_fast` of the node.
    /// `false` = the counterfactual arm: the handshake sits out the 30-second TTL.
    pub handshake_fail_fast: Option<bool>,
    /// `COLD-START-STALL-UNDER-LOSS`: `[ratchet] handshake_stage_grace_secs`.
    /// A dummy arm of the measurement and a margin for slow channels.
    pub handshake_stage_grace_secs: Option<u64>,
    /// TASK-170 (e): `[bundle_serve]` of every node, so a scene shrinks the
    /// window and the budgets instead of growing to their real scale.
    pub bundle_serve: Option<min_node::config::BundleServeConfig>,
    /// Positions of the nodes (for `summary.json`), if the scenario is geometric.
    pub positions: Option<Vec<Position>>,
    /// `SIM-SCENARIOS-GATE-BLIND-TO-MISSING-RADIO-LINK`: the scene declared a
    /// `[radio]` section. Stored separately from [`LinkModel::is_radio`], because
    /// with `topology.kind = "positions"` `default_link` is overwritten
    /// by `radio.link`, and the latter is `#[serde(default)]`: without `[radio.link]` it
    /// resolves to [`LinkModel::ideal`] (`bandwidth_bps = u64::MAX`,
    /// `mtu_policy = Drop`), and the predicate "radio" on it is false.
    pub declares_radio: bool,
    /// TASK-372/373: each node starts at its own moment of `[0, start_jitter_ms)`
    /// ([`crate::harness::start_offset_ms`]). `0` keeps every node starting at
    /// t=0 — the mode that exposed TASK-369 and TASK-370, so it stays the
    /// default. A synchronous start also puts every node's periodic timers in
    /// one phase, and two hidden terminals then retry in lockstep and collide
    /// at the node between them on every attempt; phones never start together.
    /// Kept out of [`Scenario`] so that the scenes built in code stay as they
    /// are.
    pub start_jitter_ms: u64,
}

impl LoadedScenario {
    /// `SIM-SCENARIOS-GATE-BLIND-TO-MISSING-RADIO-LINK`: the scene measures radio —
    /// so its capacity figures without [`crate::MediumModel`] are unreliable.
    ///
    /// The sole owner of the predicate: it is used both by the set's gate
    /// (`tests/scenarios_gate.rs`) and by the runner's warning
    /// (`examples/run_scenario.rs`). Two copies would diverge, and the weaker one would
    /// silently free the scene from `[medium]`.
    ///
    /// The half "declared `[radio]`" is latent: as of 2026-09-01 none of the
    /// scenes in `scenarios/` passes through it — all the geometric scenes of the tree
    /// set `[radio.link] preset`. Therefore it is guarded by a
    /// synthetic scene in the gate test, not by the set.
    pub fn is_radio_scene(&self) -> bool {
        self.declares_radio || self.scenario.default_link.is_radio()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScenarioFileRepr {
    schema_version: u32,
    name: String,
    seed: u64,
    nodes: u32,
    duration_ms: u64,
    /// `SIM-GATE-LOAD-SENSITIVITY`: step of the virtual clock metronome, ms
    /// (see [`Scenario::clock_step_ms`]). Not set — [`DEFAULT_CLOCK_STEP_MS`].
    /// The counterfactual arm "instrument before the slice" = `--set clock_step_ms=0`.
    #[serde(default)]
    clock_step_ms: Option<u64>,
    /// `SIM-PROBE-NOT-A-RELIABILITY-SCENE`: `false` for probes, where zero
    /// delivery is built in by the setup (see [`Scenario::delivery_is_metric`]).
    #[serde(default)]
    delivery_is_metric: Option<bool>,
    /// TASK-372/373: staggered node start (see
    /// [`LoadedScenario::start_jitter_ms`]). Not set — `0`, every node at t=0.
    #[serde(default)]
    start_jitter_ms: Option<u64>,
    topology: TopologyRepr,
    #[serde(default)]
    link: LinkRepr,
    #[serde(default)]
    link_override: Vec<LinkOverrideRepr>,
    #[serde(default)]
    workload: Option<WorkloadRepr>,
    #[serde(default)]
    schedule: Vec<ScheduleRepr>,
    #[serde(default)]
    radio: Option<RadioRepr>,
    #[serde(default)]
    medium: Option<MediumRepr>,
    #[serde(default)]
    node_config: NodeConfigRepr,
    #[serde(default)]
    propagation: Option<PropagationRepr>,
}

/// PKT-F9b: section `[propagation]` — the role of LXMF propagation in the scene.
///
/// `enabled = false` — **the counterfactual arm**: the same scene, no node (neither
/// `my_propagation_dest`, nor `node_dest_hex` of the clients). A separate boolean flag,
/// not "remove the section", precisely so that the lever switches via `--set
/// propagation.enabled=false` and both arms are read from one file.
///
/// `PROP-PEER-SYNC-INSTRUMENT`: there may be several nodes (`[[propagation.nodes]]`),
/// while `node` / `clients` remain the sugar of a single node without peers — old scenes
/// load into the same [`PropagationRoles`] as before the change. The forms
/// are mutually exclusive.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PropagationRepr {
    #[serde(default = "default_true")]
    enabled: bool,
    node: Option<u32>,
    #[serde(default)]
    clients: Vec<u32>,
    #[serde(default)]
    nodes: Vec<PropagationNodeRepr>,
    /// The arm lever of the peers scene (see [`Peering`]). A string, not an edit of lists:
    /// `--set` handles only scalars.
    peering: Option<String>,
}

/// One node in `[[propagation.nodes]]`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PropagationNodeRepr {
    node: u32,
    #[serde(default)]
    clients: Vec<u32>,
    #[serde(default)]
    peers: Vec<u32>,
}

/// `PROP-PEER-SYNC-INSTRUMENT`: which peer lists from the file the nodes will get.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Peering {
    /// As written in the file; each pair must be mutual — otherwise the name
    /// of the arm would lie about what it executes.
    Mutual,
    /// Peers remain only at the FIRST node of the file: A knows B, B does not know A.
    OneSided,
    /// No node has peers — the counterfactual "layer 3 is not in the scene".
    Off,
}

impl Peering {
    fn parse(raw: Option<&str>) -> Result<Self, ScenarioFileError> {
        match raw.unwrap_or("mutual") {
            "mutual" => Ok(Self::Mutual),
            "one_sided" => Ok(Self::OneSided),
            "off" => Ok(Self::Off),
            other => Err(ScenarioFileError::UnknownKind(format!(
                "propagation.peering: {other} (mutual|one_sided|off)"
            ))),
        }
    }
}

impl PropagationRepr {
    /// Roles of the scene with the `peering` lever applied. `None` — the arm
    /// `enabled = false`: no nodes in the scene at all.
    fn resolve(&self) -> Result<Option<PropagationRoles>, ScenarioFileError> {
        // The lever is parsed also on a disabled role: a typo in `--set` must
        // not become a silent arm.
        let peering = Peering::parse(self.peering.as_deref())?;
        if !self.enabled {
            return Ok(None);
        }
        let ids = |list: &[u32]| list.iter().map(|n| NodeId(*n)).collect::<Vec<_>>();
        let mut roles = match (self.node, self.nodes.is_empty()) {
            (Some(node), true) => PropagationRoles::single(NodeId(node), ids(&self.clients)),
            (None, false) if self.clients.is_empty() => PropagationRoles {
                nodes: self
                    .nodes
                    .iter()
                    .map(|r| PropagationNodeRole {
                        node: NodeId(r.node),
                        clients: ids(&r.clients),
                        peers: ids(&r.peers),
                    })
                    .collect(),
            },
            (None, false) => {
                return Err(ScenarioFileError::Invalid(
                    "[propagation] clients next to [[propagation.nodes]]: clients \
                     are set inside their own node's role"
                        .into(),
                ))
            }
            (Some(_), false) => {
                return Err(ScenarioFileError::Invalid(
                    "[propagation]: node and [[propagation.nodes]] are mutually exclusive".into(),
                ))
            }
            (None, true) => {
                return Err(ScenarioFileError::Invalid(
                    "[propagation] requires node or [[propagation.nodes]]".into(),
                ))
            }
        };
        match peering {
            Peering::Mutual => {
                for role in &roles.nodes {
                    for p in &role.peers {
                        // A peer that is not a node is a scenario validation error, not a form
                        // of the arm; `Scenario::validate` will name it.
                        let Some(back) = roles.role_of(*p) else {
                            continue;
                        };
                        if !back.peers.contains(&role.node) {
                            return Err(ScenarioFileError::Invalid(format!(
                                "peering = \"mutual\", but node {} does not hold {} in peers — \
                                 this is the one_sided arm, name it explicitly",
                                p.0, role.node.0
                            )));
                        }
                    }
                }
            }
            Peering::OneSided => {
                let (first, rest) = roles
                    .nodes
                    .split_first_mut()
                    .expect("the shape above gives at least one node");
                if first.peers.is_empty() {
                    return Err(ScenarioFileError::Invalid(
                        "peering = \"one_sided\" with empty peers on the first node: the arm \
                         would coincide with off"
                            .into(),
                    ));
                }
                for role in rest {
                    role.peers.clear();
                }
            }
            Peering::Off => {
                for role in &mut roles.nodes {
                    role.peers.clear();
                }
            }
        }
        Ok(Some(roles))
    }
}

fn default_true() -> bool {
    true
}

/// P1: section `[medium]` — the shared medium. The absence of the section = the model before P1
/// (infinite channel capacity). Kept as an explicit opt-in, so that old
/// scenes on wired presets give the previous figures, and enabling the medium
/// was a visible decision of the scene's author, not a side effect.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MediumRepr {
    preset: Option<String>,
    bitrate_bps: Option<u64>,
    overhead_us: Option<u64>,
    slot_us: Option<u64>,
    cw_min: Option<u32>,
    cw_max: Option<u32>,
    max_backoff: Option<u32>,
    queue_depth: Option<usize>,
    broadcast_per_peer: Option<bool>,
    edge_kind: Option<String>,
    field_reassembly: Option<bool>,
}

impl MediumRepr {
    fn resolve(&self) -> Result<MediumModel, ScenarioFileError> {
        let mut medium = match &self.preset {
            Some(name) => MediumModel::preset_by_name(name)
                .ok_or_else(|| ScenarioFileError::UnknownPreset(format!("medium: {name}")))?,
            None => {
                return Err(ScenarioFileError::Invalid(
                    "[medium] requires a preset (ble|wifi_adhoc|lora): the medium has no \
                     meaningful default — bitrate and slot define the radio"
                        .into(),
                ))
            }
        };
        if let Some(v) = self.bitrate_bps {
            medium.bitrate_bps = v;
        }
        if let Some(v) = self.overhead_us {
            medium.overhead_us = v;
        }
        if let Some(v) = self.slot_us {
            medium.slot_us = v;
        }
        if let Some(v) = self.cw_min {
            medium.cw_min = v;
        }
        if let Some(v) = self.cw_max {
            medium.cw_max = v;
        }
        if let Some(v) = self.max_backoff {
            medium.max_backoff = v;
        }
        if let Some(v) = self.queue_depth {
            medium.queue_depth = v;
        }
        if let Some(v) = self.broadcast_per_peer {
            medium.broadcast_per_peer = v;
        }
        if let Some(v) = self.field_reassembly {
            medium.field_reassembly = v;
        }
        if let Some(name) = &self.edge_kind {
            medium.edge_kind = crate::medium::EdgeKind::by_name(name).ok_or_else(|| {
                ScenarioFileError::Invalid(format!(
                    "[medium] edge_kind = {name:?}: expected tcp, ble or auto"
                ))
            })?;
        }
        if medium.queue_depth == 0 {
            return Err(ScenarioFileError::Invalid(
                "[medium] queue_depth = 0: the transmitter could not send a single frame".into(),
            ));
        }
        if medium.cw_max < medium.cw_min {
            return Err(ScenarioFileError::Invalid(format!(
                "[medium] cw_max ({}) < cw_min ({})",
                medium.cw_max, medium.cw_min
            )));
        }
        Ok(medium)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TopologyRepr {
    kind: String,
    hub: Option<u32>,
    edges: Option<Vec<[u32; 2]>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkRepr {
    preset: Option<String>,
    latency_ms: Option<u64>,
    bandwidth_bps: Option<u64>,
    loss_p: Option<f64>,
    frag_payload: Option<usize>,
    p_frag: Option<f64>,
    dup_p: Option<f64>,
    reorder_p: Option<f64>,
    mtu: Option<usize>,
    mtu_policy: Option<String>,
}

/// `NAN-IN-GEO-KEEPS-THE-EDGE`: no real-valued field of the scenario has the
/// right to arrive as a non-number.
///
/// TOML 1.0 knows the literals `nan` and `inf`, `serde` accepts them, and then
/// the non-number goes through silently: `NaN` fails BOTH comparison branches (`d > max` and
/// `max <= 0.0` in [`crate::geo::derive_link`]) and therefore **keeps** the edge,
/// `NaN.clamp(0.0, 1.0)` returns `NaN` (measured, not derived), and already the
/// draw `rand::Rng::gen_bool(NaN)` panics with `InvalidProbability` —
/// that is, the refusal arrives a thousand lines away from the typo in the scenario.
///
/// One gate for all such fields is deliberate: the list of fields below grows along
/// with the schema, and there is no second such check in the code.
fn finite(value: f64, field: &str) -> Result<f64, ScenarioFileError> {
    if value.is_finite() {
        return Ok(value);
    }
    Err(ScenarioFileError::Invalid(format!(
        "{field} = {value}: not a finite number. TOML knows `nan`/`inf`, \
         but the model does not: such a value is not rejected by any comparison \
         and surfaces as a draw panic far from the place of the typo"
    )))
}

impl LinkRepr {
    fn resolve(&self) -> Result<LinkModel, ScenarioFileError> {
        for (value, field) in [
            (self.loss_p, "link.loss_p"),
            (self.p_frag, "link.p_frag"),
            (self.dup_p, "link.dup_p"),
            (self.reorder_p, "link.reorder_p"),
        ] {
            if let Some(v) = value {
                finite(v, field)?;
            }
        }
        let mut link = match &self.preset {
            Some(name) => LinkModel::preset_by_name(name)
                .ok_or_else(|| ScenarioFileError::UnknownPreset(name.clone()))?,
            None => LinkModel::ideal(),
        };
        if let Some(v) = self.latency_ms {
            link.latency_ms = v;
        }
        if let Some(v) = self.bandwidth_bps {
            link.bandwidth_bps = v;
        }
        match (self.loss_p, self.p_frag) {
            (Some(_), Some(_)) => {
                return Err(ScenarioFileError::Invalid(
                    "loss_p and p_frag are mutually exclusive".into(),
                ))
            }
            (Some(p), None) => link.loss = LossModel::Uniform { p },
            (None, Some(p_frag)) => {
                let frag_payload = self.frag_payload.ok_or_else(|| {
                    ScenarioFileError::Invalid("p_frag requires frag_payload".into())
                })?;
                link.loss = LossModel::PerFragment {
                    frag_payload,
                    p_frag,
                };
            }
            (None, None) => {
                if let Some(frag_payload) = self.frag_payload {
                    if let LossModel::PerFragment { p_frag, .. } = link.loss {
                        link.loss = LossModel::PerFragment {
                            frag_payload,
                            p_frag,
                        };
                    } else {
                        return Err(ScenarioFileError::Invalid(
                            "frag_payload without p_frag over the flat base".into(),
                        ));
                    }
                }
            }
        }
        if let Some(v) = self.dup_p {
            link.dup_p = v;
        }
        if let Some(v) = self.reorder_p {
            link.reorder_p = v;
        }
        if let Some(v) = self.mtu {
            link.mtu = v;
        }
        if let Some(policy) = &self.mtu_policy {
            link.mtu_policy = match policy.as_str() {
                "drop" => MtuPolicy::Drop,
                "fragment" => MtuPolicy::Fragment,
                other => {
                    return Err(ScenarioFileError::UnknownKind(format!(
                        "mtu_policy: {other}"
                    )))
                }
            };
        }
        // `LINK-MTU-INERT-ON-FRAGMENT-PRESETS`: under `Fragment` the field `mtu` is
        // read by NOBODY — both read points in the model stand under
        // `mtu_policy == Drop` (`net.rs`, the `PktOutcome::MtuDrop` branches), while the cost of
        // fragmentation is taken from `frag_payload`. The presets `ble` and
        // `wifi_adhoc` are exactly `Fragment`, so `--set link.mtu=…` on
        // them was a silent no-op: the sweep ran, the figures did not move, and this
        // was read as "MTU affects nothing".
        //
        // Hence the refusal, rather than silently bringing `frag_payload` to `mtu`:
        // the relation between them is DIFFERENT for the presets (`wifi_adhoc` — equality,
        // `ble` — minus the fragmentation header), and substituting it for the scene's
        // author would mean inventing a number.
        if self.mtu.is_some() && link.mtu_policy == MtuPolicy::Fragment {
            return Err(ScenarioFileError::Invalid(
                "link.mtu is set with mtu_policy = fragment, where it is not read by \
                 any point of the model. The lever of the fragment scene is \
                 link.frag_payload (+ link.p_frag); to make the MTU live, \
                 set mtu_policy = \"drop\" along with it"
                    .into(),
            ));
        }
        Ok(link)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkOverrideRepr {
    a: u32,
    b: u32,
    link: LinkRepr,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkloadRepr {
    kind: String,
    #[serde(default)]
    warmup_ms: u64,
    period_ms: Option<u64>,
    payload_bytes: Option<usize>,
    pairs: Option<String>,
    fixed: Option<Vec<[u32; 2]>>,
    sink: Option<u32>,
    /// S2: `per_network` (default, SIM-1 behaviour) | `per_node`.
    rate: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScheduleRepr {
    at_ms: u64,
    action: String,
    a: Option<u32>,
    b: Option<u32>,
    node: Option<u32>,
    /// `SIM-MEET-OVER-AIR`: the second participant of the acquaintance (`meet_over_air`).
    peer: Option<u32>,
    /// `SIM-GROUP-SCENE`: whom to invite to the group (`group_create`).
    members: Option<Vec<u32>>,
    /// `SIM-GROUP-SCENE`: the group name (`group_create`); the name is visible in the LXMF meta,
    /// so it is part of the scene, not cosmetics.
    name: Option<String>,
    /// `SIM-GROUP-SCENE`: size of the group message body (`group_send`).
    payload_bytes: Option<usize>,
    /// TASK-170 (p): the role `group_role` gives (`Role::to_u8`).
    role: Option<u8>,
    /// TASK-333: plaintext size of the file `send_file` sends.
    file_bytes: Option<u64>,
    /// TASK-170: `node_restart` also deletes the pair sidecar.
    forget_pairs: Option<bool>,
    /// TASK-170 (m): `node_restart` also deletes the own prekey sidecar.
    forget_prekeys: Option<bool>,
    /// TASK-170 (m′): `node_restart` copies the own prekey sidecar aside.
    backup_prekeys: Option<bool>,
    /// TASK-170 (m′): `node_restart` puts the copy back.
    restore_prekeys: Option<bool>,
    /// TASK-170 (m″): how far `clock_shift` sets the node's wall clock off
    /// the scene's, ms; negative is behind.
    wall_shift_ms: Option<i64>,
    link: Option<LinkRepr>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RadioRepr {
    #[serde(default)]
    link: LinkRepr,
    max_range_m: f64,
    #[serde(default = "default_loss_floor")]
    loss_floor: f64,
    #[serde(default = "default_loss_ceil")]
    loss_ceil: f64,
    #[serde(default = "default_loss_exp")]
    loss_exp: f64,
    /// Explicit list of coordinates. Mutually exclusive with `layout`.
    positions: Option<Vec<[f64; 2]>>,
    /// S3: layout generator — `uniform_disc` | `grid`.
    layout: Option<String>,
    /// Radius of the crowd for `uniform_disc`, m.
    radius_m: Option<f64>,
    /// Lattice step for `grid`, m.
    spacing_m: Option<f64>,
}

impl RadioRepr {
    /// Node positions: an explicit list or a generator. `seed` — from the scenario,
    /// so a multi-seed campaign varies the geometry too.
    fn resolve_positions(&self, nodes: u32, seed: u64) -> Result<Vec<Position>, ScenarioFileError> {
        match (&self.positions, &self.layout) {
            (Some(_), Some(_)) => Err(ScenarioFileError::Invalid(
                "[radio]: positions and layout are mutually exclusive".into(),
            )),
            (None, None) => Err(ScenarioFileError::Invalid(
                "[radio] requires positions or layout (uniform_disc|grid)".into(),
            )),
            (Some(list), None) => {
                if list.len() != nodes as usize {
                    return Err(ScenarioFileError::Invalid(format!(
                        "radio.positions: {} positions for nodes={nodes}",
                        list.len()
                    )));
                }
                list.iter()
                    .enumerate()
                    .map(|(i, [x, y])| {
                        Ok(Position {
                            x_m: finite(*x, &format!("radio.positions[{i}].x"))?,
                            y_m: finite(*y, &format!("radio.positions[{i}].y"))?,
                        })
                    })
                    .collect()
            }
            (None, Some(kind)) => {
                let need = |v: Option<f64>, field: &str| {
                    v.ok_or_else(|| {
                        ScenarioFileError::Invalid(format!("layout={kind} requires {field}"))
                    })
                };
                let layout = match kind.as_str() {
                    "uniform_disc" => Layout::UniformDisc {
                        radius_m: finite(need(self.radius_m, "radius_m")?, "radio.radius_m")?,
                    },
                    "grid" => Layout::Grid {
                        spacing_m: finite(need(self.spacing_m, "spacing_m")?, "radio.spacing_m")?,
                    },
                    other => {
                        return Err(ScenarioFileError::UnknownKind(format!("layout: {other}")))
                    }
                };
                layout_positions(layout, nodes, seed)
                    .map_err(|e| ScenarioFileError::Invalid(e.to_string()))
            }
        }
    }
}

fn default_loss_floor() -> f64 {
    0.01
}
fn default_loss_ceil() -> f64 {
    0.5
}
fn default_loss_exp() -> f64 {
    2.0
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeConfigRepr {
    #[serde(default)]
    relay: Vec<u32>,
    /// S3: all nodes — relay. For a sparse crowd otherwise there is no
    /// multi-hop delivery: listing a hundred ids by hand is pointless.
    #[serde(default)]
    relay_all: bool,
    self_announce_interval_secs: Option<u64>,
    /// PKT-F9b: directed pairs `[who, peer]` — "who already knows peer".
    /// The address book is seeded (hybrid identity + ML-KEM pre-key), see
    /// [`KnownPeer`].
    #[serde(default)]
    known_peers: Vec<[u32; 2]>,
    /// PKT-F1: `[resource] proof_knocks` of the node. `0` — the counterfactual arm
    /// "the mechanism for repairing a one-shot proof is not in the scene".
    resource_proof_knocks: Option<u32>,
    /// `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: after how many unanswered
    /// retries the message additionally goes to the propagation node.
    offline_handoff_after_attempts: Option<u32>,
    /// `DELIVERY-REDRIVE-POLICY`: `all` (wide arm, node default) | `retried`
    /// (ACK window untouched) | `off` (counterfactual: the announce does not touch the
    /// queue).
    redrive_on_announce: Option<min_node::config::RedriveOnAnnounce>,
    /// `UNLINK-1` (TASK-589): `false` switches off the personal announce and
    /// the neighbour card of every node (default `true`).
    personal_announce: Option<bool>,
    /// TASK-592: `false` = a path request for a node's permanent address
    /// gets no answer (default `true`).
    answers_permanent: Option<bool>,
    /// TASK-592: `false` = `known_peers` hold no meeting secret (default
    /// `true`: both ends hold one, as after an exchange of contact cards).
    meeting_secrets: Option<bool>,
    /// `PROP-DELIVERY-FANOUT-UNCAPPED`: how many delivery envelopes the node runs
    /// simultaneously. `0` = the counterfactual "no ceiling".
    prop_max_concurrent_deliveries: Option<usize>,
    /// `COLD-START-STALL-UNDER-LOSS`: whether to drop the handshake when the stage's
    /// retransmits are exhausted (default `true`) or to sit out the TTL (`false` —
    /// the counterfactual arm of the measurement).
    handshake_fail_fast: Option<bool>,
    /// `COLD-START-STALL-UNDER-LOSS`: delay of the teardown after the stage is exhausted.
    handshake_stage_grace_secs: Option<u64>,
    /// TASK-170 (e): `[node_config.bundle_serve]`, keys as in the node's
    /// `[bundle_serve]`.
    bundle_serve: Option<min_node::config::BundleServeConfig>,
}

impl NodeConfigRepr {
    fn relays(&self, nodes: u32) -> Result<Vec<u32>, ScenarioFileError> {
        match (self.relay_all, self.relay.is_empty()) {
            (true, false) => Err(ScenarioFileError::Invalid(
                "[node_config]: relay_all and relay are set at the same time — \
                 ambiguous, keep only one"
                    .into(),
            )),
            (true, true) => Ok((0..nodes).collect()),
            (false, _) => Ok(self.relay.clone()),
        }
    }
}

fn edge(a: u32, b: u32) -> (NodeId, NodeId) {
    (NodeId(a), NodeId(b))
}

/// Load a scenario from a TOML string.
pub fn load_scenario_str(toml_str: &str) -> Result<LoadedScenario, ScenarioFileError> {
    let repr: ScenarioFileRepr = toml::from_str(toml_str)?;
    load_from_repr(repr)
}

/// Load from an already-parsed `toml::Value` (the runner applies `--set`
/// over the Value before deserialisation).
pub fn load_scenario_value(value: toml::Value) -> Result<LoadedScenario, ScenarioFileError> {
    let repr: ScenarioFileRepr = value.try_into().map_err(ScenarioFileError::Toml)?;
    load_from_repr(repr)
}

/// Apply `--set key.path=value` to the TOML tree (for sweeps). The value is
/// parsed as a TOML scalar (int → float → bool → string).
pub fn set_toml_path(
    root: &mut toml::Value,
    dotted: &str,
    raw: &str,
) -> Result<(), ScenarioFileError> {
    let scalar: toml::Value = if let Ok(v) = raw.parse::<i64>() {
        toml::Value::Integer(v)
    } else if let Ok(v) = raw.parse::<f64>() {
        toml::Value::Float(v)
    } else if let Ok(v) = raw.parse::<bool>() {
        toml::Value::Boolean(v)
    } else {
        toml::Value::String(raw.to_string())
    };
    let mut cursor = root;
    let parts: Vec<&str> = dotted.split('.').collect();
    let (last, path) = parts
        .split_last()
        .ok_or_else(|| ScenarioFileError::Invalid("--set: empty path".into()))?;
    for part in path {
        cursor = cursor
            .as_table_mut()
            .and_then(|t| t.get_mut(*part))
            .ok_or_else(|| ScenarioFileError::Invalid(format!("--set: no path {dotted}")))?;
    }
    cursor
        .as_table_mut()
        .ok_or_else(|| ScenarioFileError::Invalid(format!("--set: {dotted} is not a table")))?
        .insert((*last).to_string(), scalar);
    Ok(())
}

fn load_from_repr(repr: ScenarioFileRepr) -> Result<LoadedScenario, ScenarioFileError> {
    if repr.schema_version != SCENARIO_SCHEMA_VERSION {
        return Err(ScenarioFileError::UnsupportedVersion {
            found: repr.schema_version,
        });
    }

    let mut default_link = repr.link.resolve()?;
    let mut link_overrides: Vec<LinkOverride> = repr
        .link_override
        .iter()
        .map(|ov| {
            Ok(LinkOverride {
                a: NodeId(ov.a),
                b: NodeId(ov.b),
                link: ov.link.resolve()?,
            })
        })
        .collect::<Result<_, ScenarioFileError>>()?;

    let mut positions_out: Option<Vec<Position>> = None;
    let topology = match repr.topology.kind.as_str() {
        "direct" => Topology::Direct,
        "line" => Topology::Line,
        "ring" => Topology::Ring,
        "full_mesh" => Topology::FullMesh,
        "star" => Topology::Star {
            hub: NodeId(repr.topology.hub.ok_or_else(|| {
                ScenarioFileError::Invalid("topology.kind=star requires hub".into())
            })?),
        },
        "graph" => Topology::Graph {
            edges: repr
                .topology
                .edges
                .as_ref()
                .ok_or_else(|| {
                    ScenarioFileError::Invalid("topology.kind=graph requires edges".into())
                })?
                .iter()
                .map(|[a, b]| edge(*a, *b))
                .collect(),
        },
        "positions" => {
            let radio = repr.radio.as_ref().ok_or_else(|| {
                ScenarioFileError::Invalid("topology.kind=positions requires [radio]".into())
            })?;
            let positions = radio.resolve_positions(repr.nodes, repr.seed)?;
            let profile = RadioProfile {
                base: radio.link.resolve()?,
                max_range_m: finite(radio.max_range_m, "radio.max_range_m")?,
                loss_floor: finite(radio.loss_floor, "radio.loss_floor")?,
                loss_ceil: finite(radio.loss_ceil, "radio.loss_ceil")?,
                loss_exp: finite(radio.loss_exp, "radio.loss_exp")?,
            };
            let derived = topology_from_positions(&positions, &profile);
            if !link_overrides.is_empty() {
                return Err(ScenarioFileError::Invalid(
                    "positions topology is incompatible with [[link_override]]".into(),
                ));
            }
            let edges: Vec<(NodeId, NodeId)> = derived.iter().map(|(a, b, _)| (*a, *b)).collect();
            link_overrides = derived
                .into_iter()
                .map(|(a, b, link)| LinkOverride { a, b, link })
                .collect();
            default_link = profile.base;
            positions_out = Some(positions);
            Topology::Graph { edges }
        }
        other => return Err(ScenarioFileError::UnknownKind(format!("topology: {other}"))),
    };

    let workload = match &repr.workload {
        None => Workload::None,
        Some(w) => match w.kind.as_str() {
            "none" => Workload::None,
            "uniform" => {
                let pairs = match w.pairs.as_deref().unwrap_or("random") {
                    "random" => PairSelection::RandomPairs,
                    "fixed" => PairSelection::Fixed(
                        w.fixed
                            .as_ref()
                            .ok_or_else(|| {
                                ScenarioFileError::Invalid("pairs=fixed requires fixed".into())
                            })?
                            .iter()
                            .map(|[a, b]| edge(*a, *b))
                            .collect(),
                    ),
                    "all_to_one" => PairSelection::AllToOne {
                        sink: NodeId(w.sink.ok_or_else(|| {
                            ScenarioFileError::Invalid("pairs=all_to_one requires sink".into())
                        })?),
                    },
                    other => return Err(ScenarioFileError::UnknownKind(format!("pairs: {other}"))),
                };
                let rate = match w.rate.as_deref().unwrap_or("per_network") {
                    "per_network" => RateScaling::PerNetwork,
                    "per_node" => RateScaling::PerNode,
                    other => return Err(ScenarioFileError::UnknownKind(format!("rate: {other}"))),
                };
                Workload::Uniform {
                    warmup_ms: w.warmup_ms,
                    period_ms: w.period_ms.ok_or_else(|| {
                        ScenarioFileError::Invalid("workload.uniform requires period_ms".into())
                    })?,
                    payload_bytes: w.payload_bytes.ok_or_else(|| {
                        ScenarioFileError::Invalid("workload.uniform requires payload_bytes".into())
                    })?,
                    pairs,
                    rate,
                }
            }
            other => return Err(ScenarioFileError::UnknownKind(format!("workload: {other}"))),
        },
    };

    let schedule = repr
        .schedule
        .iter()
        .map(|s| {
            let need = |v: Option<u32>, field: &str| {
                v.ok_or_else(|| {
                    ScenarioFileError::Invalid(format!("schedule.{}: requires {field}", s.action))
                })
            };
            let action = match s.action.as_str() {
                "link_up" => ScheduledAction::LinkUp {
                    a: NodeId(need(s.a, "a")?),
                    b: NodeId(need(s.b, "b")?),
                    link: match &s.link {
                        Some(l) => l.resolve()?,
                        None => default_link,
                    },
                },
                "link_down" => ScheduledAction::LinkDown {
                    a: NodeId(need(s.a, "a")?),
                    b: NodeId(need(s.b, "b")?),
                },
                "node_offline" => ScheduledAction::NodeOffline {
                    id: NodeId(need(s.node, "node")?),
                },
                "node_online" => ScheduledAction::NodeOnline {
                    id: NodeId(need(s.node, "node")?),
                },
                // `SIM-MEET-OVER-AIR`: `node` meets `peer` over the air.
                // The fields are reused deliberately — `node` already means "the node
                // on which the action is performed", and `peer` is introduced for exactly this.
                "meet_over_air" => ScheduledAction::MeetOverAir {
                    who: NodeId(need(s.node, "node")?),
                    peer: NodeId(need(s.peer, "peer")?),
                },
                // TASK-802: `node` and `peer` exchange contact cards.
                "exchange_cards" => ScheduledAction::ExchangeCards {
                    a: NodeId(need(s.node, "node")?),
                    b: NodeId(need(s.peer, "peer")?),
                },
                // `SIM-GROUP-SCENE`: `node` creates the group and invites `members`.
                "group_create" => ScheduledAction::GroupCreate {
                    owner: NodeId(need(s.node, "node")?),
                    members: s
                        .members
                        .as_ref()
                        .ok_or_else(|| {
                            ScenarioFileError::Invalid(
                                "schedule group_create: members needed".into(),
                            )
                        })?
                        .iter()
                        .map(|m| NodeId(*m))
                        .collect(),
                    name: s.name.clone().unwrap_or_else(|| "sim-group".to_string()),
                },
                // `SIM-GROUP-SCENE`: `node` sends to its own group.
                "group_send" => ScheduledAction::GroupSend {
                    who: NodeId(need(s.node, "node")?),
                    payload_bytes: s.payload_bytes.unwrap_or(64),
                },
                // TASK-170 (p): `node` gives `peer` the role `role`.
                "group_role" => ScheduledAction::GroupRole {
                    who: NodeId(need(s.node, "node")?),
                    target: NodeId(need(s.peer, "peer")?),
                    role: s.role.ok_or_else(|| {
                        ScenarioFileError::Invalid(format!("schedule.{}: requires role", s.action))
                    })?,
                },
                // `SIM-OPPORTUNISTIC-SCENE`: `node` sends 1-1 to node `peer`.
                "send" => ScheduledAction::Send {
                    who: NodeId(need(s.node, "node")?),
                    to: NodeId(need(s.peer, "peer")?),
                    payload_bytes: s.payload_bytes.unwrap_or(64),
                },
                // TASK-333: `node` sends `peer` a file of `file_bytes`.
                "send_file" => ScheduledAction::SendFile {
                    who: NodeId(need(s.node, "node")?),
                    to: NodeId(need(s.peer, "peer")?),
                    bytes: s.file_bytes.ok_or_else(|| {
                        ScenarioFileError::Invalid(format!(
                            "schedule.{}: requires file_bytes",
                            s.action
                        ))
                    })?,
                },
                "node_lock" => ScheduledAction::NodeLock {
                    id: NodeId(need(s.node, "node")?),
                },
                "node_unlock" => ScheduledAction::NodeUnlock {
                    id: NodeId(need(s.node, "node")?),
                },
                "node_restart" => {
                    let forget_prekeys = s.forget_prekeys.unwrap_or(false);
                    let restore_prekeys = s.restore_prekeys.unwrap_or(false);
                    if forget_prekeys && restore_prekeys {
                        return Err(ScenarioFileError::Invalid(format!(
                            "schedule.{}: forget_prekeys and restore_prekeys together",
                            s.action
                        )));
                    }
                    ScheduledAction::NodeRestart {
                        id: NodeId(need(s.node, "node")?),
                        forget_pairs: s.forget_pairs.unwrap_or(false),
                        forget_prekeys,
                        backup_prekeys: s.backup_prekeys.unwrap_or(false),
                        restore_prekeys,
                    }
                }
                "clock_shift" => ScheduledAction::ClockShift {
                    id: NodeId(need(s.node, "node")?),
                    wall_shift_ms: s.wall_shift_ms.ok_or_else(|| {
                        ScenarioFileError::Invalid(format!(
                            "schedule.{}: requires wall_shift_ms",
                            s.action
                        ))
                    })?,
                },
                other => return Err(ScenarioFileError::UnknownKind(format!("schedule: {other}"))),
            };
            Ok(ScheduledEvent {
                at_ms: s.at_ms,
                action,
            })
        })
        .collect::<Result<Vec<_>, ScenarioFileError>>()?;

    let propagation = match &repr.propagation {
        Some(p) => p.resolve()?,
        None => None,
    };
    let known_peers: Vec<KnownPeer> = repr
        .node_config
        .known_peers
        .iter()
        .map(|[who, peer]| KnownPeer {
            who: NodeId(*who),
            peer: NodeId(*peer),
        })
        .collect();

    let scenario = Scenario {
        seed: repr.seed,
        nodes: repr.nodes,
        topology,
        default_link,
        link_overrides,
        duration_ms: repr.duration_ms,
        workload,
        schedule,
        medium: repr.medium.as_ref().map(|m| m.resolve()).transpose()?,
        propagation,
        known_peers,
        clock_step_ms: repr.clock_step_ms.unwrap_or(DEFAULT_CLOCK_STEP_MS),
        delivery_is_metric: repr
            .delivery_is_metric
            .unwrap_or(DEFAULT_DELIVERY_IS_METRIC),
    };
    scenario.validate()?;

    Ok(LoadedScenario {
        declares_radio: repr.radio.is_some(),
        name: repr.name,
        scenario,
        relays: repr.node_config.relays(repr.nodes)?,
        announce_interval_secs: repr.node_config.self_announce_interval_secs,
        resource_proof_knocks: repr.node_config.resource_proof_knocks,
        offline_handoff_after_attempts: repr.node_config.offline_handoff_after_attempts,
        prop_max_concurrent_deliveries: repr.node_config.prop_max_concurrent_deliveries,
        redrive_on_announce: repr.node_config.redrive_on_announce,
        personal_announce: repr.node_config.personal_announce,
        answers_permanent: repr.node_config.answers_permanent,
        meeting_secrets: repr.node_config.meeting_secrets,
        handshake_fail_fast: repr.node_config.handshake_fail_fast,
        handshake_stage_grace_secs: repr.node_config.handshake_stage_grace_secs,
        bundle_serve: repr.node_config.bundle_serve,
        positions: positions_out,
        start_jitter_ms: repr.start_jitter_ms.unwrap_or(0),
    })
}

#[cfg(test)]
mod tests;
