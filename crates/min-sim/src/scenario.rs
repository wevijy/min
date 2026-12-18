// SPDX-License-Identifier: Apache-2.0
//! `Scenario` — RORO descriptor of one simulator run.

use std::collections::{HashMap, HashSet};

use crate::interface::SimInterface;
use crate::link::LinkModel;
use crate::net::{edge_key, NodeId, SimNet};

/// Network topology (S2): generator of the list of undirected edges.
#[derive(Debug, Clone)]
pub enum Topology {
    /// Two nodes, one channel (S1-legacy; equivalent to `Line` at `nodes == 2`).
    Direct,
    /// Chain `0—1—…—(n-1)`. Middle nodes are candidates for relay
    /// (`TransportMode::On` via config).
    Line,
    /// Ring: `Line` + closing edge `(n-1)—0`. Requires `nodes >= 3`.
    Ring,
    /// Full graph: everyone with everyone.
    FullMesh,
    /// Star: all leaves are connected only to `hub`.
    Star {
        /// The centre node every other node links to.
        hub: NodeId,
    },
    /// Arbitrary graph from the list of edges (validated: range,
    /// self-loop, duplicates taking undirectedness into account).
    Graph {
        /// Undirected edges, each pair listed once.
        edges: Vec<(NodeId, NodeId)>,
    },
}

impl Topology {
    /// List of topology edges for `nodes` nodes.
    pub fn edges(&self, nodes: u32) -> Result<Vec<(NodeId, NodeId)>, ScenarioError> {
        let ids = |i: u32| NodeId(i);
        match self {
            Topology::Direct => {
                if nodes != 2 {
                    return Err(ScenarioError::DirectNeedsTwoNodes { nodes });
                }
                Ok(vec![(ids(0), ids(1))])
            }
            Topology::Line => {
                if nodes < 2 {
                    return Err(ScenarioError::TooFewNodes {
                        topology: "Line",
                        min: 2,
                        nodes,
                    });
                }
                Ok((0..nodes - 1).map(|i| (ids(i), ids(i + 1))).collect())
            }
            Topology::Ring => {
                if nodes < 3 {
                    return Err(ScenarioError::TooFewNodes {
                        topology: "Ring",
                        min: 3,
                        nodes,
                    });
                }
                let mut edges: Vec<_> = (0..nodes - 1).map(|i| (ids(i), ids(i + 1))).collect();
                edges.push((ids(nodes - 1), ids(0)));
                Ok(edges)
            }
            Topology::FullMesh => {
                if nodes < 2 {
                    return Err(ScenarioError::TooFewNodes {
                        topology: "FullMesh",
                        min: 2,
                        nodes,
                    });
                }
                let mut edges = Vec::new();
                for a in 0..nodes {
                    for b in (a + 1)..nodes {
                        edges.push((ids(a), ids(b)));
                    }
                }
                Ok(edges)
            }
            Topology::Star { hub } => {
                if nodes < 2 {
                    return Err(ScenarioError::TooFewNodes {
                        topology: "Star",
                        min: 2,
                        nodes,
                    });
                }
                if hub.0 >= nodes {
                    return Err(ScenarioError::HubOutOfRange { hub: *hub, nodes });
                }
                Ok((0..nodes)
                    .filter(|i| *i != hub.0)
                    .map(|i| (*hub, ids(i)))
                    .collect())
            }
            Topology::Graph { edges } => {
                let mut seen: HashMap<(NodeId, NodeId), ()> = HashMap::new();
                for &(a, b) in edges {
                    if a.0 >= nodes || b.0 >= nodes {
                        return Err(ScenarioError::EdgeOutOfRange { a, b, nodes });
                    }
                    if a == b {
                        return Err(ScenarioError::SelfLoop { node: a });
                    }
                    if seen.insert(edge_key(a, b), ()).is_some() {
                        return Err(ScenarioError::DuplicateEdge { a, b });
                    }
                }
                Ok(edges.clone())
            }
        }
    }
}

/// Override of [`LinkModel`] for a specific topology edge
/// (other edges get `Scenario::default_link`).
#[derive(Debug, Clone, Copy)]
pub struct LinkOverride {
    /// One end of the edge (order does not matter).
    pub a: NodeId,
    /// The other end of the edge.
    pub b: NodeId,
    /// Channel model for this edge instead of the default one.
    pub link: LinkModel,
}

/// Choice of pairs (sender, recipient) for [`Workload::Uniform`].
#[derive(Debug, Clone)]
pub enum PairSelection {
    /// Each send: random sender + random recipient
    /// (`!=` the sender); RNG seeded from `Scenario::seed` (deterministic).
    RandomPairs,
    /// Fixed list of pairs: sends go through it in a cycle.
    Fixed(Vec<(NodeId, NodeId)>),
    /// Everyone sends to one `sink`; senders are iterated in a cycle.
    AllToOne {
        /// The node every send goes to.
        sink: NodeId,
    },
}

/// SIM-2 P2 S2: what `period_ms` applies to: the whole network or the node.
///
/// Before S2 there was no choice: the message flow was fixed to the network, however many
/// participants there were. For capacity questions this distorts two numbers at once:
/// the load at large N is understated N times, and the share of announces on the air
/// grows "by itself", because only service traffic grows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RateScaling {
    /// `period_ms` — interval between sends across the whole network (behaviour
    /// SIM-1; default for comparability with old runs).
    #[default]
    PerNetwork,
    /// `period_ms` — interval of sends of EACH participant: the network interval
    /// equals `period_ms / nodes`. Load scales with people, as in
    /// life.
    PerNode,
}

impl RateScaling {
    /// Network interval between sends for the given number of nodes.
    /// Does not go below 1 ms: a zero period is an infinite loop of sends
    /// in virtual time, which at the same time does not move.
    pub fn network_period_ms(&self, period_ms: u64, nodes: u32) -> u64 {
        match self {
            RateScaling::PerNetwork => period_ms.max(1),
            RateScaling::PerNode => (period_ms / nodes.max(1) as u64).max(1),
        }
    }
}

/// Scenario workload. `Uniform` is executed by the harness
/// ([`crate::harness::SimRun::run`]): every `period_ms` one send
/// `NodeCommand::SendLxmf` with a payload of the `send_id` marker + zero-padding
/// up to `payload_bytes` (the marker is for e2e delivery matching).
#[derive(Debug, Clone, Default)]
pub enum Workload {
    /// No workload sends; traffic comes only from the schedule and the
    /// nodes themselves.
    #[default]
    None,
    /// One send every network period, from pairs chosen by `pairs`.
    Uniform {
        /// Pause before the first send (virtual ms): a window for
        /// announce convergence of the topology.
        warmup_ms: u64,
        /// Period between sends, ms (> 0). Interpretation: [`RateScaling`].
        period_ms: u64,
        /// Full payload size (marker + padding); the marker is longer than
        /// the payload, so the payload equals the marker.
        payload_bytes: usize,
        /// How each send's sender and recipient are chosen.
        pairs: PairSelection,
        /// What `period_ms` applies to (S2).
        rate: RateScaling,
    },
}

/// Schedule event (S3): executed by the harness at virtual time
/// `at_ms` from the start of the run. The key to offline/store-and-forward scenarios.
#[derive(Debug, Clone)]
pub struct ScheduledEvent {
    /// When the action runs, virtual ms from the start of the run.
    pub at_ms: u64,
    /// What happens at `at_ms`.
    pub action: ScheduledAction,
}

/// Action at the moment of [`ScheduledEvent::at_ms`].
///
/// Formerly called `NetAction` and was about the network only. `MeetOverAir` took
/// the schedule beyond that frame: it is a command to a NODE, not an edit of the topology;
/// renamed so as not to mislead, and the compiler listed the sites.
/// The list is one and is sorted as a whole: the order "raised edge → met →"
/// separated" exists only within one timeline, and splitting it across two
/// schedules would mean guessing at the interleaving.
#[derive(Debug, Clone)]
pub enum ScheduledAction {
    /// Raise an edge with the given link (may be absent from the topology).
    LinkUp {
        /// One end of the edge.
        a: NodeId,
        /// The other end of the edge.
        b: NodeId,
        /// Channel model of the raised edge.
        link: LinkModel,
    },
    /// Cut the edge.
    LinkDown {
        /// One end of the edge.
        a: NodeId,
        /// The other end of the edge.
        b: NodeId,
    },
    /// Node goes offline: ALL its edges are cut from the topology.
    NodeOffline {
        /// The node going offline.
        id: NodeId,
    },
    /// Node returns: topological edges are restored (except
    /// edges to nodes that are themselves offline).
    NodeOnline {
        /// The node coming back.
        id: NodeId,
    },
    /// `SIM-MEET-OVER-AIR`: node `who` gets acquainted with `peer` **over the air**:
    /// `NodeCommand::RequestPqBundle`, i.e. the PQ bundle is pulled over a Link from a
    /// present peer (part A, then part B with the prekey).
    ///
    /// This is the only way to give a node a peer's prekey WITHOUT seeding
    /// `known_peers` and WITHOUT raising an MLS session: `resume_send_after_bundle`
    /// raises the session only for a waiting send, and there is none here. The difference
    /// matters for the offline leg: the envelope is brewed only when
    /// the recipient is `!is_established` at the moment `SECURE_SEND_ESTABLISH_TTL` expires.
    MeetOverAir {
        /// The node that pulls the bundle.
        who: NodeId,
        /// The node whose bundle is pulled.
        peer: NodeId,
    },
    /// TASK-802: `a` and `b` exchange contact cards: from now on both hold
    /// the pair's meeting secret (`NodeCommand::SetRendezvousSecret`, the
    /// fixture bytes `known_peers` seeds), so mail between them lies on a
    /// storage node under the pair's mailbox. A card carries no prekey
    /// (`ANNOUNCE-A5`), and nothing else of the peer is seeded: the identity
    /// and the prekey still come over the air ([`Self::MeetOverAir`]).
    ExchangeCards {
        /// One end.
        a: NodeId,
        /// The other end.
        b: NodeId,
    },
    /// `SIM-GROUP-SCENE`: node `owner` creates an MLS group and calls `members`.
    ///
    /// One `NodeCommand::CreateGroup` command starts the whole chain of
    /// group introductions: `min:kp_req` to each invitee, then their
    /// `min:kp_resp` → `add_member` → Welcome to the new member and Commit to the rest.
    /// Before this, none of these mechanisms ran in the simulator,
    /// not because the scene was forgotten, but because the schedule could not
    /// tell a node "create a group".
    GroupCreate {
        /// The node that creates the group and invites.
        owner: NodeId,
        /// The nodes invited at creation; the owner is not among them.
        members: Vec<NodeId>,
        /// Group name passed to `NodeCommand::CreateGroup`.
        name: String,
    },
    /// `SIM-GROUP-SCENE`: `who` sends a message to its group.
    ///
    /// The group is taken from the `GroupCreated` event, which the harness records
    /// on the fly: the identifier is born inside the node, and from outside it is
    /// not otherwise knowable. If the group does not yet exist at the moment of the action (the
    /// invite
    /// has not converged), the action is **skipped**: this is a state of the scene,
    /// not a schedule error, and it shows as zero in the counters, not as a panic.
    /// Since TASK-363 the skip is counted (`GroupReport::skipped`), and the
    /// post's recipients stay undelivered in `GroupReport::expected`.
    GroupSend {
        /// The sending member.
        who: NodeId,
        /// Plaintext size: the `send_id` marker plus zero padding.
        payload_bytes: usize,
    },
    /// TASK-170 (p): `who`, an admin of its group, gives `target` the role
    /// `role` (`Role::to_u8`). The node commits and fans the Commit out to
    /// the remaining members, so this is how a schedule moves the epoch.
    /// Skipped silently when `who` holds no group yet, as `GroupSend` is.
    GroupRole {
        /// The admin that commits the role change.
        who: NodeId,
        /// The member whose role changes.
        target: NodeId,
        /// The new role, as `Role::to_u8` encodes it.
        role: u8,
    },
    /// `SIM-OPPORTUNISTIC-SCENE`: `who` sends a 1-1 message to node `to` at
    /// the appointed moment.
    ///
    /// The difference from [`Workload`] is essential, and the action exists for its sake:
    /// the workload sends periodically and starts once the path has already converged, so
    /// production always manages to raise a Link and travels the secure path.
    /// A single send AT A MOMENT when the path does not yet exist lands in `PathWaiter`,
    /// and the delivery is later completed by `resume_pending_send`, which assembles
    /// an **opportunistic** packet (under the pair, `pair::send::seal_for_peer`; addressed
    /// to the destination, not `link_id`). There is no other way to run this path
    /// in a scene: in all 27 earlier scenes it gave zero.
    Send {
        /// The sender.
        who: NodeId,
        /// The recipient.
        to: NodeId,
        /// Payload size: the `send_id` marker plus zero padding.
        payload_bytes: usize,
    },
    /// TASK-333: `who` imports a file of `bytes` generated bytes into its
    /// store and sends it to `to` by reference (`NodeCommand::SendFile`); `to`
    /// pulls the content. Both nodes get a store file, as a file needs a
    /// files directory beside it.
    SendFile {
        /// The sender, who holds the file.
        who: NodeId,
        /// The recipient, who pulls it.
        to: NodeId,
        /// Plaintext size of the file.
        bytes: u64,
    },
    /// TASK-417: `who` deletes the last message its `Send` sent to `to`
    /// (`NodeCommand::DeleteMessage`, by send id), and with `for_everyone`
    /// asks `to` to delete its copy. Skipped when `who` has sent `to`
    /// nothing yet. Both stores are files, so a test can read what is left.
    DeleteLastSent {
        /// The node that deletes.
        who: NodeId,
        /// The peer of the chat.
        to: NodeId,
        /// Ask the peer to delete it too.
        for_everyone: bool,
    },
    /// TASK-433: `who` replies to the last message its `Send` sent to `to`,
    /// quoting that message's marker as an old client would, and with
    /// `with_reference` naming it by its LXMF timestamp as well. Skipped
    /// when `who` has sent `to` nothing yet or the stamp is not on its
    /// row. Both stores are files.
    ReplyToLastSent {
        /// The node that replies.
        who: NodeId,
        /// The peer of the chat.
        to: NodeId,
        /// Name the target (`min:reply_t`), not only quote it.
        with_reference: bool,
    },
    /// TASK-432: `who` edits the last message its `Send` sent to `to`
    /// (`NodeCommand::SendEdit`, by its LXMF timestamp) to
    /// [`EDITED_PREFIX`](crate::EDITED_PREFIX) and its marker. Skipped as
    /// [`Self::ReplyToLastSent`] is. Both stores are files.
    EditLastSent {
        /// The node that edits.
        who: NodeId,
        /// The peer of the chat.
        to: NodeId,
    },
    /// TASK-170 acceptance: the node's store locks (`NodeCommand::DekLock`),
    /// as the app locks it in the background. What the node takes while
    /// locked lives only in its memory.
    NodeLock {
        /// The node whose store locks.
        id: NodeId,
    },
    /// The store opens again under the scene's DEK (`NodeCommand::DekUnlock`).
    NodeUnlock {
        /// The node whose store unlocks.
        id: NodeId,
    },
    /// The node's loop stops and starts again on the same store file and
    /// identity, unlocked — as the app starts only unlocked. What it held
    /// only in memory is gone, and so is what was in flight to it.
    /// `forget_pairs`: the pair sidecar is deleted before the start — the
    /// store lost its pairs. `forget_prekeys`: the own prekey sidecar is
    /// deleted too — the node lost its slots and issues a fresh epoch.
    /// TASK-170 (m′): `backup_prekeys` copies the own prekey sidecar aside
    /// once the loop stopped, before anything is deleted; `restore_prekeys`
    /// puts that copy back — the node restored from a backup of its slots.
    NodeRestart {
        /// The node that restarts.
        id: NodeId,
        /// Delete the pair sidecar before the start.
        forget_pairs: bool,
        /// Delete the own prekey sidecar before the start.
        forget_prekeys: bool,
        /// Copy the own prekey sidecar aside once the loop stopped.
        backup_prekeys: bool,
        /// Put the copy made by `backup_prekeys` back before the start.
        restore_prekeys: bool,
    },
    /// TASK-827: the node restarts on an empty store, as a storage node
    /// whose database was lost: the database file goes before the start,
    /// the identity and the sidecars stay. The node is durable.
    NodeRestartEmpty {
        /// The node that restarts.
        id: NodeId,
    },
    /// TASK-170 (m″): the node's wall clock reads `wall_shift_ms` off the
    /// scene's from now on (negative — behind), as a phone's clock set wrong
    /// or put right; its monotonic time is untouched. A shift at 0 is the
    /// clock the node starts with.
    ClockShift {
        /// The node whose wall clock moves.
        id: NodeId,
        /// Offset from the scene's wall clock, ms; negative is behind.
        wall_shift_ms: i64,
    },
}

/// PKT-F9b: LXMF propagation roles in the scene.
///
/// Before it, the simulator knew nothing of a propagation node: the harness set
/// `my_propagation_dest = None` on every node, and nobody set
/// `propagation.node_dest_hex`, so the offline leg (upload to the node, delivery from the node,
/// delete-on-proof) was not represented in the scene even once.
///
/// `PROP-PEER-SYNC-INSTRUMENT`: there may be several nodes, each with its own clients
/// and peers. The former shape (one node, no peers) is a special case of
/// [`PropagationRoles::single`], and old scenes load into it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropagationRoles {
    /// The scene's storage nodes in file order. The order matters: the arm
    /// `peering = "one_sided"` leaves peers only for the FIRST one.
    pub nodes: Vec<PropagationNodeRole>,
}

/// One propagation node of the scene.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropagationNodeRole {
    /// The node receives `my_propagation_dest = lxmf.propagation` and
    /// `config.propagation.enabled`.
    pub node: NodeId,
    /// Client nodes: their config gets `propagation.node_dest_hex`
    /// of the node (the address is known only to the harness: identities are generated in place).
    pub clients: Vec<NodeId>,
    /// Neighbouring nodes with which the node syncs its queue: the harness writes
    /// their `lxmf.propagation` addresses into `config.propagation.peers`. The `peering` lever
    /// is already applied by the loader: what lies here is what the node will receive.
    pub peers: Vec<NodeId>,
}

impl PropagationRoles {
    /// One node without peers: the whole scene shape before `PROP-PEER-SYNC-INSTRUMENT`.
    pub fn single(node: NodeId, clients: Vec<NodeId>) -> Self {
        Self {
            nodes: vec![PropagationNodeRole {
                node,
                clients,
                peers: Vec::new(),
            }],
        }
    }

    /// Role of node `id`, if it is a storage node.
    pub fn role_of(&self, id: NodeId) -> Option<&PropagationNodeRole> {
        self.nodes.iter().find(|r| r.node == id)
    }

    /// The node whose client `client` is assigned.
    pub fn node_serving(&self, client: NodeId) -> Option<NodeId> {
        self.nodes
            .iter()
            .find(|r| r.clients.contains(&client))
            .map(|r| r.node)
    }
}

/// PKT-F9b: a directed acquaintance "node `who` knows node `peer`": an address-book
/// entry seeded into the store BEFORE the node starts.
///
/// Models the state after a **prior contact**: the peer's hybrid identity
/// (verifiable, S8c) + its static ML-KEM prekey, as after a pull of the
/// PQ bundle (`ANNOUNCE-A5`: the prekey is no longer in the announce, the only
/// source is the bundle, and it requires the peer to be online). Without this the offline-
/// leg is unreachable by construction: `try_pq_offline_propagation` requires
/// the recipient's prekey, and it cannot be obtained from an absent recipient.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownPeer {
    /// The node whose store gets the entry.
    pub who: NodeId,
    /// The node it knows.
    pub peer: NodeId,
}

/// Validation errors of [`Scenario`].
#[derive(Debug, thiserror::Error)]
pub enum ScenarioError {
    /// [`Topology::Direct`] with a node count other than 2.
    #[error("Topology::Direct requires exactly 2 nodes, set {nodes}")]
    DirectNeedsTwoNodes {
        /// The scenario's node count.
        nodes: u32,
    },
    /// The topology needs more nodes than the scenario has.
    #[error("topology {topology} requires at least {min} nodes, set {nodes}")]
    TooFewNodes {
        /// Name of the topology.
        topology: &'static str,
        /// Smallest node count the topology accepts.
        min: u32,
        /// The scenario's node count.
        nodes: u32,
    },
    /// The star's hub is not one of the scenario's nodes.
    #[error("hub {hub:?} out of node range 0..{nodes}")]
    HubOutOfRange {
        /// The hub named.
        hub: NodeId,
        /// The scenario's node count.
        nodes: u32,
    },
    /// A [`Topology::Graph`] edge names a node outside the scenario.
    #[error("edge {a:?}—{b:?} refers to a node out of range 0..{nodes}")]
    EdgeOutOfRange {
        /// One end of the edge.
        a: NodeId,
        /// The other end of the edge.
        b: NodeId,
        /// The scenario's node count.
        nodes: u32,
    },
    /// A graph edge or a schedule action pairs a node with itself.
    #[error("self-loop {node:?} is not allowed")]
    SelfLoop {
        /// The node paired with itself.
        node: NodeId,
    },
    /// A [`Topology::Graph`] lists the same undirected edge twice.
    #[error("duplicate edge {a:?}—{b:?}")]
    DuplicateEdge {
        /// One end of the edge.
        a: NodeId,
        /// The other end of the edge.
        b: NodeId,
    },
    /// A [`LinkOverride`] names an edge the topology does not have.
    #[error("link_override for an edge missing from the topology {a:?}—{b:?}")]
    OverrideUnknownEdge {
        /// One end of the edge.
        a: NodeId,
        /// The other end of the edge.
        b: NodeId,
    },
    /// Two [`LinkOverride`]s name the same edge.
    #[error("repeated link_override for edge {a:?}—{b:?}")]
    DuplicateOverride {
        /// One end of the edge.
        a: NodeId,
        /// The other end of the edge.
        b: NodeId,
    },
    /// The [`Workload`] cannot run as set: zero period, too few nodes,
    /// an empty or out-of-range pair list, a send to self.
    #[error("invalid workload: {reason}")]
    InvalidWorkload {
        /// Which rule the workload broke.
        reason: String,
    },
    /// A schedule action names a node outside the scenario.
    #[error("schedule refers to node {node:?} out of range 0..{nodes}")]
    ScheduleOutOfRange {
        /// The node named.
        node: NodeId,
        /// The scenario's node count.
        nodes: u32,
    },
    /// A propagation role names a node outside the scenario.
    #[error("propagation refers to node {node:?} out of range 0..{nodes}")]
    PropagationOutOfRange {
        /// The node named.
        node: NodeId,
        /// The scenario's node count.
        nodes: u32,
    },
    /// A propagation node lists itself among its clients.
    #[error("propagation: node {node:?} is both a node and its client")]
    PropagationNodeIsItsOwnClient {
        /// The propagation node.
        node: NodeId,
    },
    /// [`PropagationRoles`] is set but holds no node.
    #[error("propagation: the scene has no node at all")]
    PropagationNoNodes,
    /// The same node is declared as a propagation node twice.
    #[error("propagation: node {node:?} declared as a node twice")]
    PropagationDuplicateNode {
        /// The repeated node.
        node: NodeId,
    },
    /// One client is assigned to two propagation nodes.
    #[error("propagation: client {client:?} assigned to two nodes — a node has one node_dest_hex")]
    PropagationClientOfTwoNodes {
        /// The doubly assigned client.
        client: NodeId,
    },
    /// A propagation node's peer is not a propagation node itself.
    #[error("propagation: peer {peer:?} of node {node:?} is not a node itself")]
    PropagationPeerIsNotANode {
        /// The propagation node whose peer list is wrong.
        node: NodeId,
        /// The peer that holds no propagation role.
        peer: NodeId,
    },
    /// A propagation node lists itself among its peers.
    #[error("propagation: node {node:?} is its own peer")]
    PropagationNodeIsItsOwnPeer {
        /// The propagation node.
        node: NodeId,
    },
    /// A [`KnownPeer`] names a node outside the scenario.
    #[error("known_peers refers to node {node:?} out of range 0..{nodes}")]
    KnownPeerOutOfRange {
        /// The node named.
        node: NodeId,
        /// The scenario's node count.
        nodes: u32,
    },
    /// A [`KnownPeer`] has `who == peer`.
    #[error("known_peers: node {node:?} «introduces» itself to itself")]
    KnownPeerSelf {
        /// The node introduced to itself.
        node: NodeId,
    },
}

/// `SIM-GATE-LOAD-SENSITIVITY`: the metronome is **off** by default: the measurement
/// of 2026-08-06 found nothing to fix in it (see [`Scenario::clock_step_ms`]).
/// Zero here means "the instrument behaves exactly as before the slice", i.e.
/// the numbers stay comparable with the whole prior history of measurements.
pub const DEFAULT_CLOCK_STEP_MS: u64 = 0;

/// `SIM-PROBE-NOT-A-RELIABILITY-SCENE`: by default delivery is a metric.
/// False is set only by probes where zero delivery is built into the setup.
pub const DEFAULT_DELIVERY_IS_METRIC: bool = true;

/// Descriptor of one simulator run.
#[derive(Debug, Clone)]
pub struct Scenario {
    /// Seed for the `SimNet` RNG (loss/duplicates/reorder) and, with a salt, for the
    /// workload RNG: fixes the reproducibility of the run.
    pub seed: u64,
    /// Number of nodes (`NodeId` = `0..nodes`).
    pub nodes: u32,
    /// Which node pairs are linked.
    pub topology: Topology,
    /// Channel model for all edges not covered by `link_overrides`.
    pub default_link: LinkModel,
    /// Per-edge channel models; each must name a topology edge, once.
    pub link_overrides: Vec<LinkOverride>,
    /// Duration of the run (virtual ms). Enforced
    /// by the harness ([`crate::harness::SimRun::run`]); for [`Workload::Uniform`] the window of
    /// sends AFTER `warmup_ms` (warmup is not in the budget). For manual
    /// scenarios on top of `Scenario::build` it is only a guide for timeouts.
    pub duration_ms: u64,
    /// The send pattern the harness drives.
    pub workload: Workload,
    /// Schedule of network events (offline/online, breaks) — executed
    /// by the harness in virtual time.
    pub schedule: Vec<ScheduledEvent>,
    /// P1: shared medium. `None`: the model before P1: each pair has its own bandwidth,
    /// the air is infinite, there is no degradation under load. Capacity questions
    /// ("how many neighbours it can bear", "how speed falls with density")
    /// make sense only with `Some`.
    pub medium: Option<crate::medium::MediumModel>,
    /// PKT-F9b: propagation roles. `None`: a scene without a propagation node
    /// (the behaviour before PKT-F9b and the counterfactual arm of any propagation scene).
    pub propagation: Option<PropagationRoles>,
    /// PKT-F9b: prior acquaintances (see [`KnownPeer`]).
    pub known_peers: Vec<KnownPeer>,
    /// `SIM-GATE-LOAD-SENSITIVITY`: the step by which the **auto-advance** of the paused
    /// clocks is limited, ms. `0` (default): do not limit.
    ///
    /// **This is a lever for a measured NEGATIVE result, not a working
    /// mechanism.** The suspicion was: under `start_paused` the runtime moves the clock itself
    /// when it considers itself idle, and jumps IMMEDIATELY to the nearest
    /// deadline; the decision "idle" reads the counter of live `spawn_blocking`
    /// (`Clock::can_auto_advance`), and that races the OS scheduler, so
    /// losing the race costs a whole jump. The metronome (a task sleeping by
    /// `clock_step_ms`) keeps the nearest deadline no further than the step and caps the cost
    /// of the race by the step; it does not touch the timer grid, which in tokio is
    /// already millisecond-granular (`TimeSource::deadline_to_tick` rounds up
    /// to ms).
    ///
    /// Measurement of 2026-08-06, `ble_crowd` N=5, seeds 1..3, 2×2 (metronome ×
    /// load), 72 runs with one binary: **the difference is indistinguishable**: runs
    /// with `p95` below the 30-second wall: 2/18 vs 2/18 in silence and 1/18 vs
    /// 1/18 under load; maximum `p95` deviation 14.5 s in both arms.
    /// The direct probe (`tests/clock_hazard.rs`) explains why: there is no jump across
    /// unfinished blocking work at all: 0 ns over ~24 000 joints.
    ///
    /// Kept as a lever so that the question can be re-checked with one command
    /// (`--set clock_step_ms=1`), not by rewriting the instrument. The cost of enabling it:
    /// +5% of the run's real time and incomparability with the prior measurements.
    pub clock_step_ms: u64,
    /// `SIM-PROBE-NOT-A-RELIABILITY-SCENE`: whether delivery counts as a meaningful
    /// metric of this scene. `false`: the scene measures something else, and its
    /// `delivery_ratio` must not be read.
    ///
    /// **Why a flag, not "just knowing".** `scale_probe_ring` gives delivery
    /// **0.000 by construction**: 400 nodes in a ring, ~100 hops with a budget of
    /// 120 s: the message physically does not make it, and should not. The scene measures
    /// CPU and memory under flood, not reliability. But in the campaign summary its
    /// zero sits in the same column as the real delivery of the other scenes,
    /// and reads as a network failure. This is the same class as "zero without
    /// a discriminator": the value is there, but it has no meaning, and people draw
    /// conclusions from it.
    ///
    /// The flag is set in the scenario (`delivery_is_metric = false`), not
    /// derived from the name: the name will be changed tomorrow, while the setup will stay.
    pub delivery_is_metric: bool,
}

impl Default for Scenario {
    /// Direct-2 with an ideal link, 30 s, no load: the base for
    /// `Scenario { ..., ..Default::default() }` in tests/scenarios.
    fn default() -> Self {
        Self {
            seed: 0,
            nodes: 2,
            topology: Topology::Direct,
            default_link: LinkModel::ideal(),
            link_overrides: Vec::new(),
            duration_ms: 30_000,
            workload: Workload::None,
            schedule: Vec::new(),
            medium: None,
            propagation: None,
            known_peers: Vec::new(),
            clock_step_ms: DEFAULT_CLOCK_STEP_MS,
            delivery_is_metric: DEFAULT_DELIVERY_IS_METRIC,
        }
    }
}

impl Scenario {
    /// Nodes whose store is a file under the scene's DEK, so that it can
    /// lock, unlock and outlive a restart, or hold a file: the ones those
    /// actions and `send_file` name, and in a scene that sends a file the
    /// propagation nodes, which may hold it for the recipient (TASK-336).
    /// The rest keep an in-memory store, and their runs stay as they were.
    pub fn durable_nodes(&self) -> HashSet<NodeId> {
        let mut durable: HashSet<NodeId> = self
            .schedule
            .iter()
            .flat_map(|ev| match ev.action {
                ScheduledAction::NodeLock { id }
                | ScheduledAction::NodeUnlock { id }
                | ScheduledAction::NodeRestart { id, .. }
                | ScheduledAction::NodeRestartEmpty { id } => vec![id],
                ScheduledAction::SendFile { who, to, .. } => vec![who, to],
                ScheduledAction::DeleteLastSent { who, to, .. }
                | ScheduledAction::ReplyToLastSent { who, to, .. }
                | ScheduledAction::EditLastSent { who, to } => vec![who, to],
                _ => Vec::new(),
            })
            .collect();
        let sends_file = self
            .schedule
            .iter()
            .any(|ev| matches!(ev.action, ScheduledAction::SendFile { .. }));
        if let (true, Some(roles)) = (sends_file, &self.propagation) {
            durable.extend(roles.nodes.iter().map(|r| r.node));
        }
        durable
    }

    /// Nodes whose wall clock the scene moves (`clock_shift`), each with the
    /// shift it starts with: the one scheduled at 0, else on time. The rest
    /// keep the scene's clock as it was.
    pub fn clock_shifts_at_start(&self) -> HashMap<NodeId, i64> {
        let mut shifts = HashMap::new();
        for ev in &self.schedule {
            if let ScheduledAction::ClockShift { id, wall_shift_ms } = ev.action {
                let start = shifts.entry(id).or_insert(0);
                if ev.at_ms == 0 {
                    *start = wall_shift_ms;
                }
            }
        }
        shifts
    }

    /// Topology edges with the `link_overrides` applied (for the harness and
    /// the runner's summary metadata).
    pub fn resolved_edges(&self) -> Result<Vec<(NodeId, NodeId, LinkModel)>, ScenarioError> {
        let edges = self.topology.edges(self.nodes)?;
        let mut models: HashMap<(NodeId, NodeId), LinkModel> = edges
            .iter()
            .map(|&(a, b)| (edge_key(a, b), self.default_link))
            .collect();
        let mut overridden: HashMap<(NodeId, NodeId), ()> = HashMap::new();
        for ov in &self.link_overrides {
            let key = edge_key(ov.a, ov.b);
            if !models.contains_key(&key) {
                return Err(ScenarioError::OverrideUnknownEdge { a: ov.a, b: ov.b });
            }
            if overridden.insert(key, ()).is_some() {
                return Err(ScenarioError::DuplicateOverride { a: ov.a, b: ov.b });
            }
            models.insert(key, ov.link);
        }
        Ok(edges
            .into_iter()
            .map(|(a, b)| (a, b, models[&edge_key(a, b)]))
            .collect())
    }

    /// Full validation without building the network (topology + overrides +
    /// schedule + workload).
    pub fn validate(&self) -> Result<(), ScenarioError> {
        self.resolved_edges()?;
        for ev in &self.schedule {
            let check = |n: NodeId| -> Result<(), ScenarioError> {
                if n.0 >= self.nodes {
                    return Err(ScenarioError::ScheduleOutOfRange {
                        node: n,
                        nodes: self.nodes,
                    });
                }
                Ok(())
            };
            match &ev.action {
                ScheduledAction::LinkUp { a, b, .. } | ScheduledAction::LinkDown { a, b } => {
                    check(*a)?;
                    check(*b)?;
                    if a == b {
                        return Err(ScenarioError::SelfLoop { node: *a });
                    }
                }
                ScheduledAction::NodeOffline { id }
                | ScheduledAction::NodeOnline { id }
                | ScheduledAction::NodeLock { id }
                | ScheduledAction::NodeUnlock { id }
                | ScheduledAction::NodeRestart { id, .. }
                | ScheduledAction::NodeRestartEmpty { id }
                | ScheduledAction::ClockShift { id, .. } => check(*id)?,
                // Acquaintance with oneself: the same shape error as the edge loop:
                // the node already knows itself, and the pull would go to its own
                // address. We catch it here, not in the node: the scene must not reach
                // the run just to find this out.
                ScheduledAction::MeetOverAir { who, peer }
                | ScheduledAction::ExchangeCards { a: who, b: peer } => {
                    check(*who)?;
                    check(*peer)?;
                    if who == peer {
                        return Err(ScenarioError::SelfLoop { node: *who });
                    }
                }
                ScheduledAction::SendFile { who, to, .. } => {
                    check(*who)?;
                    check(*to)?;
                    if who == to {
                        return Err(ScenarioError::SelfLoop { node: *who });
                    }
                }
                // The owner in the invitee list is the same shape error: the node
                // would invite itself, and `kp_req` would go to its own address.
                ScheduledAction::GroupCreate { owner, members, .. } => {
                    check(*owner)?;
                    for m in members {
                        check(*m)?;
                        if m == owner {
                            return Err(ScenarioError::SelfLoop { node: *owner });
                        }
                    }
                }
                ScheduledAction::GroupSend { who, .. } => check(*who)?,
                ScheduledAction::GroupRole { who, target, .. } => {
                    check(*who)?;
                    check(*target)?;
                    if who == target {
                        return Err(ScenarioError::SelfLoop { node: *who });
                    }
                }
                ScheduledAction::Send { who, to, .. }
                | ScheduledAction::DeleteLastSent { who, to, .. }
                | ScheduledAction::ReplyToLastSent { who, to, .. }
                | ScheduledAction::EditLastSent { who, to } => {
                    check(*who)?;
                    check(*to)?;
                    if who == to {
                        return Err(ScenarioError::SelfLoop { node: *who });
                    }
                }
            }
        }
        if let Some(roles) = &self.propagation {
            let check = |n: NodeId| -> Result<(), ScenarioError> {
                if n.0 >= self.nodes {
                    return Err(ScenarioError::PropagationOutOfRange {
                        node: n,
                        nodes: self.nodes,
                    });
                }
                Ok(())
            };
            if roles.nodes.is_empty() {
                return Err(ScenarioError::PropagationNoNodes);
            }
            let mut seen_nodes: Vec<NodeId> = Vec::new();
            let mut seen_clients: Vec<NodeId> = Vec::new();
            for role in &roles.nodes {
                check(role.node)?;
                if seen_nodes.contains(&role.node) {
                    return Err(ScenarioError::PropagationDuplicateNode { node: role.node });
                }
                seen_nodes.push(role.node);
                for c in &role.clients {
                    check(*c)?;
                    // A node cannot upload to itself: `drive_pending_path` and
                    // the secure flush filter such a node_dest out (anti-loop),
                    // so the scene would silently measure something other than what is
                    // described.
                    if *c == role.node {
                        return Err(ScenarioError::PropagationNodeIsItsOwnClient { node: *c });
                    }
                    // A node has one `node_dest_hex`: a second node would silently get
                    // the client or not, depending on the order.
                    if seen_clients.contains(c) {
                        return Err(ScenarioError::PropagationClientOfTwoNodes { client: *c });
                    }
                    seen_clients.push(*c);
                }
            }
            for role in &roles.nodes {
                for p in &role.peers {
                    check(*p)?;
                    if *p == role.node {
                        return Err(ScenarioError::PropagationNodeIsItsOwnPeer { node: role.node });
                    }
                    // The peer address is `lxmf.propagation`, and it exists only on a node:
                    // a non-node peer would yield an empty config string and an arm that
                    // executes nothing.
                    if roles.role_of(*p).is_none() {
                        return Err(ScenarioError::PropagationPeerIsNotANode {
                            node: role.node,
                            peer: *p,
                        });
                    }
                }
            }
        }
        for kp in &self.known_peers {
            for n in [kp.who, kp.peer] {
                if n.0 >= self.nodes {
                    return Err(ScenarioError::KnownPeerOutOfRange {
                        node: n,
                        nodes: self.nodes,
                    });
                }
            }
            if kp.who == kp.peer {
                return Err(ScenarioError::KnownPeerSelf { node: kp.who });
            }
        }
        match &self.workload {
            Workload::None => Ok(()),
            Workload::Uniform {
                period_ms, pairs, ..
            } => {
                if *period_ms == 0 {
                    return Err(ScenarioError::InvalidWorkload {
                        reason: "period_ms == 0".to_string(),
                    });
                }
                match pairs {
                    PairSelection::RandomPairs => {
                        if self.nodes < 2 {
                            return Err(ScenarioError::InvalidWorkload {
                                reason: "RandomPairs requires >= 2 nodes".to_string(),
                            });
                        }
                    }
                    PairSelection::Fixed(list) => {
                        if list.is_empty() {
                            return Err(ScenarioError::InvalidWorkload {
                                reason: "Fixed: empty list of pairs".to_string(),
                            });
                        }
                        for &(a, b) in list {
                            if a.0 >= self.nodes || b.0 >= self.nodes {
                                return Err(ScenarioError::InvalidWorkload {
                                    reason: format!("Fixed: pair {a:?}→{b:?} out of range"),
                                });
                            }
                            if a == b {
                                return Err(ScenarioError::InvalidWorkload {
                                    reason: format!("Fixed: sending to self {a:?}"),
                                });
                            }
                        }
                    }
                    PairSelection::AllToOne { sink } => {
                        if sink.0 >= self.nodes {
                            return Err(ScenarioError::InvalidWorkload {
                                reason: format!("AllToOne: sink {sink:?} out of range"),
                            });
                        }
                        if self.nodes < 2 {
                            return Err(ScenarioError::InvalidWorkload {
                                reason: "AllToOne requires >= 2 nodes".to_string(),
                            });
                        }
                    }
                }
                Ok(())
            }
        }
    }

    /// Build [`SimNet`] + connected [`SimInterface`]s from the description.
    /// Interfaces are returned in `NodeId` order (`0..nodes`).
    pub fn build(&self) -> Result<(SimNet, Vec<SimInterface>), ScenarioError> {
        self.validate()?;
        let edges = self.resolved_edges()?;
        let net = SimNet::new(self.seed);
        if let Some(medium) = self.medium {
            net.set_medium(medium);
            net.set_edge_kind(medium.edge_kind.interface());
        }
        let ifaces: Vec<SimInterface> = (0..self.nodes).map(|_| net.add_node().1).collect();
        for (a, b, link) in edges {
            net.connect(a, b, link);
        }
        Ok((net, ifaces))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(i: u32) -> NodeId {
        NodeId(i)
    }

    #[test]
    fn line_edges_are_consecutive() {
        let edges = Topology::Line.edges(4).unwrap();
        assert_eq!(edges, vec![(n(0), n(1)), (n(1), n(2)), (n(2), n(3))]);
    }

    #[test]
    fn ring_closes_the_loop() {
        let edges = Topology::Ring.edges(3).unwrap();
        assert_eq!(edges, vec![(n(0), n(1)), (n(1), n(2)), (n(2), n(0))]);
        assert!(matches!(
            Topology::Ring.edges(2),
            Err(ScenarioError::TooFewNodes { .. })
        ));
    }

    #[test]
    fn full_mesh_has_n_choose_2_edges() {
        let edges = Topology::FullMesh.edges(5).unwrap();
        assert_eq!(edges.len(), 10);
    }

    #[test]
    fn star_connects_all_leaves_to_hub() {
        let edges = Topology::Star { hub: n(1) }.edges(4).unwrap();
        assert_eq!(edges, vec![(n(1), n(0)), (n(1), n(2)), (n(1), n(3))]);
        assert!(matches!(
            Topology::Star { hub: n(4) }.edges(4),
            Err(ScenarioError::HubOutOfRange { .. })
        ));
    }

    #[test]
    fn graph_rejects_self_loop_dup_and_out_of_range() {
        assert!(matches!(
            Topology::Graph {
                edges: vec![(n(0), n(0))]
            }
            .edges(2),
            Err(ScenarioError::SelfLoop { .. })
        ));
        // Duplicate taking undirectedness into account: (0,1) == (1,0).
        assert!(matches!(
            Topology::Graph {
                edges: vec![(n(0), n(1)), (n(1), n(0))]
            }
            .edges(2),
            Err(ScenarioError::DuplicateEdge { .. })
        ));
        assert!(matches!(
            Topology::Graph {
                edges: vec![(n(0), n(5))]
            }
            .edges(2),
            Err(ScenarioError::EdgeOutOfRange { .. })
        ));
    }

    fn base_scenario() -> Scenario {
        Scenario {
            seed: 1,
            nodes: 3,
            topology: Topology::Line,
            default_link: LinkModel::ideal(),
            link_overrides: Vec::new(),
            duration_ms: 1_000,
            workload: Workload::None,
            schedule: Vec::new(),
            medium: None,
            propagation: None,
            known_peers: Vec::new(),
            clock_step_ms: DEFAULT_CLOCK_STEP_MS,
            delivery_is_metric: DEFAULT_DELIVERY_IS_METRIC,
        }
    }

    #[test]
    fn build_wires_medium_into_net() {
        let mut s = base_scenario();
        assert!(s.build().unwrap().0.medium_report().is_none());
        s.medium = Some(crate::medium::MediumModel::preset_ble());
        let (net, _ifaces) = s.build().unwrap();
        assert!(
            net.medium_report().is_some(),
            "the scene's medium must reach SimNet — otherwise the run silently \
             runs on a model with infinite capacity"
        );
    }

    #[test]
    fn override_must_reference_existing_edge() {
        let mut s = base_scenario();
        // (0,2) is absent in Line-3.
        s.link_overrides.push(LinkOverride {
            a: n(0),
            b: n(2),
            link: LinkModel::ideal(),
        });
        assert!(matches!(
            s.validate(),
            Err(ScenarioError::OverrideUnknownEdge { .. })
        ));
    }

    #[test]
    fn duplicate_override_rejected_even_reversed() {
        let mut s = base_scenario();
        s.link_overrides.push(LinkOverride {
            a: n(0),
            b: n(1),
            link: LinkModel::ideal(),
        });
        s.link_overrides.push(LinkOverride {
            a: n(1),
            b: n(0),
            link: LinkModel::ideal(),
        });
        assert!(matches!(
            s.validate(),
            Err(ScenarioError::DuplicateOverride { .. })
        ));
    }

    #[test]
    fn workload_validation_catches_bad_pairs() {
        let mut s = base_scenario();
        s.workload = Workload::Uniform {
            warmup_ms: 0,
            period_ms: 100,
            payload_bytes: 32,
            pairs: PairSelection::Fixed(vec![(n(0), n(0))]),
            rate: RateScaling::PerNetwork,
        };
        assert!(matches!(
            s.validate(),
            Err(ScenarioError::InvalidWorkload { .. })
        ));
        s.workload = Workload::Uniform {
            warmup_ms: 0,
            period_ms: 0,
            payload_bytes: 32,
            pairs: PairSelection::RandomPairs,
            rate: RateScaling::PerNetwork,
        };
        assert!(matches!(
            s.validate(),
            Err(ScenarioError::InvalidWorkload { .. })
        ));
    }

    /// S2: the load per node must grow with the number of participants, otherwise
    /// large N measure a network in which people stay silent.
    #[test]
    fn per_node_rate_scales_network_period_with_nodes() {
        let per_net = RateScaling::PerNetwork;
        let per_node = RateScaling::PerNode;
        assert_eq!(per_net.network_period_ms(1_000, 80), 1_000);
        assert_eq!(per_node.network_period_ms(1_000, 1), 1_000);
        assert_eq!(per_node.network_period_ms(1_000, 10), 100);
        assert_eq!(per_node.network_period_ms(1_000, 80), 12);
        // A floor of 1 ms: otherwise the send loop does not let virtual time advance.
        assert_eq!(per_node.network_period_ms(10, 4_000), 1);
        assert_eq!(per_net.network_period_ms(0, 4), 1);
    }
}
