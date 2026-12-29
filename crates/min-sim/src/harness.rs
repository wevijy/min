// SPDX-License-Identifier: Apache-2.0
//! Harness S2: spawns N real `node_loop`s over [`SimNet`] + executes
//! [`Workload`] and collects [`RunReport`].
//!
//! Generalizes the patterns of `tests/loopback_sim.rs::spawn_pair` (2 nodes) and
//! `min-node/tests/group_5node_scale.rs` (hub-relay) to an arbitrary
//! [`crate::Topology`]. Each node's store is in-memory SQLite
//! (persistence scenarios: point-wise, in separate tests).
//!
//! Runtime requirements are the same as for the whole crate: current-thread +
//! `start_paused = true` (see the crate-level docs).

use min_identity::ADDRESS_LEN;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::AtomicI64;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::Config;
use min_node::{node_loop, Clock, EventSink, NodeCommand, NodeContext, NodeEvent, SendStatus};
use min_ratchet::pair_registry::{InboundPair, OutboundPair, PairRegistry, SenderTrust};
use min_store::Store;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use crate::group_report::{GroupLedger, GROUP_MARKER_PREFIX};
use crate::interface::SimInterface;
use crate::link::LinkModel;
use crate::net::{NodeId, SimNet};
use crate::report::{LatencyStats, RunReport, WorkloadReport};
use crate::scenario::{PairSelection, Scenario, ScheduledAction, ScheduledEvent, Workload};
use crate::trace::{TraceEvent, TraceRecord, TraceSink};

// The node's own destination names, so a propagation node's address in a
// scene cannot drift from the one the node announces.
use min_node::propagation::peer::{DELIVERY_ASPECT, LXMF_APP_NAME as LXMF_APP, PROPAGATION_ASPECT};

/// Capacity of each node's bounded event channel. The default 256 (as in manual
/// tests) with N nodes under load causes try_send drops inside
/// `EventSink` and distorts the metrics: the harness collectors drain greedily,
/// but we keep the buffer with headroom.
pub const EVENT_CHANNEL_CAP: usize = 4096;
/// Capacity of the node command channel (as in the existing tests).
const CMD_CHANNEL_CAP: usize = 16;
/// Drain window for the "tail" deliveries after the workload's last send
/// (virtual ms: under paused clocks it passes instantly).
const DRAIN_GRACE_MS: u64 = 10_000;
/// Salt for the workload RNG: the randomness stream for choosing pairs is independent of
/// SimNet's RNG (loss/dup/reorder) with a shared `Scenario::seed`.
const WORKLOAD_SEED_SALT: u64 = 0x5349_4d31_574b_4c44; // "SIM1WKLD"
/// SIM-1 S1b: wall epoch of the nodes' virtual clocks (a fixed reference point for
/// LXMF-ts / store-TTL, identical in all runs ⇒ determinism). The value is
/// an arbitrary "plausible present", so the node's age/TTL logic does not
/// consider the messages ancient.
pub const SIM_WALL_EPOCH_MS: u64 = 1_750_000_000_000;

/// Arguments of [`spawn_scenario`] (RORO).
pub struct SpawnArgs<'a> {
    /// The scenario to spawn: nodes, topology, links, seed.
    pub scenario: &'a Scenario,
    /// Per-node config: the harness does not impose policy: relay nodes
    /// (`TransportMode::On`), announce intervals, etc. are set by the caller.
    pub config_fn: &'a dyn Fn(NodeId) -> Config,
}

/// Handle of one spawned node.
pub struct SimNodeHandle {
    /// The node's index in the scenario.
    pub id: NodeId,
    /// LXMF delivery dest-hash of the node (recipient for `SendLxmf`).
    pub dest_hash: [u8; ADDRESS_LEN],
    /// TASK-599: the node's permanent public identity, as a contact card
    /// carries it (`PublicIdentity::to_stored_bytes` layout).
    pub identity_pub: Vec<u8>,
    /// PKT-F9b: `lxmf.propagation` dest-hash, only for nodes assigned
    /// as propagation nodes by the scenario. `None` for all others.
    pub propagation_dest_hash: Option<[u8; ADDRESS_LEN]>,
    /// Command channel into the node's loop.
    pub cmd_tx: mpsc::Sender<NodeCommand>,
    /// Cancelling it stops the node; [`SimRun::shutdown`] does so.
    pub cancel: CancellationToken,
    /// The node's task; it ends when the node stops.
    pub join: JoinHandle<anyhow::Result<()>>,
    /// S1b: node telemetry (rx/tx/dropped/spooled/resource_retransmits),
    /// a shared `Arc` with the node_loop's `EventSink`; the snapshot goes into `RunReport`.
    pub metrics: std::sync::Arc<min_node::Metrics>,
    /// TASK-170: restart requests of a durable node (`node_restart`);
    /// `None` for a node no lock, unlock or restart names.
    restart_tx: Option<mpsc::UnboundedSender<Restart>>,
    /// TASK-170 (m″): how far the node's wall clock is off the scene's
    /// (`clock_shift`); `None` for a node no such action names.
    wall_shift: Option<&'static AtomicI64>,
    /// The store file of a durable node ([`Scenario::durable_nodes`]).
    db: Option<std::path::PathBuf>,
    /// TASK-802: the node's private identity, a copy of the one its loop runs.
    identity: std::sync::Arc<PrivateIdentity>,
    /// TASK-824: the edit of a durable node's config its next restart
    /// applies; `None` for a node that is not durable.
    next_config: Option<NextConfig>,
}

/// TASK-824: an edit of a durable node's config for its next start, set by
/// the scene.
type ConfigEdit = Box<dyn FnOnce(&mut Config) + Send>;
type NextConfig = std::sync::Arc<std::sync::Mutex<Option<ConfigEdit>>>;

impl SimNodeHandle {
    /// TASK-824: the node's next `node_restart` starts it with its config
    /// edited by `edit`, as an operator edits the config file and restarts
    /// the app; what the harness wired into the config stays. Panics on a
    /// node no restart, lock or unlock names: only a durable node restarts.
    pub fn edit_config_on_restart(&self, edit: impl FnOnce(&mut Config) + Send + 'static) {
        let slot = self
            .next_config
            .as_ref()
            .expect("only a durable node restarts: schedule a node_restart for it");
        *slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(edit));
    }

    /// TASK-802: the node's private identity, for a fixture that stands in
    /// for another implementation speaking as this node (mail an older
    /// client of it would file, `min_node::propagation::file_under_permanent_address`).
    pub fn identity(&self) -> &PrivateIdentity {
        &self.identity
    }
}

/// Running scenario: N nodes over one [`SimNet`] + an aggregated stream
/// of events (stamped with the virtual time at receipt).
pub struct SimRun {
    /// The simulated network all nodes are attached to.
    pub net: SimNet,
    /// One handle per node, in scenario order.
    pub nodes: Vec<SimNodeHandle>,
    scenario: Scenario,
    agg_rx: mpsc::UnboundedReceiver<(NodeId, u64, NodeEvent)>,
    e2e: Option<WorkloadReport>,
    trace: Option<TraceSink>,
    /// Metronome of the virtual clock (see [`Scenario::clock_step_ms`]);
    /// `None` — the counterfactual arm with the metronome disabled.
    metronome: Option<JoinHandle<()>>,
    /// Durable stores of this run ([`Scenario::durable_nodes`]).
    durable_dir: Option<std::path::PathBuf>,
    /// The groups this run created, by owner (`SIM-GROUP-SCENE`).
    groups: GroupIds,
    /// TASK-363: group posts of the schedule and their arrivals.
    group_ledger: GroupLedgerHandle,
}

/// Metronome of the virtual clock: a task whose timer always sits no further than
/// `step_ms`, so auto-advance has nowhere to jump past the step.
///
/// Why: see [`Scenario::clock_step_ms`]. The task is eternal and is removed
/// `abort` in [`SimRun::shutdown`]: its own deadline must not
/// keep the run alive.
fn spawn_clock_metronome(step_ms: u64) -> Option<JoinHandle<()>> {
    if step_ms == 0 {
        return None;
    }
    let step = Duration::from_millis(step_ms);
    Some(tokio::spawn(async move {
        loop {
            tokio::time::sleep(step).await;
        }
    }))
}

/// Salt of the per-node self-announce shift seed, as `LAYOUT_SEED_SALT` in `geo`.
const ANNOUNCE_JITTER_SEED_SALT: u64 = 0x5349_4d41_4e4e_4f55; // "SIMANNOU"

/// TASK-766: salt of the per-node delivery backoff seed, as
/// [`ANNOUNCE_JITTER_SEED_SALT`].
const BACKOFF_SEED_SALT: u64 = 0x5349_4d42_4b4f_4646; // "SIMBKOFF"

/// TASK-767: salt of the per-node path-request retry jitter seed, as
/// [`ANNOUNCE_JITTER_SEED_SALT`].
const PATH_RETRY_SEED_SALT: u64 = 0x5349_4d50_4154_4852; // "SIMPATHR"

/// TASK-767: salt of the per-node peer-sync tick shift seed, as
/// [`ANNOUNCE_JITTER_SEED_SALT`].
const PEER_SYNC_SEED_SALT: u64 = 0x5349_4d50_5359_4e43; // "SIMPSYNC"

/// Build the network from the scenario and spawn the `node_loop` of each node.
/// Identities are generated in place (`sim-{i}`), store is in-memory.
pub fn spawn_scenario(args: SpawnArgs<'_>) -> anyhow::Result<SimRun> {
    spawn_scenario_staggered(args, 0)
}

/// Salt of the per-node start-offset seed, as [`ANNOUNCE_JITTER_SEED_SALT`].
const START_JITTER_SEED_SALT: u64 = 0x5349_4d53_5441_5254; // "SIMSTART"

/// TASK-372/373: when `node` starts, in ms after the scene's t=0 — a draw over
/// `[0, start_jitter_ms)` fixed by the scene seed and the node index; `0` when
/// `start_jitter_ms` is `0`.
pub fn start_offset_ms(seed: u64, start_jitter_ms: u64, node: NodeId) -> u64 {
    if start_jitter_ms == 0 {
        return 0;
    }
    use rand::{RngExt, SeedableRng};
    rand::rngs::StdRng::seed_from_u64(seed ^ START_JITTER_SEED_SALT ^ (u64::from(node.0) << 32))
        .random_range(0..start_jitter_ms)
}

/// [`spawn_scenario`] whose nodes start at [`start_offset_ms`]
/// (see [`crate::LoadedScenario::start_jitter_ms`]).
pub fn spawn_scenario_staggered(
    args: SpawnArgs<'_>,
    start_jitter_ms: u64,
) -> anyhow::Result<SimRun> {
    spawn(args, start_jitter_ms, Acquaintance::Card)
}

/// TASK-592: [`spawn_scenario_staggered`] whose acquaintances were made by
/// a bare address: they hold each other's identity and a pair, but no
/// meeting secret, so they look for each other on the permanent address.
pub fn spawn_scenario_by_bare_address(
    args: SpawnArgs<'_>,
    start_jitter_ms: u64,
) -> anyhow::Result<SimRun> {
    spawn(args, start_jitter_ms, Acquaintance::BareAddress)
}

/// What a scene's acquaintances ([`crate::scenario::KnownPeer`]) hold of
/// each other at the start, beside the identity.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Acquaintance {
    /// A pair and the meeting secret, as after an exchange of contact cards.
    Card,
    /// A pair only.
    BareAddress,
    /// Neither: the first send has to transfer a pair.
    Unpaired,
}

/// TASK-604: [`spawn_scenario`] whose acquaintances hold each other's
/// identity but no pair yet: the first send to one has to transfer a pair,
/// which is what raises the carrying Link.
pub fn spawn_scenario_unpaired(args: SpawnArgs<'_>) -> anyhow::Result<SimRun> {
    spawn(args, 0, Acquaintance::Unpaired)
}

fn spawn(
    args: SpawnArgs<'_>,
    start_jitter_ms: u64,
    acquaintance: Acquaintance,
) -> anyhow::Result<SimRun> {
    let scenario = args.scenario.clone();
    let (net, ifaces) = scenario.build()?;
    let (agg_tx, agg_rx) = mpsc::unbounded_channel();
    let groups: GroupIds = std::sync::Arc::new(std::sync::Mutex::new(HashMap::new()));
    let group_ledger = GroupLedgerHandle::default();
    // S1b: one virtual Clock for all nodes of the run: mono runs on the paused
    // tokio clock, wall = SIM_WALL_EPOCH_MS + virtual elapsed. Created
    // before spawning (inside the scenario runtime) ⇒ the zero point is shared.
    let clock = Clock::virtual_paused(SIM_WALL_EPOCH_MS);

    // PKT-F9b: identities are generated BEFORE spawning: the propagation node's address is needed
    // in its clients' config, and the address book of "prior acquaintances" goes into the store
    // before the node starts (`warm_up_path_table` reads it at boot).
    let (secrets, cards) = make_cards(&scenario, ifaces.len())?;
    let pairs = if acquaintance != Acquaintance::Unpaired {
        known_peer_pairs(&scenario, &cards)
    } else {
        cards.iter().map(|_| PairRegistry::default()).collect()
    };

    let durable = scenario.durable_nodes();
    let clock_shifts = scenario.clock_shifts_at_start();
    let durable_dir = (!durable.is_empty()).then(durable_store_dir).transpose()?;

    let mut nodes = Vec::with_capacity(ifaces.len());
    for (i, (iface, me)) in ifaces.into_iter().zip(secrets).enumerate() {
        let id = NodeId(i as u32);
        let dest_hash = cards[i].lxmf_dest.hash;
        // One read of the keys serves both the durable node's restarts and
        // the handle's copy of the identity.
        let secret = me.private_bytes();
        let identity = std::sync::Arc::new(PrivateIdentity::from_private_bytes(&secret));
        tracing::info!(node = i, dest = %hex::encode(dest_hash), "sim node address");
        let propagation_dest_hash = cards[i].propagation_dest.as_ref().map(|d| d.hash);
        let db = durable_dir
            .as_ref()
            .filter(|_| durable.contains(&id))
            .map(|dir| dir.join(format!("node-{i}.db")));
        let store = match &db {
            Some(path) => Store::open(path, Some(SIM_DEK)),
            None => Store::open_in_memory(),
        }
        .map_err(|e| anyhow::anyhow!("store node {i}: {e:?}"))?;
        seed_known_peers(&store, &scenario, id, &cards)?;
        if acquaintance == Acquaintance::Card {
            seed_meeting_secrets(&store, &scenario, id, &cards)?;
        }
        store
            .pair_secrets_save(&pairs[i].to_bytes())
            .map_err(|e| anyhow::anyhow!("pair secrets node {i}: {e:?}"))?;

        // TASK-372/373: `None` at the default 0 — no sleep, the start as before.
        let start_delay = Some(start_offset_ms(scenario.seed, start_jitter_ms, id))
            .filter(|&ms| ms > 0)
            .map(Duration::from_millis);
        let cancel = CancellationToken::new();
        let (ev_tx, mut ev_rx) = mpsc::channel::<NodeEvent>(EVENT_CHANNEL_CAP);
        let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(CMD_CHANNEL_CAP);
        let metrics = std::sync::Arc::new(min_node::Metrics::default());
        let mut config = propagation_wired_config(&scenario, id, (args.config_fn)(id), &cards);
        // `BLE-CROWD-COLLISIONS`: the self-announce shift follows the scene seed,
        // so one seed keeps one timing; the index keeps the nodes' shifts apart.
        // A test that seeds it itself keeps its own.
        config
            .announce
            .jitter_seed
            .get_or_insert(scenario.seed ^ ANNOUNCE_JITTER_SEED_SALT ^ (u64::from(id.0) << 32));
        // TASK-766: so does the delivery backoff's jitter; unseeded, it was the
        // main source of the spread between runs of one seed.
        config
            .outbox
            .backoff_seed
            .get_or_insert(scenario.seed ^ BACKOFF_SEED_SALT ^ (u64::from(id.0) << 32));
        // TASK-767: and the path-request retry jitter and the peer-sync tick
        // shift, the same class of unseeded draw.
        config
            .pathfinder
            .retry_jitter_seed
            .get_or_insert(scenario.seed ^ PATH_RETRY_SEED_SALT ^ (u64::from(id.0) << 32));
        config
            .propagation
            .peer_sync_seed
            .get_or_insert(scenario.seed ^ PEER_SYNC_SEED_SALT ^ (u64::from(id.0) << 32));
        // One atomic per shifted node for the run's life: the clock is
        // `Copy` and lives in every structure of the node, so the shift it
        // reads is a `'static` reference — a few bytes a run, in tests only.
        let wall_shift: Option<&'static AtomicI64> = clock_shifts
            .get(&id)
            .map(|&start| &*Box::leak(Box::new(AtomicI64::new(start))));
        let clock = match wall_shift {
            Some(shift) => clock.with_wall_shift(shift),
            None => clock,
        };

        let (join, restart_tx, next_config) = match db.clone() {
            Some(db) => {
                // The loop opens the file itself, on every start.
                drop(store);
                let next_config = NextConfig::default();
                let node = DurableNode {
                    id,
                    secret: *secret,
                    lxmf_dest: cards[i].lxmf_dest.clone(),
                    propagation_dest: cards[i].propagation_dest.clone(),
                    config,
                    db,
                    clock,
                    ev_tx,
                    metrics: metrics.clone(),
                    next_config: next_config.clone(),
                };
                let (restart_tx, restart_rx) = mpsc::unbounded_channel();
                let net = net.clone();
                let cancel = cancel.clone();
                let join = tokio::spawn(
                    async move {
                        if let Some(delay) = start_delay {
                            tokio::time::sleep(delay).await;
                        }
                        run_durable_node(node, iface, net, cmd_rx, restart_rx, cancel).await
                    }
                    .instrument(tracing::info_span!("node", id = i)),
                );
                (join, Some(restart_tx), Some(next_config))
            }
            None => {
                let ctx = NodeContext {
                    clock,
                    identity_name: format!("sim-{i}"),
                    me,
                    my_lxmf_dest: cards[i].lxmf_dest.clone(),
                    my_propagation_dest: cards[i].propagation_dest.clone(),
                    store,
                    seconds: 0,
                    config,
                    events_tx: Some(EventSink::test(ev_tx).with_metrics(metrics.clone())),
                    shutdown: Some(cancel.clone()),
                    commands: Some(cmd_rx),
                };
                (
                    tokio::spawn(
                        async move {
                            if let Some(delay) = start_delay {
                                tokio::time::sleep(delay).await;
                            }
                            Ok(node_loop(iface, ctx).await?)
                        }
                        .instrument(tracing::info_span!("node", id = i)),
                    ),
                    None,
                    None,
                )
            }
        };

        // Collector: greedily drains the node's event channel, stamps
        // with the virtual receipt time (for e2e latencies) and sends into
        // the shared aggregate. Ends when either side closes.
        let agg = agg_tx.clone();
        let net_for_stamp = net.clone();
        let groups_for_collector = groups.clone();
        let ledger_for_collector = group_ledger.clone();
        let cmd_for_collector = cmd_tx.clone();
        tokio::spawn(async move {
            while let Some(ev) = ev_rx.recv().await {
                // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invite without
                // a pin became a question, and the simulator has a user
                // who answers "yes". The scenes here are about the air and about
                // convergence, not consent: that is measured by an arm in
                // `min-node/tests/group_unpinned_invite_consent.rs`. Without
                // an answer, no group scene would assemble a group, and
                // the zero in the report would be called the price of the air.
                if let NodeEvent::GroupInviteOffered { sender, .. } = &ev {
                    let _ = cmd_for_collector
                        .send(NodeCommand::AnswerGroupInvite {
                            sender: *sender,
                            accept: true,
                        })
                        .await;
                }
                // `SIM-GROUP-SCENE`: the group identifier is visible only here.
                if let NodeEvent::GroupCreated { ref group_id, .. } = ev {
                    groups_for_collector
                        .lock()
                        .expect("groups mutex")
                        .insert(id.0, group_id.clone());
                }
                // TASK-363: a member decrypted a group post of the schedule.
                if let NodeEvent::GroupMessageReceived { ref plaintext, .. } = ev {
                    if let Some(marker) = parse_marker(plaintext) {
                        if marker.starts_with(GROUP_MARKER_PREFIX) {
                            ledger_for_collector
                                .lock()
                                .expect("group_ledger mutex")
                                .arrived(marker, id, net_for_stamp.now_ms());
                        }
                    }
                }
                if agg.send((id, net_for_stamp.now_ms(), ev)).is_err() {
                    break;
                }
            }
        });

        nodes.push(SimNodeHandle {
            id,
            dest_hash,
            identity_pub: cards[i].identity_hybrid.clone(),
            propagation_dest_hash,
            cmd_tx,
            cancel,
            join,
            metrics,
            restart_tx,
            wall_shift,
            db,
            identity,
            next_config,
        });
    }

    spawn_schedule_executor(
        &net,
        &scenario,
        &nodes,
        groups.clone(),
        group_ledger.clone(),
    )?;
    let metronome = spawn_clock_metronome(scenario.clock_step_ms);

    Ok(SimRun {
        net,
        nodes,
        scenario,
        agg_rx,
        e2e: None,
        trace: None,
        metronome,
        durable_dir,
        groups,
        group_ledger,
    })
}

/// The DEK of a durable node's store ([`Scenario::durable_nodes`]): one fixed
/// key, so that `node_unlock` and a restart open what the node sealed.
const SIM_DEK: [u8; 32] = [0x51; 32];

/// A fresh directory for this run's durable stores, removed at
/// [`SimRun::shutdown`]. Under `temp_dir`, as the test park keeps its
/// databases; a scene's stores are a few hundred kilobytes.
fn durable_store_dir() -> anyhow::Result<std::path::PathBuf> {
    static RUNS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let run = RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("min-sim-{}-{run}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// TASK-333 `send_file`: seal `bytes` bytes generated from `seed` into the
/// files directory of the store at `db` and record them, through a second
/// connection beside the node's own. The content is streamed, never held
/// whole: a scene's file may be hundreds of megabytes.
fn import_file(db: &std::path::Path, seed: u64, bytes: u64) -> anyhow::Result<[u8; 32]> {
    let store = Store::open(db, Some(SIM_DEK)).map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let dir = store.files_dir().map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let content = FileContent {
        state: seed,
        left: bytes,
    };
    let sealed =
        min_store::files::seal_into_dir(&dir, content).map_err(|e| anyhow::anyhow!("{e:?}"))?;
    store
        .file_insert(
            &sealed,
            "sim.bin",
            "application/octet-stream",
            min_store::now_ms(),
        )
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    Ok(sealed.file_id)
}

/// Pseudo-random content of a `send_file`, generated as it is read.
struct FileContent {
    state: u64,
    left: u64,
}

impl std::io::Read for FileContent {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        for byte in &mut buf[..n] {
            self.state = self
                .state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *byte = (self.state >> 56) as u8;
        }
        self.left -= n as u64;
        Ok(n)
    }
}

/// A `node_restart` request: which sidecars go before the start.
#[derive(Clone, Copy)]
struct Restart {
    /// TASK-827: the database file goes too.
    forget_store: bool,
    forget_pairs: bool,
    forget_prekeys: bool,
    backup_prekeys: bool,
    restore_prekeys: bool,
}

/// What starts a durable node again after `node_restart`. The secret is a
/// throwaway sim identity's, kept to rebuild it on each start.
struct DurableNode {
    id: NodeId,
    secret: [u8; 64],
    lxmf_dest: Destination,
    propagation_dest: Option<Destination>,
    config: Config,
    db: std::path::PathBuf,
    clock: Clock,
    ev_tx: mpsc::Sender<NodeEvent>,
    metrics: std::sync::Arc<min_node::Metrics>,
    /// TASK-824: edits `config` on the next restart, when set.
    next_config: NextConfig,
}

impl DurableNode {
    fn context(
        &self,
        store: Store,
        shutdown: CancellationToken,
        commands: mpsc::Receiver<NodeCommand>,
    ) -> NodeContext {
        NodeContext {
            clock: self.clock,
            identity_name: format!("sim-{}", self.id.0),
            me: PrivateIdentity::from_private_bytes(&self.secret),
            my_lxmf_dest: self.lxmf_dest.clone(),
            my_propagation_dest: self.propagation_dest.clone(),
            store,
            seconds: 0,
            config: self.config.clone(),
            events_tx: Some(EventSink::test(self.ev_tx.clone()).with_metrics(self.metrics.clone())),
            shutdown: Some(shutdown),
            commands: Some(commands),
        }
    }
}

/// A durable node's life: its loop on the store file, started again on each
/// restart request (the sidecars it names are deleted first). Commands go
/// through here, so the sender the scene holds outlives every loop; the
/// metrics are one `Arc` across the starts and count all of them.
async fn run_durable_node(
    mut node: DurableNode,
    mut iface: SimInterface,
    net: SimNet,
    mut commands: mpsc::Receiver<NodeCommand>,
    mut restarts: mpsc::UnboundedReceiver<Restart>,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    loop {
        let store = Store::open(&node.db, Some(SIM_DEK))
            .map_err(|e| anyhow::anyhow!("durable store node {}: {e:?}", node.id.0))?;
        let instance = cancel.child_token();
        let (cmd_tx, cmd_rx) = mpsc::channel(CMD_CHANNEL_CAP);
        let mut join = tokio::spawn(
            node_loop(iface, node.context(store, instance.clone(), cmd_rx)).in_current_span(),
        );
        let restart = loop {
            tokio::select! {
                done = &mut join => return Ok(done??),
                Some(command) = commands.recv() => {
                    let _ = cmd_tx.send(command).await;
                }
                Some(restart) = restarts.recv() => break restart,
            }
        };
        instance.cancel();
        join.await??;
        let edit = node
            .next_config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(edit) = edit {
            edit(&mut node.config);
        }
        let prekeys = min_store::own_prekeys::own_prekeys_path_for(&node.db);
        let backup = prekeys.with_extension("sim-backup");
        if restart.backup_prekeys {
            std::fs::copy(&prekeys, &backup)?;
        }
        if restart.restore_prekeys {
            std::fs::copy(&backup, &prekeys)?;
        }
        let sidecars = [
            (
                restart.forget_pairs,
                min_store::pair_secrets::pair_secrets_path_for(&node.db),
            ),
            (
                restart.forget_prekeys,
                min_store::own_prekeys::own_prekeys_path_for(&node.db),
            ),
        ];
        if restart.forget_store {
            // The database with its SQLite companions; the next start
            // creates it afresh.
            for suffix in ["", "-journal", "-wal", "-shm"] {
                let mut path = node.db.clone().into_os_string();
                path.push(suffix);
                match std::fs::remove_file(path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        for (_, sidecar) in sidecars.into_iter().filter(|(forget, _)| *forget) {
            match std::fs::remove_file(sidecar) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        iface = net.reattach(node.id);
    }
}

/// Generate identities and "business cards" for the `n` nodes of the scene. `lxmf.propagation`
/// is issued to each node role of the scenario, and only to them.
fn make_cards(
    scenario: &Scenario,
    n: usize,
) -> anyhow::Result<(Vec<PrivateIdentity>, Vec<NodeCard>)> {
    let mut secrets: Vec<PrivateIdentity> = Vec::with_capacity(n);
    let mut cards: Vec<NodeCard> = Vec::with_capacity(n);
    for i in 0..n {
        let me = PrivateIdentity::generate();
        let lxmf_dest = Destination::single_input(&me.public(), LXMF_APP, &[DELIVERY_ASPECT])
            .map_err(|e| anyhow::anyhow!("lxmf destination node {i}: {e:?}"))?;
        let is_node = scenario
            .propagation
            .as_ref()
            .is_some_and(|roles| roles.role_of(NodeId(i as u32)).is_some());
        let propagation_dest = if is_node {
            Some(
                Destination::single_input(&me.public(), LXMF_APP, &[PROPAGATION_ASPECT])
                    .map_err(|e| anyhow::anyhow!("propagation destination node {i}: {e:?}"))?,
            )
        } else {
            None
        };
        let (_dk, mlkem_ek) =
            min_ratchet::pqxdh::derive_static_mlkem_from_seed(&me.mlkem_derivation_seed());
        cards.push(NodeCard {
            identity_hybrid: me.public_hybrid_bytes(),
            x25519_pub: me.public().encryption_pub_bytes(),
            mlkem_ek,
            lxmf_dest,
            propagation_dest,
        });
        secrets.push(me);
    }
    Ok((secrets, cards))
}

/// PKT-F9b: the node's public "business card", known to the harness BEFORE spawning. Needed,
/// because both the propagation node's address (in the clients' config) and the address-book entry
/// about a peer (in its store) are data of ANOTHER node, while identities are generated
/// inside the harness.
struct NodeCard {
    /// Hybrid representation of the public identity (2016B): a verifiable record
    /// (`S8c`: the address is recomputed from the keys), unlike the core-only
    /// business card of the slim announce.
    identity_hybrid: Vec<u8>,
    /// PREKEY-ROTATION S2: epoch-0 offline prekey — the identity X25519 key and
    /// the seed-derived ML-KEM-1024 key. No longer what part B carries (that
    /// is the node's rotating slot), but the receiver still opens it.
    x25519_pub: [u8; 32],
    mlkem_ek: [u8; min_ratchet::pqxdh::MLKEM1024_EK_LEN],
    lxmf_dest: Destination,
    propagation_dest: Option<Destination>,
}

/// PKT-F9b: complete the node config with the scenario's propagation roles.
///
/// The harness does not impose policy (see [`SpawnArgs::config_fn`]), but the addresses
/// of the destinations are known only to it, so exactly these fields are filled in
/// here: `enabled` and `peers` on the node, `node_dest_hex` on its clients.
///
/// `PROP-PEER-SYNC-INSTRUMENT`: `peers` is the hex address of `lxmf.propagation`
/// of neighbouring nodes, in the same format the operator writes (`config.rs`,
/// `PropagationConfig::peers`). The `peering` lever is already applied by the loader.
///
/// **`PKT-F10b`: the PoW cost in the simulator is forced to `0`.** The stamp is
/// processor work in REAL time, while the scene lives on virtual clocks:
/// product `cost=13` (≈0.9 s of core per envelope) would measure the machine, not the network.
/// The mechanism is still executed in full: the envelope is still `ver=4`, the node still
/// calls `validate_envelope_stamp`; only the brute-force search becomes free.
fn propagation_wired_config(
    scenario: &Scenario,
    id: NodeId,
    mut config: Config,
    cards: &[NodeCard],
) -> Config {
    config.propagation.stamp_cost = 0;
    let Some(roles) = &scenario.propagation else {
        return config;
    };
    let pn_hex = |node: NodeId| {
        cards[node.0 as usize]
            .propagation_dest
            .as_ref()
            .map(|d| hex::encode(d.hash))
    };
    if let Some(role) = roles.role_of(id) {
        config.propagation.enabled = true;
        // `Scenario::validate` guarantees that every peer is a node role, so
        // it has an address; `filter_map` loses nothing here.
        config.propagation.peers = role.peers.iter().filter_map(|p| pn_hex(*p)).collect();
    }
    if let Some(node) = roles.node_serving(id) {
        config.propagation.node_dest_hex = pn_hex(node);
    }
    config
}

/// PKT-F9b: seed node `id`'s address book with entries for peers it
/// "already knows" ([`crate::scenario::KnownPeer`]).
///
/// We write the hybrid identity + ML-KEM prekey, i.e. the state AFTER the pull
/// of the PQ bundle. `last_seen_ms` = the node's virtual clock epoch ([`SIM_WALL_EPOCH_MS`]):
/// otherwise `warm_up_path_table` would count the entry stale and silently skip it.
fn seed_known_peers(
    store: &Store,
    scenario: &Scenario,
    id: NodeId,
    cards: &[NodeCard],
) -> anyhow::Result<()> {
    for kp in scenario.known_peers.iter().filter(|kp| kp.who == id) {
        let peer = &cards[kp.peer.0 as usize];
        store
            .known_dest_upsert(&min_store::known_dest::KnownDest {
                dest_hash: peer.lxmf_dest.hash,
                identity_pub: peer.identity_hybrid.clone(),
                next_hop: None,
                hops: 1,
                last_seen_ms: SIM_WALL_EPOCH_MS as i64,
                // PREKEY-ROTATION S2: the seeded key is epoch 0 — identity
                // X25519 plus the seed-derived ML-KEM key. The receiver still
                // opens it (decrypt-only), so seeded scenes keep their meaning;
                // the rotating key reaches senders only by a real part B pull.
                prekey: Some(min_store::known_dest::PeerPrekey {
                    x25519_pub: peer.x25519_pub,
                    mlkem_ek: peer.mlkem_ek.to_vec(),
                    valid_until: u64::MAX,
                }),
            })
            .map_err(|e| anyhow::anyhow!("known_dest seed {:?}→{:?}: {e:?}", kp.who, kp.peer))?;
    }
    Ok(())
}

/// TASK-592: the meeting secret of each acquaintance of `id`, at both ends,
/// as an exchange of contact cards leaves it. With it the two look for each
/// other on the addresses of their pair, not on the permanent ones. The
/// bytes are derived from the two addresses, the same whichever end names
/// the other — a simulator fixture, not a secret.
fn seed_meeting_secrets(
    store: &Store,
    scenario: &Scenario,
    id: NodeId,
    cards: &[NodeCard],
) -> anyhow::Result<()> {
    for kp in &scenario.known_peers {
        let other = match (kp.who == id, kp.peer == id) {
            (true, false) => kp.peer,
            (false, true) => kp.who,
            _ => continue,
        };
        let mine = cards[id.0 as usize].lxmf_dest.hash;
        let theirs = cards[other.0 as usize].lxmf_dest.hash;
        store
            .rendezvous_set(
                &theirs,
                &meeting_secret(&mine, &theirs),
                SIM_WALL_EPOCH_MS as i64,
            )
            .map_err(|e| anyhow::anyhow!("meeting secret {id:?}↔{other:?}: {e:?}"))?;
    }
    Ok(())
}

/// The fixture meeting secret of the pair `mine`↔`theirs`, derived from the
/// two addresses: the same whichever end names the other.
fn meeting_secret(mine: &[u8; ADDRESS_LEN], theirs: &[u8; ADDRESS_LEN]) -> [u8; 32] {
    let (low, high) = if mine <= theirs {
        (mine, theirs)
    } else {
        (theirs, mine)
    };
    let mut secret = [MEETING_SECRET_FILL; 32];
    for (i, byte) in low.iter().chain(high.iter()).take(32).enumerate() {
        secret[i] ^= byte;
    }
    secret
}

/// Keeps a seeded meeting secret apart from the seed of the same pair
/// ([`known_peer_pairs`]), which is the two addresses as they are.
const MEETING_SECRET_FILL: u8 = 0xA5;

/// TASK-170 step 6: the pairs of the scene's acquaintances. A send reaches a
/// peer only under a pair (§8), and a record of epoch 0 carries none, so a
/// peer the scene says `who` already knows ([`crate::scenario::KnownPeer`])
/// is also paired with: `who` holds a confirmed outbound pair, `peer` the
/// inbound one, as after a transfer and its ack. The seed is derived from
/// the two addresses — a simulator fixture, not a secret.
fn known_peer_pairs(scenario: &Scenario, cards: &[NodeCard]) -> Vec<PairRegistry> {
    let now_secs = SIM_WALL_EPOCH_MS / 1000;
    let expires_at = min_ratchet::pair_secret::pair_expires_at(now_secs, u64::MAX);
    let mut pairs: Vec<PairRegistry> = cards.iter().map(|_| PairRegistry::default()).collect();
    for kp in &scenario.known_peers {
        let from = cards[kp.who.0 as usize].lxmf_dest.hash;
        let to = cards[kp.peer.0 as usize].lxmf_dest.hash;
        let mut seed = [0u8; 32];
        seed[..16].copy_from_slice(&from[..16]);
        seed[16..].copy_from_slice(&to[..16]);
        let receiver = &mut pairs[kp.peer.0 as usize];
        receiver.accept_inbound(
            InboundPair {
                sender: from,
                seed: seed.into(),
                established_at: now_secs,
                expires_at,
                trust: SenderTrust::Contact,
                last_used: now_secs,
            },
            now_secs,
        );
        // The ack the receiver would send back (§3.3) confirms the pair.
        let acks = receiver.inbound_acks_of(&from, now_secs);
        let sender = &mut pairs[kp.who.0 as usize];
        sender.start_outbound(
            to,
            OutboundPair {
                seed: seed.into(),
                established_at: now_secs,
                expires_at,
                confirmed: false,
            },
        );
        assert!(
            acks.iter().any(|ack| sender.confirm_outbound(&to, ack)),
            "the receiver's ack confirms the pair"
        );
    }
    pairs
}

/// Executor of the [`ScheduledEvent`] schedule: a separate task that sleeps until
/// `at_ms` (virtually) and calls `SimNet::connect/disconnect`. NodeOffline
/// cuts all topological edges of the node; NodeOnline restores them, except
/// edges to nodes that are themselves offline.
///
/// **`NodeOnline` restores only the TOPOLOGICAL edges.** An edge
/// raised by `LinkUp` is not in `resolved_edges` and does not come back:
/// `SIM-MEET-OVER-AIR` rests on this property: the temporary "we are nearby"
/// disappears for good, and the recipient's return does not revive the direct path.
///
/// `nodes` is needed because of `MeetOverAir`: it is a command to a node, not an edit of the
/// network.
/// `SIM-GROUP-SCENE`: "which group on which node", filled in on the fly.
///
/// The group identifier is born INSIDE the node (`GroupCreated`), so
/// the schedule cannot name it in advance: it names the owner, and
/// the harness substitutes the identifier at the moment of sending.
type GroupIds = std::sync::Arc<std::sync::Mutex<HashMap<u32, Vec<u8>>>>;

/// TASK-363: the group delivery count, shared by the schedule executor (posts) and
/// the collectors (arrivals).
type GroupLedgerHandle = std::sync::Arc<std::sync::Mutex<GroupLedger>>;

fn spawn_schedule_executor(
    net: &SimNet,
    scenario: &Scenario,
    nodes: &[SimNodeHandle],
    groups: GroupIds,
    group_ledger: GroupLedgerHandle,
) -> anyhow::Result<()> {
    if scenario.schedule.is_empty() {
        return Ok(());
    }
    let topo_edges: Vec<(NodeId, NodeId, LinkModel)> = scenario.resolved_edges()?;
    let mut schedule: Vec<ScheduledEvent> = scenario.schedule.clone();
    schedule.sort_by_key(|ev| ev.at_ms);
    let net = net.clone();
    // Snapshot of "who to send the command to" and "whose address", so the task does not hold
    // a reference to `nodes` (those move into `SimRun`).
    let cmd: Vec<mpsc::Sender<NodeCommand>> = nodes.iter().map(|n| n.cmd_tx.clone()).collect();
    let restart: Vec<Option<mpsc::UnboundedSender<Restart>>> =
        nodes.iter().map(|n| n.restart_tx.clone()).collect();
    let wall_shift: Vec<Option<&'static AtomicI64>> = nodes.iter().map(|n| n.wall_shift).collect();
    let dest: Vec<[u8; ADDRESS_LEN]> = nodes.iter().map(|n| n.dest_hash).collect();
    let db: Vec<Option<std::path::PathBuf>> = nodes.iter().map(|n| n.db.clone()).collect();
    tokio::spawn(async move {
        let start = tokio::time::Instant::now();
        let mut offline: HashSet<NodeId> = HashSet::new();
        let mut last_sent: HashMap<(NodeId, NodeId), String> = HashMap::new();
        for (seq, ev) in schedule.into_iter().enumerate() {
            tokio::time::sleep_until(start + Duration::from_millis(ev.at_ms)).await;
            match ev.action {
                ScheduledAction::LinkUp { a, b, link } => net.connect(a, b, link),
                // TASK-745: a break is heard as late as the field hears it.
                ScheduledAction::LinkDown { a, b } => net.disconnect_detected(a, b),
                ScheduledAction::NodeOffline { id } => {
                    offline.insert(id);
                    for (a, b, _) in &topo_edges {
                        if *a == id || *b == id {
                            net.disconnect_detected(*a, *b);
                        }
                    }
                }
                ScheduledAction::NodeOnline { id } => {
                    offline.remove(&id);
                    for (a, b, link) in &topo_edges {
                        if (*a == id || *b == id) && !offline.contains(a) && !offline.contains(b) {
                            net.connect(*a, *b, *link);
                        }
                    }
                }
                ScheduledAction::GroupCreate {
                    owner,
                    ref members,
                    ref name,
                } => {
                    group_ledger
                        .lock()
                        .expect("group_ledger mutex")
                        .created(owner, members);
                    let initial_members = members
                        .iter()
                        .map(|m| dest[m.0 as usize])
                        .collect::<Vec<_>>();
                    let _ = cmd[owner.0 as usize]
                        .send(NodeCommand::CreateGroup {
                            name: name.clone(),
                            initial_members,
                        })
                        .await;
                }
                ScheduledAction::GroupSend { who, payload_bytes } => {
                    // The group may not exist yet: the invite has not converged by
                    // this point. The post is skipped, and the report counts it as
                    // skipped (TASK-363): see the action's doc block.
                    let gid = groups.lock().expect("groups mutex").get(&who.0).cloned();
                    let send_id = gid
                        .as_ref()
                        .map(|_| format!("{GROUP_MARKER_PREFIX}{}-{}", who.0, ev.at_ms));
                    group_ledger.lock().expect("group_ledger mutex").posted(
                        who,
                        send_id.clone(),
                        net.now_ms(),
                    );
                    if let (Some(group_id), Some(send_id)) = (gid, send_id) {
                        let plaintext = marker_payload(&send_id, payload_bytes);
                        let _ = cmd[who.0 as usize]
                            .send(NodeCommand::SendGroupMessage {
                                send_id,
                                group_id,
                                plaintext,
                            })
                            .await;
                    }
                }
                ScheduledAction::GroupRole { who, target, role } => {
                    // Same as `GroupSend`: no group yet is a state of the scene.
                    let gid = groups.lock().expect("groups mutex").get(&who.0).cloned();
                    if let Some(group_id) = gid {
                        let _ = cmd[who.0 as usize]
                            .send(NodeCommand::ChangeGroupRole {
                                group_id,
                                target_dest_hash: dest[target.0 as usize],
                                new_role: role,
                            })
                            .await;
                    }
                }
                ScheduledAction::Send {
                    who,
                    to,
                    payload_bytes,
                } => {
                    // The range and `who != to` are already checked by `Scenario::validate`.
                    // `seq`, not just `at_ms`: two sends of one pair at
                    // the SAME moment is exactly the concurrency scene, and by
                    // `who-to-at_ms` their identifiers would coincide, and the measurement
                    // would silently count one instead of N.
                    let send_id = format!("s-{}-{}-{}-{seq}", who.0, to.0, ev.at_ms);
                    let payload = marker_payload(&send_id, payload_bytes);
                    let _ = cmd[who.0 as usize]
                        .send(plain_send_lxmf(&send_id, dest[to.0 as usize], payload))
                        .await;
                    last_sent.insert((who, to), send_id);
                }
                ScheduledAction::DeleteLastSent {
                    who,
                    to,
                    for_everyone,
                } => {
                    let Some(send_id) = last_sent.get(&(who, to)).cloned() else {
                        continue;
                    };
                    let _ = cmd[who.0 as usize]
                        .send(NodeCommand::DeleteMessage {
                            peer_hash: dest[to.0 as usize],
                            target: min_store::erase::ChatMessage::SentId(send_id),
                            for_everyone,
                        })
                        .await;
                }
                ScheduledAction::ReplyToLastSent {
                    who,
                    to,
                    with_reference,
                } => {
                    let Some((target_id, target_ts)) =
                        last_sent_stamp(&db, &last_sent, who, to).await
                    else {
                        continue;
                    };
                    let send_id = format!("r-{}-{}-{}-{seq}", who.0, to.0, ev.at_ms);
                    let mut reply = plain_send_lxmf(&send_id, dest[to.0 as usize], {
                        marker_payload(&send_id, 0)
                    });
                    if let NodeCommand::SendLxmf {
                        reply_quote,
                        reply_to,
                        ..
                    } = &mut reply
                    {
                        *reply_quote = Some(target_id);
                        *reply_to = with_reference
                            .then_some(min_node::reply_ref::ReplyTarget::Sent(target_ts));
                    }
                    let _ = cmd[who.0 as usize].send(reply).await;
                }
                ScheduledAction::EditLastSent { who, to } => {
                    let Some((target_id, target_ts)) =
                        last_sent_stamp(&db, &last_sent, who, to).await
                    else {
                        continue;
                    };
                    let _ = cmd[who.0 as usize]
                        .send(NodeCommand::SendEdit {
                            send_id: format!("e-{}-{}-{}-{seq}", who.0, to.0, ev.at_ms),
                            recipient_hash: dest[to.0 as usize],
                            target_ts_f64: target_ts,
                            new_content: format!("{EDITED_PREFIX}{target_id}"),
                        })
                        .await;
                }
                ScheduledAction::MeetOverAir { who, peer } => {
                    // The range is already checked by `Scenario::validate`.
                    let _ = cmd[who.0 as usize]
                        .send(NodeCommand::RequestPqBundle {
                            dest_hash: dest[peer.0 as usize],
                        })
                        .await;
                }
                ScheduledAction::ExchangeCards { a, b } => {
                    for (who, peer) in [(a, b), (b, a)] {
                        let _ = cmd[who.0 as usize]
                            .send(NodeCommand::SetRendezvousSecret {
                                peer_hash: dest[peer.0 as usize],
                                secret: meeting_secret(
                                    &dest[who.0 as usize],
                                    &dest[peer.0 as usize],
                                )
                                .into(),
                            })
                            .await;
                    }
                }
                ScheduledAction::SendFile { who, to, bytes } => {
                    // Every node this action names is durable.
                    let Some(db) = db[who.0 as usize].clone() else {
                        continue;
                    };
                    let seed = ev.at_ms ^ (seq as u64) << 32;
                    // TASK-767: on the runtime thread under paused time, so
                    // the harness wakes in task order, not an OS thread's.
                    let import =
                        min_node::blocking::spawn(move || import_file(&db, seed, bytes)).await;
                    let file_id = match import {
                        Ok(Ok(file_id)) => file_id,
                        Ok(Err(e)) => {
                            tracing::warn!(node = who.0, "send_file import: {e:#}");
                            continue;
                        }
                        Err(e) => {
                            tracing::warn!(node = who.0, "send_file import: {e}");
                            continue;
                        }
                    };
                    let _ = cmd[who.0 as usize]
                        .send(NodeCommand::SendFile {
                            send_id: format!("f-{}-{}-{}-{seq}", who.0, to.0, ev.at_ms),
                            recipient_hash: dest[to.0 as usize],
                            content: Vec::new(),
                            ttl_secs: None,
                            reply_to: None,
                            reply_quote: None,
                            file_id,
                        })
                        .await;
                }
                ScheduledAction::NodeLock { id } => {
                    let _ = cmd[id.0 as usize].send(NodeCommand::DekLock).await;
                }
                ScheduledAction::NodeUnlock { id } => {
                    let _ = cmd[id.0 as usize]
                        .send(NodeCommand::DekUnlock {
                            dek: SIM_DEK.into(),
                        })
                        .await;
                }
                ScheduledAction::NodeRestart {
                    id,
                    forget_pairs,
                    forget_prekeys,
                    backup_prekeys,
                    restore_prekeys,
                } => {
                    // Every node these actions name is durable.
                    if let Some(tx) = &restart[id.0 as usize] {
                        let _ = tx.send(Restart {
                            forget_store: false,
                            forget_pairs,
                            forget_prekeys,
                            backup_prekeys,
                            restore_prekeys,
                        });
                    }
                }
                ScheduledAction::NodeRestartEmpty { id } => {
                    // Every node this action names is durable.
                    if let Some(tx) = &restart[id.0 as usize] {
                        let _ = tx.send(Restart {
                            forget_store: true,
                            forget_pairs: false,
                            forget_prekeys: false,
                            backup_prekeys: false,
                            restore_prekeys: false,
                        });
                    }
                }
                ScheduledAction::ClockShift { id, wall_shift_ms } => {
                    // Every node this action names has a shift.
                    if let Some(shift) = wall_shift[id.0 as usize] {
                        shift.store(wall_shift_ms, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }
        }
    });
    Ok(())
}

/// `NodeCommand::SendLxmf` with a minimal set of fields (no attachments/
/// channels): the shared constructor for the workload and manual tests.
pub fn plain_send_lxmf(
    send_id: &str,
    recipient_hash: [u8; ADDRESS_LEN],
    content: Vec<u8>,
) -> NodeCommand {
    NodeCommand::SendLxmf {
        send_id: send_id.to_string(),
        recipient_hash,
        title: Vec::new(),
        content,
        ttl_secs: None,
        reply_to: None,
        reply_quote: None,
        image: None,
        files: Vec::new(),
        channel_id_hex: None,
        rel_from_hex: None,
    }
}

/// TASK-432: what [`ScheduledAction::EditLastSent`] puts before the marker
/// of the message it edits.
pub const EDITED_PREFIX: &str = "edited:";

/// The send id and the LXMF timestamp of the last message `who` sent `to`,
/// read from `who`'s store; `None` before the first send, or while its row
/// has no stamp yet.
async fn last_sent_stamp(
    db: &[Option<std::path::PathBuf>],
    last_sent: &HashMap<(NodeId, NodeId), String>,
    who: NodeId,
    to: NodeId,
) -> Option<(String, f64)> {
    let send_id = last_sent.get(&(who, to))?.clone();
    let path = db[who.0 as usize].clone()?;
    let id = send_id.clone();
    // TASK-767: on the runtime thread under paused time, as the node's own
    // blocking work (`min_node::blocking::spawn`).
    let ts = min_node::blocking::spawn(move || {
        let store = Store::open(&path, Some(SIM_DEK)).ok()?;
        store.outbox_get_by_send_id(&id).ok()??.lxmf_timestamp_f64
    })
    .await
    .ok()??;
    Some((send_id, ts))
}

/// Workload message payload: `send_id` marker + zero-padding up to
/// `payload_bytes` (the marker is longer: the payload equals the marker).
pub(crate) fn marker_payload(send_id: &str, payload_bytes: usize) -> Vec<u8> {
    let mut payload = send_id.as_bytes().to_vec();
    if payload.len() < payload_bytes {
        payload.resize(payload_bytes, 0);
    }
    payload
}

/// Reverse parse of the marker: bytes up to the first `\0` as UTF-8.
pub(crate) fn parse_marker(content: &[u8]) -> Option<&str> {
    let end = content
        .iter()
        .position(|b| *b == 0)
        .unwrap_or(content.len());
    std::str::from_utf8(&content[..end]).ok()
}

struct PendingSend {
    sent_at_ms: u64,
    recipient: NodeId,
}

impl SimRun {
    /// Next event of any node: `(node, virtual_receipt_time_ms,
    /// event)`. For manual scenarios (`Workload::None` without [`SimRun::run`]),
    /// where the test sends commands itself and waits for specific events.
    pub async fn next_event(&mut self) -> Option<(NodeId, u64, NodeEvent)> {
        self.agg_rx.recv().await
    }

    /// Attach an NDJSON trace (S4): the sink receives both transport events
    /// (`SimNet`: link_up/link_down/pkt) and app-level (lxmf_sent/
    /// lxmf_delivered/announce_rx from the workload loop). Emits `node_up`
    /// for all nodes at the moment of attaching.
    pub fn set_trace(&mut self, sink: TraceSink) {
        let t = self.net.now_ms();
        for handle in &self.nodes {
            let _ = sink.send(TraceRecord {
                t,
                event: TraceEvent::NodeUp { node: handle.id.0 },
            });
        }
        self.net.set_trace(sink.clone());
        self.trace = Some(sink);
    }

    /// Execute the scenario's workload and enforce `duration_ms`
    /// (in virtual time: under `start_paused` it returns immediately).
    pub async fn run(&mut self) -> anyhow::Result<()> {
        match self.scenario.workload.clone() {
            Workload::None => {
                let trace = self.trace.clone();
                let mut pending: HashMap<String, PendingSend> = HashMap::new();
                let mut delivered = 0u64;
                let mut failed = 0u64;
                let mut latencies_ms: Vec<u64> = Vec::new();
                let sleep = tokio::time::sleep(Duration::from_millis(self.scenario.duration_ms));
                tokio::pin!(sleep);
                loop {
                    tokio::select! {
                        _ = &mut sleep => break,
                        ev = self.agg_rx.recv() => {
                            match ev {
                                Some(stamped) => Self::handle_event(
                                    &mut pending, &mut delivered, &mut failed,
                                    &mut latencies_ms, &trace, stamped,
                                ),
                                None => break,
                            }
                        }
                    }
                }
                self.e2e = None;
                Ok(())
            }
            Workload::Uniform {
                warmup_ms,
                period_ms,
                payload_bytes,
                pairs,
                rate,
            } => {
                // S2: `period_ms` may be set per node: then the network
                // interval is compressed N times. Recomputed here, not in the
                // scenario, because only the run knows the number of nodes.
                let network_period_ms = rate.network_period_ms(period_ms, self.scenario.nodes);
                self.run_uniform(warmup_ms, network_period_ms, payload_bytes, pairs)
                    .await
            }
        }
    }

    async fn run_uniform(
        &mut self,
        warmup_ms: u64,
        period_ms: u64,
        payload_bytes: usize,
        pairs: PairSelection,
    ) -> anyhow::Result<()> {
        let trace = self.trace.clone();
        let mut rng = StdRng::seed_from_u64(self.scenario.seed ^ WORKLOAD_SEED_SALT);
        let mut pending: HashMap<String, PendingSend> = HashMap::new();
        let mut sent: u64 = 0;
        let mut delivered: u64 = 0;
        let mut failed: u64 = 0;
        let mut latencies_ms: Vec<u64> = Vec::new();
        let mut round_robin: usize = 0;

        // Warmup: metric events do not move (pending is empty), but pass
        // through handle_event for the sake of trace emission (convergence announce_rx).
        let warmup = tokio::time::sleep(Duration::from_millis(warmup_ms));
        tokio::pin!(warmup);
        loop {
            tokio::select! {
                _ = &mut warmup => break,
                ev = self.agg_rx.recv() => {
                    match ev {
                        Some(stamped) => Self::handle_event(
                            &mut pending, &mut delivered, &mut failed, &mut latencies_ms, &trace, stamped,
                        ),
                        None => break,
                    }
                }
            }
        }
        while let Ok(stamped) = self.agg_rx.try_recv() {
            Self::handle_event(
                &mut pending,
                &mut delivered,
                &mut failed,
                &mut latencies_ms,
                &trace,
                stamped,
            );
        }

        // Send window = duration_ms AFTER the warmup: the warmup is convergence,
        // not part of the load budget.
        let start_ms = self.net.now_ms();
        let deadline_ms = start_ms + self.scenario.duration_ms;

        while self.net.now_ms() < deadline_ms {
            let (sender, recipient) = self.pick_pair(&pairs, &mut rng, &mut round_robin);
            let send_id = format!("wl-{sent}");
            let content = marker_payload(&send_id, payload_bytes);
            let cmd = plain_send_lxmf(
                &send_id,
                self.nodes[recipient.0 as usize].dest_hash,
                content,
            );
            self.nodes[sender.0 as usize]
                .cmd_tx
                .send(cmd)
                .await
                .map_err(|_| anyhow::anyhow!("cmd channel of node {sender:?} closed"))?;
            let sent_at_ms = self.net.now_ms();
            if let Some(sink) = &trace {
                let _ = sink.send(TraceRecord {
                    t: sent_at_ms,
                    event: TraceEvent::LxmfSent {
                        node: sender.0,
                        send_id: send_id.clone(),
                        to: recipient.0,
                        bytes: payload_bytes as u64,
                    },
                });
            }
            pending.insert(
                send_id,
                PendingSend {
                    sent_at_ms,
                    recipient,
                },
            );
            sent += 1;

            let period = tokio::time::sleep(Duration::from_millis(period_ms));
            tokio::pin!(period);
            loop {
                tokio::select! {
                    _ = &mut period => break,
                    ev = self.agg_rx.recv() => {
                        match ev {
                            Some(stamped) => Self::handle_event(
                                &mut pending, &mut delivered, &mut failed, &mut latencies_ms, &trace, stamped,
                            ),
                            None => break,
                        }
                    }
                }
            }
        }

        // Drain of the tail deliveries.
        let grace = tokio::time::sleep(Duration::from_millis(DRAIN_GRACE_MS));
        tokio::pin!(grace);
        loop {
            tokio::select! {
                _ = &mut grace => break,
                ev = self.agg_rx.recv() => {
                    match ev {
                        Some(stamped) => Self::handle_event(
                            &mut pending, &mut delivered, &mut failed, &mut latencies_ms, &trace, stamped,
                        ),
                        None => break,
                    }
                }
            }
        }

        let delivery_ratio = if sent == 0 {
            0.0
        } else {
            delivered as f64 / sent as f64
        };
        self.e2e = Some(WorkloadReport {
            sent,
            delivered,
            delivery_ratio,
            latency: LatencyStats::from_samples(&latencies_ms),
            failed,
        });
        Ok(())
    }

    fn pick_pair(
        &self,
        pairs: &PairSelection,
        rng: &mut StdRng,
        round_robin: &mut usize,
    ) -> (NodeId, NodeId) {
        let nodes = self.nodes.len() as u32;
        match pairs {
            PairSelection::RandomPairs => {
                let sender = rng.random_range(0..nodes);
                let mut recipient = rng.random_range(0..nodes);
                while recipient == sender {
                    recipient = rng.random_range(0..nodes);
                }
                (NodeId(sender), NodeId(recipient))
            }
            PairSelection::Fixed(list) => {
                let pair = list[*round_robin % list.len()];
                *round_robin += 1;
                pair
            }
            PairSelection::AllToOne { sink } => {
                let senders: Vec<u32> = (0..nodes).filter(|i| *i != sink.0).collect();
                let sender = senders[*round_robin % senders.len()];
                *round_robin += 1;
                (NodeId(sender), *sink)
            }
        }
    }

    /// Handling an incoming event: matching LXMF delivery against
    /// sent markers (credited only to the recipient, latency:
    /// by the collector stamp of virtual time) + trace emission
    /// announce_rx/lxmf_delivered.
    fn handle_event(
        pending: &mut HashMap<String, PendingSend>,
        delivered: &mut u64,
        failed: &mut u64,
        latencies_ms: &mut Vec<u64>,
        trace: &Option<TraceSink>,
        (node, at_ms, event): (NodeId, u64, NodeEvent),
    ) {
        match event {
            NodeEvent::LxmfReceived { content, .. } => {
                let Some(marker) = parse_marker(&content) else {
                    return;
                };
                let Some(entry) = pending.get(marker) else {
                    return;
                };
                if entry.recipient != node {
                    return;
                }
                let latency_ms = at_ms.saturating_sub(entry.sent_at_ms);
                if let Some(sink) = trace {
                    let _ = sink.send(TraceRecord {
                        t: at_ms,
                        event: TraceEvent::LxmfDelivered {
                            node: node.0,
                            send_id: marker.to_string(),
                            latency_ms,
                        },
                    });
                }
                pending.remove(marker);
                *delivered += 1;
                latencies_ms.push(latency_ms);
            }
            NodeEvent::AnnounceReceived {
                destination_hash, ..
            } => {
                if let Some(sink) = trace {
                    let _ = sink.send(TraceRecord {
                        t: at_ms,
                        event: TraceEvent::AnnounceRx {
                            node: node.0,
                            dest: hex::encode(destination_hash),
                        },
                    });
                }
            }
            // P0: attribution of non-delivery. `Sending` proves that the bytes
            // left the node; `Failed`: that the node ITSELF admitted the failure. Everything
            // that landed in neither, nor in `LxmfDelivered`, is a silent
            // loss, and this is a separate (worst) category for UX.
            NodeEvent::SendReceipt { send_id, status } => match status {
                SendStatus::Sending => {
                    if let Some(sink) = trace {
                        let _ = sink.send(TraceRecord {
                            t: at_ms,
                            event: TraceEvent::LxmfSending {
                                node: node.0,
                                send_id,
                            },
                        });
                    }
                }
                SendStatus::Failed { reason } => {
                    // We count only our own workload sends: the node may
                    // also send service traffic that `pending` does not know about.
                    if pending.remove(&send_id).is_some() {
                        *failed += 1;
                    }
                    if let Some(sink) = trace {
                        let _ = sink.send(TraceRecord {
                            t: at_ms,
                            event: TraceEvent::LxmfFailed {
                                node: node.0,
                                send_id,
                                reason: reason.to_string(),
                            },
                        });
                    }
                }
                _ => {}
            },
            NodeEvent::SecureSessionFailed { dest_hash, reason } => {
                if let Some(sink) = trace {
                    let _ = sink.send(TraceRecord {
                        t: at_ms,
                        event: TraceEvent::SecureFailed {
                            node: node.0,
                            dest: hex::encode(dest_hash),
                            reason,
                        },
                    });
                }
            }
            _ => {}
        }
    }

    /// A second connection to a durable node's store file
    /// ([`Scenario::durable_nodes`]), beside the node's own; `None` for a
    /// node with an in-memory store. Valid until [`Self::shutdown`], which
    /// removes the files.
    pub fn open_store(&self, id: NodeId) -> Option<anyhow::Result<Store>> {
        let db = self.nodes.get(id.0 as usize)?.db.as_ref()?;
        Some(Store::open(db, Some(SIM_DEK)).map_err(|e| anyhow::anyhow!("{e:?}")))
    }

    /// Stop all nodes and collect the final report.
    pub async fn shutdown(mut self) -> RunReport {
        // The metronome is removed FIRST: next comes the join of the nodes under the virtual
        // 5-second timeout, and there is no point keeping 5000 steps for its sake:
        // the measured part of the run has already ended.
        if let Some(metronome) = self.metronome.take() {
            metronome.abort();
        }
        for handle in &self.nodes {
            handle.cancel.cancel();
        }
        let mut node_metrics = Vec::with_capacity(self.nodes.len());
        for handle in self.nodes.drain(..) {
            let _ = tokio::time::timeout(Duration::from_secs(5), handle.join).await;
            // S1b: snapshot AFTER the join: all node_loop increments are counted.
            node_metrics.push(handle.metrics.snapshot());
        }
        let group_rows = self.durable_group_rows(node_metrics.len());
        if let Some(dir) = self.durable_dir.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
        let transport = self.net.report();
        RunReport {
            transport_latency: transport.latency_stats(),
            transport,
            e2e: self.e2e,
            node_metrics,
            medium: self.net.medium_report(),
            group_rows,
            group: self
                .group_ledger
                .lock()
                .expect("group_ledger mutex")
                .report(),
        }
    }

    /// TASK-170 (p): `group_inbox` rows of each durable node over the groups
    /// of this run, read from its store file once the nodes stopped.
    fn durable_group_rows(&self, nodes: usize) -> Vec<Option<usize>> {
        let mut group_ids: Vec<Vec<u8>> = self
            .groups
            .lock()
            .expect("groups mutex")
            .values()
            .cloned()
            .collect();
        group_ids.sort_unstable();
        group_ids.dedup();
        (0..nodes)
            .map(|i| {
                let path = self.durable_dir.as_ref()?.join(format!("node-{i}.db"));
                if !path.exists() {
                    return None;
                }
                let store = Store::open(&path, Some(SIM_DEK)).ok()?;
                group_ids
                    .iter()
                    .map(|gid| store.group_history(gid, i64::MAX).map(|rows| rows.len()))
                    .sum::<Result<usize, _>>()
                    .ok()
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_payload_pads_and_parses_back() {
        let payload = marker_payload("wl-7", 32);
        assert_eq!(payload.len(), 32);
        assert_eq!(parse_marker(&payload), Some("wl-7"));
    }

    #[test]
    fn marker_longer_than_payload_bytes_wins() {
        let payload = marker_payload("wl-123456", 4);
        assert_eq!(payload, b"wl-123456".to_vec());
        assert_eq!(parse_marker(&payload), Some("wl-123456"));
    }

    /// `PROP-PEER-SYNC-INSTRUMENT` (b): each scene node's peers in
    /// `config.propagation.peers` holds the hex address of the neighbour's `lxmf.propagation`,
    /// clients hold their node's `node_dest_hex`, and the `peering` lever reaches
    /// the nodes. Only the harness knows the addresses, so the check is here too.
    #[test]
    fn peer_nodes_get_each_others_propagation_address() {
        use crate::scenario_file::{load_scenario_value, set_toml_path};

        let text = include_str!("../scenarios/prop_peer_sync.toml");
        let load = |arm: &str| {
            let mut value: toml::Value = toml::from_str(text).unwrap();
            set_toml_path(&mut value, "propagation.peering", arm).unwrap();
            load_scenario_value(value).unwrap().scenario
        };
        let mutual = load("mutual");
        let (_secrets, cards) = make_cards(&mutual, mutual.nodes as usize).unwrap();
        let pn = |i: usize| {
            hex::encode(
                cards[i]
                    .propagation_dest
                    .as_ref()
                    .unwrap_or_else(|| panic!("node {i} is not a node"))
                    .hash,
            )
        };
        let cfg = |scenario: &Scenario, i: u32| {
            propagation_wired_config(scenario, NodeId(i), Config::default(), &cards).propagation
        };

        assert_eq!(cfg(&mutual, 1).peers, vec![pn(2)], "A holds B's address");
        assert_eq!(cfg(&mutual, 2).peers, vec![pn(1)], "B holds A's address");
        // The peer address is the store itself, not the delivery address of the same node.
        assert_ne!(pn(2), hex::encode(cards[2].lxmf_dest.hash));
        for (i, enabled, node_dest) in [
            (0, false, Some(pn(1))),
            (1, true, None),
            (2, true, None),
            (3, false, Some(pn(2))),
        ] {
            let c = cfg(&mutual, i);
            assert_eq!(c.enabled, enabled, "node {i}: enabled");
            assert_eq!(c.node_dest_hex, node_dest, "node {i}: node_dest_hex");
            if !enabled {
                assert!(c.peers.is_empty(), "node {i} is not a node, but has peers");
            }
        }

        let one_sided = load("one_sided");
        assert_eq!(cfg(&one_sided, 1).peers, vec![pn(2)]);
        assert!(
            cfg(&one_sided, 2).peers.is_empty(),
            "one_sided: B does not know A"
        );
        let off = load("off");
        assert!(cfg(&off, 1).peers.is_empty() && cfg(&off, 2).peers.is_empty());
        // The "no peers" counterfactual does not switch off the nodes themselves: the S→A upload
        // remains.
        assert!(cfg(&off, 1).enabled && cfg(&off, 2).enabled);
    }
}
