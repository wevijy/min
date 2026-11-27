// SPDX-License-Identifier: Apache-2.0
//! TASK-409 AC#1, registered before the fix. Three nodes in a full mesh:
//! A owns a group, B and C are members.
//!
//! A's database is snapshotted the way a backup takes it
//! (`min_store::db_snapshot_bytes`, what `backup_export` puts in the bundle)
//! while A keeps sending. A then stops and comes back on a file written from
//! the snapshot (what `backup_import_apply` writes, then
//! `forget_restored_states` on it) with the same identity; B and C run on.
//! The restored A sends one message.
//!
//! The arms, one per thing the snapshot rewinds, and a control:
//! - **generation**: the snapshot is taken after the first of four messages,
//!   so A's sender ratchet is three generations behind what B and C opened;
//!   on the same device (sidecars kept) and on a new one (none).
//! - **restart**: the same scene on the file A stopped with.
//! - **epoch**: the snapshot is taken before A adds C, so A is an epoch
//!   behind B and C and does not know C at all (open, ignored).
//!
//! The reading: the message after the restore opens under MLS at B and C —
//! no decrypt refusal, no NACK catch-up — after each applied one self-update
//! of A (none after a plain restart). Proof that the restore path ran: A's
//! file holds the snapshot's history rows at the start, fewer than at the
//! stop.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::config::Config;
use min_node::events::SendStatus;
use min_node::{
    node_loop, Clock, EventSink, Metrics, MetricsSnapshot, NodeCommand, NodeContext, NodeEvent,
};
use min_sim::{LinkModel, LossModel, MtuPolicy, NodeId, Scenario, SimNet, Topology, Workload};
use min_store::Store;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Virtual time any single step may take.
const STEP: Duration = Duration::from_secs(60);
/// Virtual time between A's stop and the restored A's start.
const RESTORE_GAP: Duration = Duration::from_secs(600);
/// What A sends after the restore.
const AFTER: &[u8] = b"after restore";

const A: usize = 0;
const B: usize = 1;
const C: usize = 2;

/// Every node's store key, so that A can be locked (`DekLock`).
const DEK: [u8; 32] = [0x49; 32];

type Log = mpsc::UnboundedSender<(usize, NodeEvent)>;

/// How A comes back.
enum Restart {
    /// On the file it stopped with: the control.
    Plain,
    /// On the snapshot written in place of its database, the sidecars
    /// (`-pair-secrets`, own prekeys) kept: a restore on the same device.
    SameDevice(Vec<u8>),
    /// As `SameDevice`, and the node starts with its store locked, as an
    /// app started in the background under its lock.
    SameDeviceLocked(Vec<u8>),
    /// On the snapshot written at a new path, no sidecars: a new device.
    NewDevice(Vec<u8>, PathBuf),
}

struct Node {
    cmd_tx: mpsc::Sender<NodeCommand>,
    cancel: CancellationToken,
    join: tokio::task::JoinHandle<Result<(), std::convert::Infallible>>,
    metrics: Arc<Metrics>,
}

fn spawn_node(
    iface: min_sim::SimInterface,
    idx: usize,
    me: &PrivateIdentity,
    db: &Path,
    wall_ms: u64,
    log: &Log,
    locked: bool,
) -> Node {
    let me = PrivateIdentity::from_private_bytes(&me.private_bytes());
    let mut store = Store::open(db, Some(DEK)).unwrap();
    if locked {
        store.lock();
    }
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let mut config = Config::default();
    min_sim::met_by_announce(&mut config);
    config.announce.self_interval_secs = 2;
    let cancel = CancellationToken::new();
    let (ev_tx, mut ev_rx) = mpsc::channel(1024);
    let (cmd_tx, cmd_rx) = mpsc::channel(16);
    let metrics = Arc::new(Metrics::default());
    let ctx = NodeContext {
        clock: Clock::virtual_paused(wall_ms),
        identity_name: format!("n{idx}"),
        me,
        my_lxmf_dest,
        my_propagation_dest: None,
        store,
        seconds: 0,
        config,
        events_tx: Some(EventSink::test(ev_tx).with_metrics(metrics.clone())),
        shutdown: Some(cancel.clone()),
        commands: Some(cmd_rx),
    };
    let join = tokio::spawn(async move { node_loop(iface, ctx).await });
    // Every event goes to one log; an invite is accepted, as the harness does.
    let log = log.clone();
    let answers = cmd_tx.clone();
    tokio::spawn(async move {
        while let Some(ev) = ev_rx.recv().await {
            if let NodeEvent::GroupInviteOffered { sender, .. } = &ev {
                let _ = answers
                    .send(NodeCommand::AnswerGroupInvite {
                        sender: *sender,
                        accept: true,
                    })
                    .await;
            }
            if log.send((idx, ev)).is_err() {
                break;
            }
        }
    });
    Node {
        cmd_tx,
        cancel,
        join,
        metrics,
    }
}

fn mesh() -> (SimNet, Vec<min_sim::SimInterface>) {
    let scenario = Scenario {
        seed: 409,
        nodes: 3,
        topology: Topology::FullMesh,
        default_link: LinkModel {
            latency_ms: 20,
            bandwidth_bps: 1_000_000,
            loss: LossModel::Uniform { p: 0.0 },
            dup_p: 0.0,
            reorder_p: 0.0,
            mtu: 8192,
            mtu_policy: MtuPolicy::Drop,
        },
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        medium: None,
        propagation: None,
        known_peers: Vec::new(),
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 240_000,
        workload: Workload::None,
    };
    scenario.build().expect("valid FullMesh scenario")
}

/// The scene's event log and the nodes that feed it.
struct Scene {
    net: SimNet,
    nodes: Vec<Node>,
    ids: [PrivateIdentity; 3],
    dbs: [PathBuf; 3],
    log_tx: Log,
    log_rx: mpsc::UnboundedReceiver<(usize, NodeEvent)>,
    log: Vec<(usize, NodeEvent)>,
    started: tokio::time::Instant,
}

impl Scene {
    fn spawn(dbs: &[PathBuf; 3]) -> Self {
        let started = tokio::time::Instant::now();
        let (net, ifaces) = mesh();
        let ids = [(); 3].map(|_| PrivateIdentity::generate());
        let (log_tx, log_rx) = mpsc::unbounded_channel();
        let nodes = ifaces
            .into_iter()
            .enumerate()
            .map(|(i, iface)| {
                spawn_node(
                    iface,
                    i,
                    &ids[i],
                    &dbs[i],
                    min_sim::SIM_WALL_EPOCH_MS,
                    &log_tx,
                    false,
                )
            })
            .collect();
        Self {
            net,
            nodes,
            ids,
            dbs: dbs.clone(),
            log_tx,
            log_rx,
            log: Vec::new(),
            started,
        }
    }

    fn dest(&self, i: usize) -> [u8; ADDRESS_LEN] {
        Destination::single_input(&self.ids[i].public(), "lxmf", &["delivery"])
            .unwrap()
            .hash
    }

    async fn command(&self, i: usize, cmd: NodeCommand) {
        self.nodes[i].cmd_tx.send(cmd).await.unwrap();
    }

    /// Pump the log until `done` holds over it, or panic after `STEP`.
    async fn until(&mut self, what: &str, done: impl Fn(&[(usize, NodeEvent)]) -> bool) {
        let found = tokio::time::timeout(STEP, async {
            while !done(&self.log) {
                let ev = self.log_rx.recv().await.expect("log closed");
                self.log.push(ev);
            }
        })
        .await;
        if found.is_err() {
            panic!("no {what} within {STEP:?}");
        }
    }

    /// Pump the log for `span` of virtual time.
    async fn pump(&mut self, span: Duration) {
        let _ = tokio::time::timeout(span, async {
            while let Some(ev) = self.log_rx.recv().await {
                self.log.push(ev);
            }
        })
        .await;
    }

    fn group_id(&self) -> Vec<u8> {
        self.log
            .iter()
            .find_map(|(who, ev)| match ev {
                NodeEvent::GroupCreated { group_id, .. } if *who == A => Some(group_id.clone()),
                _ => None,
            })
            .expect("A created the group")
    }

    fn joined(log: &[(usize, NodeEvent)], who: usize) -> bool {
        log.iter()
            .any(|(w, ev)| *w == who && matches!(ev, NodeEvent::GroupCreated { .. }))
    }

    fn got(log: &[(usize, NodeEvent)], who: usize, body: &[u8]) -> bool {
        log.iter().any(|(w, ev)| {
            *w == who
                && matches!(ev, NodeEvent::GroupMessageReceived { plaintext, .. }
                    if plaintext.ends_with(body))
        })
    }

    async fn send_and_wait(&mut self, gid: &[u8], body: &[u8], to: &[usize]) {
        self.command(
            A,
            NodeCommand::SendGroupMessage {
                send_id: String::from_utf8_lossy(body).into_owned(),
                group_id: gid.to_vec(),
                plaintext: body.to_vec(),
            },
        )
        .await;
        let to = to.to_vec();
        let body = body.to_vec();
        self.until("group message at every member", move |log| {
            to.iter().all(|&w| Self::got(log, w, &body))
        })
        .await;
    }

    /// A sends `body` and A's node refuses it, so no member gets it.
    async fn send_refused(&mut self, gid: &[u8], body: &[u8]) {
        let send_id = String::from_utf8_lossy(body).into_owned();
        self.command(
            A,
            NodeCommand::SendGroupMessage {
                send_id: send_id.clone(),
                group_id: gid.to_vec(),
                plaintext: body.to_vec(),
            },
        )
        .await;
        self.until("the refusal of the send", move |log| {
            log.iter().any(|(w, ev)| {
                *w == A
                    && matches!(ev, NodeEvent::SendReceipt { send_id: id, status: SendStatus::Failed { .. } }
                        if *id == send_id)
            })
        })
        .await;
        self.pump(Duration::from_secs(10)).await;
        assert!(
            !Self::got(&self.log, B, body) && !Self::got(&self.log, C, body),
            "a refused send reached a member"
        );
    }

    /// Stop A and start it again on the same identity and the same place in
    /// the mesh, as `how` says. Returns how many rows of the group's history
    /// A's file holds when it stops and when it starts again.
    async fn restart_a(&mut self, how: Restart, gid: &[u8]) -> (usize, usize) {
        let a = &self.nodes[A];
        a.cancel.cancel();
        let a = self.nodes.remove(A);
        let _ = tokio::time::timeout(Duration::from_secs(5), a.join).await;
        let at_stop = history_of(&self.dbs[A], gid);
        self.pump(RESTORE_GAP).await;
        let from_backup = !matches!(how, Restart::Plain);
        let locked = matches!(how, Restart::SameDeviceLocked(_));
        let db = match how {
            Restart::Plain => self.dbs[A].clone(),
            Restart::SameDevice(bytes) | Restart::SameDeviceLocked(bytes) => {
                // What `apply_restore` does: the database and its WAL go,
                // the snapshot takes their place; the sidecars stay.
                for suffix in ["", "-wal", "-shm"] {
                    let mut path = self.dbs[A].clone().into_os_string();
                    path.push(suffix);
                    let _ = std::fs::remove_file(path);
                }
                std::fs::write(&self.dbs[A], bytes).unwrap();
                self.dbs[A].clone()
            }
            Restart::NewDevice(bytes, db) => {
                std::fs::write(&db, bytes).unwrap();
                db
            }
        };
        if from_backup {
            // What `apply_restore` does next, on the store it opens.
            Store::open(&db, Some(DEK))
                .unwrap()
                .forget_restored_states()
                .unwrap();
        }
        let at_start = history_of(&db, gid);
        let wall_ms = min_sim::SIM_WALL_EPOCH_MS + self.started.elapsed().as_millis() as u64;
        let iface = self.net.reattach(NodeId(A as u32));
        let restored = spawn_node(iface, A, &self.ids[A], &db, wall_ms, &self.log_tx, locked);
        self.nodes.insert(A, restored);
        (at_stop, at_start)
    }

    fn metrics(&self, i: usize) -> MetricsSnapshot {
        self.nodes[i].metrics.snapshot()
    }

    async fn shutdown(self) {
        for node in self.nodes {
            node.cancel.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(5), node.join).await;
        }
    }
}

fn db_paths(arm: &str) -> ([PathBuf; 3], PathBuf) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let db = |n: &str| dir.join(format!("group-restore-{arm}-{n}-{}.db", std::process::id()));
    let paths = ([db("a"), db("b"), db("c")], db("a-restored"));
    for p in paths.0.iter().chain([&paths.1]) {
        let _ = std::fs::remove_file(p);
    }
    paths
}

/// Rows of the group's history in the file at `db`.
fn history_of(db: &Path, gid: &[u8]) -> usize {
    let store = Store::open(db, Some(DEK)).unwrap();
    assert!(
        store.mls_group_load(gid).unwrap().is_some(),
        "the file holds the group"
    );
    store.group_history(gid, 1000).unwrap().len()
}

/// What a member counted about A's messages it could not open.
fn failures(m: &MetricsSnapshot) -> [u64; 4] {
    [
        m.group_decrypt_failed_past,
        m.group_decrypt_failed_future,
        m.group_decrypt_failed_epoch,
        m.group_decrypt_failed_other,
    ]
}

/// The tail both arms share: the restored A sends, the log is read.
#[allow(clippy::print_stdout)]
async fn after_restart(
    mut scene: Scene,
    gid: &[u8],
    arm: &str,
    history: (usize, usize),
    rotations: usize,
) {
    println!(
        "TASK-409 {arm}: A's file holds {} history rows at the stop, {} at the start",
        history.0, history.1
    );
    let restarted_at = scene.log.len();
    scene.pump(Duration::from_secs(10)).await;
    // The rotation's proof: each member applies A's self-update before the
    // message, and only after a restore.
    let commits = |who: usize, log: &[(usize, NodeEvent)]| {
        log[restarted_at..]
            .iter()
            .filter(|(w, ev)| *w == who && matches!(ev, NodeEvent::GroupCommitApplied { .. }))
            .count()
    };
    let (commits_b, commits_c) = (commits(B, &scene.log), commits(C, &scene.log));
    println!("TASK-409 {arm}: after the start B applied {commits_b} commits, C {commits_c}");
    scene
        .command(
            A,
            NodeCommand::SendGroupMessage {
                send_id: "after".into(),
                group_id: gid.to_vec(),
                plaintext: AFTER.to_vec(),
            },
        )
        .await;
    scene.pump(STEP * 2).await;
    let got_b = Scene::got(&scene.log, B, AFTER);
    let got_c = Scene::got(&scene.log, C, AFTER);
    let (a, b, c) = (scene.metrics(A), scene.metrics(B), scene.metrics(C));
    println!(
        "TASK-409 {arm}: after the restore B got it {got_b}, C got it {got_c}; \
         A encrypted {} (restored run), resent on NACK {}; \
         B failed [past, future, epoch, other] {:?}, named in NACK {}; \
         C failed {:?}, named in NACK {}",
        a.group_mls_encrypted,
        a.group_nack_resent,
        failures(&b),
        b.group_nack_named,
        failures(&c),
        c.group_nack_named,
    );
    scene.shutdown().await;
    assert_eq!(
        (commits_b, commits_c),
        (rotations, rotations),
        "{arm}: A's self-updates the members applied"
    );
    assert!(
        got_b && got_c,
        "{arm}: after the restore B got it {got_b}, C got it {got_c}"
    );
    // Delivery alone is not the reading: a NACK catch-up over the pair
    // delivers a message MLS refused. Each refusal at a member is one
    // ciphertext sealed under a key that member had used up.
    assert_eq!(
        (failures(&b), failures(&c)),
        ([0; 4], [0; 4]),
        "{arm}: the members opened the message under MLS"
    );
    assert_eq!(a.group_nack_resent, 0, "{arm}: no catch-up was needed");
}

/// Four messages, the snapshot after the first; A comes back as `how` says.
async fn generation_arm(
    arm: &str,
    locked: Option<bool>,
    how: impl FnOnce(Vec<u8>, PathBuf) -> Restart,
) {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let (dbs, db_restored) = db_paths(arm);
    let mut scene = Scene::spawn(&dbs);
    scene.pump(Duration::from_secs(6)).await;
    let members = vec![scene.dest(B), scene.dest(C)];
    scene
        .command(
            A,
            NodeCommand::CreateGroup {
                name: "restore".into(),
                initial_members: members,
            },
        )
        .await;
    scene
        .until("B and C in the group", |log| {
            Scene::joined(log, B) && Scene::joined(log, C)
        })
        .await;
    let gid = scene.group_id();
    scene.send_and_wait(&gid, b"m1", &[B, C]).await;
    let snapshot = min_store::db_snapshot_bytes(&dbs[A], Some(&DEK)).unwrap();
    for body in [b"m2", b"m3"] {
        scene.send_and_wait(&gid, body, &[B, C]).await;
    }
    if let Some(background) = locked {
        // The app locks: the store refuses every write under its key, and
        // with «background delivery» off nothing goes to the spool either.
        scene
            .command(
                A,
                NodeCommand::SetBackgroundDelivery {
                    enabled: background,
                },
            )
            .await;
        scene.command(A, NodeCommand::DekLock).await;
    }
    if locked == Some(false) {
        // Nowhere to keep the spent generation: the send is refused.
        scene.send_refused(&gid, b"m4").await;
    } else {
        scene.send_and_wait(&gid, b"m4", &[B, C]).await;
    }
    let how = how(snapshot, db_restored);
    let rotations = usize::from(!matches!(how, Restart::Plain));
    let locked_start = matches!(how, Restart::SameDeviceLocked(_));
    let history = scene.restart_a(how, &gid).await;
    if locked_start {
        // A node started locked holds no group; the rotation the restore
        // owes has to survive that run and be made by the next one.
        scene.pump(Duration::from_secs(10)).await;
        scene.restart_a(Restart::Plain, &gid).await;
    }
    after_restart(scene, &gid, arm, history, rotations).await;
}

#[tokio::test(start_paused = true)]
async fn a_message_after_a_restore_behind_the_sender_generation_reaches_the_members() {
    generation_arm("generation", None, |s, _| Restart::SameDevice(s)).await;
}

/// The control: the same scene with a plain restart on the file A stopped
/// with. Red here means a restart alone rewinds the sender, and the restore
/// arm measures that, not the backup.
#[tokio::test(start_paused = true)]
async fn a_message_after_a_plain_restart_reaches_the_members() {
    generation_arm("restart", None, |_, _| Restart::Plain).await;
}

/// The restart arm with the last message sent under a locked store: its
/// spent generation reaches no disk before the stop, or only the spool.
/// The restarted A opens the store with its key.
#[tokio::test(start_paused = true)]
async fn a_message_after_a_restart_from_a_locked_send_reaches_the_members() {
    generation_arm("locked", Some(false), |_, _| Restart::Plain).await;
}

/// The generation arm with A started once under its lock before an unlocked
/// start: the rotation is made by the unlocked one.
#[tokio::test(start_paused = true)]
async fn a_message_after_a_restore_and_a_locked_start_reaches_the_members() {
    generation_arm("locked-start", None, |s, _| Restart::SameDeviceLocked(s)).await;
}

/// The same with «background delivery» on: the spool holds the state.
#[tokio::test(start_paused = true)]
async fn a_message_after_a_restart_from_a_locked_spooled_send_reaches_the_members() {
    generation_arm("locked-spool", Some(true), |_, _| Restart::Plain).await;
}

/// Open: the self-update is a commit at the snapshot's epoch, which the
/// members are past, and A does not know C. Bringing A back needs the group
/// to re-admit it — an external commit or a re-add by another member, with
/// new authorization rules — which belongs to groups v2 (TASK-260).
#[tokio::test(start_paused = true)]
#[ignore = "TASK-409 open: a restore behind an epoch needs a re-admission (TASK-260)"]
async fn a_message_after_a_restore_behind_the_group_epoch_reaches_the_members() {
    let (dbs, _) = db_paths("epoch");
    let mut scene = Scene::spawn(&dbs);
    scene.pump(Duration::from_secs(6)).await;
    let members = vec![scene.dest(B)];
    scene
        .command(
            A,
            NodeCommand::CreateGroup {
                name: "restore".into(),
                initial_members: members,
            },
        )
        .await;
    scene
        .until("B in the group", |log| Scene::joined(log, B))
        .await;
    let gid = scene.group_id();
    scene.send_and_wait(&gid, b"m1", &[B]).await;
    let snapshot = min_store::db_snapshot_bytes(&dbs[A], Some(&DEK)).unwrap();
    let c = scene.dest(C);
    scene
        .command(
            A,
            NodeCommand::AddGroupMember {
                group_id: gid.clone(),
                member_dest_hash: c,
            },
        )
        .await;
    scene
        .until("C in the group", |log| Scene::joined(log, C))
        .await;
    scene.send_and_wait(&gid, b"m2", &[B, C]).await;
    let history = scene.restart_a(Restart::SameDevice(snapshot), &gid).await;
    after_restart(scene, &gid, "epoch", history, 1).await;
}

/// The generation arm on a new device: the snapshot at a new path, no
/// sidecars. Measured, not part of AC#1: what the pair and prekey state a
/// new device lacks does to the same message.
#[tokio::test(start_paused = true)]
async fn a_message_after_a_restore_on_a_new_device_reaches_the_members() {
    generation_arm("new-device", None, Restart::NewDevice).await;
}
