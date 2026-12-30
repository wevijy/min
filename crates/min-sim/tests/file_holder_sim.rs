// SPDX-License-Identifier: Apache-2.0
//! TASK-336: a file reaches a
//! recipient whose sender has left, through the propagation node that holds
//! it, on the simulated network.
//!
//! Scene: A(0) sender, C(1) propagation node, B(2) recipient, on a line
//! 0—1—2 where C is not a relay, so A and B never have a path to each other.
//! B is offline when A sends; the message goes to C, and A uploads the file
//! there in the default mode. Once the upload has settled, A leaves the
//! network, and only then does B come back. B gets the message from C and
//! pulls the file: the only place it can come from is C.
//!
//! Counterfactual arm: the same scene with uploads off ("never"). B gets the
//! reference all the same, and the file never arrives.
//!
//! What C learns (TASK-935): the peers its Link upgrades proved
//! (`LinkPqUpgraded`), in the scene where nobody but C is named on the air,
//! as in the app. The control arm uploads by name, so the instrument is
//! shown to see A.
//!
//! The node's per-file limit at its default: a file of exactly that size
//! goes through the node (a measurement arm, run by hand: about six
//! minutes; the gate holds the default numbers in `min_node::pn_files`
//! tests), and one byte more is not uploaded at all. The disk reserve is
//! the device's and is off here (the scene's stores sit on a RAM disk).

use std::time::Duration;

use min_identity::ADDRESS_LEN;
use min_node::config::{Config, UploadAuth, DEFAULT_MAX_FILE_BYTES};
use min_node::events::{FileTransferStatus, FileUploadStatus, SendStatus};
use min_node::file_policy::{FileLimits, UploadMode};
use min_node::{NodeCommand, NodeEvent};
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, PropagationRoles, Scenario,
    ScheduledAction, ScheduledEvent, SimRun, SpawnArgs, Topology, Workload,
};
use min_store::files::{TransferState, UploadState, FILE_READ_MAX};

const MIB: u64 = 1 << 20;

/// Over the default auto-download size, so the recipient asks before it
/// pulls: the question is the sign that the reference arrived.
const BYTES: u64 = 17 * MIB + 12_345;

const A: NodeId = NodeId(0);
const C: NodeId = NodeId(1);
const B: NodeId = NodeId(2);

/// The moment the file goes: A has heard C's announce, with its file limit,
/// by then.
const SEND_AT_MS: u64 = 10_000;

/// Virtual time a stage of the scene may take.
const STAGE: Duration = Duration::from_secs(900);

fn config(id: NodeId) -> Config {
    let mut c = Config::default();
    min_sim::met_by_announce(&mut c);
    c.announce.self_interval_secs = 2;
    c.outbox.tick_interval_secs = 1;
    if id == C {
        c.propagation.file_disk_reserve_bytes = 0;
    }
    c
}

/// The app's node: no name on the air, no answer on the permanent address.
fn hidden(id: NodeId) -> Config {
    let mut c = config(id);
    if id != C {
        c.announce.personal = false;
        c.announce.answers_permanent = false;
    }
    c
}

fn wired_link() -> LinkModel {
    LinkModel {
        latency_ms: 10,
        bandwidth_bps: 10_000_000,
        loss: LossModel::Uniform { p: 0.0 },
        dup_p: 0.0,
        reorder_p: 0.0,
        mtu: 65_536,
        mtu_policy: MtuPolicy::Drop,
    }
}

fn scenario(bytes: u64) -> Scenario {
    let at = |at_ms, action| ScheduledEvent { at_ms, action };
    Scenario {
        seed: 336,
        nodes: 3,
        topology: Topology::Line,
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule: vec![
            at(1_000, ScheduledAction::NodeOffline { id: B }),
            at(
                SEND_AT_MS,
                ScheduledAction::SendFile {
                    who: A,
                    to: B,
                    bytes,
                },
            ),
        ],
        medium: None,
        propagation: Some(PropagationRoles::single(C, vec![A, B])),
        // The offline envelope needs B's pre-key at A, and B takes content
        // only from a sender it knows (see `propagation_offline.toml`).
        known_peers: vec![KnownPeer { who: A, peer: B }, KnownPeer { who: B, peer: A }],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    }
}

/// What one run of the scene saw.
struct Outcome {
    run: SimRun,
    file_id: [u8; 32],
    /// The upload status A reported last, if it reported any.
    upload: Option<FileUploadStatus>,
    /// B asked about the file: the reference arrived.
    asked: bool,
    /// B reported the file done.
    done: bool,
    /// The peers C's Link upgrades proved.
    proved_to_c: Vec<[u8; ADDRESS_LEN]>,
}

/// The scene with a file of `bytes` and A's uploads in `mode`. A leaves
/// once its message lies on C and, when `uploads` says one is due, the
/// upload has settled.
async fn run_scene(mode: UploadMode, bytes: u64, uploads: bool) -> Outcome {
    run_scene_with(&config, mode, bytes, uploads).await
}

/// [`run_scene`] with the nodes set up by `config_fn`.
async fn run_scene_with(
    config_fn: &dyn Fn(NodeId) -> Config,
    mode: UploadMode,
    bytes: u64,
    uploads: bool,
) -> Outcome {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let scenario = scenario(bytes);
    assert!(
        scenario.durable_nodes().contains(&C),
        "the node keeps files on disk"
    );
    // TASK-617: mail goes onto the node only under a pair's mailbox, so the
    // contact is made by a card; the recipient collects it on its return.
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn,
    })
    .expect("spawn");
    run.nodes[A.0 as usize]
        .cmd_tx
        .send(NodeCommand::SetFileLimits {
            limits: FileLimits {
                upload: mode,
                ..FileLimits::default()
            },
        })
        .await
        .expect("sender alive");

    let mut stored = false;
    let mut upload = None;
    let mut proved_to_c = Vec::new();
    let sender = async {
        loop {
            let Some((node, _, ev)) = run.next_event().await else {
                panic!("the run's events closed before the sender was done");
            };
            match ev {
                NodeEvent::SendReceipt {
                    status: SendStatus::StoredOnNode,
                    ..
                } if node == A => stored = true,
                NodeEvent::FileUpload { status, .. } => {
                    assert_eq!(node, A, "only the sender uploads");
                    upload = Some(status);
                }
                NodeEvent::LinkPqUpgraded { peer, .. } if node == C => proved_to_c.push(peer),
                _ => {}
            }
            let settled = matches!(
                upload,
                Some(
                    FileUploadStatus::OnNode
                        | FileUploadStatus::Refused
                        | FileUploadStatus::Cancelled
                )
            );
            if stored && (settled || !uploads) {
                break;
            }
        }
    };
    tokio::time::timeout(STAGE, sender)
        .await
        .expect("the sender is done before the deadline");

    // A leaves; B comes back to C alone.
    run.net.disconnect(A, C);
    run.net.connect(C, B, wired_link());

    let mut file_id = [0; 32];
    let mut asked = false;
    let mut done = false;
    let pull = async {
        loop {
            let Some((node, _, ev)) = run.next_event().await else {
                panic!("the run's events closed before the file was done");
            };
            let status = match ev {
                NodeEvent::FileTransfer {
                    file_id: id,
                    status,
                } => {
                    assert_eq!(node, B, "only the recipient pulls: {status:?}");
                    file_id = id;
                    status
                }
                NodeEvent::FileUpload { status, .. } => {
                    upload = Some(status);
                    continue;
                }
                NodeEvent::LinkPqUpgraded { peer, .. } if node == C => {
                    proved_to_c.push(peer);
                    continue;
                }
                _ => continue,
            };
            match status {
                FileTransferStatus::AskToDownload | FileTransferStatus::AskSlow { .. } => {
                    asked = true;
                    run.nodes[B.0 as usize]
                        .cmd_tx
                        .send(NodeCommand::FileDownload {
                            file_id,
                            accept_slow: true,
                        })
                        .await
                        .expect("recipient alive");
                }
                FileTransferStatus::Progress { .. }
                | FileTransferStatus::Connecting { .. }
                | FileTransferStatus::Queued { .. }
                | FileTransferStatus::Waiting { .. } => {}
                FileTransferStatus::Done => {
                    done = true;
                    break;
                }
                FileTransferStatus::Refused { reason } => panic!("refused: {reason:?}"),
            }
        }
    };
    // An arm without a source runs out the whole stage.
    let _ = tokio::time::timeout(STAGE, pull).await;
    Outcome {
        run,
        file_id,
        upload,
        asked,
        done,
        proved_to_c,
    }
}

/// The file went through C: A's upload is on the node, C served it whole,
/// and B holds what A sealed.
async fn assert_held_and_pulled(outcome: Outcome, bytes: u64) {
    let Outcome {
        run,
        file_id,
        upload,
        asked,
        done,
        ..
    } = outcome;
    assert_eq!(upload, Some(FileUploadStatus::OnNode));
    assert!(asked, "the reference reached B");
    assert!(done, "the file reached B");

    let sender = run.open_store(A).expect("durable").expect("open");
    let node = run.open_store(C).expect("durable").expect("open");
    let recipient = run.open_store(B).expect("durable").expect("open");
    assert_eq!(
        sender.file_upload(&file_id).unwrap().expect("row").state,
        UploadState::OnNode
    );
    let held = node.pn_file(&file_id).unwrap().expect("C holds it");
    assert!(held.complete);
    assert!(held.served_at_ms.is_some(), "C served the last segment");
    let row = recipient
        .file_transfer(&file_id)
        .unwrap()
        .expect("pull row");
    assert_eq!(row.state, TransferState::Done);
    let mut offset = 0;
    while offset < bytes {
        let len = FILE_READ_MAX.min(bytes - offset);
        let want = sender.file_read(&file_id, offset, len).unwrap();
        let got = recipient.file_read(&file_id, offset, len).unwrap();
        assert!(
            got == want,
            "content differs in [{offset}, {})",
            offset + len
        );
        offset += len;
    }
    run.shutdown().await;
}

/// Nothing went up: B has the reference and no source for the file.
async fn assert_never_arrives(outcome: Outcome) {
    let Outcome {
        run,
        file_id,
        upload,
        asked,
        done,
        ..
    } = outcome;
    assert_eq!(upload, None, "nothing went up");
    assert!(asked, "the reference reached B");
    assert!(!done, "no source for the file");
    let sender = run.open_store(A).expect("durable").expect("open");
    let node = run.open_store(C).expect("durable").expect("open");
    assert!(sender.file_upload(&file_id).unwrap().is_none());
    assert!(node.pn_file(&file_id).unwrap().is_none());
    run.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_file_held_by_the_node_reaches_the_recipient_after_the_sender_left() {
    let outcome = run_scene(UploadMode::default(), BYTES, true).await;
    assert_held_and_pulled(outcome, BYTES).await;
}

/// TASK-935 AC#1: a file left on the node goes up and comes down without the
/// node learning either correspondent. Nobody proves a permanent address to
/// C; the file still arrives, so its recipient is told from a stranger by
/// something else. The control arm uploads by name (`Identify`): the same
/// instrument sees A.
#[tokio::test(start_paused = true)]
async fn a_held_file_names_neither_correspondent_to_the_node() {
    let outcome = run_scene_with(&hidden, UploadMode::default(), BYTES, true).await;
    let a = outcome.run.nodes[A.0 as usize].dest_hash;
    let b = outcome.run.nodes[B.0 as usize].dest_hash;
    let proved = outcome.proved_to_c.clone();
    assert_held_and_pulled(outcome, BYTES).await;
    assert!(!proved.is_empty(), "scene: C saw Links upgraded");
    assert!(!proved.contains(&a), "the sender proved itself to C");
    assert!(!proved.contains(&b), "the recipient proved itself to C");

    // Such a sender pays with no stamp, so the control's node asks none.
    let identify = |id| {
        let mut c = hidden(id);
        if id == A {
            c.propagation.upload_auth = UploadAuth::Identify;
        }
        c.propagation.enforce_stamps = id != C;
        c
    };
    let outcome = run_scene_with(&identify, UploadMode::default(), BYTES, true).await;
    let a = outcome.run.nodes[A.0 as usize].dest_hash;
    assert!(
        outcome.proved_to_c.contains(&a),
        "control: an uploader that goes by its name proves it"
    );
    outcome.run.shutdown().await;
}

/// Uploads off: the same message reaches B through C, and with A gone there
/// is nowhere to pull the file from.
#[tokio::test(start_paused = true)]
async fn with_uploads_off_the_file_never_arrives() {
    assert_never_arrives(run_scene(UploadMode::Never, BYTES, false).await).await;
}

/// A file of exactly the node's default per-file limit goes through.
#[tokio::test(start_paused = true)]
#[ignore = "measurement, about 6 minutes: cargo test -p min-sim --test file_holder_sim -- --ignored"]
async fn a_file_at_the_default_limit_goes_through_the_node() {
    let outcome = run_scene(UploadMode::default(), DEFAULT_MAX_FILE_BYTES, true).await;
    assert_held_and_pulled(outcome, DEFAULT_MAX_FILE_BYTES).await;
}

/// One byte over the node's announced limit: the sender names no holder
/// and uploads nothing.
#[tokio::test(start_paused = true)]
async fn one_byte_over_the_default_limit_is_not_uploaded() {
    let bytes = DEFAULT_MAX_FILE_BYTES + 1;
    assert_never_arrives(run_scene(UploadMode::default(), bytes, false).await).await;
}
