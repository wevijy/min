// SPDX-License-Identifier: Apache-2.0
//! TASK-799 / TASK-800: a file through a holder on the mixed path, the
//! scene of the `mixed_holder` row of `transfer_speed_sim.rs` (TASK-797)
//! on a pair that holds a meeting secret.
//!
//! Scene: sender A(0), recipient B(1), relays R1(2) and R2(3); R1 is A's and
//! B's storage node. A reaches R1 over Wi-Fi, R1—R2 is a WAN edge, R2—B is
//! BLE. B is off the path while A sends: the message lies on R1 under the
//! pair's mailbox and the file is uploaded to R1. Once both are on R1, A
//! leaves and B comes up on the BLE side, two hops from R1: it collects its
//! mailbox and pulls the file from R1.

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_node::config::{Config, TransportMode};
use min_node::events::{FileTransferStatus, FileUploadStatus, SendStatus};
use min_node::sync_debt::SYNC_RETRY_BASE;
use min_node::{NodeCommand, NodeEvent};
use min_sim::trace::{PktClass, TraceEvent, TraceRecord};
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, NodeId, PktCtx, PropagationRoles, Scenario,
    ScheduledAction, ScheduledEvent, SpawnArgs, Topology, Workload,
};
use min_transport::InterfaceKind;

const KIB: u64 = 1 << 10;

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);
/// The Wi-Fi-side relay, the storage node and the file's holder.
const R1: NodeId = NodeId(2);
/// The BLE-side relay.
const R2: NodeId = NodeId(3);

/// The file goes this far into the scene: announces have converged.
const SEND_AT_MS: u64 = 15_000;

/// Virtual time a stage of the scene may take.
const STAGE: Duration = Duration::from_secs(3 * 3_600);

fn config(id: NodeId) -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
    c.announce.personal = false;
    c.announce.answers_permanent = false;
    c.outbox.tick_interval_secs = 1;
    if id == R1 || id == R2 {
        c.transport.mode = TransportMode::On;
    }
    if id == R1 {
        // The scene's stores sit on a RAM disk.
        c.propagation.file_disk_reserve_bytes = 0;
    }
    c
}

fn scenario(bytes: u64, seed: u64) -> Scenario {
    Scenario {
        seed,
        nodes: 4,
        // The middle edge; the radio hops are connected by interface kind
        // once the scene is up.
        topology: Topology::Graph {
            edges: vec![(R1, R2)],
        },
        default_link: LinkModel::preset_tcp_wan(),
        link_overrides: Vec::new(),
        schedule: vec![ScheduledEvent {
            at_ms: SEND_AT_MS,
            action: ScheduledAction::SendFile {
                who: A,
                to: B,
                bytes,
            },
        }],
        medium: None,
        propagation: Some(PropagationRoles::single(R1, vec![A, B])),
        known_peers: vec![KnownPeer { who: A, peer: B }, KnownPeer { who: B, peer: A }],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    }
}

/// What one run saw, virtual ms.
#[derive(Debug, Default)]
struct Outcome {
    /// A's message was all on the air to R1.
    sent_ms: Option<u64>,
    /// A heard its message is on R1.
    stored_ms: Option<u64>,
    /// A's file upload settled on R1.
    upload_ms: Option<u64>,
    /// B came up on the BLE side.
    up_ms: Option<u64>,
    /// B's first word of the file.
    tap_ms: Option<u64>,
    /// B's file `Done`.
    done_ms: Option<u64>,
    /// `LinkRequest`s B put on the air after its first word of the file.
    pull_link_requests: Vec<u64>,
    /// `LinkProof`s that reached B after its first word of the file.
    pull_link_proofs: Vec<u64>,
    /// The holder's first Resource part of the file on the air.
    first_part_ms: Option<u64>,
    /// B's mailbox syncs: the moment and the state.
    b_syncs: Vec<(u64, String)>,
}

impl Outcome {
    /// From B's first word of the file to the holder's first part: the
    /// pull's Link, its upgrade and the ask.
    fn setup_ms(&self) -> Option<u64> {
        Some(self.first_part_ms?.saturating_sub(self.tap_ms?))
    }
}

async fn run_scene(bytes: u64, seed: u64) -> Outcome {
    run_scene_with(bytes, seed, Knobs::default()).await
}

/// What a test sets over the scene.
#[derive(Debug, Clone, Copy, Default)]
struct Knobs {
    /// TASK-800: lose the first packet of this context R1 sends A once A's
    /// message is all on the air to R1: the upload's Resource proof
    /// (`ResourceProof`) or R1's verdict on it (`DataOther`).
    lose_after_upload: Option<PktCtx>,
    /// The sender's stage, when not [`STAGE`].
    sender_stage: Option<Duration>,
    /// TASK-817: lose the first `LinkProof` sent to B once B is up: the
    /// proof of its first Link, the mailbox sync's.
    lose_first_proof_to_b: bool,
}

async fn run_scene_with(bytes: u64, seed: u64, knobs: Knobs) -> Outcome {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let scenario = scenario(bytes, seed);
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config,
    })
    .expect("spawn");
    run.net
        .connect_via(A, R1, LinkModel::preset_wifi_adhoc(), InterfaceKind::Auto);
    let (trace_tx, mut trace_rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
    run.set_trace(trace_tx);

    let mut o = Outcome::default();
    let sender = async {
        loop {
            let Some((node, at_ms, ev)) = run.next_event().await else {
                return;
            };
            match ev {
                NodeEvent::ResourceSendProgress { progress, .. }
                    if node == A && progress >= 1.0 && o.sent_ms.is_none() =>
                {
                    o.sent_ms = Some(at_ms);
                    if let Some(ctx) = knobs.lose_after_upload {
                        run.net.drop_pkts_to_with_ctx(A, ctx, 1);
                    }
                }
                NodeEvent::SendReceipt {
                    status: SendStatus::StoredOnNode,
                    ..
                } if node == A => {
                    o.stored_ms.get_or_insert(at_ms);
                }
                NodeEvent::FileUpload { status, .. } if node == A => match status {
                    FileUploadStatus::OnNode => {
                        o.upload_ms.get_or_insert(at_ms);
                    }
                    FileUploadStatus::Refused | FileUploadStatus::Cancelled => {
                        panic!("the upload settled as {status:?}")
                    }
                    _ => {}
                },
                _ => {}
            }
            if o.stored_ms.is_some() && o.upload_ms.is_some() {
                return;
            }
        }
    };
    let _ = tokio::time::timeout(knobs.sender_stage.unwrap_or(STAGE), sender).await;
    if o.stored_ms.is_none() || o.upload_ms.is_none() {
        run.shutdown().await;
        return o;
    }
    run.net.disconnect(A, R1);
    run.net
        .connect_via(R2, B, LinkModel::preset_ble(), InterfaceKind::Ble);
    o.up_ms = Some(run.net.now_ms());
    if knobs.lose_first_proof_to_b {
        run.net.drop_pkts_to_with_ctx(B, PktCtx::LinkProof, 1);
    }

    let drive = async {
        loop {
            let Some((node, at_ms, ev)) = run.next_event().await else {
                return;
            };
            if let NodeEvent::PropagationSyncState { status } = &ev {
                if node == B {
                    o.b_syncs.push((at_ms, format!("{status:?}")));
                }
            }
            let NodeEvent::FileTransfer { file_id, status } = ev else {
                continue;
            };
            if node != B {
                continue;
            }
            o.tap_ms.get_or_insert(at_ms);
            match status {
                FileTransferStatus::AskToDownload | FileTransferStatus::AskSlow { .. } => {
                    run.nodes[B.0 as usize]
                        .cmd_tx
                        .send(NodeCommand::FileDownload {
                            file_id,
                            accept_slow: true,
                        })
                        .await
                        .expect("recipient alive");
                }
                FileTransferStatus::Done => {
                    o.done_ms = Some(at_ms);
                    return;
                }
                FileTransferStatus::Refused { reason } => panic!("refused: {reason:?}"),
                _ => {}
            }
        }
    };
    let _ = tokio::time::timeout(STAGE, drive).await;
    run.shutdown().await;

    let from = o.tap_ms.unwrap_or(u64::MAX);
    let to = o.done_ms.unwrap_or(u64::MAX);
    let mut traced = std::env::var("HOLDER_TRACE")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    for record in std::iter::from_fn(|| trace_rx.try_recv().ok()) {
        let TraceEvent::Pkt {
            from: who,
            to: dst,
            class,
            ctx,
            ..
        } = record.event
        else {
            continue;
        };
        if traced > 0 && record.t >= o.up_ms.unwrap_or(0) && record.t <= to {
            traced -= 1;
            println!("  t={} {:?}", record.t, record.event);
        }
        if record.t < from || record.t > to {
            continue;
        }
        match class {
            PktClass::LinkRequest if NodeId(who) == B => o.pull_link_requests.push(record.t),
            PktClass::LinkProof if NodeId(dst) == B => o.pull_link_proofs.push(record.t),
            _ if NodeId(who) == R1 && ctx == Some(PktCtx::ResourcePart) => {
                o.first_part_ms.get_or_insert(record.t);
            }
            _ => {}
        }
    }
    o
}

/// The scene as a measurement: `SEEDS` (default 1) seeds, `KIB` (default
/// 64) KiB, one line each.
#[tokio::test(start_paused = true)]
#[ignore = "measurement, prints"]
async fn measure_holder_pull() {
    let seeds: u64 = std::env::var("SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let kib: u64 = std::env::var("KIB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(64);
    for seed in 1..=seeds {
        let knobs = Knobs {
            lose_after_upload: match std::env::var("LOSE").as_deref() {
                Ok("proof") => Some(PktCtx::ResourceProof),
                Ok("verdict") => Some(PktCtx::DataOther),
                _ => None,
            },
            sender_stage: None,
            lose_first_proof_to_b: std::env::var("LOSE_B_PROOF").is_ok(),
        };
        let o = run_scene_with(kib * KIB, seed, knobs).await;
        println!(
            "HOLDER seed={seed} kib={kib} setup_ms={:?} {o:?}",
            o.setup_ms()
        );
    }
}

/// TASK-799: the recipient's first pull of a file the sender left on a
/// holder goes to the holder. A reference names a holder only when the
/// message went through the node (`UploadMode`), that is, when the sender
/// was out of reach; the first try used to go to the sender all the same.
///
/// Pre-registered (seed 1, 64 KiB, measured before the cure): B's first
/// pull Link goes to A, which has left; R1 drops the LinkRequest as not to
/// its destination (`recv_link`), the pull fails at the Link timeout and
/// turns to the holder: two LinkRequests, one proof, setup 10.95 s from
/// B's first word of the file to R1's first part. After: one LinkRequest,
/// answered, and setup within [`SETUP_BOUND_MS`].
///
/// The median of five seeds, not one seed: BLE loses packets, and a lost one
/// costs a pull seconds whatever it asks (24 seeds, before and after TASK-935:
/// the median is 723 ms, 2 to 5 of them over the bound). The defect puts
/// every seed over it.
#[tokio::test(start_paused = true)]
async fn the_first_pull_of_a_held_file_goes_to_its_holder() {
    let mut setups = Vec::new();
    let mut one_link = 0;
    for seed in 1..=5 {
        let o = run_scene(64 * KIB, seed).await;
        assert!(o.done_ms.is_some(), "seed {seed}: the file arrived: {o:?}");
        setups.push(o.setup_ms().expect("a part reached the air"));
        one_link += usize::from((o.pull_link_requests.len(), o.pull_link_proofs.len()) == (1, 1));
    }
    assert!(one_link >= 3, "one pull Link, answered: {one_link} of 5");
    setups.sort_unstable();
    assert!(setups[2] <= SETUP_BOUND_MS, "setups {setups:?} ms");
}

/// The setup of the direct `mixed` row of `transfer_speed_sim.rs` (64 KiB,
/// seed 1, the same path with no holder): 3.25 s in TASK-797's table. The
/// holder is one hop nearer than the sender there, so its pull may not take
/// longer to set up.
const SETUP_BOUND_MS: u64 = 3_250;

/// TASK-800: an upload whose Resource proof or verdict R1 sent once is lost
/// on the air still ends on the node, in bounded time. Two arms, one lost
/// packet each, both from R1 to A after A's message is all on the air:
/// - the proof: R1's verdict (`Accepted`) reaches A first and was dropped
///   as premature (`PROP-VERDICT-ACCEPTED-ENDS-DIRECT-DELIVERY`); the proof
///   A's knock fetches later left the row awaiting a verdict R1 never
///   sends again. Now the verdict is kept and applied on the proof;
/// - the verdict: the row awaited it as long as the upload's Link lived.
///   Now the wait ends and the row is handed to the node anew.
///
/// Pre-registered (seed 1, 64 KiB, measured before the cure): neither arm
/// heard `StoredOnNode` in a 3 h stage. After: the proof arm within the
/// knock's round ([`STORED_ON_KNOCK_MS`], measured 1.9 s), with no copy
/// uploaded; the verdict arm within [`STORED_BOUND_MS`] (measured 31 s).
#[tokio::test(start_paused = true)]
async fn a_lost_upload_proof_or_verdict_still_ends_on_the_node() {
    for (arm, ctx, bound_ms) in [
        ("proof", PktCtx::ResourceProof, STORED_ON_KNOCK_MS),
        ("verdict", PktCtx::DataOther, STORED_BOUND_MS),
    ] {
        let knobs = Knobs {
            lose_after_upload: Some(ctx),
            sender_stage: Some(STAGE_800),
            ..Knobs::default()
        };
        let o = run_scene_with(64 * KIB, 1, knobs).await;
        let sent = o.sent_ms.expect("A's message went on the air");
        let stored = o
            .stored_ms
            .unwrap_or_else(|| panic!("{arm}: never stored on the node: {o:?}"));
        assert!(
            stored - sent <= bound_ms,
            "{arm}: stored {} ms after the message was on the air: {o:?}",
            stored - sent
        );
        assert!(o.done_ms.is_some(), "{arm}: the file arrived: {o:?}");
    }
}

/// The sender's stage of the TASK-800 arms: ten minutes, far past the bounds.
const STAGE_800: Duration = Duration::from_secs(600);

/// A lost proof is fetched by the sender's knock in a few seconds; well
/// under the verdict's wait (30 s), so an upload anew does not pass.
const STORED_ON_KNOCK_MS: u64 = 10_000;

/// The node's verdict is owed 30 s after the proof (`UPLOAD_VERDICT_WAIT`),
/// then the row is handed to the node anew; as much again of slack, twice.
const STORED_BOUND_MS: u64 = 120_000;

/// TASK-817: B's first mailbox sync over BLE loses its Link's proof (seeds 4
/// and 6 of this scene on `main` lose it to the BLE edge's draw; here a
/// point drop, not a seed). The Link is not established, the sync leg ends
/// "PQ upgrade did not happen: Timeout" at the Link's proof wait, and the
/// owed sync is tried again. Pre-registered (seed 1, before the cure): the
/// retry waited [`SYNC_RETRY_BASE`] (30 s) on top of the proof wait, the
/// mailbox asked about 41 s after B came up. After: the first failed sync is
/// retried at once, so the mailbox is asked within the proof wait and a
/// round trip, under [`SYNC_RETRY_BASE`]. The control: without the drop
/// the mailbox is asked in a few seconds, so the drop did cost a Link.
#[tokio::test(start_paused = true)]
async fn first_ble_mailbox_pull_upgrades_without_timeout() {
    let clean = run_scene(64 * KIB, 1).await;
    let knobs = Knobs {
        lose_first_proof_to_b: true,
        ..Knobs::default()
    };
    let lost = run_scene_with(64 * KIB, 1, knobs).await;
    let asked = |o: &Outcome| {
        let up = o.up_ms.expect("B came up");
        o.b_syncs
            .iter()
            .find(|(_, s)| s == "Requested")
            .map(|(at, _)| at - up)
            .unwrap_or_else(|| panic!("B never asked its mailbox: {o:?}"))
    };
    let (clean_ms, lost_ms) = (asked(&clean), asked(&lost));
    println!("mailbox asked after B came up: clean {clean_ms} ms, proof lost {lost_ms} ms");
    assert!(
        lost.b_syncs.iter().any(|(_, s)| s.contains("Timeout")),
        "control: the drop failed the first sync Link: {lost:?}"
    );
    assert!(
        lost_ms > clean_ms,
        "control: the lost proof cost time: {lost_ms} ms against {clean_ms} ms"
    );
    let pause = u64::try_from(SYNC_RETRY_BASE.as_millis()).expect("ms");
    assert!(
        lost_ms < pause,
        "the lost proof cost {lost_ms} ms, the retry pause alone is {pause} ms: {lost:?}"
    );
    assert!(lost.done_ms.is_some(), "the file arrived: {lost:?}");
}
