// SPDX-License-Identifier: Apache-2.0
//! TASK-333 (`plans/large-files.md` §3.3, §4): a file sent by reference is
//! pulled segment by segment over the recipient's own Link and resumes after
//! a break, on the simulated network.
//!
//! - Two nodes, one wire: the content arrives whole.
//! - A line of three, the middle one a relay: the pull crosses it.
//! - The relay's edge to the recipient goes down in the middle of a large
//!   file and comes back: the pull resumes where it stopped instead of
//!   starting over, and the bytes match.
//!
//! Each scene compares the recipient's plaintext with the sender's, read
//! back piece by piece from both stores, and the progress the recipient
//! reported never goes back.

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_node::config::{Config, TransportMode};
use min_node::events::FileTransferStatus;
use min_node::{NodeCommand, NodeEvent};
use min_sim::trace::{TraceEvent, TraceRecord};
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, PktCtx, Scenario,
    ScheduledAction, ScheduledEvent, SimRun, SpawnArgs, Topology, Workload,
};
use min_store::files::{TransferState, FILE_READ_MAX};
use min_store::Store;

const MIB: u64 = 1 << 20;

/// The moment the file goes: announces have converged by then.
const SEND_AT_MS: u64 = 15_000;

/// TASK-592: the nodes run as the app does: no personal announce, no answer
/// on the permanent address, contacts made through a card (`scenario`). A
/// pull to the sender's own address would never be proved.
fn config(relay: bool) -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
    c.announce.personal = false;
    c.announce.answers_permanent = false;
    c.outbox.tick_interval_secs = 1;
    if relay {
        c.transport.mode = TransportMode::On;
    }
    c
}

fn wired_link(bandwidth_bps: u64) -> LinkModel {
    LinkModel {
        latency_ms: 10,
        bandwidth_bps,
        loss: LossModel::Uniform { p: 0.0 },
        dup_p: 0.0,
        reorder_p: 0.0,
        mtu: 65_536,
        mtu_policy: MtuPolicy::Drop,
    }
}

fn scenario(nodes: u32, link: LinkModel, from: NodeId, to: NodeId, bytes: u64) -> Scenario {
    Scenario {
        seed: 333,
        nodes,
        topology: Topology::Line,
        default_link: link,
        link_overrides: Vec::new(),
        schedule: vec![ScheduledEvent {
            at_ms: SEND_AT_MS,
            action: ScheduledAction::SendFile {
                who: from,
                to,
                bytes,
            },
        }],
        medium: None,
        propagation: None,
        known_peers: vec![
            KnownPeer {
                who: from,
                peer: to,
            },
            KnownPeer {
                who: to,
                peer: from,
            },
        ],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    }
}

fn spawn(scenario: &Scenario, relay: Option<NodeId>) -> SimRun {
    let config_fn = move |id: NodeId| config(Some(id) == relay);
    spawn_scenario(SpawnArgs {
        scenario,
        config_fn: &config_fn,
    })
    .expect("spawn")
}

/// TASK-420: plaintext bytes of a whole segment, at the chunk the harness
/// seals with (`min_crypto::file_seal::FILE_CHUNK_LEN`, 64 KiB). Progress of a
/// written segment ends on a multiple of it, or at the file's end; progress
/// told while a segment crosses never does: it is short of the segment's end
/// and past its start by a part at least.
const SEGMENT_PLAIN: u64 = min_node::file_pull::SEGMENT_CHUNKS * 64 * 1024;

/// What the recipient reported while it pulled.
#[derive(Debug, Default)]
struct Pulled {
    file_id: [u8; 32],
    /// `received` of every progress event of a written segment, in order.
    /// TASK-420: progress while a segment crosses is not verified and starts
    /// over from the segment's start when a try breaks, so it is not here.
    progress: Vec<u64>,
    /// The scene's ms of each progress event, beside `progress`.
    progress_ms: Vec<u64>,
}

/// Drive the run until `to` reports the file done, answering its questions
/// the way a user who taps "download" does. `on_progress` sees each
/// progress event with the run, so a scene can break the network mid-file.
async fn pull_until_done(
    run: &mut SimRun,
    to: NodeId,
    deadline: Duration,
    mut on_progress: impl FnMut(&mut SimRun, u64),
) -> Pulled {
    let mut pulled = Pulled::default();
    let drive = async {
        loop {
            let Some((node, at_ms, ev)) = run.next_event().await else {
                panic!("the run's events closed before the file was done");
            };
            let NodeEvent::FileTransfer { file_id, status } = ev else {
                continue;
            };
            assert_eq!(node, to, "only the recipient pulls: {status:?}");
            pulled.file_id = file_id;
            match status {
                FileTransferStatus::AskToDownload | FileTransferStatus::AskSlow { .. } => {
                    run.nodes[to.0 as usize]
                        .cmd_tx
                        .send(NodeCommand::FileDownload {
                            file_id,
                            accept_slow: true,
                        })
                        .await
                        .expect("recipient alive");
                }
                // TASK-420: a try starting or waiting for a slot, a failed try
                // the pull retries by itself, a segment still crossing; no
                // segment was written.
                FileTransferStatus::Connecting { .. }
                | FileTransferStatus::Queued { .. }
                | FileTransferStatus::Waiting { .. } => {}
                FileTransferStatus::Progress { received, .. } if received % SEGMENT_PLAIN != 0 => {}
                FileTransferStatus::Progress { received, .. } => {
                    pulled.progress.push(received);
                    pulled.progress_ms.push(at_ms);
                    on_progress(run, received);
                }
                FileTransferStatus::Done => break,
                FileTransferStatus::Refused { reason } => panic!("refused: {reason:?}"),
            }
        }
    };
    tokio::time::timeout(deadline, drive)
        .await
        .expect("the file is done before the deadline");
    pulled
}

/// The recipient holds what the sender sealed, byte for byte, and nothing
/// half-pulled is left.
fn assert_same_content(run: &SimRun, from: NodeId, to: NodeId, file_id: &[u8; 32], bytes: u64) {
    let sender = run.open_store(from).expect("durable").expect("open");
    let recipient = run.open_store(to).expect("durable").expect("open");
    let info = recipient.file_info(file_id).unwrap().expect("reference");
    assert_eq!(info.size, bytes);
    let mut offset = 0;
    while offset < bytes {
        let len = FILE_READ_MAX.min(bytes - offset);
        let want = sender.file_read(file_id, offset, len).unwrap();
        let got = recipient.file_read(file_id, offset, len).unwrap();
        assert!(
            got == want,
            "content differs in [{offset}, {})",
            offset + len
        );
        offset += len;
    }
    let row = recipient.file_transfer(file_id).unwrap().expect("pull row");
    assert_eq!(row.state, TransferState::Done);
    let dir = recipient.files_dir().unwrap();
    assert!(!min_store::files::pulling_file_path(&dir, file_id).exists());
    assert_transfer_untouched(&sender, file_id);
}

/// The sender pulls nothing of its own file.
fn assert_transfer_untouched(sender: &Store, file_id: &[u8; 32]) {
    assert!(sender.file_transfer(file_id).unwrap().is_none());
}

fn assert_never_back(progress: &[u64]) {
    assert!(
        progress.windows(2).all(|w| w[0] <= w[1]),
        "progress went back: {progress:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_file_is_pulled_whole_over_one_wire() {
    let bytes = 3 * MIB + 12_345;
    let (from, to) = (NodeId(0), NodeId(1));
    let scenario = scenario(2, wired_link(10_000_000), from, to, bytes);
    let mut run = spawn(&scenario, None);
    let pulled = pull_until_done(&mut run, to, Duration::from_secs(300), |_, _| {}).await;
    assert_never_back(&pulled.progress);
    assert_same_content(&run, from, to, &pulled.file_id, bytes);
    run.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_file_is_pulled_across_a_relay() {
    let bytes = 3 * MIB + 12_345;
    let (from, to) = (NodeId(0), NodeId(2));
    let scenario = scenario(3, wired_link(10_000_000), from, to, bytes);
    let mut run = spawn(&scenario, Some(NodeId(1)));
    let pulled = pull_until_done(&mut run, to, Duration::from_secs(300), |_, _| {}).await;
    assert_never_back(&pulled.progress);
    assert_same_content(&run, from, to, &pulled.file_id, bytes);
    run.shutdown().await;
}

/// The relay's edge to the recipient goes down in the middle of a file of
/// more than 100 MiB and comes back a minute later. The pull resumes at the
/// segment it stopped on: progress never goes back, some arrives on each
/// side of the break, and the bytes match.
#[tokio::test(start_paused = true)]
async fn a_large_pull_resumes_after_the_relay_edge_breaks() {
    let bytes = 100 * MIB + 54_321;
    let (from, to) = (NodeId(0), NodeId(2));
    let link = wired_link(10_000_000);
    let scenario = scenario(3, link, from, to, bytes);
    let mut run = spawn(&scenario, Some(NodeId(1)));
    let net = run.net.clone();
    let down_for = Duration::from_secs(60);
    let mut cut_at = None;
    let mut back_at_ms = None;
    let pulled = pull_until_done(&mut run, to, Duration::from_secs(3_600), |run, received| {
        if cut_at.is_none() && received >= 40 * MIB {
            cut_at = Some(received);
            back_at_ms = Some(run.net.now_ms() + down_for.as_millis() as u64);
            run.net.disconnect(NodeId(1), to);
            let net = net.clone();
            tokio::spawn(async move {
                tokio::time::sleep(down_for).await;
                net.connect(NodeId(1), to, link);
            });
        }
    })
    .await;
    let cut_at = cut_at.expect("the edge broke mid-file");
    assert!(cut_at < bytes, "the break came before the end");
    assert_never_back(&pulled.progress);
    let after = pulled.progress.iter().filter(|&&r| r > cut_at).count();
    assert!(after > 0, "progress after the break: {:?}", pulled.progress);
    assert_same_content(&run, from, to, &pulled.file_id, bytes);
    run.shutdown().await;
}

/// TASK-345: the Link is bound to the direct wire, and the wire goes down
/// for good in the middle of the file. The relay beside it is the only way
/// left; the pull goes on there without a stall and ends whole. The arm the
/// binding must not break: losing the bound peer sends the Link's traffic to
/// every neighbour again, and the peer's answer binds the relay.
#[tokio::test(start_paused = true)]
async fn a_pull_goes_on_by_the_relay_when_the_bound_wire_breaks() {
    let bytes = 16 * MIB + 12_345;
    let (from, to) = (NodeId(0), NodeId(2));
    let mut scenario = scenario(3, wired_link(10_000_000), from, to, bytes);
    scenario.topology = Topology::Ring;
    let mut run = spawn(&scenario, Some(NodeId(1)));
    let mut cut_at = None;
    let pulled = pull_until_done(&mut run, to, Duration::from_secs(3_600), |run, received| {
        if cut_at.is_none() && received >= 4 * MIB {
            cut_at = Some(received);
            run.net.disconnect(from, to);
        }
    })
    .await;
    let cut_at = cut_at.expect("the wire broke mid-file");
    assert!(cut_at < bytes, "the break came before the end");
    assert_never_back(&pulled.progress);
    let after = pulled.progress.iter().filter(|&&r| r > cut_at).count();
    assert!(after > 0, "progress after the break: {:?}", pulled.progress);
    // The pull did not stop: without the fallback the Link stays bound to
    // the dead wire, the pull sits out `PULL_STALL` and raises a new Link
    // (measured: a 153.6 s gap after the break against 3.1 s with it).
    let cut_idx = pulled
        .progress
        .iter()
        .position(|&r| r == cut_at)
        .expect("the cut is a progress event");
    let gap_after = pulled.progress_ms[cut_idx..]
        .windows(2)
        .map(|w| w[1] - w[0])
        .max()
        .expect("progress after the break");
    assert!(
        Duration::from_millis(gap_after) < min_node::file_pull::PULL_STALL,
        "the pull stalled after the break: {gap_after} ms between progress events"
    );
    // The arm went the way it names: some frame of the Link lost its bound
    // peer and went to every neighbour.
    let fell_back: u64 = [from, to]
        .iter()
        .map(|n| {
            let m = run.nodes[n.0 as usize].metrics.snapshot();
            m.link_tx_route_lost + m.link_tx_unrouted
        })
        .sum();
    assert!(fell_back > 0, "the Link fell back to every neighbour");
    assert_same_content(&run, from, to, &pulled.file_id, bytes);
    run.shutdown().await;
}

/// A link so slow that one segment takes longer than `PULL_STALL` to cross:
/// the pull is alive while parts arrive, so it is not taken for stalled
/// and restarted on every segment.
#[tokio::test(start_paused = true)]
async fn a_slow_segment_is_not_taken_for_a_stall() {
    let bytes = 3 * MIB / 2;
    let (from, to) = (NodeId(0), NodeId(1));
    let link = wired_link(40_000);
    let segment_secs = (15 * 64 * 1024 * 8) / link.bandwidth_bps;
    assert!(
        Duration::from_secs(segment_secs) > min_node::file_pull::PULL_STALL,
        "the scene is about a segment slower than the stall bound"
    );
    let mut scenario = scenario(2, link, from, to, bytes);
    // A shared medium, so the band is a queue: per-edge bandwidth alone
    // delays each packet but carries any number of them at once.
    scenario.medium = Some(min_sim::MediumModel {
        bitrate_bps: link.bandwidth_bps,
        ..min_sim::MediumModel::preset_ble()
    });
    let mut run = spawn(&scenario, None);
    let pulled = pull_until_done(&mut run, to, Duration::from_secs(3_600), |_, _| {}).await;
    let first_segment_ms = pulled.progress_ms[0] - SEND_AT_MS;
    assert!(
        Duration::from_millis(first_segment_ms) > min_node::file_pull::PULL_STALL,
        "the first segment took {first_segment_ms} ms"
    );
    assert_never_back(&pulled.progress);
    assert_same_content(&run, from, to, &pulled.file_id, bytes);
    run.shutdown().await;
}

/// TASK-420 (item 6): **a sender gone silent mid-file reads as waiting**.
/// The wire breaks for good right after the first segment is written; the
/// recipient's Link to the sender is left with nobody behind it. The
/// bubble must not stand on its last progress: the pull is taken for
/// stalled within `PULL_STALL` and the bubble is told it waits.
#[tokio::test(start_paused = true)]
async fn a_sender_gone_silent_reads_as_waiting() {
    let bytes = 3 * MIB;
    let (from, to) = (NodeId(0), NodeId(1));
    let link = wired_link(1_000_000);
    let scenario = scenario(2, link, from, to, bytes);
    let mut run = spawn(&scenario, None);
    let mut cut_ms = None;
    let mut waiting_ms = None;
    let drive = async {
        loop {
            let Some((node, at_ms, ev)) = run.next_event().await else {
                panic!("the run's events closed before the pull was told anything");
            };
            let NodeEvent::FileTransfer { file_id, status } = ev else {
                continue;
            };
            assert_eq!(node, to, "only the recipient pulls: {status:?}");
            match status {
                FileTransferStatus::AskToDownload | FileTransferStatus::AskSlow { .. } => {
                    run.nodes[to.0 as usize]
                        .cmd_tx
                        .send(NodeCommand::FileDownload {
                            file_id,
                            accept_slow: true,
                        })
                        .await
                        .expect("recipient alive");
                }
                FileTransferStatus::Progress { received, .. }
                    if cut_ms.is_none() && received % SEGMENT_PLAIN == 0 =>
                {
                    run.net.disconnect(from, to);
                    cut_ms = Some(at_ms);
                }
                FileTransferStatus::Waiting { .. } if cut_ms.is_some() => {
                    waiting_ms = Some(at_ms);
                    break;
                }
                FileTransferStatus::Done => panic!("the file crossed a dead wire"),
                FileTransferStatus::Refused { reason } => panic!("refused: {reason:?}"),
                _ => {}
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(900), drive)
        .await
        .expect("the silent sender is told before the deadline");
    let cut_ms = cut_ms.expect("the wire broke after the first segment");
    let waiting_ms = waiting_ms.expect("the bubble is told it waits");
    let silent_ms = waiting_ms - cut_ms;
    println!("silent sender: cut at {cut_ms} ms, waiting {silent_ms} ms later");
    assert!(
        Duration::from_millis(silent_ms)
            <= min_node::file_pull::PULL_STALL + Duration::from_secs(5),
        "the bubble stood on its last progress for {silent_ms} ms"
    );
    run.shutdown().await;
}

/// The recipient's node restarts in the middle of a file: what it held in
/// memory is gone, and the pull resumes from the segment its store kept.
#[tokio::test(start_paused = true)]
async fn a_pull_resumes_from_the_store_after_the_recipient_restarts() {
    let bytes = 24 * MIB + 777;
    let (from, to) = (NodeId(0), NodeId(1));
    // TASK-354: in the middle of the file. With the Link at the TCP MTU
    // (4096) the whole file crosses in about 12 s after the send, so a
    // restart 15 s in came after `Done` and resumed nothing.
    let restart_at_ms = SEND_AT_MS + 5_000;
    let mut scenario = scenario(2, wired_link(10_000_000), from, to, bytes);
    scenario.schedule.push(ScheduledEvent {
        at_ms: restart_at_ms,
        action: ScheduledAction::NodeRestart {
            id: to,
            forget_pairs: false,
            forget_prekeys: false,
            backup_prekeys: false,
            restore_prekeys: false,
        },
    });
    let mut run = spawn(&scenario, None);
    let pulled = pull_until_done(&mut run, to, Duration::from_secs(3_600), |_, _| {}).await;
    let before = pulled
        .progress_ms
        .iter()
        .filter(|&&ms| ms < restart_at_ms)
        .count();
    let after = pulled.progress.len() - before;
    assert!(
        before > 0 && after > 0,
        "progress on both sides of the restart: {:?}",
        pulled.progress_ms
    );
    assert_never_back(&pulled.progress);
    assert_same_content(&run, from, to, &pulled.file_id, bytes);
    run.shutdown().await;
}

/// One pull of `bytes` from `from` to `to`; returns the Resource parts the
/// whole network put on the air, after checking the content arrived whole.
async fn parts_on_air(
    nodes: u32,
    to: NodeId,
    relay: Option<NodeId>,
    topology: Topology,
    dup_p: f64,
    bytes: u64,
) -> u64 {
    let from = NodeId(0);
    let mut link = wired_link(10_000_000);
    link.dup_p = dup_p;
    let mut scenario = scenario(nodes, link, from, to, bytes);
    scenario.topology = topology;
    let mut run = spawn(&scenario, relay);
    let pulled = pull_until_done(&mut run, to, Duration::from_secs(600), |_, _| {}).await;
    assert_same_content(&run, from, to, &pulled.file_id, bytes);
    let parts = run
        .net
        .report()
        .tx_by_ctx
        .get(&PktCtx::ResourcePart)
        .copied()
        .unwrap_or(0);
    run.shutdown().await;
    parts
}

/// TASK-340: a second path between the peers does not multiply the
/// transfer. With Wi-Fi and a TCP relay both up, every Link packet arrives
/// twice; a copy of a REQ made the sender send its window again, the copies
/// of that window cascaded, and on the stand the pull stalled on its first
/// segment. This arm doubles every packet on one wire and counts the
/// Resource parts on the air against the same wire without copies.
#[tokio::test(start_paused = true)]
async fn every_packet_twice_does_not_multiply_the_transfer() {
    let bytes = 16 * MIB + 12_345;
    let one_wire = parts_on_air(2, NodeId(1), None, Topology::Line, 0.0, bytes).await;
    let doubled = parts_on_air(2, NodeId(1), None, Topology::Line, 1.0, bytes).await;
    assert!(one_wire > 0, "the transfer went by Resource");
    assert!(
        doubled * 10 <= one_wire * 11,
        "every packet twice: {doubled} parts against {one_wire} over one wire"
    );
}

/// TASK-340, the stand's shape: a direct wire plus a relay, so each packet
/// arrives by two routes with different delays. TASK-345: counted against
/// the direct wire alone. The Link's parts go to its peer, so the relay
/// beside the wire carries none of them; before, the sender gave every part
/// to the relay as well, and the transfer cost twice the wire.
///
/// TASK-362: 2026-10-16 on `a7413bc6` the triangle put 40 666 parts on the air,
/// as many as the wire alone; with Link traffic broadcast again (TASK-345 out)
/// 81 332. Re-measure: `cargo nextest run -p min-sim
/// --no-capture -E 'test(a_wire_beside_a_relay_does_not_multiply_the_transfer)'`.
#[tokio::test(start_paused = true)]
async fn a_wire_beside_a_relay_does_not_multiply_the_transfer() {
    let bytes = 16 * MIB + 12_345;
    let one_wire = parts_on_air(2, NodeId(1), None, Topology::Line, 0.0, bytes).await;
    let triangle = parts_on_air(3, NodeId(2), Some(NodeId(1)), Topology::Ring, 0.0, bytes).await;
    println!("wire plus relay: {triangle} parts against {one_wire} over the wire alone");
    assert!(one_wire > 0, "the transfer went by Resource");
    assert!(
        triangle * 10 <= one_wire * 11,
        "wire plus relay: {triangle} parts against {one_wire} over the wire alone"
    );
}

/// TASK-347: in a ring of five every node but the ends a relay, the Link
/// request floods both arms, and before TASK-345 the Link's traffic then
/// went down every arm it had crossed: three relays forwarded each part
/// where one path needs one. The parts must keep to a single arm.
#[tokio::test(start_paused = true)]
async fn a_part_crosses_a_ring_by_one_arm() {
    let (from, to) = (NodeId(0), NodeId(2));
    let bytes = 2 * MIB + 12_345;
    let mut scenario = scenario(5, wired_link(10_000_000), from, to, bytes);
    scenario.topology = Topology::Ring;
    let config_fn = move |id: NodeId| config(id != from && id != to);
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    let (trace_tx, mut trace_rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
    run.set_trace(trace_tx);
    let pulled = pull_until_done(&mut run, to, Duration::from_secs(600), |_, _| {}).await;
    assert_same_content(&run, from, to, &pulled.file_id, bytes);
    run.shutdown().await;

    // The short arm is 0—1—2, the long one 0—4—3—2.
    let (mut short, mut long) = (0u64, 0u64);
    while let Ok(record) = trace_rx.try_recv() {
        let TraceEvent::Pkt { from, to, ctx, .. } = record.event else {
            continue;
        };
        if ctx != Some(PktCtx::ResourcePart) {
            continue;
        }
        match (from.min(to), from.max(to)) {
            (0, 1) | (1, 2) => short += 1,
            _ => long += 1,
        }
    }
    assert!(short + long > 0, "the transfer went by Resource");
    assert_eq!(
        short.min(long),
        0,
        "parts on both arms: short {short}, long {long}"
    );
}

/// TASK-362: ceiling of the wire bytes per 10 000 bytes of file in the scene
/// below, announces and path responses excluded. Measured 2026-10-16 on
/// `a7413bc6`: 3 742 271 B for 3 158 073 B (11 850), the same on three runs.
/// The margin (≈6 KB) is under the second Link and upgrade TASK-349 removed
/// (≈17 KB).
///
/// Re-measure: `cargo nextest run -p min-sim --no-capture -E
/// 'test(a_pull_rides_the_chat_link_the_recipient_raised)'` prints the bytes.
const PULL_WIRE_PER_10K_FILE_CEILING: u64 = 11_870;

/// TASK-349: the recipient wrote to the sender first, so its chat Link to the
/// sender's `lxmf.delivery` is up and upgraded when the file arrives. The
/// pull goes to the same destination and rides that Link: no second Link,
/// no second upgrade (≈17 KB a file before).
#[tokio::test(start_paused = true)]
async fn a_pull_rides_the_chat_link_the_recipient_raised() {
    let (from, to) = (NodeId(0), NodeId(1));
    let bytes = 3 * MIB + 12_345;
    let mut scenario = scenario(2, wired_link(10_000_000), from, to, bytes);
    scenario.known_peers = vec![
        KnownPeer {
            who: from,
            peer: to,
        },
        KnownPeer {
            who: to,
            peer: from,
        },
    ];
    scenario.schedule.push(ScheduledEvent {
        at_ms: SEND_AT_MS / 3,
        action: ScheduledAction::Send {
            who: to,
            to: from,
            payload_bytes: 64,
        },
    });
    let mut run = spawn(&scenario, None);
    let pulled = pull_until_done(&mut run, to, Duration::from_secs(300), |_, _| {}).await;
    assert_same_content(&run, from, to, &pulled.file_id, bytes);
    let recipient = run.nodes[to.0 as usize].metrics.snapshot();
    let wire = bytes_beside_announces(&run);
    run.shutdown().await;
    println!("pull over the chat Link: {wire} B on the wire for {bytes} B of file");
    assert!(
        wire * 10_000 <= bytes * PULL_WIRE_PER_10K_FILE_CEILING,
        "{wire} B on the wire for {bytes} B of file, ceiling \
         {PULL_WIRE_PER_10K_FILE_CEILING} per 10 000: a second Link and upgrade \
         is the known way (TASK-349)"
    );
    assert_eq!(
        (
            recipient.link_pq_upgrade_started,
            recipient.client_link_reused
        ),
        (1, 1),
        "the recipient upgraded its chat Link alone, and the pull rode it"
    );
}

/// TASK-869: the recipient's chat Link to the sender is up, the sender
/// restarts and comes back with a Link of its own, over which the reference
/// arrives. The pull must not ride the Link the sender has forgotten: at a
/// round trip of 0.4 s that one is found dead only minutes later.
#[tokio::test(start_paused = true)]
async fn a_pull_after_the_sender_restarted_does_not_wait_on_its_old_link() {
    let (from, to) = (NodeId(0), NodeId(1));
    let bytes = 256 * 1024;
    let mut link = wired_link(10_000_000);
    link.latency_ms = 200;
    let mut scenario = scenario(2, link, from, to, bytes);
    scenario.schedule.push(ScheduledEvent {
        at_ms: SEND_AT_MS / 3,
        action: ScheduledAction::Send {
            who: to,
            to: from,
            payload_bytes: 64,
        },
    });
    scenario.schedule.push(ScheduledEvent {
        at_ms: SEND_AT_MS - 3_000,
        action: ScheduledAction::NodeRestart {
            id: from,
            forget_pairs: false,
            forget_prekeys: false,
            backup_prekeys: false,
            restore_prekeys: false,
        },
    });
    scenario.schedule.sort_by_key(|event| event.at_ms);
    let mut run = spawn(&scenario, None);
    let pulled = pull_until_done(&mut run, to, Duration::from_secs(900), |_, _| {}).await;
    let took_ms = run.net.now_ms() - SEND_AT_MS;
    let recipient = run.nodes[to.0 as usize].metrics.snapshot();
    assert_same_content(&run, from, to, &pulled.file_id, bytes);
    run.shutdown().await;
    println!(
        "TASK-869: done {took_ms} ms after the send, upgrades {}, reused {}",
        recipient.link_pq_upgrade_started, recipient.client_link_reused
    );
    assert!(took_ms < 30_000, "the file took {took_ms} ms");
}

/// Bytes of every transmission of the run, each counted once, announces and
/// path responses excluded.
fn bytes_beside_announces(run: &SimRun) -> u64 {
    run.net
        .report()
        .tx_bytes_by_ctx
        .iter()
        .filter(|(ctx, _)| !matches!(ctx, PktCtx::Announce | PktCtx::PathResponse))
        .map(|(_, bytes)| bytes)
        .sum()
}

/// TASK-355: a file under the auto-download threshold starts to download
/// when its reference arrives, not at the recipient's next outbox tick. The
/// recipient's tick is a minute, so a pull that waits for it shows a
/// delay of tens of seconds.
#[tokio::test(start_paused = true)]
async fn an_auto_download_starts_when_the_reference_arrives() {
    let (from, to) = (NodeId(0), NodeId(1));
    let bytes = 256 * 1024;
    let scenario = scenario(2, wired_link(10_000_000), from, to, bytes);
    let config_fn = move |id: NodeId| {
        let mut c = config(false);
        if id == to {
            c.outbox.tick_interval_secs = 60;
        }
        c
    };
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    let mut referenced_ms = None;
    let first_segment_ms = tokio::time::timeout(Duration::from_secs(900), async {
        loop {
            let Some((node, at_ms, ev)) = run.next_event().await else {
                panic!("the run's events closed before the first segment");
            };
            if node != to {
                continue;
            }
            match ev {
                NodeEvent::LxmfReceived {
                    file_id: Some(_), ..
                } => referenced_ms = Some(at_ms),
                NodeEvent::FileTransfer {
                    status: FileTransferStatus::Done,
                    ..
                } => break at_ms,
                // TASK-420: a segment written, not one still crossing.
                NodeEvent::FileTransfer {
                    status: FileTransferStatus::Progress { received, .. },
                    ..
                } if received % SEGMENT_PLAIN == 0 => break at_ms,
                _ => {}
            }
        }
    })
    .await
    .expect("a segment arrives before the deadline");
    run.shutdown().await;
    let referenced_ms = referenced_ms.expect("the reference arrived before its first segment");
    let wait_ms = first_segment_ms - referenced_ms;
    assert!(
        wait_ms < 5_000,
        "the first segment came {wait_ms} ms after the reference"
    );
}
