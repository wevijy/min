// SPDX-License-Identifier: Apache-2.0
//! TASK-693: a file pull resumes after the recipient restarts, and the rest
//! of the file crosses a Link of another MTU than the one it began on.
//!
//! The scene of `file_pull_sim::a_pull_resumes_from_the_store_after_the_recipient_restarts`
//! with the edge between the two nodes swapped at the restart: a wire
//! (the Link settles at the TCP MTU, 4096) for a narrow one (the Reticulum
//! floor, 500), or the other way round. The store keeps whole segments of
//! sealed chunks, not Resource parts, so what was written before the restart
//! must neither be lost nor cross again at the new part size.
//!
//! Each scene measures, rather than reads off the code:
//! - **the MTU of each Link**: the longest Resource part on the wire before
//!   the restart and after the new Link was requested; a part at MTU `m` is
//!   longer than `link_mdu_for(m)` and no longer than `m`, two ranges that
//!   do not meet for 500 and 4096;
//! - **where the pull resumed**: the bytes the recipient's store held when
//!   its pull tried again (`Connecting`), against what it was told it held
//!   before the restart;
//! - **what the sender served after the restart**: the segments the
//!   recipient asked for (`FilePeerProgress` at each request): every
//!   missing segment, none the store held;
//! - **what crossed after the restart**: the Resource parts from the sender
//!   after the restart, against what the missing bytes cost at the new MTU
//!   in a run of the same edge without a restart; one stored segment sent
//!   again is a segment more than that;
//! - **the content**: byte for byte against the sender's store, and its
//!   SHA-256 against the hash the sender declared.

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_node::config::Config;
use min_node::events::FileTransferStatus;
use min_node::{NodeCommand, NodeEvent};
use min_packet::mtu::link_mdu_for;
use min_sim::trace::{TraceEvent, TraceRecord};
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, PktCtx, Scenario,
    ScheduledAction, ScheduledEvent, SimRun, SpawnArgs, Topology, Workload,
};
use min_store::files::{TransferState, FILE_READ_MAX};
use min_transport::interface_kind::{BLE_LINK_MTU, TCP_LINK_MTU};

const MIB: u64 = 1 << 20;

/// The moment the file goes: announces have converged by then.
const SEND_AT_MS: u64 = 15_000;

/// Not a whole number of segments, so the last one is short.
const FILE_BYTES: u64 = 16 * MIB + 777;

/// Plaintext bytes of a whole segment, at the chunk the harness seals with
/// (`min_crypto::file_seal::FILE_CHUNK_LEN`, 64 KiB).
const SEGMENT_PLAIN: u64 = min_node::file_pull::SEGMENT_CHUNKS * 64 * 1024;

/// The nodes run as the app does (TASK-592), as in `file_pull_sim`.
fn config() -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
    c.announce.personal = false;
    c.announce.answers_permanent = false;
    c.outbox.tick_interval_secs = 1;
    c
}

/// A wire: the Link settles at the TCP MTU.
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

/// A narrow radio without loss: at or under 1 Mbit/s
/// (`min_sim` `NARROW_RADIO_BPS`) the Link settles at the Reticulum floor
/// (`LinkModel::link_mtu_ceiling`), as on BLE. No loss, so every part
/// after the restart is one the pull asked for, not a repair.
fn narrow_link() -> LinkModel {
    LinkModel {
        bandwidth_bps: 900_000,
        ..wired_link()
    }
}

/// The restart of a scene: when, and the edge the rest of the file crosses.
#[derive(Debug, Clone, Copy)]
struct Restart {
    at_ms: u64,
    onto: LinkModel,
}

/// Two nodes on one edge of `before`; at the restart the edge becomes its
/// `onto` and the recipient restarts. Without one, the reference run.
fn scenario(before: LinkModel, restart: Option<Restart>) -> Scenario {
    let (from, to) = (NodeId(0), NodeId(1));
    let mut schedule = vec![ScheduledEvent {
        at_ms: SEND_AT_MS,
        action: ScheduledAction::SendFile {
            who: from,
            to,
            bytes: FILE_BYTES,
        },
    }];
    if let Some(Restart {
        at_ms: restart_at_ms,
        onto: after,
    }) = restart
    {
        schedule.extend([
            ScheduledEvent {
                at_ms: restart_at_ms,
                action: ScheduledAction::LinkDown { a: from, b: to },
            },
            ScheduledEvent {
                at_ms: restart_at_ms,
                action: ScheduledAction::LinkUp {
                    a: from,
                    b: to,
                    link: after,
                },
            },
            ScheduledEvent {
                at_ms: restart_at_ms,
                action: ScheduledAction::NodeRestart {
                    id: to,
                    forget_pairs: false,
                    forget_prekeys: false,
                    backup_prekeys: false,
                    restore_prekeys: false,
                },
            },
        ]);
    }
    Scenario {
        seed: 693,
        nodes: 2,
        topology: Topology::Line,
        default_link: before,
        link_overrides: Vec::new(),
        schedule,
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

/// Resource parts the sender put on the edge to the recipient in a span.
#[derive(Debug, Default, Clone, Copy)]
struct Parts {
    count: u64,
    wire: u64,
    longest: u64,
}

impl Parts {
    fn add(&mut self, bytes: u64) {
        self.count += 1;
        self.wire += bytes;
        self.longest = self.longest.max(bytes);
    }
}

/// What one scene measured.
#[derive(Debug, Default)]
struct Resumed {
    /// `received` of each written segment the recipient told, with its ms.
    progress: Vec<(u64, u64)>,
    /// The bytes the recipient's store held at its first try after the
    /// restart (`Connecting`).
    resumed_from: Option<u64>,
    /// `received` of every `FilePeerProgress` the sender told after the
    /// restart: at each segment request, the bytes the recipient held.
    served_after: Vec<u64>,
    /// Parts before the restart.
    before: Parts,
    /// Parts from the restart to the end, stragglers of the old Link included.
    after: Parts,
    /// Parts from the recipient's first Link request after the restart.
    new_link: Parts,
    /// TASK-793: the old Link's last part sent again after the new Link was
    /// requested: the sender knocks for the proof of a Resource the
    /// restarted recipient forgot. Not a part of the new Link. Told apart
    /// as a part as long as the old Link's last one and longer than any the
    /// new Link has sent so far; a new Link's own segment tail of the same
    /// length comes after its full parts, so it stays the new Link's.
    old_knocks: Parts,
}

impl Resumed {
    /// The last written segment the recipient told before the restart.
    fn held_before(&self, restart_at_ms: u64) -> u64 {
        self.progress
            .iter()
            .filter(|(ms, _)| *ms < restart_at_ms)
            .map(|(_, r)| *r)
            .max()
            .unwrap_or(0)
    }
}

/// Run the scene to `Done` and measure it. Without a restart every part
/// counts as `before`.
async fn run_scene(before: LinkModel, restart: Option<Restart>) -> Resumed {
    let (from, to) = (NodeId(0), NodeId(1));
    let restart_at_ms = restart.map_or(u64::MAX, |r| r.at_ms);
    let scenario = scenario(before, restart);
    let config_fn = |_: NodeId| config();
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    let (trace_tx, mut trace_rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
    run.set_trace(trace_tx);
    let mut m = Resumed::default();
    let mut file_id = None;
    let drive = async {
        loop {
            let Some((node, at_ms, ev)) = run.next_event().await else {
                panic!("the run's events closed before the file was done");
            };
            match ev {
                NodeEvent::FilePeerProgress { received, .. } if at_ms >= restart_at_ms => {
                    assert_eq!(node, from, "only the sender serves");
                    m.served_after.push(received);
                }
                NodeEvent::FileTransfer {
                    file_id: id,
                    status,
                } => {
                    assert_eq!(node, to, "only the recipient pulls: {status:?}");
                    file_id = Some(id);
                    match status {
                        FileTransferStatus::AskToDownload | FileTransferStatus::AskSlow { .. } => {
                            run.nodes[to.0 as usize]
                                .cmd_tx
                                .send(NodeCommand::FileDownload {
                                    file_id: id,
                                    accept_slow: true,
                                })
                                .await
                                .expect("recipient alive");
                        }
                        FileTransferStatus::Connecting { received, .. }
                            if at_ms >= restart_at_ms && m.resumed_from.is_none() =>
                        {
                            m.resumed_from = Some(received);
                        }
                        FileTransferStatus::Progress { received, .. }
                            if received % SEGMENT_PLAIN == 0 =>
                        {
                            m.progress.push((at_ms, received));
                        }
                        FileTransferStatus::Done => break,
                        FileTransferStatus::Refused { reason } => panic!("refused: {reason:?}"),
                        _ => {}
                    }
                }
                _ => {}
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(3_600), drive)
        .await
        .expect("the file is done before the deadline");
    let file_id = file_id.expect("the recipient was told of the file");
    assert_same_content(&run, from, to, &file_id);
    let [tx, rx] = [from, to].map(|n| run.nodes[n.0 as usize].metrics.snapshot());
    run.shutdown().await;
    println!(
        "resource repairs: sender retransmits {}, recipient re-requests on timeout {}",
        tx.resource_retransmits, rx.resource_rx_timeout_requests
    );

    let mut new_link_at = None;
    let mut old_last_part = None;
    while let Ok(record) = trace_rx.try_recv() {
        let TraceEvent::Pkt {
            from: tx,
            to: rx,
            bytes,
            ctx,
            ..
        } = record.event
        else {
            continue;
        };
        if record.t >= restart_at_ms
            && new_link_at.is_none()
            && (tx, rx) == (to.0, from.0)
            && ctx == Some(PktCtx::LinkRequest)
        {
            new_link_at = Some(record.t);
        }
        if (tx, rx) != (from.0, to.0) || ctx != Some(PktCtx::ResourcePart) {
            continue;
        }
        if record.t < restart_at_ms {
            m.before.add(bytes);
            old_last_part = Some(bytes);
        } else {
            m.after.add(bytes);
            if new_link_at.is_none() {
                old_last_part = Some(bytes);
            } else if old_last_part == Some(bytes) && bytes > m.new_link.longest {
                m.old_knocks.add(bytes);
            } else {
                m.new_link.add(bytes);
            }
        }
    }
    println!(
        "restart at {restart_at_ms} ms, new Link requested at {new_link_at:?} ms; \
         progress {:?}; resumed from {:?}; served after {:?}; \
         parts before {:?}; after {:?}; on the new Link {:?}; the old Link's knocks {:?}",
        m.progress, m.resumed_from, m.served_after, m.before, m.after, m.new_link, m.old_knocks
    );
    m
}

/// The recipient holds what the sender sealed, byte for byte; its SHA-256
/// is the hash the sender declared; nothing half-pulled is left.
fn assert_same_content(run: &SimRun, from: NodeId, to: NodeId, file_id: &[u8; 32]) {
    let sender = run.open_store(from).expect("durable").expect("open");
    let recipient = run.open_store(to).expect("durable").expect("open");
    let info = recipient.file_info(file_id).unwrap().expect("reference");
    assert_eq!(info.size, FILE_BYTES);
    let declared = sender.file_info(file_id).unwrap().expect("own file");
    assert_eq!(info.content_hash, declared.content_hash);
    let mut whole = Vec::with_capacity(FILE_BYTES as usize);
    let mut offset = 0;
    while offset < FILE_BYTES {
        let len = FILE_READ_MAX.min(FILE_BYTES - offset);
        let want = sender.file_read(file_id, offset, len).unwrap();
        let got = recipient.file_read(file_id, offset, len).unwrap();
        assert!(
            got == want,
            "content differs in [{offset}, {})",
            offset + len
        );
        whole.extend_from_slice(&got);
        offset += len;
    }
    assert_eq!(
        min_identity::full_hash(&whole),
        declared.content_hash,
        "the pulled plaintext hashes to the declared hash"
    );
    let row = recipient.file_transfer(file_id).unwrap().expect("pull row");
    assert_eq!(row.state, TransferState::Done);
    let dir = recipient.files_dir().unwrap();
    assert!(!min_store::files::pulling_file_path(&dir, file_id).exists());
    assert!(sender.file_transfer(file_id).unwrap().is_none());
}

/// A Link at `mtu` put these parts on the wire: the longest is longer than
/// the payload a part of that MTU carries and no longer than the MTU.
fn assert_settled(parts: &Parts, mtu: u32, which: &str) {
    let floor = link_mdu_for(mtu as usize) as u64;
    assert!(
        parts.count > 0 && floor < parts.longest && parts.longest <= u64::from(mtu),
        "{which}: longest part {} B over {} parts, not a Link at MTU {mtu}",
        parts.longest,
        parts.count
    );
}

/// The checks every scene shares: the pull resumed where the store stood,
/// asked nothing it held, and what crossed after the restart is what was
/// missing. `whole` is the reference: every part of the same file pulled
/// over the post-restart edge without a restart.
fn assert_resumed_without_resend(m: &Resumed, restart_at_ms: u64, whole: &Parts) {
    let held = m.held_before(restart_at_ms);
    let resumed_from = m
        .resumed_from
        .expect("the pull tried again after the restart");
    // The scene is about a break in the middle: enough on each side that
    // one segment sent again could not hide in the margin below.
    assert!(
        held >= 2 * SEGMENT_PLAIN && FILE_BYTES - held >= 2 * SEGMENT_PLAIN,
        "the restart came mid-file: {held} of {FILE_BYTES} B held"
    );
    // The store kept every segment the recipient was told was written.
    assert!(
        resumed_from >= held,
        "resumed from {resumed_from} B, told {held} B before the restart"
    );
    // The sender was asked, after the restart, for every missing segment
    // and for no segment the store held. A request tells the bytes before
    // its segment, a multiple of `SEGMENT_PLAIN`; a window's request inside
    // a segment never is one (`file_pull::received_at`).
    let asked: std::collections::BTreeSet<u64> = m
        .served_after
        .iter()
        .copied()
        .filter(|r| r % SEGMENT_PLAIN == 0)
        .collect();
    let missing_segments: std::collections::BTreeSet<u64> = (resumed_from / SEGMENT_PLAIN
        ..FILE_BYTES.div_ceil(SEGMENT_PLAIN))
        .map(|s| s * SEGMENT_PLAIN)
        .collect();
    assert_eq!(
        asked, missing_segments,
        "segments asked after the restart, resumed from {resumed_from} B"
    );
    // What crossed after the restart costs what the missing bytes cost on
    // that edge in the reference run, prorated by bytes; the margin is half
    // a segment, which holds the old Link's last window and the short last
    // segment. One stored segment sent again would be a whole segment more.
    let missing = FILE_BYTES - resumed_from;
    let budget = |plain: u64| whole.wire * plain / FILE_BYTES;
    println!(
        "after the restart: {} B of parts on the wire for {missing} B missing; \
         the reference prices the missing bytes at {} B and a segment at {} B",
        m.after.wire,
        budget(missing),
        budget(SEGMENT_PLAIN)
    );
    assert!(
        m.after.wire >= missing,
        "{} B of parts after the restart for {missing} B missing",
        m.after.wire
    );
    assert!(
        m.after.wire < budget(missing + SEGMENT_PLAIN / 2),
        "{} B of parts after the restart, {} B for the {missing} B missing: \
         stored data crossed again",
        m.after.wire,
        budget(missing)
    );
    // As `file_pull_sim` asks of a restart: progress on both sides of it,
    // never back.
    assert!(
        m.progress.iter().any(|(ms, _)| *ms >= restart_at_ms),
        "progress after the restart: {:?}",
        m.progress
    );
    assert!(
        m.progress.windows(2).all(|w| w[0].1 <= w[1].1),
        "progress went back: {:?}",
        m.progress
    );
}

/// The reference: the parts of the whole file pulled over `link` alone.
async fn whole_file_over(link: LinkModel) -> Parts {
    run_scene(link, None).await.before
}

/// The file starts over a wire (Link MTU 4096); the recipient restarts and
/// the rest comes over a narrow edge (Link MTU 500).
#[tokio::test(start_paused = true)]
async fn a_pull_resumes_after_a_restart_onto_a_narrower_link() {
    let restart = Restart {
        at_ms: SEND_AT_MS + 5_000,
        onto: narrow_link(),
    };
    let m = run_scene(wired_link(), Some(restart)).await;
    assert_settled(&m.before, TCP_LINK_MTU, "before the restart");
    assert_settled(&m.new_link, BLE_LINK_MTU, "after the restart");
    let whole = whole_file_over(restart.onto).await;
    assert_settled(&whole, BLE_LINK_MTU, "the reference");
    assert_resumed_without_resend(&m, restart.at_ms, &whole);
}

/// The file starts over a narrow edge (Link MTU 500); the recipient
/// restarts and the rest comes over a wire (Link MTU 4096).
#[tokio::test(start_paused = true)]
async fn a_pull_resumes_after_a_restart_onto_a_wider_link() {
    // TASK-738: the narrow edge carries one part at a time, so a segment
    // lands every 11.8 s; the third by 36.3 s after the send (measured).
    let restart = Restart {
        at_ms: SEND_AT_MS + 40_000,
        onto: wired_link(),
    };
    let m = run_scene(narrow_link(), Some(restart)).await;
    assert_settled(&m.before, BLE_LINK_MTU, "before the restart");
    assert_settled(&m.new_link, TCP_LINK_MTU, "after the restart");
    let whole = whole_file_over(restart.onto).await;
    assert_settled(&whole, TCP_LINK_MTU, "the reference");
    assert_resumed_without_resend(&m, restart.at_ms, &whole);
}

/// Control: the same restart and the same swap of the edge, with the MTU
/// the same on both sides of it.
#[tokio::test(start_paused = true)]
async fn a_pull_resumes_after_a_restart_onto_a_link_of_the_same_mtu() {
    let restart = Restart {
        at_ms: SEND_AT_MS + 5_000,
        onto: wired_link(),
    };
    let m = run_scene(wired_link(), Some(restart)).await;
    assert_settled(&m.before, TCP_LINK_MTU, "before the restart");
    assert_settled(&m.new_link, TCP_LINK_MTU, "after the restart");
    let whole = whole_file_over(restart.onto).await;
    assert_resumed_without_resend(&m, restart.at_ms, &whole);
}
