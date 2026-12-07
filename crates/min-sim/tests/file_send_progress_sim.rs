// SPDX-License-Identifier: Apache-2.0
//! TASK-669: while a file is pulled, its sender's bubble shows how much the
//! recipient holds (`NodeEvent::FilePeerProgress`), and the recipient's own
//! bubble shows the same (`FileTransferStatus::Progress`). On two phones the
//! sender's line started late and trailed the recipient's.
//!
//! The scene records both series on one run, by the scene's clock, and
//! prints them: when each side first shows a share of the file, and by how
//! much the sender's figure trails the recipient's at each of its reports.

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_node::config::Config;
use min_node::events::FileTransferStatus;
use min_node::{NodeCommand, NodeEvent};
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, Scenario, ScheduledAction,
    ScheduledEvent, SpawnArgs, Topology, Workload,
};

/// The moment the file goes: announces have converged by then.
const SEND_AT_MS: u64 = 15_000;

/// A phone photo: a 12 MP JPEG runs 3–5 MB. Not a whole number of segments,
/// so the last one is short, as on a phone.
const FILE_BYTES: u64 = 4_000_000 + 12_345;

/// Plaintext bytes of a whole segment, at the chunk the harness seals with
/// (`min_crypto::file_seal::FILE_CHUNK_LEN`, 64 KiB).
const SEGMENT_PLAIN: u64 = min_node::file_pull::SEGMENT_CHUNKS * 64 * 1024;

/// One Resource window at its widest: `min_resource::consts::WINDOW_MAX`
/// parts (`WINDOW_MAX_FAST`, 75) of at most one Link SDU each. A part carries
/// fewer plaintext bytes than that (header, chunk tags), so the bound is
/// loose by the seal's overhead.
const WINDOW_PARTS: u64 = 75;
const WINDOW_BYTES: u64 = WINDOW_PARTS * min_packet::mtu::LINK_MDU as u64;

/// TASK-592: the nodes run as the app does.
fn config() -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
    c.announce.personal = false;
    c.announce.answers_permanent = false;
    c.outbox.tick_interval_secs = 1;
    c
}

fn scenario(from: NodeId, to: NodeId) -> Scenario {
    Scenario {
        seed: 669,
        nodes: 2,
        topology: Topology::Line,
        default_link: LinkModel {
            latency_ms: 10,
            bandwidth_bps: 10_000_000,
            loss: LossModel::Uniform { p: 0.0 },
            dup_p: 0.0,
            reorder_p: 0.0,
            mtu: 65_536,
            mtu_policy: MtuPolicy::Drop,
        },
        link_overrides: Vec::new(),
        schedule: vec![ScheduledEvent {
            at_ms: SEND_AT_MS,
            action: ScheduledAction::SendFile {
                who: from,
                to,
                bytes: FILE_BYTES,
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

/// Both sides' figures of one pull, `(scene ms, plaintext bytes held)`.
#[derive(Debug, Default)]
struct Series {
    /// The recipient's `FileTransferStatus::Progress`.
    recipient: Vec<(u64, u64)>,
    /// The sender's `FilePeerProgress`.
    sender: Vec<(u64, u64)>,
    /// The recipient's `Done`.
    done_ms: u64,
}

impl Series {
    /// The most the sender had told by `at_ms`; `None` before its first word.
    fn sender_at(&self, at_ms: u64) -> Option<u64> {
        self.sender
            .iter()
            .filter(|(ms, _)| *ms <= at_ms)
            .map(|(_, b)| *b)
            .max()
    }

    /// `(scene ms, recipient's figure, sender's figure)` at each of the
    /// recipient's reports.
    fn lags(&self) -> Vec<(u64, u64, Option<u64>)> {
        self.recipient
            .iter()
            .map(|&(ms, r)| (ms, r, self.sender_at(ms)))
            .collect()
    }

    fn print(&self) {
        let pct = |b: u64| b as f64 * 100.0 / FILE_BYTES as f64;
        let first = |v: &[(u64, u64)], nonzero: bool| {
            v.iter()
                .find(|(_, b)| !nonzero || *b > 0)
                .map(|(ms, _)| *ms)
        };
        println!(
            "file {FILE_BYTES} B, segment {SEGMENT_PLAIN} B, window bound {WINDOW_BYTES} B; \
             reports: recipient {}, sender {}; done at {} ms",
            self.recipient.len(),
            self.sender.len(),
            self.done_ms
        );
        println!(
            "first report: recipient {:?} ms (non-zero {:?}), sender {:?} ms (non-zero {:?})",
            first(&self.recipient, false),
            first(&self.recipient, true),
            first(&self.sender, false),
            first(&self.sender, true),
        );
        let mut worst = 0u64;
        for (ms, r, s) in self.lags() {
            let lag = r.saturating_sub(s.unwrap_or(0));
            worst = worst.max(lag);
            println!(
                "  t={ms:>6} ms  recipient {:>5.1}%  sender {:>5}  lag {lag:>8} B",
                pct(r),
                s.map_or_else(|| "—".to_string(), |s| format!("{:.1}%", pct(s))),
            );
        }
        println!(
            "worst lag {worst} B = {:.1}% of the file, {:.1} windows",
            pct(worst),
            worst as f64 / WINDOW_BYTES as f64
        );
    }
}

/// Drive one pull to its end and record both sides' figures.
async fn record() -> Series {
    let (from, to) = (NodeId(0), NodeId(1));
    let scenario = scenario(from, to);
    let config_fn = |_: NodeId| config();
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    let mut series = Series::default();
    let drive = async {
        loop {
            let Some((node, at_ms, ev)) = run.next_event().await else {
                panic!("the run's events closed before the file was done");
            };
            match ev {
                NodeEvent::FilePeerProgress { received, .. } => {
                    assert_eq!(node, from, "only the sender is told of the peer");
                    series.sender.push((at_ms, received));
                }
                NodeEvent::FileTransfer { file_id, status } => {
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
                        FileTransferStatus::Progress { received, .. } => {
                            series.recipient.push((at_ms, received));
                        }
                        FileTransferStatus::Done => {
                            series.done_ms = at_ms;
                            break;
                        }
                        FileTransferStatus::Refused { reason } => panic!("refused: {reason:?}"),
                        FileTransferStatus::Connecting { .. }
                        | FileTransferStatus::Queued { .. }
                        | FileTransferStatus::Waiting { .. } => {}
                    }
                }
                _ => {}
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(600), drive)
        .await
        .expect("the file is done before the deadline");
    run.shutdown().await;
    series
}

/// TASK-669 AC#2: the sender's figure moves from the first segment on, and
/// at every report of the recipient it trails it by no more than one
/// Resource window.
#[tokio::test(start_paused = true)]
async fn sender_progress_starts_with_the_transfer() {
    let series = record().await;
    series.print();
    assert!(
        !series.recipient.is_empty(),
        "the recipient reported nothing: the scene measured nothing"
    );
    let first_written = series
        .recipient
        .iter()
        .find(|(_, b)| *b > 0 && b % SEGMENT_PLAIN == 0)
        .map(|(ms, _)| *ms)
        .unwrap_or(series.done_ms);
    let sender_moved = series
        .sender
        .iter()
        .find(|(_, b)| *b > 0)
        .map(|(ms, _)| *ms);
    assert!(
        sender_moved.is_some_and(|ms| ms <= first_written),
        "the sender's figure first moved at {sender_moved:?} ms, the recipient wrote its \
         first segment at {first_written} ms: the sender shows nothing of the first segment"
    );
    for (ms, r, s) in series.lags() {
        let lag = r.saturating_sub(s.unwrap_or(0));
        assert!(
            lag <= WINDOW_BYTES,
            "at {ms} ms the recipient held {r} B and its sender said {s:?}: \
             {lag} B behind, more than one window ({WINDOW_BYTES} B)"
        );
    }
}
