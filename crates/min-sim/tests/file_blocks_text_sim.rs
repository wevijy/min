// SPDX-License-Identifier: Apache-2.0
//! TASK-421: a file being pulled must not hold back the chat's text.
//!
//! Two nodes that already chat (each knows the other, and the recipient
//! wrote first, so its chat Link is up when the file arrives). Node 0 sends
//! node 1 a large file; while node 1 pulls it, both send each other short
//! texts. The measure is the time from a text's send to its `LxmfReceived`
//! at the other node, against the same texts in the same scene without the
//! file (the control).
//!
//! Arms by the wire the pair shares: a shared BLE-like medium (one
//! transmitter queue, drop-tail), a shared Wi-Fi-like medium, and a wired
//! edge with no queue at all.

#![allow(clippy::print_stdout)]

use std::collections::HashMap;
use std::time::Duration;

use min_node::config::Config;
use min_node::events::{FileTransferStatus, SendStatus};
use min_node::{NodeCommand, NodeEvent};
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, LossModel, MediumModel, MtuPolicy, NodeId, Scenario,
    ScheduledAction, ScheduledEvent, SimRun, SpawnArgs, Topology, Workload,
};

const MIB: u64 = 1 << 20;

/// The moment the file goes: announces have converged and the chat Link is
/// up by then.
const FILE_AT_MS: u64 = 15_000;
/// The first text goes this long after the file, so the pull is under way.
const FIRST_TEXT_AFTER_MS: u64 = 5_000;
/// Between two texts.
const TEXT_EVERY_MS: u64 = 5_000;
/// Texts in the scene, alternating direction: node 0 → 1 first.
const TEXTS: u64 = 10;
/// A text that fits one Link packet.
const SHORT_TEXT: usize = 64;

/// The wire of one arm.
#[derive(Debug, Clone, Copy)]
struct Wire {
    name: &'static str,
    link: LinkModel,
    medium: Option<MediumModel>,
    file_bytes: u64,
    /// Plaintext of each text.
    text_bytes: usize,
}

fn ble() -> Wire {
    Wire {
        name: "ble",
        link: LinkModel::preset_ble(),
        medium: Some(MediumModel::preset_ble()),
        file_bytes: 4 * MIB + 12_345,
        text_bytes: SHORT_TEXT,
    }
}

fn wifi() -> Wire {
    // The preset's 20 Mbit/s carries a phone-sized file in seconds; the band
    // is narrowed so the file lasts as long as on BLE, the queue stays.
    let bitrate_bps = 4_000_000;
    let mut link = LinkModel::preset_wifi_adhoc();
    link.bandwidth_bps = bitrate_bps;
    Wire {
        name: "wifi",
        link,
        medium: Some(MediumModel {
            bitrate_bps,
            ..MediumModel::preset_wifi_adhoc()
        }),
        file_bytes: 24 * MIB + 12_345,
        text_bytes: SHORT_TEXT,
    }
}

fn tcp() -> Wire {
    Wire {
        name: "tcp",
        link: LinkModel {
            latency_ms: 10,
            bandwidth_bps: 4_000_000,
            loss: LossModel::Uniform { p: 0.0 },
            dup_p: 0.0,
            reorder_p: 0.0,
            mtu: 65_536,
            mtu_policy: MtuPolicy::Drop,
        },
        medium: None,
        file_bytes: 24 * MIB + 12_345,
        text_bytes: SHORT_TEXT,
    }
}

fn config() -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
    c.outbox.tick_interval_secs = 1;
    c
}

fn text_at_ms(i: u64) -> u64 {
    FILE_AT_MS + FIRST_TEXT_AFTER_MS + i * TEXT_EVERY_MS
}

fn text_ends(i: u64) -> (NodeId, NodeId) {
    if i % 2 == 0 {
        (NodeId(0), NodeId(1))
    } else {
        (NodeId(1), NodeId(0))
    }
}

fn scenario(wire: Wire, with_file: bool, seed: u64) -> Scenario {
    let (from, to) = (NodeId(0), NodeId(1));
    let mut schedule = vec![ScheduledEvent {
        at_ms: FILE_AT_MS / 3,
        action: ScheduledAction::Send {
            who: to,
            to: from,
            payload_bytes: 64,
        },
    }];
    if with_file {
        schedule.push(ScheduledEvent {
            at_ms: FILE_AT_MS,
            action: ScheduledAction::SendFile {
                who: from,
                to,
                bytes: wire.file_bytes,
            },
        });
    }
    for i in 0..TEXTS {
        let (who, to) = text_ends(i);
        schedule.push(ScheduledEvent {
            at_ms: text_at_ms(i),
            action: ScheduledAction::Send {
                who,
                to,
                payload_bytes: wire.text_bytes,
            },
        });
    }
    Scenario {
        seed,
        nodes: 2,
        topology: Topology::Line,
        default_link: wire.link,
        link_overrides: Vec::new(),
        schedule,
        medium: wire.medium,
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

/// What one run measured.
#[derive(Debug)]
struct Outcome {
    /// Per text, in schedule order: ms from its send to its arrival.
    text_ms: Vec<Option<u64>>,
    /// Per text: ms from its send to the sender's `Delivered`.
    acked_ms: Vec<Option<u64>>,
    /// The scene's ms the file was done, if there was one.
    file_done_ms: Option<u64>,
    queue_drops: u64,
}

/// The harness names a scheduled text `s-<who>-<to>-<at_ms>-<seq>`.
fn text_index(marker: &str) -> Option<u64> {
    let mut parts = marker.strip_prefix("s-")?.split('-');
    let (_, _, at_ms) = (parts.next()?, parts.next()?, parts.next()?);
    let at_ms: u64 = at_ms.parse().ok()?;
    let first = text_at_ms(0);
    if at_ms < first {
        return None;
    }
    Some((at_ms - first) / TEXT_EVERY_MS)
}

async fn measure(wire: Wire, with_file: bool, seed: u64, deadline: Duration) -> Outcome {
    let scenario = scenario(wire, with_file, seed);
    let config_fn = |_: NodeId| config();
    let mut run: SimRun = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    let mut text_ms: HashMap<u64, u64> = HashMap::new();
    let mut acked_ms: HashMap<u64, u64> = HashMap::new();
    let mut file_done_ms = None;
    let drive = async {
        loop {
            let Some((node, at_ms, ev)) = run.next_event().await else {
                panic!("the run's events closed");
            };
            match ev {
                NodeEvent::LxmfReceived { content, .. } => {
                    let end = content
                        .iter()
                        .position(|b| *b == 0)
                        .unwrap_or(content.len());
                    let Ok(marker) = std::str::from_utf8(&content[..end]) else {
                        continue;
                    };
                    if let Some(i) = text_index(marker) {
                        assert_eq!(node, text_ends(i).1, "text {i} at its addressee");
                        text_ms.entry(i).or_insert(at_ms - text_at_ms(i));
                    }
                }
                NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Delivered { .. },
                } => {
                    if let Some(i) = text_index(&send_id) {
                        acked_ms.entry(i).or_insert(at_ms - text_at_ms(i));
                    }
                }
                NodeEvent::FileTransfer { file_id, status } => match status {
                    FileTransferStatus::AskToDownload | FileTransferStatus::AskSlow { .. } => {
                        run.nodes[node.0 as usize]
                            .cmd_tx
                            .send(NodeCommand::FileDownload {
                                file_id,
                                accept_slow: true,
                            })
                            .await
                            .expect("recipient alive");
                    }
                    FileTransferStatus::Done => file_done_ms = Some(at_ms),
                    FileTransferStatus::Refused { reason } => panic!("refused: {reason:?}"),
                    _ => {}
                },
                _ => {}
            }
            let texts_done = text_ms.len() as u64 == TEXTS && acked_ms.len() as u64 == TEXTS;
            if texts_done && (!with_file || file_done_ms.is_some()) {
                break;
            }
        }
    };
    let _ = tokio::time::timeout(deadline, drive).await;
    let queue_drops = run.net.medium_report().map_or(0, |m| m.queue_drops);
    run.shutdown().await;
    Outcome {
        text_ms: (0..TEXTS).map(|i| text_ms.get(&i).copied()).collect(),
        acked_ms: (0..TEXTS).map(|i| acked_ms.get(&i).copied()).collect(),
        file_done_ms,
        queue_drops,
    }
}

fn joined(ms: &[Option<u64>]) -> String {
    ms.iter()
        .map(|t| t.map_or_else(|| "lost".to_string(), |ms| ms.to_string()))
        .collect::<Vec<_>>()
        .join(", ")
}

fn show(wire: Wire, label: &str, o: &Outcome) {
    println!(
        "{} {label}: texts ms [{}], acked ms [{}], file done at {:?} ms (took {:?} ms), queue drops {}",
        wire.name,
        joined(&o.text_ms),
        joined(&o.acked_ms),
        o.file_done_ms,
        o.file_done_ms.map(|d| d - FILE_AT_MS),
        o.queue_drops,
    );
}

/// A text longer than one Link packet: it goes as a Resource on the secure
/// Link (`SECURE_BODY_LXMF_MAX`), about 70 Cyrillic letters and up.
const LONG_TEXT: usize = 400;

/// The verdict registered before the first run: a text beside the file is
/// red when it is lost, when it takes longer than [`RED_TEXT_MS`], or when
/// the median of the texts is more than [`RED_MEDIAN_FACTOR`] times the
/// control's.
const RED_TEXT_MS: u64 = 30_000;
const RED_MEDIAN_FACTOR: u64 = 3;

fn median(ms: &[u64]) -> u64 {
    let mut sorted = ms.to_vec();
    sorted.sort_unstable();
    sorted[sorted.len() / 2]
}

fn assert_text_not_held(wire: Wire, control: &Outcome, beside: &Outcome) {
    show(wire, "control", control);
    show(wire, "file", beside);
    assert!(
        beside.file_done_ms.is_some(),
        "{}: the file is done",
        wire.name
    );
    let control_ms: Vec<u64> = control.text_ms.iter().flatten().copied().collect();
    assert_eq!(
        control_ms.len() as u64,
        TEXTS,
        "{}: control lost a text",
        wire.name
    );
    // Only the texts sent while the file was in flight say anything.
    let file_done = beside.file_done_ms.expect("checked above");
    let during: Vec<(u64, Option<u64>)> = (0..TEXTS)
        .filter(|&i| text_at_ms(i) < file_done)
        .map(|i| (i, beside.text_ms[i as usize]))
        .collect();
    assert!(
        during.len() >= 4,
        "{}: {} texts went while the file was in flight",
        wire.name,
        during.len()
    );
    for &(i, ms) in &during {
        let ms = ms.unwrap_or_else(|| {
            panic!(
                "{}: text {i} sent beside the file never arrived (sender acked: {:?} ms)",
                wire.name, beside.acked_ms[i as usize]
            )
        });
        assert!(
            ms <= RED_TEXT_MS,
            "{}: text {i} took {ms} ms beside the file",
            wire.name
        );
    }
    let beside_ms: Vec<u64> = during.iter().filter_map(|&(_, ms)| ms).collect();
    assert!(
        median(&beside_ms) <= RED_MEDIAN_FACTOR * median(&control_ms),
        "{}: median {} ms beside the file against {} ms without",
        wire.name,
        median(&beside_ms),
        median(&control_ms)
    );
}

/// TASK-421: a long text from the file's sender to the node pulling it
/// rides the Link the pull rides. Before, every Resource that completed on
/// that Link was taken for the pull's answer: the text's proof went back
/// (the sender showed it delivered) and the text was refused as an
/// unasked segment.
#[tokio::test(start_paused = true)]
async fn a_long_text_beside_a_file_arrives() {
    let mut ble = ble();
    ble.file_bytes = MIB + 12_345;
    ble.text_bytes = LONG_TEXT;
    let mut tcp = tcp();
    tcp.link.bandwidth_bps = 250_000;
    tcp.file_bytes = 12 * MIB + 12_345;
    tcp.text_bytes = LONG_TEXT;
    for wire in [ble, tcp] {
        let control = measure(wire, false, 421, Duration::from_secs(600)).await;
        let beside = measure(wire, true, 421, Duration::from_secs(3_600)).await;
        assert_text_not_held(wire, &control, &beside);
    }
}

/// Measurement bench, run by hand:
/// `cargo nextest run -p min-sim --no-capture --run-ignored only -E 'test(measure_text_beside_a_file)'`.
#[tokio::test(start_paused = true)]
#[ignore = "measurement bench, prints"]
async fn measure_text_beside_a_file() {
    let arm = std::env::var("ARM").unwrap_or_else(|_| "ble".into());
    let mut wire = match arm.as_str() {
        "wifi" => wifi(),
        "tcp" => tcp(),
        _ => ble(),
    };
    let env_u64 = |k: &str| std::env::var(k).ok().and_then(|s| s.parse::<u64>().ok());
    if let Some(bps) = env_u64("BPS") {
        wire.link.bandwidth_bps = bps;
        if let Some(m) = wire.medium.as_mut() {
            m.bitrate_bps = bps;
        }
    }
    if env_u64("LOSSLESS") == Some(1) {
        wire.link.loss = LossModel::Uniform { p: 0.0 };
        wire.link.reorder_p = 0.0;
        wire.link.dup_p = 0.0;
    }
    if let Some(depth) = env_u64("QDEPTH") {
        if let Some(m) = wire.medium.as_mut() {
            m.queue_depth = depth as usize;
        }
    }
    if let Some(n) = env_u64("TEXT_BYTES") {
        wire.text_bytes = n as usize;
    }
    if let Some(kib) = env_u64("FILE_KIB") {
        wire.file_bytes = kib * 1024 + 345;
    }
    println!("wire {wire:?}");
    let seeds: u64 = std::env::var("SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    for seed in 0..seeds {
        let control = measure(wire, false, 421 + seed, Duration::from_secs(600)).await;
        show(wire, &format!("seed {seed} control"), &control);
        let with_file = measure(wire, true, 421 + seed, Duration::from_secs(3_600)).await;
        show(wire, &format!("seed {seed} file"), &with_file);
    }
}
