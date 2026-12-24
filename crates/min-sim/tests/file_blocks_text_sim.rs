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

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use min_node::config::Config;
use min_node::events::{FileTransferStatus, SendStatus};
use min_node::{NodeCommand, NodeEvent};
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, LossModel, MediumModel, MtuPolicy, NodeId, PktCtx,
    PktOutcome, Scenario, ScheduledAction, ScheduledEvent, SimRun, SpawnArgs, Topology, TraceEvent,
    TraceRecord, Workload,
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
    /// TASK-705: whether the scene sends its texts at all; without them it
    /// measures the file alone.
    texts: bool,
}

fn ble() -> Wire {
    Wire {
        name: "ble",
        link: LinkModel::preset_ble(),
        medium: Some(MediumModel::preset_ble()),
        file_bytes: 4 * MIB + 12_345,
        text_bytes: SHORT_TEXT,
        texts: true,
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
        texts: true,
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
        texts: true,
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
    if i.is_multiple_of(2) {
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
    for i in (0..TEXTS).filter(|_| wire.texts) {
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
    /// TASK-652 p.4: of them, addressed frames, by how they were sent.
    unicast_refused: min_sim::UnicastRefusals,
    /// TASK-437: the scene's ms the recipient tapped download.
    download_ms: Option<u64>,
    /// TASK-437: each `Progress` told by the recipient, `(ms, received)`
    /// (TASK-420: with the bytes).
    progress: Vec<(u64, u64)>,
    /// TASK-437: `Waiting` told by the recipient: the pull broke off and
    /// waits to try again.
    waiting: u64,
    /// TASK-420: the scene's ms of each `ResourceReceiveProgress` told by
    /// the recipient — a placeholder for a Resource that is not the pull's.
    placeholders: Vec<u64>,
    /// TASK-420: the scene's ms of the first `Connecting` told by the
    /// recipient — its first try of the pull went out.
    connecting_ms: Option<u64>,
    /// TASK-437: node telemetry at the end, by node.
    metrics: Vec<min_node::MetricsSnapshot>,
    /// TASK-437: the packet trace, when asked for.
    trace: Vec<TraceRecord>,
    /// TASK-741: splices the field reassembler handed the nodes.
    splices: u64,
    /// TASK-741: `LxmfReceived` that carry no harness marker — what of a
    /// splice got past the receiver's checks to the chat.
    foreign: u64,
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
    measure_traced(wire, with_file, seed, deadline, false, PullLoss::None).await
}

/// TASK-437 (c): what the link loses of the pull once its first segment is
/// written — the next requests to the sender, or the next advertisements
/// to the recipient.
#[derive(Debug, Clone, Copy)]
enum PullLoss {
    None,
    Requests(usize),
    Advertisements(usize),
}

impl PullLoss {
    fn arm(self, net: &min_sim::SimNet) {
        match self {
            Self::None => {}
            Self::Requests(n) => net.drop_pkts_to_with_ctx(NodeId(0), PktCtx::DataOther, n),
            Self::Advertisements(n) => net.drop_pkts_to_with_ctx(NodeId(1), PktCtx::ResourceAdv, n),
        }
    }
}

async fn measure_traced(
    wire: Wire,
    with_file: bool,
    seed: u64,
    deadline: Duration,
    traced: bool,
    loss: PullLoss,
) -> Outcome {
    let scenario = scenario(wire, with_file, seed);
    let config_fn = |_: NodeId| config();
    let mut run: SimRun = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    let mut trace_rx = traced.then(|| {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        run.set_trace(tx);
        rx
    });
    let mut text_ms: HashMap<u64, u64> = HashMap::new();
    let mut acked_ms: HashMap<u64, u64> = HashMap::new();
    let mut file_done_ms = None;
    let mut download_ms = None;
    let mut progress = Vec::new();
    let mut waiting = 0;
    let mut placeholders = Vec::new();
    let mut connecting_ms = None;
    let mut loss_armed = false;
    let mut foreign = 0;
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
                        foreign += 1;
                        continue;
                    };
                    if !marker.starts_with("s-") {
                        foreign += 1;
                    }
                    if let Some(i) = text_index(marker) {
                        assert_eq!(node, text_ends(i).1, "text {i} at its addressee");
                        text_ms.entry(i).or_insert(at_ms - text_at_ms(i));
                    }
                }
                NodeEvent::ResourceReceiveProgress { .. } if node == NodeId(1) => {
                    placeholders.push(at_ms);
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
                        download_ms.get_or_insert(at_ms);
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
                    FileTransferStatus::Progress { received, .. } => {
                        // TASK-420: armed by a written segment, not by the
                        // progress told while the first one crosses.
                        let segment_plain = min_node::file_pull::SEGMENT_CHUNKS * CHUNK_LEN;
                        if received > 0 && received % segment_plain == 0 && !loss_armed {
                            loss_armed = true;
                            loss.arm(&run.net);
                        }
                        progress.push((at_ms, received));
                    }
                    FileTransferStatus::Waiting { .. } => waiting += 1,
                    FileTransferStatus::Connecting { .. } => {
                        connecting_ms.get_or_insert(at_ms);
                    }
                    FileTransferStatus::Queued { .. } => {}
                    FileTransferStatus::Refused { reason } => panic!("refused: {reason:?}"),
                },
                _ => {}
            }
            let texts_done =
                !wire.texts || (text_ms.len() as u64 == TEXTS && acked_ms.len() as u64 == TEXTS);
            if texts_done && (!with_file || file_done_ms.is_some()) {
                break;
            }
        }
    };
    let _ = tokio::time::timeout(deadline, drive).await;
    let queue_drops = run.net.medium_report().map_or(0, |m| m.queue_drops);
    let unicast_refused = run.net.unicast_refusals();
    let splices = run.net.reassembly_splices();
    let metrics = run.nodes.iter().map(|n| n.metrics.snapshot()).collect();
    run.shutdown().await;
    let mut trace = Vec::new();
    if let Some(rx) = trace_rx.as_mut() {
        while let Ok(record) = rx.try_recv() {
            trace.push(record);
        }
    }
    Outcome {
        text_ms: (0..TEXTS).map(|i| text_ms.get(&i).copied()).collect(),
        acked_ms: (0..TEXTS).map(|i| acked_ms.get(&i).copied()).collect(),
        file_done_ms,
        queue_drops,
        unicast_refused,
        download_ms,
        progress,
        waiting,
        placeholders,
        connecting_ms,
        metrics,
        trace,
        splices,
        foreign,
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
        "{} {label}: texts ms [{}], acked ms [{}], file done at {:?} ms (took {:?} ms), \
         queue drops {} (addressed: {:?}), splices {} handed, {} reached the chat",
        wire.name,
        joined(&o.text_ms),
        joined(&o.acked_ms),
        o.file_done_ms,
        o.file_done_ms.map(|d| d - FILE_AT_MS),
        o.queue_drops,
        o.unicast_refused,
        o.splices,
        o.foreign,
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
        println!(
            "{}: placeholders at the recipient: control {}, beside the file {}",
            wire.name,
            control.placeholders.len(),
            beside.placeholders.len()
        );
        assert_text_not_held(wire, &control, &beside);
        // TASK-420: a long text on the pull's Link gets its placeholder as on
        // any Link; only the pull's own Resource is the bubble's progress.
        // Beside the file there is also the file's message.
        assert!(
            beside.placeholders.len() >= control.placeholders.len(),
            "{}: placeholders beside the file {} against {} without",
            wire.name,
            beside.placeholders.len(),
            control.placeholders.len()
        );
    }
}

/// TASK-737: on a wire, a text does not wait behind the parts of a file.
///
/// The `tcp` arm (4 Mbit/s, 24 MiB, short texts), once the wire had its
/// capacity (TASK-738): the texts in the file's direction waited behind a
/// window of parts, 11, 30, 52, 134 and 56 ms against 11 ms without the
/// file; the texts the other way did not wait (3 seeds, all the same: the
/// scene has no loss). Registered before the cure: each text beside the
/// file arrives within one part's time on the wire of the same text
/// without the file — a part at the TCP Link MTU, ≈ 9 ms here — and the
/// file is done no more than 5 % later than the same file without texts.
/// The file alone is no slower than before the cure,
/// [`FILE_ALONE_BEFORE_MS`]: with the hashmap update ahead of its window's
/// parts it took 6 % longer.
#[tokio::test(start_paused = true)]
async fn a_text_is_not_held_behind_a_file() {
    let wire = tcp();
    let control = measure(wire, false, 737, Duration::from_secs(600)).await;
    let beside = measure(wire, true, 737, Duration::from_secs(3_600)).await;
    let alone = measure(
        Wire {
            texts: false,
            ..wire
        },
        true,
        737,
        Duration::from_secs(3_600),
    )
    .await;
    show(wire, "control", &control);
    show(wire, "file", &beside);
    show(wire, "file alone", &alone);
    let part_ms = (u64::from(min_transport::interface_kind::TCP_LINK_MTU) * 8 * 1_000)
        .div_ceil(wire.link.bandwidth_bps)
        + 1;
    let file_done = beside
        .file_done_ms
        .expect("the file is done beside the texts");
    let during = (0..TEXTS).filter(|&i| text_at_ms(i) < file_done).count();
    assert!(
        during >= 4,
        "{during} texts went while the file was in flight"
    );
    for i in 0..TEXTS as usize {
        let without = control.text_ms[i].expect("control: the text arrived");
        let with = beside.text_ms[i].expect("the text beside the file arrived");
        assert!(
            with <= without + part_ms,
            "text {i}: {with} ms beside the file against {without} ms without; a part is {part_ms} ms"
        );
    }
    let took = |o: &Outcome| o.file_done_ms.expect("the file is done") - FILE_AT_MS;
    assert!(
        took(&beside) * 100 <= took(&alone) * 105,
        "the file took {} ms beside the texts against {} ms alone",
        took(&beside),
        took(&alone)
    );
    assert!(
        took(&alone) * 100 <= FILE_ALONE_BEFORE_MS * 102,
        "the file alone took {} ms against {FILE_ALONE_BEFORE_MS} ms before the lanes",
        took(&alone)
    );
}

/// TASK-737: the `tcp` arm's file alone before the lanes, measured at
/// `400aa7173` (the scene has no loss: every seed gives it).
const FILE_ALONE_BEFORE_MS: u64 = 61_751;

/// TASK-437 (c): the request for the pull's second segment is lost. Nothing
/// answers a lost request, so the pull used to wait out `PULL_STALL` (120 s)
/// and `PULL_RETRY` (30 s): the BLE bench lost 150 s to it. A lost
/// advertisement costs nothing like it — the sender advertises again.
#[tokio::test(start_paused = true)]
async fn a_lost_segment_request_is_asked_again_before_the_stall() {
    let mut wire = tcp();
    wire.file_bytes = 2 * MIB + 12_345;
    let o = measure_traced(
        wire,
        true,
        421,
        Duration::from_secs(600),
        true,
        PullLoss::Requests(1),
    )
    .await;
    let lost_requests = o
        .trace
        .iter()
        .filter(|r| {
            matches!(
                r.event,
                TraceEvent::Pkt {
                    from: 1,
                    ctx: Some(PktCtx::DataOther),
                    outcome,
                    ..
                } if !matches!(outcome, PktOutcome::Ok | PktOutcome::Dup)
            )
        })
        .count();
    assert_eq!(lost_requests, 1, "proof of execution: one request was lost");
    let took = o.file_done_ms.expect("the file arrives") - FILE_AT_MS;
    assert_eq!(o.waiting, 0, "the pull never broke off ({took} ms)");
    assert!(
        took < min_node::file_pull::PULL_STALL.as_millis() as u64,
        "the pull took {took} ms: the lost request waited out the stall"
    );
}

/// Measurement bench, run by hand:
/// `cargo nextest run -p min-sim --no-capture --run-ignored only -E 'test(measure_text_beside_a_file)'`.
#[tokio::test(start_paused = true)]
#[ignore = "measurement bench, prints"]
async fn measure_text_beside_a_file() {
    let wire = wire_from_env();
    println!("wire {wire:?}");
    for seed in 0..seeds_from_env() {
        let control = measure(wire, false, 421 + seed, Duration::from_secs(600)).await;
        show(wire, &format!("seed {seed} control"), &control);
        let with_file = measure(wire, true, 421 + seed, Duration::from_secs(3_600)).await;
        show(wire, &format!("seed {seed} file"), &with_file);
    }
}

/// The bench's [`PullLoss`]: `PULL_LOSS=req|adv`, `PULL_LOSS_N` (default 1).
fn pull_loss_from_env() -> PullLoss {
    let n = env_u64("PULL_LOSS_N").unwrap_or(1) as usize;
    match std::env::var("PULL_LOSS").as_deref() {
        Ok("req") => PullLoss::Requests(n),
        Ok("adv") => PullLoss::Advertisements(n),
        _ => PullLoss::None,
    }
}

fn env_u64(k: &str) -> Option<u64> {
    std::env::var(k).ok().and_then(|s| s.parse::<u64>().ok())
}

fn seeds_from_env() -> u64 {
    env_u64("SEEDS").unwrap_or(1)
}

/// The benches' wire: `ARM` (ble | wifi | tcp), then `BPS`, `LOSSLESS=1`,
/// `QDEPTH`, `TEXT_BYTES`, `FILE_KIB`, `NO_TEXTS=1`, `FIELD_REASM=1`,
/// `LATENCY_MS`, `EDGE=auto` over it.
fn wire_from_env() -> Wire {
    let arm = std::env::var("ARM").unwrap_or_else(|_| "ble".into());
    let mut wire = match arm.as_str() {
        "wifi" => wifi(),
        "tcp" => tcp(),
        _ => ble(),
    };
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
    if env_u64("NO_TEXTS") == Some(1) {
        wire.texts = false;
    }
    // TASK-757: the edge's one-way delay, and the interface its medium
    // stands for (`EDGE=auto`: AutoInterface, the Link MTU of Wi-Fi).
    if let Some(ms) = env_u64("LATENCY_MS") {
        wire.link.latency_ms = ms;
    }
    if std::env::var("EDGE").as_deref() == Ok("auto") {
        if let Some(m) = wire.medium.as_mut() {
            m.edge_kind = min_sim::EdgeKind::Auto;
        }
    }
    // TASK-741: the BLE preset runs the field's reassembler; `0` is the
    // per-packet model.
    if let Some(v) = env_u64("FIELD_REASM") {
        if let Some(m) = wire.medium.as_mut() {
            m.field_reassembly = v == 1;
        }
    }
    wire
}

/// TASK-437: the mechanisms that carry the file — the Resource, and the
/// pull's own request and response (`DataOther`: contexts `0x09`/`0x0A`).
fn is_file_traffic(ctx: PktCtx) -> bool {
    matches!(
        ctx,
        PktCtx::ResourcePart
            | PktCtx::ResourceAdv
            | PktCtx::ResourceReq
            | PktCtx::ResourceHmu
            | PktCtx::ResourceProof
            | PktCtx::ResourceIcl
            | PktCtx::ResourceRcl
            | PktCtx::DataOther
    )
}

/// TASK-437: where a pull's time went, from the tap (or, auto-downloaded,
/// the file's send) to `Done`.
///
/// - `air`: the file's bytes on the wire at the medium's bitrate — the
///   time the pull could not have done without;
/// - `idle`: spans longer than `gap_ms` with no file packet on the wire,
///   summed by the packet that ended them (who sent it, which mechanism):
///   a receiver's `ResourceReq` after a span is its part timeout, a
///   `DataOther` the next segment's ask;
/// - the segments' own times, and the telemetry that names each wait.
fn pull_breakdown(wire: Wire, label: &str, o: &Outcome, gap_ms: u64) {
    let start = o.download_ms.unwrap_or(FILE_AT_MS);
    let Some(done) = o.file_done_ms else {
        println!("{} {label}: no pull to break down", wire.name);
        return;
    };
    let mut sent: BTreeMap<(u32, PktCtx), (u64, u64)> = BTreeMap::new();
    let mut times: Vec<(u64, u32, PktCtx)> = Vec::new();
    let mut bytes = 0;
    for r in &o.trace {
        let TraceEvent::Pkt {
            from,
            bytes: b,
            outcome,
            ctx: Some(ctx),
            ..
        } = &r.event
        else {
            continue;
        };
        if !is_file_traffic(*ctx) || r.t < start || r.t > done {
            continue;
        }
        let e = sent.entry((*from, *ctx)).or_default();
        e.0 += 1;
        if !matches!(outcome, PktOutcome::Ok | PktOutcome::Dup) {
            e.1 += 1;
        }
        times.push((r.t, *from, *ctx));
        bytes += b;
    }
    times.sort_unstable();
    let mut idle: BTreeMap<(u32, PktCtx), (u64, u64)> = BTreeMap::new();
    for w in times.windows(2) {
        let gap = w[1].0 - w[0].0;
        if gap > gap_ms {
            let e = idle.entry((w[1].1, w[1].2)).or_default();
            e.0 += 1;
            e.1 += gap;
        }
    }
    let head = times.first().map_or(0, |t| t.0 - start);
    let tail = times.last().map_or(0, |t| done - t.0);
    let idle_ms: u64 = idle.values().map(|v| v.1).sum::<u64>() + head + tail;
    let bitrate = wire
        .medium
        .map_or(wire.link.bandwidth_bps, |m| m.bitrate_bps);
    let air_ms = bytes * 8 * 1_000 / bitrate;
    let took = done - start;
    let mut segments = Vec::new();
    let mut from = start;
    // TASK-420: the segments written; progress told while one crosses
    // ends off a segment's boundary.
    let segment_plain = min_node::file_pull::SEGMENT_CHUNKS * CHUNK_LEN;
    let written = o
        .progress
        .iter()
        .filter(|(at, received)| *at > start && received % segment_plain == 0);
    for &(at, _) in written {
        segments.push(at - from);
        from = at;
    }
    let (tx, rx) = (&o.metrics[0], &o.metrics[1]);
    println!(
        "{} {label}: pull took {took} ms = air {air_ms} + idle {idle_ms} (head {head}, tail {tail}) \
         + rest {}; {} file packets; segments ms {segments:?}; waiting {}; queue drops {}",
        wire.name,
        took.saturating_sub(air_ms + idle_ms),
        times.len(),
        o.waiting,
        o.queue_drops,
    );
    println!(
        "  rx: timeout_requests {} window_requests {} gave_up {} retransmits {} \
         premature after timeout {} after progress {} | \
         tx: retransmits {} rejected {} readvertised {} started {} proof_knocks {}",
        rx.resource_rx_timeout_requests,
        rx.resource_rx_window_requests,
        rx.resource_rx_gave_up,
        rx.resource_retransmits,
        rx.resource_rx_premature_after_timeout,
        rx.resource_rx_premature_after_progress,
        tx.resource_retransmits,
        tx.resource_tx_rejected,
        tx.resource_tx_readvertised,
        tx.resource_tx_started,
        tx.resource_proof_knocks,
    );
    for ((node, ctx), (n, died)) in &sent {
        println!("  sent node {node} {ctx:?}: {n}, died {died}");
    }
    for ((node, ctx), (n, ms)) in &idle {
        println!("  idle ended by node {node} {ctx:?}: {n} spans, {ms} ms");
    }
}

/// TASK-437 bench, run by hand:
/// `ARM=ble SEEDS=3 cargo nextest run -p min-sim --no-capture --run-ignored only -E 'test(measure_pull_time)'`;
/// `GAP_MS` (default 300) is the span read as idle; `EIFR_DEADLINE=0`
/// switches the TASK-440 part deadline off.
#[tokio::test(start_paused = true)]
#[ignore = "measurement bench, prints"]
async fn measure_pull_time() {
    // TASK-440: `EIFR_DEADLINE=0` is the counterfactual arm — the receivers
    // keep the RTT-derived part timeout.
    if env_u64("EIFR_DEADLINE") == Some(0) {
        min_node::resource_session::set_part_deadline_from_eifr_measurement(false);
    }
    let wire = wire_from_env();
    let gap_ms = env_u64("GAP_MS").unwrap_or(300);
    println!("wire {wire:?}");
    for seed in 0..seeds_from_env() {
        let o = measure_traced(
            wire,
            true,
            421 + seed,
            Duration::from_secs(7_200),
            true,
            pull_loss_from_env(),
        )
        .await;
        show(wire, &format!("seed {seed} file"), &o);
        pull_breakdown(wire, &format!("seed {seed}"), &o, gap_ms);
        println!("  progress: {:?}", progress_reading(&o));
    }
}

/// TASK-420 (AC#1): the bubble of a file being pulled shows progress while
/// a segment crosses, not only once it is written. A segment is 15 chunks,
/// ≈ 960 KiB, and BLE takes 35–55 s over one: before, the bubble stood at
/// 0 % through the first of them, and a file smaller than a segment showed
/// no progress at all before it was done. Thresholds registered before the
/// fix (task file, "Исполнитель 2026-10-21").
const FIRST_PROGRESS_MAX_MS: u64 = 10_000;
/// The longest the bubble may go without a progress event, from the first
/// to `Done`, while parts of the pull cross. A span with no part delivered
/// inside it is air silence (a lost ask waits for its re-ask, a lost part
/// for its timeout), not a mute event: the reading registered before the
/// fix sets it aside and names it rather than counts it.
const PROGRESS_STEP_MAX_MS: u64 = 15_000;
/// `min_crypto::file_seal::FILE_CHUNK_LEN`, the chunk the harness seals
/// with; min-sim does not depend on min-crypto.
const CHUNK_LEN: u64 = 64 * 1024;

/// What one pull told its bubble.
#[derive(Debug)]
#[allow(dead_code)] // `took_ms` is read through `Debug` in the bench.
struct ProgressReading {
    /// From the file's send (or the tap) to the first `Progress` with bytes
    /// in it.
    first_ms: Option<u64>,
    /// The longest span between two progress events, the last ending at
    /// `Done`.
    max_step_ms: u64,
    /// The longest such span with a part of the pull delivered inside it.
    max_step_on_air_ms: u64,
    /// Spans over `PROGRESS_STEP_MAX_MS` with no part delivered inside,
    /// `(from_ms, to_ms)`.
    silent: Vec<(u64, u64)>,
    /// `Progress` events told before `Done`.
    events: usize,
    /// From the file's send (or the tap) to `Done`.
    took_ms: u64,
}

/// Parts delivered to the recipient that can move its progress: the
/// pull's, the texts here fit one packet each. TASK-655: a part that
/// follows the recipient's proof of its Resource, with no new
/// advertisement in between, is the sender re-sending the last part
/// because that proof was lost: the bytes are held already, and no
/// progress is due for them. Counted, it made a lost re-ask's honest
/// silence (~15 s) read as a mute bubble while parts crossed.
fn progress_bearing_parts(trace: &[TraceRecord]) -> Vec<u64> {
    let mut proved = false;
    let mut parts = Vec::new();
    for r in trace {
        let TraceEvent::Pkt {
            from,
            to,
            ctx: Some(ctx),
            outcome,
            ..
        } = &r.event
        else {
            continue;
        };
        match (from, to, ctx) {
            (1, 0, PktCtx::ResourceProof) => proved = true,
            (0, 1, PktCtx::ResourceAdv) => proved = false,
            (0, 1, PktCtx::ResourcePart)
                if !proved && matches!(outcome, PktOutcome::Ok | PktOutcome::Dup) =>
            {
                parts.push(r.t)
            }
            _ => {}
        }
    }
    parts
}

fn progress_reading(o: &Outcome) -> ProgressReading {
    let start = o.download_ms.unwrap_or(FILE_AT_MS);
    let done = o.file_done_ms.unwrap_or(start);
    let first = o.progress.iter().find(|(_, received)| *received > 0);
    let mut marks: Vec<u64> = o
        .progress
        .iter()
        .map(|(at, _)| *at)
        .filter(|at| first.is_some_and(|(from, _)| at >= from))
        .collect();
    marks.push(done);
    let parts = progress_bearing_parts(&o.trace);
    assert!(
        o.file_done_ms.is_none() || !parts.is_empty(),
        "execution proof: the scene is traced"
    );
    let on_air = |a: u64, b: u64| parts.iter().any(|&t| t > a && t < b);
    let steps = || marks.windows(2).map(|w| (w[0], w[1]));
    ProgressReading {
        first_ms: first.map(|(at, _)| at - start),
        max_step_ms: steps().map(|(a, b)| b - a).max().unwrap_or(0),
        max_step_on_air_ms: steps()
            .filter(|&(a, b)| on_air(a, b))
            .map(|(a, b)| b - a)
            .max()
            .unwrap_or(0),
        silent: steps()
            .filter(|&(a, b)| b - a > PROGRESS_STEP_MAX_MS && !on_air(a, b))
            .collect(),
        events: o.progress.len(),
        took_ms: done - start,
    }
}

/// TASK-420 (AC#1): the pull's progress reaches the bubble within seconds
/// of the start and keeps coming, at no more than about one event a second.
#[tokio::test(start_paused = true)]
async fn a_pull_shows_progress_while_a_segment_crosses() {
    let lossless = {
        let mut w = ble();
        w.name = "ble-lossless";
        w.link.loss = LossModel::Uniform { p: 0.0 };
        w.link.reorder_p = 0.0;
        w.link.dup_p = 0.0;
        w
    };
    let small = {
        let mut w = ble();
        w.name = "ble-600k";
        w.file_bytes = 600 * 1024 + 345;
        w
    };
    let arms = [
        (ble(), 0),
        (ble(), 1),
        (ble(), 2),
        (lossless, 0),
        (small, 0),
    ];
    let mut red = Vec::new();
    for (wire, seed) in arms {
        let o = measure_traced(
            wire,
            true,
            421 + seed,
            Duration::from_secs(3_600),
            true,
            PullLoss::None,
        )
        .await;
        assert!(
            o.file_done_ms.is_some(),
            "{} seed {seed}: the file arrives",
            wire.name
        );
        let r = progress_reading(&o);
        println!(
            "{} seed {seed}: {r:?}, placeholders {:?}",
            wire.name, o.placeholders
        );
        // TASK-333: the pull's own Resource is the bubble's progress, never a
        // placeholder of its own; the texts here fit one packet each. The
        // file's message is a Resource too, done (its last placeholder told
        // beside the pull's first try) before the pull's first part.
        let tried = o
            .connecting_ms
            .expect("execution proof: the pull was tried");
        let first_part = o
            .progress
            .iter()
            .find(|(_, received)| *received > 0)
            .map_or(u64::MAX, |(at, _)| *at);
        assert!(
            tried <= first_part,
            "{} seed {seed}: a try before its part",
            wire.name
        );
        let in_pull = o
            .placeholders
            .iter()
            .filter(|&&at| at >= first_part)
            .count();
        if in_pull > 0 {
            red.push(format!(
                "{} seed {seed}: {in_pull} placeholders during the pull",
                wire.name
            ));
        }
        let segments = wire
            .file_bytes
            .div_ceil(min_node::file_pull::SEGMENT_CHUNKS * CHUNK_LEN);
        let events_max = r.took_ms.div_ceil(1_000) + segments + 2;
        if r.first_ms.is_none_or(|ms| ms > FIRST_PROGRESS_MAX_MS) {
            red.push(format!(
                "{} seed {seed}: first progress {:?} ms",
                wire.name, r.first_ms
            ));
        }
        if r.max_step_on_air_ms > PROGRESS_STEP_MAX_MS {
            red.push(format!(
                "{} seed {seed}: step {} ms while parts crossed",
                wire.name, r.max_step_on_air_ms
            ));
        }
        if r.events as u64 > events_max {
            red.push(format!(
                "{} seed {seed}: {} progress events over {} ms (at most {events_max})",
                wire.name, r.events, r.took_ms
            ));
        }
    }
    assert!(red.is_empty(), "{red:#?}");
}

/// TASK-655: the red of `a_pull_shows_progress_while_a_segment_crosses`
/// (`ble seed 1`, about 1 run in 6), replayed from its trace. The last part
/// of a segment arrives and the segment is told; the recipient's proof is
/// lost, its next ask is refused busy and the re-ask is lost too. The
/// sender re-sends the last part, the recipient proves it again, and the
/// lost re-ask waits ~15 s for its retry. That re-sent part carries no new
/// bytes: it must not make the silence read as parts crossing. A part
/// after the next advertisement counts again.
#[test]
fn a_part_resent_after_its_proof_moves_no_progress() {
    fn pkt(t: u64, from: u32, to: u32, ctx: PktCtx, outcome: PktOutcome) -> TraceRecord {
        TraceRecord {
            t,
            event: TraceEvent::Pkt {
                from,
                to,
                bytes: 0,
                outcome,
                delay_ms: 0,
                class: min_sim::trace::PktClass::Data,
                hops: None,
                ctx: Some(ctx),
            },
        }
    }
    use PktCtx::{ResourceAdv, ResourcePart, ResourceProof};
    use PktOutcome::{Loss, Ok};
    let trace = [
        pkt(207_000, 0, 1, ResourceAdv, Ok),
        pkt(207_747, 0, 1, ResourcePart, Ok),
        pkt(207_750, 0, 1, ResourcePart, Ok),
        pkt(207_750, 1, 0, ResourceProof, Loss),
        pkt(209_032, 0, 1, ResourcePart, Ok),
        pkt(209_067, 1, 0, ResourceProof, Ok),
        pkt(224_071, 0, 1, ResourceAdv, Ok),
        pkt(224_143, 0, 1, ResourcePart, Ok),
    ];
    assert_eq!(
        progress_bearing_parts(&trace),
        vec![207_747, 207_750, 224_143],
        "the part re-sent after its proof is not progress"
    );
}
