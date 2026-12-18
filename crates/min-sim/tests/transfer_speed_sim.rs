// SPDX-License-Identifier: Apache-2.0
//! TASK-765: one speed table for a file over every medium.
//!
//! Two nodes that already know each other (node 0 sends, node 1 pulls) on
//! one medium per row, plus a mixed path through two relays. The same file
//! set on each row; each row is one seed, named, so a row is one number
//! (TASK-766/767: one seed gives the same numbers in every run).
//!
//! Rows (the model's numbers are the presets', not field measurements):
//! - `tcp_lan`: `LinkModel::preset_tcp_lan`, 1 ms one way, 100 Mbit/s,
//!   no medium (a wire has no shared air);
//! - `tcp_wan`: `preset_tcp_wan`, 40 ms, 10 Mbit/s, 0.1 % loss, 1 % reorder;
//! - `wifi`: `preset_wifi_adhoc` under the Wi-Fi medium (64-frame
//!   transmitter queue), the edges as AutoInterface (Link MTU ≈ 1200);
//! - `ble`: `preset_ble` under the BLE medium (32-frame queue, the field's
//!   reassembler), the edges as BLE (Link MTU 500);
//! - `lora`: a profile, not a transport (TASK-760): `preset_lora`'s
//!   500 ms, 5 kbit/s and the LoRa medium (8-frame queue), but a packet up
//!   to the Link MTU 500 goes as 255-byte frames, each lost on its own at
//!   5 % — what an RNode does with a 508-byte packet. The preset's own
//!   `MtuPolicy::Drop` loses every Resource part
//!   (`SIM-LORA-FIRST-CONTACT-INFEASIBLE`), so it would measure nothing.
//!   No duty cycle: the sim does not model it, so LoRa's numbers are the
//!   radio's, before the region's 1 % or 10 %;
//! - `mixed`: sender —Wi-Fi— relay —WAN— relay —BLE— recipient, each edge
//!   its preset with no medium (the medium is one per scene), so the
//!   Wi-Fi and BLE hops have no transmitter queue here;
//! - `mixed_holder` (TASK-797): the same path, the file through a holder.
//!   The Wi-Fi-side relay is the storage node of both ends, met by card
//!   (a meeting secret), as `holder_pull_sim`; the recipient is off the
//!   path while the sender sends, so the message lies on the node under
//!   the pair's mailbox and the file is uploaded to it (the default upload
//!   mode). Once the upload is on the node the sender leaves and the
//!   recipient comes up on the BLE side, collects its mailbox and pulls
//!   from the node, two hops away. `upload_s` is
//!   the sender's time (send to the upload on the node); the pull columns
//!   are the recipient's, from its first word of the file.
//!
//! What a row tells: time from the send to `Done` (what the user waits),
//! the pull (the recipient's first word of the file to `Done`) split into
//! setup (to the sender's first segment request: path, Link, PQ upgrade)
//! and segments (from it to `Done`), throughputs, bytes on the wire (every
//! packet on every edge in the pull, the path's sum), Resource
//! retransmits, and the instrument lines that say what bounds the speed,
//! counted over the segments: parts and window requests (parts per request
//! is the mean window), hashmap updates, advertisements (one per segment),
//! the seam (the sender's idle time between a segment's last part and the
//! next segment's first), idle spans (no file packet on any edge for
//! longer than [`IDLE_GAP_MS`]: a timer, not the wire), and the medium's
//! queue drops.
//!
//! Under a medium the transmitter keeps its time in microseconds
//! (TASK-783): until then a frame cost at least one tick of the virtual
//! clock for its air and, 15 draws in 16, one more for its back-off, so a
//! Wi-Fi part's 0.7 ms of air was ~2 ms and `MEDIUM_BPS=200000000` gave
//! the 20 Mbit/s numbers to the ms (TASK-765). Now 8 MiB on the `wifi` row,
//! seeds 1..5, segments median: 15.63 s at 20 Mbit/s, 12.03 s at 200.
//!
//! The bench is `measure_transfer_speed` (ignored, prints); the regular
//! test is [`the_speed_table_has_a_row_for_every_medium`].

#![allow(clippy::print_stdout)]

use std::collections::BTreeMap;
use std::time::Duration;

use min_node::config::{Config, TransportMode};
use min_node::events::{FileTransferStatus, FileUploadStatus, SendStatus};
use min_node::file_pull::{BUSY_RETRY, PULL_RETRY};
use min_node::{NodeCommand, NodeEvent};
use min_sim::trace::{TraceEvent, TraceRecord};
use min_sim::{
    spawn_scenario, EdgeKind, KnownPeer, LinkModel, LossModel, MediumModel, MtuPolicy, NodeId,
    PktCtx, PktOutcome, PropagationRoles, Scenario, ScheduledAction, ScheduledEvent, SpawnArgs,
    Topology, Workload, LORA_MTU,
};
use min_transport::InterfaceKind;

const KIB: u64 = 1 << 10;
const MIB: u64 = 1 << 20;

/// The file goes this far into the scene: announces have converged.
const SEND_AT_MS: u64 = 15_000;

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);
/// The mixed path's relays: Wi-Fi side, BLE side.
const R1: NodeId = NodeId(2);
const R2: NodeId = NodeId(3);

/// The file set of the table. LoRa carries only the smallest: 1 MiB is
/// ≥ 28 min of its air at 5 kbit/s before any overhead.
const FILE_SET: [u64; 3] = [64 * KIB, MIB, 8 * MIB];

/// The seed of a table row unless `SEED` names another.
const ROW_SEED: u64 = 1;

/// One row's medium.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Medium {
    TcpLan,
    TcpWan,
    Wifi,
    Ble,
    Lora,
    Mixed,
    MixedHolder,
}

impl Medium {
    const ALL: [Medium; 7] = [
        Medium::TcpLan,
        Medium::TcpWan,
        Medium::Wifi,
        Medium::Ble,
        Medium::Lora,
        Medium::Mixed,
        Medium::MixedHolder,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::TcpLan => "tcp_lan",
            Self::TcpWan => "tcp_wan",
            Self::Wifi => "wifi",
            Self::Ble => "ble",
            Self::Lora => "lora",
            Self::Mixed => "mixed",
            Self::MixedHolder => "mixed_holder",
        }
    }

    /// TASK-797: the file goes through the Wi-Fi-side relay as its holder.
    fn holder(self) -> bool {
        self == Self::MixedHolder
    }

    /// The node the recipient pulls from.
    fn server(self) -> NodeId {
        if self.holder() {
            R1
        } else {
            A
        }
    }

    /// The four-node path through two relays.
    fn mixed(self) -> bool {
        matches!(self, Self::Mixed | Self::MixedHolder)
    }

    fn by_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.name() == name)
    }

    /// The file sizes of the table this medium carries.
    fn carries(self, bytes: u64) -> bool {
        self != Self::Lora || bytes <= 64 * KIB
    }

    /// The edge model of a one-edge row.
    fn link(self) -> LinkModel {
        match self {
            Self::TcpLan => LinkModel::preset_tcp_lan(),
            Self::TcpWan | Self::Mixed | Self::MixedHolder => LinkModel::preset_tcp_wan(),
            Self::Wifi => LinkModel::preset_wifi_adhoc(),
            Self::Ble => LinkModel::preset_ble(),
            Self::Lora => LinkModel {
                loss: LossModel::PerFragment {
                    frag_payload: LORA_MTU,
                    p_frag: 0.05,
                },
                mtu_policy: MtuPolicy::Fragment,
                ..LinkModel::preset_lora()
            },
        }
    }

    fn medium(self) -> Option<MediumModel> {
        match self {
            Self::TcpLan | Self::TcpWan | Self::Mixed | Self::MixedHolder => None,
            Self::Wifi => Some(MediumModel {
                edge_kind: EdgeKind::Auto,
                ..MediumModel::preset_wifi_adhoc()
            }),
            Self::Ble => Some(MediumModel {
                edge_kind: EdgeKind::Ble,
                ..MediumModel::preset_ble()
            }),
            // There is no LoRa interface kind yet (TASK-760); BLE's is the
            // narrow-radio one with the Link MTU an RNode carries in two frames.
            Self::Lora => Some(MediumModel {
                edge_kind: EdgeKind::Ble,
                ..MediumModel::preset_lora()
            }),
        }
    }

    fn nodes(self) -> u32 {
        if self.mixed() {
            4
        } else {
            2
        }
    }

    /// The virtual time a pull may take before the row reads `STALL`.
    fn deadline(self) -> Duration {
        Duration::from_secs(match self {
            Self::Lora => 4 * 3_600,
            Self::Ble | Self::Mixed | Self::MixedHolder => 3 * 3_600,
            _ => 3_600,
        })
    }
}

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

/// The bench's knobs over a one-edge row's edge and medium, for the
/// transport-property arms (unset: the presets): `LATENCY_MS`, `LINK_BPS`,
/// `MEDIUM_BPS` (sets the edge's too, as the presets keep them equal),
/// `MEDIUM_OVERHEAD_US`, `QDEPTH`.
fn with_knobs(
    mut link: LinkModel,
    mut medium: Option<MediumModel>,
) -> (LinkModel, Option<MediumModel>) {
    if let Some(ms) = env_u64("LATENCY_MS") {
        link.latency_ms = ms;
    }
    if let Some(bps) = env_u64("LINK_BPS") {
        link.bandwidth_bps = bps;
    }
    if let Some(m) = medium.as_mut() {
        if let Some(bps) = env_u64("MEDIUM_BPS") {
            m.bitrate_bps = bps;
            link.bandwidth_bps = bps;
        }
        if let Some(us) = env_u64("MEDIUM_OVERHEAD_US") {
            m.overhead_us = us;
        }
        if let Some(depth) = env_u64("QDEPTH") {
            m.queue_depth = depth as usize;
        }
    }
    (link, medium)
}

/// `queue`: the medium's transmitter queue, frames, over the knobs.
fn scenario(medium: Medium, bytes: u64, seed: u64, queue: Option<usize>) -> Scenario {
    let (link, mut air) = if medium.mixed() {
        (medium.link(), medium.medium())
    } else {
        with_knobs(medium.link(), medium.medium())
    };
    if let (Some(depth), Some(m)) = (queue, air.as_mut()) {
        m.queue_depth = depth;
    }
    let topology = match medium {
        // The middle edge; the radio hops are connected by interface kind
        // once the scene is up.
        Medium::Mixed | Medium::MixedHolder => Topology::Graph {
            edges: vec![(R1, R2)],
        },
        _ => Topology::Line,
    };
    Scenario {
        seed,
        nodes: medium.nodes(),
        topology,
        default_link: link,
        link_overrides: Vec::new(),
        schedule: vec![ScheduledEvent {
            at_ms: SEND_AT_MS,
            action: ScheduledAction::SendFile {
                who: A,
                to: B,
                bytes,
            },
        }],
        medium: air,
        propagation: medium
            .holder()
            .then(|| PropagationRoles::single(R1, vec![A, B])),
        known_peers: vec![KnownPeer { who: A, peer: B }, KnownPeer { who: B, peer: A }],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    }
}

/// One row of the table.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Row {
    medium: Medium,
    bytes: u64,
    seed: u64,
    /// The recipient's first word of the file (the offer arrived; a large
    /// file's tap is auto-accepted at once), virtual ms.
    tap_ms: Option<u64>,
    /// `Done` at the recipient, virtual ms.
    done_ms: Option<u64>,
    /// The sender heard the pull's first segment request
    /// (`FilePeerProgress`), virtual ms: before it the pull raises its Link
    /// (path, handshake, PQ upgrade) and asks. The instrument lines below
    /// (parts, requests, HMU, advertisements, seam) count from here.
    anchor_ms: Option<u64>,
    /// TASK-797: the sender's upload on the holder, virtual ms; `None` on
    /// the rows without one.
    upload_ms: Option<u64>,
    /// Every packet on every edge from the tap to `Done`.
    wire: u64,
    /// Of them, the file's mechanisms (Resource and the pull's asks).
    wire_file: u64,
    /// Resource retransmits, every node.
    retransmits: u64,
    /// The recipient's part timeouts that asked again.
    rx_timeouts: u64,
    /// Resource parts the sender put on its first edge.
    parts: u64,
    /// Window requests the recipient sent.
    requests: u64,
    /// Hashmap updates the sender sent.
    hmu: u64,
    /// Advertisements the sender sent: one per segment, plus re-sends.
    advs: u64,
    /// The sender's idle time between a segment's last part and the next
    /// segment's first, summed.
    seam_ms: u64,
    /// File packets after the anchor that died on the way (loss,
    /// collision, queue, MTU).
    died: u64,
    /// The medium's transmitter-queue drops.
    queue_drops: u64,
    /// Spans after the anchor longer than [`IDLE_GAP_MS`] with no file
    /// packet on any edge, summed: the pull waits on a timer, not the wire.
    idle_ms: u64,
    idle_spans: u64,
}

/// A span with no file packet longer than this is idle: above the round
/// trip of every row but LoRa's, whose parts alone take ~0.8 s of air.
const IDLE_GAP_MS: u64 = 300;

impl Row {
    fn time_ms(&self) -> Option<u64> {
        Some(self.done_ms? - SEND_AT_MS)
    }

    fn pull_ms(&self) -> Option<u64> {
        Some(self.done_ms? - self.tap_ms?)
    }

    /// The pull's throughput, KB/s (10^3 bytes).
    fn kbps(&self) -> Option<f64> {
        let ms = self.pull_ms()?.max(1);
        Some(self.bytes as f64 / ms as f64)
    }

    /// From the first word of the file to the first segment request: the
    /// Link and the ask.
    fn setup_ms(&self) -> Option<u64> {
        Some(self.anchor_ms?.saturating_sub(self.tap_ms?))
    }

    /// From the first segment request to `Done`: the segments themselves.
    fn segments_ms(&self) -> Option<u64> {
        Some(self.done_ms?.saturating_sub(self.anchor_ms?))
    }

    /// The segments' throughput, KB/s: the file over [`Self::segments_ms`].
    fn segments_kbps(&self) -> Option<f64> {
        let ms = self.segments_ms()?.max(1);
        Some(self.bytes as f64 / ms as f64)
    }

    fn line(&self) -> String {
        let secs = |ms: Option<u64>| {
            ms.map_or_else(|| "STALL".into(), |ms| format!("{:.2}", ms as f64 / 1e3))
        };
        format!(
            "SPEED medium={} file_kib={} seed={} time_s={} pull_s={} KBps={} setup_s={} \
             segments_s={} seg_KBps={} wire_kib={} wire_file_kib={} retx={} rx_timeouts={} parts={} reqs={} mean_window={:.1} hmu={} \
             advs={} seam_s={:.2} idle_s={:.2} idle_spans={} died={} queue_drops={} upload_s={}",
            self.medium.name(),
            self.bytes / KIB,
            self.seed,
            secs(self.time_ms()),
            secs(self.pull_ms()),
            self.kbps().map_or_else(|| "-".into(), |v| format!("{v:.1}")),
            secs(self.setup_ms()),
            secs(self.segments_ms()),
            self.segments_kbps().map_or_else(|| "-".into(), |v| format!("{v:.1}")),
            self.wire / KIB,
            self.wire_file / KIB,
            self.retransmits,
            self.rx_timeouts,
            self.parts,
            self.requests,
            self.parts as f64 / self.requests.max(1) as f64,
            self.hmu,
            self.advs,
            self.seam_ms as f64 / 1e3,
            self.idle_ms as f64 / 1e3,
            self.idle_spans,
            self.died,
            self.queue_drops,
            self.upload_ms.map_or_else(
                || "-".into(),
                |ms| format!("{:.2}", ms.saturating_sub(SEND_AT_MS) as f64 / 1e3)
            ),
        )
    }
}

/// The file's mechanisms: the Resource, and the pull's own request and
/// response (`DataOther`).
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

async fn measure(medium: Medium, bytes: u64, seed: u64) -> Row {
    measure_with(medium, bytes, seed, Knobs::default()).await
}

/// What a regular test sets over a row's scene.
#[derive(Debug, Clone, Copy, Default)]
struct Knobs {
    /// The medium's transmitter queue, frames.
    queue: Option<usize>,
    /// TASK-795: lose the first `LinkProof` the recipient is sent after
    /// its first word of the file: the pull's own Link loses its proof.
    lose_pull_link_proof: bool,
    /// TASK-822: once the sender heard the first segment request, lose the
    /// next request it is sent (`DataOther`): the ask for the second segment.
    lose_segment_ask: bool,
    /// TASK-822: once the sender heard the first segment request, lose the
    /// next `ResourceProof` it is sent: the first segment's proof.
    lose_segment_proof: bool,
    /// TASK-822: once the sender heard the first segment request, lose the
    /// next `ResourceAdv` the recipient is sent: the second segment's.
    lose_segment_adv: bool,
}

/// [`measure`] with `knobs` over the row's scene.
async fn measure_with(medium: Medium, bytes: u64, seed: u64, knobs: Knobs) -> Row {
    let scenario = scenario(medium, bytes, seed, knobs.queue);
    let holder = medium.holder();
    let config_fn = move |id: NodeId| {
        let mut c = config(id == R1 || id == R2);
        if holder && id == R1 {
            // The scene's stores sit on a RAM disk.
            c.propagation.file_disk_reserve_bytes = 0;
        }
        c
    };
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    if medium.mixed() {
        run.net
            .connect_via(A, R1, LinkModel::preset_wifi_adhoc(), InterfaceKind::Auto);
        if !holder {
            run.net
                .connect_via(R2, B, LinkModel::preset_ble(), InterfaceKind::Ble);
        }
    }
    let (trace_tx, mut trace_rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
    run.set_trace(trace_tx);

    // TASK-797: the sender's half — the message on the node and the file
    // uploaded to it; then the sender leaves and the recipient comes up.
    let mut upload_ms = None;
    if holder {
        let mut stored = false;
        let sender = async {
            loop {
                let Some((node, at_ms, ev)) = run.next_event().await else {
                    return;
                };
                match ev {
                    NodeEvent::SendReceipt {
                        status: SendStatus::StoredOnNode,
                        ..
                    } if node == A => stored = true,
                    NodeEvent::FileUpload { status, .. } if node == A => match status {
                        FileUploadStatus::OnNode => {
                            upload_ms.get_or_insert(at_ms);
                        }
                        FileUploadStatus::Refused | FileUploadStatus::Cancelled => {
                            panic!("the upload settled as {status:?}")
                        }
                        _ => {}
                    },
                    _ => {}
                }
                if stored && upload_ms.is_some() {
                    return;
                }
            }
        };
        let _ = tokio::time::timeout(medium.deadline(), sender).await;
        run.net.disconnect(A, R1);
        run.net
            .connect_via(R2, B, LinkModel::preset_ble(), InterfaceKind::Ble);
    }

    let mut tap_ms = None;
    let mut done_ms = None;
    let mut anchor_ms = None;
    let drive = async {
        loop {
            let Some((node, at_ms, ev)) = run.next_event().await else {
                return;
            };
            if node == A && matches!(ev, NodeEvent::FilePeerProgress { .. }) {
                if anchor_ms.is_none() && knobs.lose_segment_ask {
                    run.net.drop_pkts_to_with_ctx(A, PktCtx::DataOther, 1);
                }
                if anchor_ms.is_none() && knobs.lose_segment_proof {
                    run.net.drop_pkts_to_with_ctx(A, PktCtx::ResourceProof, 1);
                }
                if anchor_ms.is_none() && knobs.lose_segment_adv {
                    run.net.drop_pkts_to_with_ctx(B, PktCtx::ResourceAdv, 1);
                }
                anchor_ms.get_or_insert(at_ms);
            }
            let NodeEvent::FileTransfer { file_id, status } = ev else {
                continue;
            };
            if node != B {
                continue;
            }
            // The offer reached the recipient: its first word of the file
            // (a small file is pulled on its own, a large one asks).
            if tap_ms.is_none() && knobs.lose_pull_link_proof {
                run.net.drop_pkts_to_with_ctx(B, PktCtx::LinkProof, 1);
            }
            tap_ms.get_or_insert(at_ms);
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
                    done_ms = Some(at_ms);
                    return;
                }
                FileTransferStatus::Refused { reason } => panic!("refused: {reason:?}"),
                _ => {}
            }
        }
    };
    let _ = tokio::time::timeout(medium.deadline(), drive).await;
    let retransmits = run
        .nodes
        .iter()
        .map(|n| n.metrics.snapshot().resource_retransmits)
        .sum();
    let rx_timeouts = run.nodes[B.0 as usize]
        .metrics
        .snapshot()
        .resource_rx_timeout_requests;
    let queue_drops = run.net.medium_report().map_or(0, |m| m.queue_drops);
    run.shutdown().await;

    let mut row = Row {
        medium,
        bytes,
        seed,
        tap_ms,
        done_ms,
        anchor_ms,
        wire: 0,
        wire_file: 0,
        upload_ms,
        retransmits,
        rx_timeouts,
        parts: 0,
        requests: 0,
        hmu: 0,
        advs: 0,
        seam_ms: 0,
        died: 0,
        queue_drops,
        idle_ms: 0,
        idle_spans: 0,
    };
    let from = tap_ms.unwrap_or(SEND_AT_MS);
    let to = done_ms.unwrap_or(u64::MAX);
    let records: Vec<TraceRecord> = std::iter::from_fn(|| trace_rx.try_recv().ok()).collect();
    let server = medium.server();
    if holder {
        // A holder tells no `FilePeerProgress`, and the recipient's mailbox
        // sync crosses the same edge as its file requests: the anchor is
        // the holder's first advertisement after the tap, its answer to the
        // first segment request.
        row.anchor_ms = records
            .iter()
            .find(|r| {
                r.t >= from
                    && matches!(
                        r.event,
                        TraceEvent::Pkt {
                            from: f,
                            ctx: Some(PktCtx::ResourceAdv),
                            ..
                        } if NodeId(f) == R1
                    )
            })
            .map(|r| r.t);
    }
    let anchor = row.anchor_ms.unwrap_or(u64::MAX);
    // The sender's parts and advertisements in time order, for the seam.
    let mut sender_marks: Vec<(u64, bool)> = Vec::new();
    // Every file packet after the anchor, any edge, for the idle spans.
    let mut file_times: Vec<u64> = Vec::new();
    // `SPEED_TRACE=N`: print the first N packets of the pull, to read a row.
    let mut traced = env_u64("SPEED_TRACE").unwrap_or(0);
    for record in records {
        if traced > 0 && record.t >= from && record.t <= to {
            if let TraceEvent::Pkt { .. } = record.event {
                traced -= 1;
                println!("  t={} {:?}", record.t, record.event);
            }
        }
        let TraceEvent::Pkt {
            from: who,
            bytes,
            outcome,
            ctx,
            ..
        } = record.event
        else {
            continue;
        };
        if record.t < from || record.t > to {
            continue;
        }
        row.wire += bytes;
        let Some(ctx) = ctx.filter(|c| is_file_traffic(*c)) else {
            continue;
        };
        row.wire_file += bytes;
        if record.t < anchor {
            continue;
        }
        file_times.push(record.t);
        if !matches!(outcome, PktOutcome::Ok | PktOutcome::Dup) {
            row.died += 1;
        }
        let who = NodeId(who);
        match ctx {
            PktCtx::ResourcePart if who == server => {
                row.parts += 1;
                sender_marks.push((record.t, false));
            }
            PktCtx::ResourceAdv if who == server => {
                row.advs += 1;
                sender_marks.push((record.t, true));
            }
            PktCtx::ResourceHmu if who == server => row.hmu += 1,
            PktCtx::ResourceReq if who == B => row.requests += 1,
            _ => {}
        }
    }
    file_times.sort_unstable();
    for w in file_times.windows(2) {
        let gap = w[1] - w[0];
        if gap > IDLE_GAP_MS {
            row.idle_ms += gap;
            row.idle_spans += 1;
        }
    }
    sender_marks.sort_unstable();
    // Seam: from the last part before an advertisement that follows parts
    // to the first part after it.
    let mut last_part: Option<u64> = None;
    let mut seam_from: Option<u64> = None;
    for (t, is_adv) in sender_marks {
        if is_adv {
            if seam_from.is_none() {
                seam_from = last_part;
            }
        } else {
            if let Some(start) = seam_from.take() {
                row.seam_ms += t - start;
            }
            last_part = Some(t);
        }
    }
    row
}

fn env_list(key: &str) -> Option<Vec<String>> {
    std::env::var(key)
        .ok()
        .map(|v| v.split(',').map(|s| s.trim().to_string()).collect())
}

fn env_u64(key: &str) -> Option<u64> {
    std::env::var(key).ok().and_then(|s| s.parse().ok())
}

/// The bench, run by hand:
/// `SEEDS=5 cargo nextest run --workspace --no-capture --run-ignored only
/// -E 'package(min-sim) and test(measure_transfer_speed)'`.
/// `SPEED_MEDIA` (comma list of row names, default all), `SPEED_KIB`
/// (comma list, default the file set), `SEED` (first seed, default
/// [`ROW_SEED`]), `SEEDS` (how many from it, default 1). Prints a line per
/// run and, per medium and size, the median and the spread across seeds.
#[tokio::test(start_paused = true)]
#[ignore = "measurement bench, prints"]
async fn measure_transfer_speed() {
    let media: Vec<Medium> = env_list("SPEED_MEDIA").map_or_else(
        || Medium::ALL.to_vec(),
        |names| {
            names
                .iter()
                .map(|n| Medium::by_name(n).unwrap_or_else(|| panic!("no medium {n}")))
                .collect()
        },
    );
    let sizes: Vec<u64> = env_list("SPEED_KIB").map_or_else(
        || FILE_SET.to_vec(),
        |v| {
            v.iter()
                .map(|s| s.parse::<u64>().expect("KiB") * KIB)
                .collect()
        },
    );
    let first = env_u64("SEED").unwrap_or(ROW_SEED);
    let seeds = env_u64("SEEDS").unwrap_or(1);
    let mut runs: BTreeMap<(Medium, u64), Vec<Row>> = BTreeMap::new();
    for &medium in &media {
        for &bytes in sizes.iter().filter(|b| medium.carries(**b)) {
            for seed in first..first + seeds {
                let row = measure(medium, bytes, seed).await;
                println!("{}", row.line());
                runs.entry((medium, bytes)).or_default().push(row);
            }
        }
    }
    println!(
        "| medium | file | seeds | segments s, median | min–max | spread % | pull s, median | min–max | spread % |"
    );
    for ((medium, bytes), rows) in runs {
        let segments = spread(rows.iter().map(Row::segments_ms));
        let pull = spread(rows.iter().map(Row::pull_ms));
        println!(
            "| {} | {} KiB | {} | {segments} | {pull} |",
            medium.name(),
            bytes / KIB,
            rows.len(),
        );
    }
}

/// `median | min–max | spread %` of the runs' times, seconds; a run that
/// did not end is counted as `STALL`.
fn spread(ms: impl Iterator<Item = Option<u64>>) -> String {
    let all: Vec<Option<u64>> = ms.collect();
    let mut done: Vec<u64> = all.iter().flatten().copied().collect();
    done.sort_unstable();
    let stalls = all.len() - done.len();
    let stalled = if stalls > 0 {
        format!(" ({stalls} STALL)")
    } else {
        String::new()
    };
    let (Some(&lo), Some(&hi)) = (done.first(), done.last()) else {
        return format!("STALL{stalled} | | ");
    };
    let median = done[done.len() / 2];
    format!(
        "{:.2}{stalled} | {:.2}–{:.2} | {:.1}",
        median as f64 / 1e3,
        lo as f64 / 1e3,
        hi as f64 / 1e3,
        (hi - lo) as f64 * 100.0 / median.max(1) as f64,
    )
}

/// TASK-765 AC#2: the stand gives a row for every medium — the pull ends,
/// with a throughput and at least the file's bytes on the wire — and one
/// seed gives the same row twice.
#[tokio::test(start_paused = true)]
async fn the_speed_table_has_a_row_for_every_medium() {
    let bytes = FILE_SET[0];
    for medium in Medium::ALL {
        let row = measure(medium, bytes, ROW_SEED).await;
        println!("{}", row.line());
        assert!(
            row.kbps().is_some(),
            "{} pulled the file: {row:?}",
            medium.name()
        );
        assert!(
            row.wire_file >= bytes,
            "{}: the file's bytes crossed the wire: {row:?}",
            medium.name()
        );
        assert!(row.parts > 0 && row.requests > 0 && row.advs > 0, "{row:?}");
        // TASK-797 AC#1: the holder row went through the node: the upload
        // landed and the node, not the sender, served the parts. Named
        // apart from `Medium::holder`, so the row cannot lose its node and
        // pass.
        assert_eq!(
            row.upload_ms.is_some(),
            medium == Medium::MixedHolder,
            "{}: an upload only on the holder row: {row:?}",
            medium.name()
        );
        if medium == Medium::Ble {
            let again = measure(medium, bytes, ROW_SEED).await;
            assert_eq!(row, again, "one seed, one row");
        }
    }
}

/// TASK-791 AC#2: on a transmitter queue as deep as the one BLE and Wi-Fi
/// declare (16 frames), or as the 8 a phone may turn out to have, a pull
/// loses no frame to the queue: the window stays under the hop's queue.
/// Before, a window grown past the queue was cut by it on every row
/// (`plans/transfer-speed-2026-12.md` §4.8: BLE at 8 frames, 1107 drops
/// on 8 MiB).
#[tokio::test(start_paused = true)]
async fn a_window_under_the_queue_loses_no_frame_to_it() {
    for (medium, depth) in [(Medium::Wifi, 16), (Medium::Ble, 16), (Medium::Ble, 8)] {
        let knobs = Knobs {
            queue: Some(depth),
            ..Knobs::default()
        };
        let row = measure_with(medium, MIB, ROW_SEED, knobs).await;
        println!("queue {depth}: {}", row.line());
        assert!(
            row.kbps().is_some(),
            "{} pulled the file: {row:?}",
            medium.name()
        );
        assert_eq!(
            row.queue_drops,
            0,
            "{} at a queue of {depth}: {row:?}",
            medium.name()
        );
    }
}

/// TASK-795 AC#1: the pull's Link loses its `LinkProof` (a point drop, not
/// a seed that happens to lose it). The pull's first failed Link is raised
/// again at once, as a stale one is, so the lost proof costs its wait and
/// one more handshake, not the [`PULL_RETRY`] pause on top (plan §3: 43.7 s
/// of setup on BLE seed 1, 10 s of proof wait and 30 s of pause). The row
/// without the drop is the live control: the drop did cost something.
#[tokio::test(start_paused = true)]
async fn a_lost_link_proof_costs_one_retry_not_the_pull_pause() {
    let clean = measure(Medium::TcpLan, MIB, ROW_SEED).await;
    let knobs = Knobs {
        lose_pull_link_proof: true,
        ..Knobs::default()
    };
    let lost = measure_with(Medium::TcpLan, MIB, ROW_SEED, knobs).await;
    println!("clean: {}\nlost proof: {}", clean.line(), lost.line());
    let clean_setup = clean.setup_ms().expect("the clean pull asked");
    let lost_setup = lost
        .setup_ms()
        .expect("the pull asked after the lost proof");
    assert!(
        lost_setup > clean_setup + 1_000,
        "control: the drop hit the pull's Link: {lost_setup} ms against {clean_setup} ms"
    );
    let pause = u64::try_from(PULL_RETRY.as_millis()).expect("ms");
    assert!(
        lost_setup < pause,
        "a lost LinkProof cost {lost_setup} ms of setup, the pause alone is {pause} ms"
    );
}

/// TASK-822: what a lost ask for the next segment may cost: one part
/// timeout at its floor (`min_resource::consts::MIN_PART_RTX_TIMEOUT`, 1 s,
/// the window the sender's own advertisement repeats on) rounded up to the
/// 1 s tick the pull's requests are driven on, and the second segment's
/// own crossing on top.
const LOST_ASK_BUDGET: Duration = Duration::from_millis(2_500);

/// TASK-822 AC#1: the recipient's ask for the second segment is lost (a
/// point drop on the wire's preset, not a seed that happens to lose it).
/// Nothing answers a lost ask, so the pull asks again; before, it waited
/// out the sender's whole advertisement budget and the request grace
/// (`file_pull::reask_after`: 5 part timeouts and 10 s, 15 s), which was
/// the Wi-Fi tail of seed 3 (`segments_s` 17.57 against 1.72 s). The row
/// without the drop is the live control.
#[tokio::test(start_paused = true)]
async fn a_lost_segment_ask_costs_a_part_timeout_not_the_answer_budget() {
    let clean = measure(Medium::TcpLan, MIB, ROW_SEED).await;
    let knobs = Knobs {
        lose_segment_ask: true,
        ..Knobs::default()
    };
    let lost = measure_with(Medium::TcpLan, MIB, ROW_SEED, knobs).await;
    println!("clean: {}\nlost ask: {}", clean.line(), lost.line());
    assert!(
        lost.died > clean.died,
        "control: the drop hit a file packet of the pull: {lost:?}"
    );
    let clean_ms = clean.segments_ms().expect("the clean pull ended");
    let lost_ms = lost
        .segments_ms()
        .expect("the pull ended after the lost ask");
    let budget = u64::try_from(LOST_ASK_BUDGET.as_millis()).expect("ms");
    assert!(
        lost_ms < clean_ms + budget,
        "a lost ask cost {} ms of segments, the budget is {budget} ms",
        lost_ms.saturating_sub(clean_ms)
    );
}

/// TASK-822 AC#1: the first segment's proof is lost, so the sender still
/// holds that answer when the ask for the second one comes. The ask names
/// a later segment of the same file, which the recipient asks only once it
/// wrote the earlier one: it proves that answer, and the second segment is
/// served at once. Before, the sender answered "busy" and the recipient
/// asked again a [`BUSY_RETRY`] later, at the earliest: Wi-Fi seed 5,
/// 8 MiB, lost two proofs and 6.7 s to it (19.52 s against 15.63). The row
/// without the drop is the live control.
#[tokio::test(start_paused = true)]
async fn a_lost_segment_proof_costs_no_busy_pause() {
    let clean = measure(Medium::TcpLan, MIB, ROW_SEED).await;
    let knobs = Knobs {
        lose_segment_proof: true,
        ..Knobs::default()
    };
    let lost = measure_with(Medium::TcpLan, MIB, ROW_SEED, knobs).await;
    println!("clean: {}\nlost proof: {}", clean.line(), lost.line());
    assert!(
        lost.died > clean.died,
        "control: the drop hit a file packet of the pull: {lost:?}"
    );
    let clean_ms = clean.segments_ms().expect("the clean pull ended");
    let lost_ms = lost
        .segments_ms()
        .expect("the pull ended after the lost proof");
    let pause = u64::try_from(BUSY_RETRY.as_millis()).expect("ms");
    assert!(
        lost_ms < clean_ms + pause,
        "a lost proof cost {} ms of segments, a busy pause is {pause} ms",
        lost_ms.saturating_sub(clean_ms)
    );
}

/// TASK-822, maintainer acceptance: what a lost advertisement may add to the file's
/// traffic — the repeated ask and the repeated advertisement, well under a
/// KiB. A repeated ask that starts the answer again costs air and no time:
/// the arm `SegmentAsk::Answering` → `Free` added 9 KiB at the same 1.73 s.
const LOST_ADV_WIRE_SLACK: u64 = 2 * KIB;

/// TASK-822: the second segment's advertisement is lost, so the ask is
/// asked again (after a part timeout, [`LOST_ASK_BUDGET`]) while the sender
/// still holds the answer and is about to repeat it. The repeated ask finds
/// its answer going out and gets no "busy", which would have left the pull
/// asking nothing when the repeated advertisement came, and the segment
/// refused as unasked. The row without the drop is the live control.
#[tokio::test(start_paused = true)]
async fn a_lost_segment_advertisement_costs_one_repeat() {
    let clean = measure(Medium::TcpLan, MIB, ROW_SEED).await;
    let knobs = Knobs {
        lose_segment_adv: true,
        ..Knobs::default()
    };
    let lost = measure_with(Medium::TcpLan, MIB, ROW_SEED, knobs).await;
    println!(
        "clean: {}\nlost advertisement: {}",
        clean.line(),
        lost.line()
    );
    assert!(
        lost.died > clean.died,
        "control: the drop hit a file packet of the pull: {lost:?}"
    );
    let clean_ms = clean.segments_ms().expect("the clean pull ended");
    let lost_ms = lost
        .segments_ms()
        .expect("the pull ended after the lost advertisement");
    let budget = u64::try_from(LOST_ASK_BUDGET.as_millis()).expect("ms");
    assert!(
        lost_ms < clean_ms + budget,
        "a lost advertisement cost {} ms of segments, the budget is {budget} ms",
        lost_ms.saturating_sub(clean_ms)
    );
    assert!(
        lost.wire_file <= clean.wire_file + LOST_ADV_WIRE_SLACK,
        "a lost advertisement cost {} B of file traffic, the slack is {LOST_ADV_WIRE_SLACK} B",
        lost.wire_file.saturating_sub(clean.wire_file)
    );
}
