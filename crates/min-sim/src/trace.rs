// SPDX-License-Identifier: Apache-2.0
//! S4: stable output contract of a run for external tools
//! (web visualisation, sweep analytics). Two artifacts:
//!
//! - **`trace.ndjson`** — stream of [`TraceRecord`] (one JSON object per line,
//!   field `t` = virtual ms from network start, `ev` = event type);
//! - **`summary.json`** — one [`SummaryJson`] with topology metadata and
//!   aggregates.
//!
//! The contract is versioned by `SCHEMA_VERSION`; change the shape only with
//! a version increment (the web layer reads these files without Rust edits).
//!
//! NB: the version of the OUTPUT contract is independent of the version of the input TOML
//! ([`crate::scenario_file::SCENARIO_SCHEMA_VERSION`]). Until P0 this was one
//! constant, so extending the artifact would have required editing all
//! scenario files.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::link::LinkModel;
use crate::report::{LatencyStats, SimReport, WorkloadReport};

/// Schema version of the output artifacts (`summary.json` + `trace.ndjson`).
///
/// - `1` — SIM-1 S4 (original contract).
/// - `2` — P0: `summary.node_metrics` (per-node node telemetry).
/// - `3` — P1: `summary.medium` (shared medium) + `collision`/`queue_drop` outcomes.
/// - `4` — SIM-FIND-10: `pkt.class` `link` is SPLIT into `link_request` and
///   `link_proof`. The shape did not grow, but a value was renamed — and that is
///   exactly what makes an external consumer silently stop recognising the class.
/// - `5` — `SIM-COVERAGE-MATRIX`: `pkt` gained a field `ctx` ([`PktCtx`]),
///   and `transport` gained counters `tx_by_ctx`/`tx_relayed_by_ctx`. The extension
///   is additive (old fields intact), but without it all intra-link traffic
///   lay in one class `data`, and "the mechanism is not exercised by the scene" was
///   indistinguishable from "the instrument is missing".
/// - `6` — `SIM-FIND-13-S4`: `medium` gained `airtime_share_by_ctx_pct`
///   — the share of AIRTIME per mechanism. `tx_by_ctx` from schema 5 counts
///   transmissions, but "how much capacity key bundles eat" is a question of airtime:
///   one 1964-byte bundle part and one 128-byte keepalive are each one
///   transmission, and differ fifteen-fold in airtime.
/// - `7` — TASK-363: `group` (delivery of the schedule's group posts, absent
///   without them) and `transport.tx_bytes` (bytes put on the air, once per
///   transmission). Additive: without them a scene could say neither whether
///   the group got its posts nor what a delivered message cost.
pub const SCHEMA_VERSION: u32 = 7;

/// Channel for trace events (unbounded: the writer is a file/buffer, the event stream
/// must not hit the backpressure of the simulation).
pub type TraceSink = tokio::sync::mpsc::UnboundedSender<TraceRecord>;

/// One line of `trace.ndjson`.
#[derive(Debug, Clone, Serialize)]
pub struct TraceRecord {
    /// Virtual time of the event, ms from `SimNet::new`.
    pub t: u64,
    /// What happened; flattened into the line with its `ev` tag.
    #[serde(flatten)]
    pub event: TraceEvent,
}

/// Outcome of a packet at the transport level ([`TraceEvent::Pkt`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PktOutcome {
    /// Delivered (first copy).
    Ok,
    /// Lost to an RNG roll ([`crate::LossModel`]).
    Loss,
    /// Exceeded the MTU under [`crate::MtuPolicy::Drop`].
    MtuDrop,
    /// Delivered as a duplicate (second copy with `dup_p`).
    Dup,
    /// Did not parse into an `IncomingPacket` on delivery.
    ParseDrop,
    /// P1 (schema 3): reception spoiled by an overlapping transmission — a collision in the
    /// shared medium or the recipient's own transmission (half-duplex).
    Collision,
    /// P1 (schema 3): did not even reach the air — the transmitter queue is full
    /// (drop-tail). A sign that the offered load is above capacity.
    QueueDrop,
}

/// P0: transmission class ([`TraceEvent::Pkt`]). Without it, service traffic
/// (announce/path-request) is indistinguishable from useful traffic, and flood duplicates from
/// new messages; the share of service traffic on the air was unmeasurable.
///
/// Determined ONCE per transmission (in `SimNet::broadcast`/`send_to`), and
/// not per recipient — otherwise parsing would cost O(degree) per broadcast.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PktClass {
    /// Announce, periodic or a path response.
    Announce,
    /// Data packet: LXMF and all intra-link traffic.
    Data,
    /// Path request.
    PathRequest,
    /// SIM-FIND-10: `LinkRequest` and `LinkProof` are SPLIT. The merged class
    /// `Link` hid exactly the difference needed to attribute the storm:
    /// LR has relay dedup (`TagCache`), LP did not. While the class was
    /// one, "Link = 77% of the air" did not point to the culprit.
    LinkRequest,
    /// Link proof, the answer to a `LinkRequest`.
    LinkProof,
    /// PROOF of a packet or of LXMF delivery.
    Proof,
    /// Fragment of the pre-Link PQ handshake.
    Preauth,
    /// Not parsed by any known parser.
    Unparsed,
}

/// `SIM-COVERAGE-MATRIX`: the purpose of a packet within its class.
///
/// Class [`PktClass`] answers "what type of packet", `PktCtx` — "which
/// mechanism sent it". The difference matters exactly for `Data`: this class
/// holds ALL intra-link traffic (Resource ARQ, MLS handshake, keepalive,
/// LRRTT, LINKIDENTIFY, PQ-bundle request, Channel), and without the split the rows of
/// `docs/packet-reliability-matrix.md` §2 are indistinguishable from each other in the trace.
///
/// Source — **the open `context` byte in the packet header**
/// ([`min_packet::DataPacket::context`]); decryption is not needed, the wire does not
/// change. For announce the same byte distinguishes a periodic announce from a reply
/// to a path-request, for PROOF — packet confirmation and LXMF confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PktCtx {
    /// Announce: periodic / forced announce (`context = 0x00`).
    Announce,
    /// Announce: reply to a path-request (`context = 0x0B`).
    PathResponse,
    /// PROOF of a packet (`context = 0xFF`).
    ProofPacket,
    /// PROOF of LXMF delivery (`context = 0x00`).
    ProofLxmf,
    /// Data `0x00`: LXMF — opportunistic to the destination or a body over a Link.
    Lxmf,
    /// Data `0x01`: part of a Resource.
    ResourcePart,
    /// Data `0x02`: advertisement of a Resource.
    ResourceAdv,
    /// Data `0x03`: request for parts (ARQ).
    ResourceReq,
    /// Data `0x04`: hashmap update.
    ResourceHmu,
    /// Data `0x05`: proof of an assembled Resource.
    ResourceProof,
    /// Data `0x06`: cancel by the receiver.
    ResourceIcl,
    /// Data `0x07`: cancel by the sender.
    ResourceRcl,
    /// Data `0x0E`: Channel (not connected today — see `PKT-F13`).
    Channel,
    /// Data `0x10`: PQXDH→MLS handshake or an app message in MLS.
    Ratchet,
    /// Data `0x11`: request for the peer's PQ bundle.
    PqBundleReq,
    /// Data `0xFA`: Link keepalive.
    Keepalive,
    /// Data `0xFB`: LINKIDENTIFY.
    LinkIdentify,
    /// Data `0xFC`: LINKCLOSE.
    LinkClose,
    /// Data `0xFE`: LRRTT (measurement of the link RTT).
    Lrrtt,
    /// Data with a context outside those listed — everything not yet
    /// in the matrix lands here. The cell "unknown mechanism on the air" is deliberately
    /// visible: silently filing it under `Lxmf` would hide a new packet type.
    DataOther,
    /// PathRequest (the class has no context of its own).
    PathRequest,
    /// LinkRequest.
    LinkRequest,
    /// LinkProof.
    LinkProof,
    /// Fragment of the pre-Link PQ handshake.
    Preauth,
    /// Not parsed by any known parser.
    Unparsed,
}

impl PktCtx {
    /// Data-packet context from the open header byte.
    pub fn from_data_context(context: u8) -> Self {
        use min_packet::{
            CHANNEL_CONTEXT, CONTEXT_KEEPALIVE, CONTEXT_LINKCLOSE, CONTEXT_NONE,
            CONTEXT_PQ_BUNDLE_REQ, CONTEXT_RATCHET, LINKIDENTIFY_CONTEXT, LRRTT_CONTEXT,
            RESOURCE_ADV_CONTEXT, RESOURCE_CONTEXT, RESOURCE_HMU_CONTEXT, RESOURCE_ICL_CONTEXT,
            RESOURCE_PRF_CONTEXT, RESOURCE_RCL_CONTEXT, RESOURCE_REQ_CONTEXT,
        };
        match context {
            CONTEXT_NONE => Self::Lxmf,
            RESOURCE_CONTEXT => Self::ResourcePart,
            RESOURCE_ADV_CONTEXT => Self::ResourceAdv,
            RESOURCE_REQ_CONTEXT => Self::ResourceReq,
            RESOURCE_HMU_CONTEXT => Self::ResourceHmu,
            RESOURCE_PRF_CONTEXT => Self::ResourceProof,
            RESOURCE_ICL_CONTEXT => Self::ResourceIcl,
            RESOURCE_RCL_CONTEXT => Self::ResourceRcl,
            CHANNEL_CONTEXT => Self::Channel,
            CONTEXT_RATCHET => Self::Ratchet,
            CONTEXT_PQ_BUNDLE_REQ => Self::PqBundleReq,
            CONTEXT_KEEPALIVE => Self::Keepalive,
            LINKIDENTIFY_CONTEXT => Self::LinkIdentify,
            CONTEXT_LINKCLOSE => Self::LinkClose,
            LRRTT_CONTEXT => Self::Lrrtt,
            _ => Self::DataOther,
        }
    }
}

/// TASK-384: a delivery-ACK frame — a ratchet data packet whose cleartext
/// wrapper flag byte carries [`min_node::F_DELIVERY_ACK`]. `PktCtx` cannot tell
/// it apart: every ratchet frame has the same context byte. A predicate for
/// [`crate::SimNet::drop_pkts_from_matching`].
pub fn is_delivery_ack(wire: &[u8]) -> bool {
    min_packet::DataPacket::from_bytes(wire).is_ok_and(|p| {
        p.context == min_packet::CONTEXT_RATCHET
            && p.encrypted_token
                .first()
                .is_some_and(|flags| flags & min_node::F_DELIVERY_ACK != 0)
    })
}

/// Typed trace events. `serde` tags are stable (contract!).
///
/// NB: the edges of the INITIAL topology are raised before the trace sink is connected
/// (`Scenario::build`) — `link_up` appears in the trace only for
/// schedule changes; read the initial graph from `summary.json.edges`.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "ev", rename_all = "snake_case")]
pub enum TraceEvent {
    /// Node spawned.
    NodeUp {
        /// Index of the node.
        node: u32,
    },
    /// Edge raised (`SimNet::connect`, including schedule).
    LinkUp {
        /// One end of the edge.
        a: u32,
        /// The other end of the edge.
        b: u32,
    },
    /// Edge torn down (`SimNet::disconnect`, including schedule).
    LinkDown {
        /// One end of the edge.
        a: u32,
        /// The other end of the edge.
        b: u32,
    },
    /// Transport packet (emitted with `--trace packets`).
    Pkt {
        /// Transmitting node.
        from: u32,
        /// Receiving node; a broadcast yields one record per neighbour.
        to: u32,
        /// Packet length on the wire, bytes.
        bytes: u64,
        /// What became of the packet on this edge.
        outcome: PktOutcome,
        /// Transmission-to-arrival delay, virtual ms; `0` when the packet was
        /// dropped before it was scheduled.
        delay_ms: u64,
        /// P0 (schema 2): transmission class — the share of service traffic on the air.
        class: PktClass,
        /// schema 5: the mechanism within the class (see [`PktCtx`]). `None` —
        /// a packet that could not be attributed to anything (should not occur:
        /// all classes today have their own `PktCtx`).
        #[serde(skip_serializing_if = "Option::is_none")]
        ctx: Option<PktCtx>,
        /// P0 (schema 2): hop counter from the header. Grows on relay ⇒
        /// distinguishes the original transmission from a flood retransmission.
        #[serde(skip_serializing_if = "Option::is_none")]
        hops: Option<u8>,
    },
    /// Workload sent a message.
    LxmfSent {
        /// Sending node.
        node: u32,
        /// Marker that identifies the send in the payload.
        send_id: String,
        /// Recipient node.
        to: u32,
        /// Requested payload size, bytes.
        bytes: u64,
    },
    /// Workload message delivered to the recipient.
    LxmfDelivered {
        /// Recipient node.
        node: u32,
        /// Marker of the delivered send.
        send_id: String,
        /// From the send command to receipt, virtual ms.
        latency_ms: u64,
    },
    /// Node accepted an announce (hex dest-hash of the source).
    AnnounceRx {
        /// Receiving node.
        node: u32,
        /// Hex destination hash the announce is for.
        dest: String,
    },
    /// P0: bytes went to the transport (`SendStatus::Sending`). Separates "did not
    /// leave the node" from "left and was lost" — without this both situations
    /// looked the same (`sent` without `delivered`).
    LxmfSending {
        /// Sending node.
        node: u32,
        /// Marker of the send.
        send_id: String,
    },
    /// P0: the send ended with a terminal error
    /// (`SendStatus::Failed`). An explicit refusal ≠ a silent loss.
    LxmfFailed {
        /// Sending node.
        node: u32,
        /// Marker of the send.
        send_id: String,
        /// The failure reason the node reported.
        reason: String,
    },
    /// P0: establishing the secure session failed. The main cause of
    /// non-delivery on the secure path (default since P1b).
    SecureFailed {
        /// Node that tried to establish the session.
        node: u32,
        /// Hex destination hash of the peer.
        dest: String,
        /// The failure reason the node reported.
        reason: String,
    },
}

/// `summary.json` — metadata + aggregates of one run.
#[derive(Debug, Clone, Serialize)]
pub struct SummaryJson {
    /// [`SCHEMA_VERSION`] the artifact was written with.
    pub schema_version: u32,
    /// Scenario name.
    pub name: String,
    /// Scenario seed of the run.
    pub seed: u64,
    /// Number of nodes.
    pub nodes: u32,
    /// Run duration from the scenario, virtual ms.
    pub duration_ms: u64,
    /// `SIM-PROBE-NOT-A-RELIABILITY-SCENE`: whether delivery is meaningful as a
    /// metric for this scene (see [`crate::Scenario::delivery_is_metric`]).
    /// It goes into the summary so the consumer does not read a probe's zero as a
    /// network failure.
    /// The struct is only serialised, so no default is needed: the value
    /// always comes from the scenario.
    pub delivery_is_metric: bool,
    /// One entry per node, in node order.
    pub node_meta: Vec<NodeMeta>,
    /// Edges of the initial topology, overrides applied.
    pub edges: Vec<EdgeMeta>,
    /// Packet-level aggregates of the run.
    pub transport: TransportSummary,
    /// `None` for `Workload::None`.
    pub e2e: Option<WorkloadReport>,
    /// P0 (schema 2): per-node internal telemetry of the node, index = `NodeId`.
    /// Collected into `RunReport` since SIM-1 S1b, but did not reach the artifact —
    /// so the cost of a run (rx/tx/dropped/spooled) was invisible to
    /// external tools.
    pub node_metrics: Vec<min_node::MetricsSnapshot>,
    /// P1 (schema 3): summary of the shared medium — channel occupancy, collisions,
    /// queue drops. `None` = a scenario without `[medium]`, that is, a model with
    /// infinite capacity; capacity figures from such a run are unreliable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub medium: Option<crate::medium::MediumReport>,
    /// Schema 7: delivery of the schedule's group posts; `None` = the run
    /// posted nothing to a group.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<crate::GroupReport>,
}

/// One node in `summary.json`.
#[derive(Debug, Clone, Serialize)]
pub struct NodeMeta {
    /// Node index (`NodeId`).
    pub id: u32,
    /// Hex LXMF delivery dest-hash.
    pub dest_hash: String,
    /// Position (m), if the scenario is geometric.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pos: Option<[f64; 2]>,
}

/// One edge of the initial topology in `summary.json`.
#[derive(Debug, Clone, Serialize)]
pub struct EdgeMeta {
    /// One end of the edge.
    pub a: u32,
    /// The other end of the edge.
    pub b: u32,
    /// Channel model of the edge.
    pub link: LinkModel,
}

/// Transport aggregates in `summary.json`, taken from [`SimReport`].
#[derive(Debug, Clone, Serialize)]
pub struct TransportSummary {
    /// Packets delivered ([`SimReport::delivered`]).
    pub delivered: u64,
    /// Packets lost ([`SimReport::lost`]).
    pub lost: u64,
    /// Bytes of delivered packets ([`SimReport::bytes_on_wire`]).
    pub bytes_on_wire: u64,
    /// Delivery latency percentiles; absent without deliveries.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency: Option<LatencyStats>,
    /// schema 5: how many TRANSMISSIONS of each mechanism went on the air. Counted
    /// once per transmission (not per recipient), so a broadcast = 1.
    pub tx_by_ctx: BTreeMap<PktCtx, u64>,
    /// schema 5: of these, relays (`hops > 0`). Separates "the scene exercises
    /// the mechanism" from "the scene exercises its RELAY" — these are different matrix cells
    /// (§1 vs §2 in `docs/packet-reliability-matrix.md`).
    pub tx_relayed_by_ctx: BTreeMap<PktCtx, u64>,
    /// Schema 7: bytes of all transmissions, each counted once however many
    /// neighbours heard it (sum of [`SimReport::tx_bytes_by_ctx`]). Unlike
    /// `bytes_on_wire`, a broadcast to `k` neighbours adds its length once.
    pub tx_bytes: u64,
}

impl TransportSummary {
    /// Copy the aggregates out of a `SimNet` report.
    pub fn from_report(report: &SimReport) -> Self {
        Self {
            delivered: report.delivered,
            lost: report.lost,
            bytes_on_wire: report.bytes_on_wire,
            latency: report.latency_stats(),
            tx_by_ctx: report.tx_by_ctx.clone(),
            tx_relayed_by_ctx: report.tx_relayed_by_ctx.clone(),
            tx_bytes: report.tx_bytes_by_ctx.values().sum(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_record_ndjson_shape_is_stable() {
        let record = TraceRecord {
            t: 1500,
            event: TraceEvent::Pkt {
                from: 0,
                to: 1,
                bytes: 42,
                outcome: PktOutcome::Loss,
                delay_ms: 0,
                class: PktClass::Announce,
                hops: Some(3),
                ctx: Some(PktCtx::Announce),
            },
        };
        let line = serde_json::to_string(&record).unwrap();
        assert_eq!(
            line,
            r#"{"t":1500,"ev":"pkt","from":0,"to":1,"bytes":42,"outcome":"loss","delay_ms":0,"class":"announce","ctx":"announce","hops":3}"#
        );
    }

    /// `hops` is hidden when unknown — old trace consumers must not
    /// see `null`.
    #[test]
    fn pkt_without_hops_omits_field() {
        let record = TraceRecord {
            t: 1,
            event: TraceEvent::Pkt {
                from: 0,
                to: 1,
                bytes: 8,
                outcome: PktOutcome::Ok,
                delay_ms: 0,
                class: PktClass::Unparsed,
                hops: None,
                ctx: Some(PktCtx::Unparsed),
            },
        };
        let line = serde_json::to_string(&record).unwrap();
        assert!(!line.contains(r#""hops""#), "{line}");
        assert!(line.contains(r#""class":"unparsed""#), "{line}");
    }

    /// Non-circular check: the bytes are written as literals, not via the same
    /// constants the mapping itself uses. Otherwise the test would confirm only
    /// "the function equals itself", and renaming a context in
    /// `min-packet` would slip into the trace silently.
    #[test]
    fn data_context_bytes_map_to_mechanisms() {
        let cases: &[(u8, PktCtx)] = &[
            (0x00, PktCtx::Lxmf),
            (0x01, PktCtx::ResourcePart),
            (0x02, PktCtx::ResourceAdv),
            (0x03, PktCtx::ResourceReq),
            (0x04, PktCtx::ResourceHmu),
            (0x05, PktCtx::ResourceProof),
            (0x06, PktCtx::ResourceIcl),
            (0x07, PktCtx::ResourceRcl),
            (0x0E, PktCtx::Channel),
            (0x10, PktCtx::Ratchet),
            (0x11, PktCtx::PqBundleReq),
            (0xFA, PktCtx::Keepalive),
            (0xFB, PktCtx::LinkIdentify),
            (0xFC, PktCtx::LinkClose),
            (0xFE, PktCtx::Lrrtt),
        ];
        for (byte, expected) in cases {
            assert_eq!(
                PktCtx::from_data_context(*byte),
                *expected,
                "context 0x{byte:02x}"
            );
        }
        // An unknown context must be VISIBLE as a separate cell, not
        // silently merged with LXMF: otherwise a new packet type will not appear in
        // the coverage table at all.
        assert_eq!(PktCtx::from_data_context(0x42), PktCtx::DataOther);
    }

    #[test]
    fn summary_serializes_without_e2e() {
        let summary = SummaryJson {
            schema_version: SCHEMA_VERSION,
            name: "t".into(),
            seed: 1,
            nodes: 2,
            duration_ms: 1000,
            delivery_is_metric: true,
            node_meta: vec![NodeMeta {
                id: 0,
                dest_hash: "aa".into(),
                pos: None,
            }],
            edges: vec![],
            transport: TransportSummary {
                delivered: 0,
                lost: 0,
                bytes_on_wire: 0,
                latency: None,
                tx_by_ctx: Default::default(),
                tx_relayed_by_ctx: Default::default(),
                tx_bytes: 0,
            },
            e2e: None,
            node_metrics: vec![],
            medium: None,
            group: None,
        };
        let json = serde_json::to_string(&summary).unwrap();
        assert!(json.contains(r#""schema_version":7"#));
        assert!(!json.contains("pos"), "pos hidden when None");
        assert!(
            !json.contains("group"),
            "no group posts — the field is hidden"
        );
        assert!(
            !json.contains("medium"),
            "without [medium] the field is hidden — a run with the old channel model"
        );
    }

    /// P0: node telemetry must reach the artifact — before, it was
    /// collected into `RunReport` and silently lost in `run_scenario`.
    #[test]
    fn summary_carries_node_metrics() {
        let summary = SummaryJson {
            schema_version: SCHEMA_VERSION,
            name: "t".into(),
            seed: 1,
            nodes: 1,
            duration_ms: 1000,
            delivery_is_metric: true,
            node_meta: vec![],
            edges: vec![],
            transport: TransportSummary {
                delivered: 0,
                lost: 0,
                bytes_on_wire: 0,
                latency: None,
                tx_by_ctx: Default::default(),
                tx_relayed_by_ctx: Default::default(),
                tx_bytes: 0,
            },
            e2e: None,
            node_metrics: vec![min_node::MetricsSnapshot {
                rx: 7,
                tx: 3,
                ..Default::default()
            }],
            medium: None,
            group: None,
        };
        let json = serde_json::to_string(&summary).unwrap();
        assert!(json.contains(r#""node_metrics":[{"rx":7,"tx":3"#), "{json}");
    }

    /// P1: the medium summary must reach the artifact together with its parameters —
    /// without them channel occupancy has nothing to be compared against.
    #[test]
    fn summary_carries_medium_when_enabled() {
        let summary = SummaryJson {
            schema_version: SCHEMA_VERSION,
            name: "t".into(),
            seed: 1,
            nodes: 1,
            duration_ms: 1000,
            delivery_is_metric: true,
            node_meta: vec![],
            edges: vec![],
            transport: TransportSummary {
                delivered: 0,
                lost: 0,
                bytes_on_wire: 0,
                latency: None,
                tx_by_ctx: Default::default(),
                tx_relayed_by_ctx: Default::default(),
                tx_bytes: 0,
            },
            e2e: None,
            node_metrics: vec![],
            medium: Some(crate::medium::MediumReport {
                model: crate::MediumModel::preset_ble(),
                tx_frames: 4,
                offered_frames: 5,
                queue_drops: 1,
                collisions: 2,
                collision_rate: 0.5,
                contention_below_clock_tick: false,
                airtime_ms: 250,
                busy_fraction_mean: 0.25,
                busy_fraction_max: 0.4,
                deferral_ms: 12,
                airtime_share_pct: [(PktClass::Announce, 61.5)].into_iter().collect(),
                airtime_share_by_ctx_pct: [(PktCtx::ResourcePart, 61.5)].into_iter().collect(),
                queue_depth: None,
            }),
            group: None,
        };
        let json = serde_json::to_string(&summary).unwrap();
        assert!(
            json.contains(r#""medium":{"model":{"bitrate_bps":700000"#),
            "{json}"
        );
        assert!(json.contains(r#""collisions":2"#), "{json}");
        assert!(json.contains(r#""queue_drops":1"#), "{json}");
        assert!(
            json.contains(r#""airtime_share_pct":{"announce":61.5}"#),
            "the airtime share by class must reach the artifact: {json}"
        );
        // Schema 6: breakdown of the air by MECHANISM. Pinned as a literal, like the neighbour
        // above — renaming a `PktCtx` variant changes `summary.json` for an
        // external consumer, and the test must see this, not the web layer.
        assert!(
            json.contains(r#""airtime_share_by_ctx_pct":{"resource_part":61.5}"#),
            "the airtime share by mechanism must reach the artifact: {json}"
        );
    }
}
