// SPDX-License-Identifier: Apache-2.0
//! Simulator run reports: transport metrics, percentiles, e2e workload.

/// Metrics of one `SimNet` run (snapshot via [`crate::SimNet::report`]).
#[derive(Debug, Clone, Default)]
pub struct SimReport {
    /// Number of packets successfully delivered to the recipient's inbox.
    pub delivered: u64,
    /// Number of packets lost (`loss_p` roll, or `len > mtu`).
    pub lost: u64,
    /// Delivery latency of each delivered packet, ms — raw samples.
    /// Aggregation — [`SimReport::latency_stats`].
    pub latency_ms: Vec<u64>,
    /// Total number of bytes actually put on the wire (delivered packets).
    pub bytes_on_wire: u64,
    /// Number of protocol retransmits. **Always `0` until S2 telemetry in
    /// min-node** — `SimNet` sees only raw packets at the transport
    /// level and cannot tell a resend from a new packet. Data source —
    /// `NodeEvent::TelemetrySnapshot` (node.rs slice, after the PQ-BODY-1 merge).
    pub retransmits: u64,
    /// `SIM-COVERAGE-MATRIX`: number of TRANSMISSIONS per mechanism
    /// ([`crate::trace::PktCtx`]). Counted once per transmission, not per
    /// recipient — a broadcast to `k` neighbours counts as 1, not `k` (same
    /// semantics as `airtime_by_class`).
    pub tx_by_ctx: std::collections::BTreeMap<crate::trace::PktCtx, u64>,
    /// TASK-364: bytes of those transmissions, each counted once like
    /// `tx_by_ctx`. Unlike `bytes_on_wire`, a broadcast heard by `k`
    /// neighbours adds its length once, not `k` times.
    pub tx_bytes_by_ctx: std::collections::BTreeMap<crate::trace::PktCtx, u64>,
    /// Of these, relays (`hops > 0`): the "relays" cell of the §1 table
    /// `docs/packet-reliability-matrix.md`.
    pub tx_relayed_by_ctx: std::collections::BTreeMap<crate::trace::PktCtx, u64>,
}

impl SimReport {
    /// Percentiles of link-level delivery latency. `None` — there were no deliveries.
    pub fn latency_stats(&self) -> Option<LatencyStats> {
        LatencyStats::from_samples(&self.latency_ms)
    }
}

/// Latency percentiles (nearest-rank over a sorted sample).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct LatencyStats {
    /// Number of samples.
    pub count: u64,
    /// Median, ms.
    pub p50_ms: u64,
    /// 95th percentile, ms.
    pub p95_ms: u64,
    /// 99th percentile, ms.
    pub p99_ms: u64,
    /// Largest sample, ms.
    pub max_ms: u64,
}

impl LatencyStats {
    /// Nearest-rank percentiles: `value[ceil(p/100 * n) - 1]` over a
    /// sorted copy. `None` for an empty sample.
    pub fn from_samples(samples: &[u64]) -> Option<Self> {
        if samples.is_empty() {
            return None;
        }
        let mut sorted = samples.to_vec();
        sorted.sort_unstable();
        let nearest_rank = |p: u64| -> u64 {
            let n = sorted.len() as u64;
            // ceil(p * n / 100), 1-based rank → 0-based index.
            let rank = (p * n).div_ceil(100).max(1);
            sorted[(rank - 1) as usize]
        };
        Some(Self {
            count: sorted.len() as u64,
            p50_ms: nearest_rank(50),
            p95_ms: nearest_rank(95),
            p99_ms: nearest_rank(99),
            max_ms: *sorted.last().expect("non-empty"),
        })
    }
}

/// Result of the e2e workload ([`crate::Workload`]): sent/delivered are counted by
/// `send_id` markers in the payloads, latencies in virtual ms from the send
/// command to the recipient's `NodeEvent::LxmfReceived`.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct WorkloadReport {
    /// Workload sends issued.
    pub sent: u64,
    /// Sends whose marker reached their own recipient; each send counts
    /// once, at its first copy.
    pub delivered: u64,
    /// `delivered / sent`; `0.0` when `sent == 0`.
    pub delivery_ratio: f64,
    /// Send-to-receipt latency over the delivered sends, virtual ms; `None`
    /// when nothing was delivered.
    pub latency: Option<LatencyStats>,
    /// P0: sends that ended with an explicit `SendStatus::Failed`.
    /// `sent - delivered - failed` = **silent** losses, that is, those the user
    /// does not learn about. The split was introduced because until
    /// P0 both categories were merged into `sent - delivered`.
    pub failed: u64,
}

/// Full run report: transport layer + e2e workload.
#[derive(Debug, Clone, Default)]
pub struct RunReport {
    /// Packet-level metrics of the `SimNet`.
    pub transport: SimReport,
    /// Percentiles of `transport.latency_ms`; `None` without deliveries.
    pub transport_latency: Option<LatencyStats>,
    /// `None` — the scenario ran with [`crate::Workload::None`].
    pub e2e: Option<WorkloadReport>,
    /// S1b: per-node telemetry (index = `NodeId`): rx/tx/dropped/
    /// spooled/resource_retransmits. Complements the wire metrics of `transport`
    /// with internal node counters, invisible at the trace level.
    pub node_metrics: Vec<min_node::MetricsSnapshot>,
    /// P1: summary of the shared medium. `None` — a scenario without `[medium]`, that is,
    /// a model with infinite channel capacity: occupancy, collisions and queue
    /// drops are not measured in such a run, and the capacity figures are unreliable.
    pub medium: Option<crate::medium::MediumReport>,
    /// TASK-170 (p): `group_inbox` rows of each durable node over the groups
    /// this run created, read after the stop (index = `NodeId`); `None` for
    /// a node whose store lived in memory.
    pub group_rows: Vec<Option<usize>>,
    /// TASK-363: delivery of the schedule's group posts; `None` when the
    /// run posted nothing to a group.
    pub group: Option<crate::GroupReport>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_stats_empty_is_none() {
        assert_eq!(LatencyStats::from_samples(&[]), None);
    }

    #[test]
    fn latency_stats_nearest_rank_1_to_100() {
        let samples: Vec<u64> = (1..=100).collect();
        let stats = LatencyStats::from_samples(&samples).expect("non-empty");
        assert_eq!(stats.count, 100);
        assert_eq!(stats.p50_ms, 50);
        assert_eq!(stats.p95_ms, 95);
        assert_eq!(stats.p99_ms, 99);
        assert_eq!(stats.max_ms, 100);
    }

    #[test]
    fn latency_stats_single_sample() {
        let stats = LatencyStats::from_samples(&[42]).expect("non-empty");
        assert_eq!(stats.p50_ms, 42);
        assert_eq!(stats.p99_ms, 42);
        assert_eq!(stats.max_ms, 42);
    }

    #[test]
    fn latency_stats_unsorted_input() {
        let stats = LatencyStats::from_samples(&[30, 10, 20]).expect("non-empty");
        assert_eq!(stats.p50_ms, 20);
        assert_eq!(stats.max_ms, 30);
    }
}
