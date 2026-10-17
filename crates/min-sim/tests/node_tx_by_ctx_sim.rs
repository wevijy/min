// SPDX-License-Identifier: Apache-2.0
//! TASK-387: the node's own per-mechanism send counters agree with the
//! simulator's count of the wire.
//!
//! A device has no `summary.json`: what it sent, by mechanism, is only what
//! the node counts itself (`MetricsSnapshot::tx_by_ctx`, read on the stand
//! from the bug report). That count is worth comparing with a scene only if
//! the two instruments agree where both exist. Here both exist: every frame a
//! node hands to its transport reaches `SimNet`, which counts it in
//! `tx_by_ctx` / `tx_bytes_by_ctx` once per frame. Summed over the nodes, the
//! node's count must equal the wire's, mechanism by mechanism.
//!
//! A frame sent around the node's counting seam (`LinkRouted`) shows up as a
//! wire count with no node count behind it, so this arm also proves the seam
//! sees every send.

use std::time::Duration;

use min_node::config::Config;
use min_node::wire_ctx::WireCtx;
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, NodeId, Scenario, ScheduledAction, ScheduledEvent,
    SpawnArgs, Topology, Workload,
};

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);

/// Texts each way, a second apart, from 10 s.
const TEXTS: u64 = 6;

fn sends() -> Vec<ScheduledEvent> {
    (0..TEXTS)
        .flat_map(|i| {
            [(A, B), (B, A)].map(|(who, to)| ScheduledEvent {
                at_ms: 10_000 + i * 1_000,
                action: ScheduledAction::Send {
                    who,
                    to,
                    payload_bytes: 64,
                },
            })
        })
        .collect()
}

#[tokio::test(start_paused = true)]
async fn the_node_counts_its_frames_as_the_wire_does() {
    let scenario = Scenario {
        seed: 1,
        nodes: 2,
        topology: Topology::Line,
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        schedule: sends(),
        medium: None,
        propagation: None,
        known_peers: vec![KnownPeer { who: A, peer: B }, KnownPeer { who: B, peer: A }],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config_fn = |_id: NodeId| Config::default();
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    let drain = async { while run.next_event().await.is_some() {} };
    let _ = tokio::time::timeout(Duration::from_secs(300), drain).await;
    let report = run.shutdown().await;

    let mut seen = Vec::new();
    for ctx in WireCtx::ALL {
        let frames: u64 = report
            .node_metrics
            .iter()
            .map(|m| m.tx_by_ctx.get(ctx).frames)
            .sum();
        let bytes: u64 = report
            .node_metrics
            .iter()
            .map(|m| m.tx_by_ctx.get(ctx).bytes)
            .sum();
        let wire_frames = report.transport.tx_by_ctx.get(&ctx).copied().unwrap_or(0);
        let wire_bytes = report
            .transport
            .tx_bytes_by_ctx
            .get(&ctx)
            .copied()
            .unwrap_or(0);
        assert_eq!(
            (frames, bytes),
            (wire_frames, wire_bytes),
            "{}: node (frames, bytes) against the wire",
            ctx.name()
        );
        if frames > 0 {
            seen.push(ctx.name());
        }
    }
    // Execution proof: the texts went out, so the comparison above was made
    // on live cells, not on a table of zeros.
    let ratchet: u64 = report
        .node_metrics
        .iter()
        .map(|m| m.tx_by_ctx.get(WireCtx::Ratchet).frames)
        .sum();
    assert!(
        ratchet >= 2 * TEXTS,
        "{ratchet} ratchet frames for {} texts; mechanisms seen: {seen:?}",
        2 * TEXTS
    );
    assert!(seen.len() >= 4, "mechanisms seen: {seen:?}");
}
