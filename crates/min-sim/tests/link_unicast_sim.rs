// SPDX-License-Identifier: Apache-2.0
//! TASK-345: a Link's traffic goes to its peer, not to every neighbour.
//!
//! Scene: a triangle A—B—C with no relay, every node a neighbour of the
//! other two. A and B know each other, A sends texts to B over their Link.
//! C is not on the Link's path: it hears A's and B's announces and
//! requests, addressed to destinations, and nothing of the Link. Before the
//! fix A and B sent every Link packet to both neighbours, and C received
//! half of the Link's bytes.
//!
//! The instrument is the packet trace: what each node received, by class.
//! A Link's packets are of the classes `Data`, `LinkProof` and `Proof`;
//! B receiving them is the positive control.

use std::time::Duration;

use min_node::config::Config;
use min_node::{MetricsSnapshot, NodeEvent};
use min_sim::trace::{PktClass, TraceEvent, TraceRecord};
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, Scenario, ScheduledAction,
    ScheduledEvent, SpawnArgs, Topology, Workload,
};

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);
const C: NodeId = NodeId(2);

const TEXTS: u64 = 10;

/// Virtual time the scene may take.
const STAGE: Duration = Duration::from_secs(300);

fn config(_id: NodeId) -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 2;
    c.outbox.tick_interval_secs = 1;
    c
}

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

/// Bytes of a Link's classes each node received from A or B.
#[derive(Debug, Default)]
struct LinkBytes {
    at_b: u64,
    at_c: u64,
}

fn is_link_class(class: PktClass) -> bool {
    matches!(
        class,
        PktClass::Data | PktClass::LinkProof | PktClass::Proof
    )
}

#[tokio::test(start_paused = true)]
async fn a_links_traffic_does_not_reach_a_neighbour_off_its_path() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let schedule = (0..TEXTS)
        .map(|i| ScheduledEvent {
            at_ms: 10_000 + i * 2_000,
            action: ScheduledAction::Send {
                who: A,
                to: B,
                payload_bytes: 64,
            },
        })
        .collect();
    let scenario = Scenario {
        seed: 345,
        nodes: 3,
        topology: Topology::Ring,
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule,
        medium: None,
        propagation: None,
        known_peers: vec![KnownPeer { who: A, peer: B }, KnownPeer { who: B, peer: A }],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config,
    })
    .expect("spawn");
    let (trace_tx, mut trace_rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
    run.set_trace(trace_tx);
    let mut received = 0;
    let watch = async {
        while let Some((node, _, ev)) = run.next_event().await {
            if node == B && matches!(ev, NodeEvent::LxmfReceived { .. }) {
                received += 1;
                if received == TEXTS {
                    break;
                }
            }
        }
    };
    let _ = tokio::time::timeout(STAGE, watch).await;
    // Let the last acks land.
    tokio::time::sleep(Duration::from_secs(10)).await;
    let a: MetricsSnapshot = run.nodes[A.0 as usize].metrics.snapshot();
    run.shutdown().await;

    let mut link = LinkBytes::default();
    while let Ok(record) = trace_rx.try_recv() {
        let TraceEvent::Pkt {
            from,
            to,
            bytes,
            class,
            ..
        } = record.event
        else {
            continue;
        };
        if from == C.0 || !is_link_class(class) {
            continue;
        }
        if to == B.0 {
            link.at_b += bytes;
        } else if to == C.0 {
            link.at_c += bytes;
        }
    }
    assert_eq!(received, TEXTS, "every text arrives");
    assert!(link.at_b > 0, "the instrument sees the Link: {link:?}");
    assert_eq!(link.at_c, 0, "C is off the Link's path: {link:?}");
    assert!(
        a.link_tx_unicast > 0,
        "A routed the Link: {}",
        a.link_tx_unicast
    );
}
