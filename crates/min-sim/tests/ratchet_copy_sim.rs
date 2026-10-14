// SPDX-License-Identifier: Apache-2.0
//! TASK-344: a copy of a 1:1 ratchet frame does not reach MLS a second time.
//!
//! Min sends a Link frame on every interface, so with two paths to the peer
//! (on the stand: Wi-Fi and a TCP relay) each frame arrives twice. The copy
//! of a frame already decrypted went into MLS again and failed there as a
//! `SecretReuseError`: 10 per side for 10 texts on the stand.
//!
//! Scene: two nodes that know each other on one wire; A sends ten texts to
//! B. Arm "every packet twice" doubles each packet on the wire; arm "one
//! copy" is the same scene without doubling, the baseline the first must
//! match.

use std::time::Duration;

use min_node::config::Config;
use min_node::{MetricsSnapshot, NodeEvent};
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, Scenario, ScheduledAction,
    ScheduledEvent, SpawnArgs, Topology, Workload,
};

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);

const TEXTS: u64 = 10;

/// Virtual time the scene may take.
const STAGE: Duration = Duration::from_secs(300);

fn config(_id: NodeId) -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 2;
    c.outbox.tick_interval_secs = 1;
    c
}

fn wired_link(dup_p: f64) -> LinkModel {
    LinkModel {
        latency_ms: 10,
        bandwidth_bps: 10_000_000,
        loss: LossModel::Uniform { p: 0.0 },
        dup_p,
        reorder_p: 0.0,
        mtu: 65_536,
        mtu_policy: MtuPolicy::Drop,
    }
}

/// What both ends counted once B holds all the texts.
struct Outcome {
    received: u64,
    a: MetricsSnapshot,
    b: MetricsSnapshot,
}

async fn ten_texts(dup_p: f64) -> Outcome {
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
        seed: 344,
        nodes: 2,
        topology: Topology::Line,
        default_link: wired_link(dup_p),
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
    // Let the last acks and their copies land.
    tokio::time::sleep(Duration::from_secs(10)).await;
    let a = run.nodes[A.0 as usize].metrics.snapshot();
    let b = run.nodes[B.0 as usize].metrics.snapshot();
    run.shutdown().await;
    Outcome { received, a, b }
}

#[tokio::test(start_paused = true)]
async fn a_copy_of_a_ratchet_frame_does_not_reach_mls_again() {
    let once = ten_texts(0.0).await;
    assert_eq!(once.received, TEXTS, "baseline: every text arrives");
    assert_eq!(
        (once.a.ratchet_rx_failed, once.b.ratchet_rx_failed),
        (0, 0),
        "baseline: nothing fails without copies"
    );
    assert_eq!(
        (once.a.ratchet_rx_copies, once.b.ratchet_rx_copies),
        (0, 0),
        "baseline: no copies to drop"
    );

    let twice = ten_texts(1.0).await;
    assert_eq!(twice.received, TEXTS, "every text arrives once");
    assert_eq!(
        (twice.a.ratchet_rx_failed, twice.b.ratchet_rx_failed),
        (0, 0),
        "no copy reached MLS"
    );
    assert!(
        twice.b.ratchet_rx_copies >= TEXTS,
        "B dropped the copies of the texts: {}",
        twice.b.ratchet_rx_copies
    );
}
