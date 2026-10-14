// SPDX-License-Identifier: Apache-2.0
//! TASK-350: the first message to a known peer goes on the wire once.
//!
//! Scene: two nodes that know each other, no session yet; A sends one text
//! to B. The text waits in the secure-send queue while the session comes
//! up. B's announce redrove the outbox row to 'now' in the meantime; the
//! secure flush sent it over the fresh session and left that deadline in
//! place, and the delivery tick sent it again: B stored the first copy and dropped the second, and both copies
//! and both ACKs crossed the wire.
//!
//! The instrument is B's count of dropped second copies: one on the old
//! code. The send restarts the row's ACK window now, so the tick no longer
//! finds it due.

use std::time::Duration;

use min_node::config::Config;
use min_node::{MetricsSnapshot, NodeEvent};
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, NodeId, Scenario, ScheduledAction, ScheduledEvent,
    SpawnArgs, Topology, Workload,
};

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);

/// Virtual time the scene may take.
const STAGE: Duration = Duration::from_secs(60);

fn config(_id: NodeId) -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 2;
    c
}

#[tokio::test(start_paused = true)]
async fn the_first_message_to_a_known_peer_is_sent_once() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let scenario = Scenario {
        seed: 1,
        nodes: 2,
        topology: Topology::Line,
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        schedule: vec![ScheduledEvent {
            at_ms: 10_000,
            action: ScheduledAction::Send {
                who: A,
                to: B,
                payload_bytes: 64,
            },
        }],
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
                break;
            }
        }
    };
    let _ = tokio::time::timeout(STAGE, watch).await;
    // Room for a second copy to land, as it did 10 s after the first.
    tokio::time::sleep(Duration::from_secs(30)).await;
    let b: MetricsSnapshot = run.nodes[B.0 as usize].metrics.snapshot();
    run.shutdown().await;

    assert_eq!(received, 1, "the text arrives");
    assert_eq!(
        b.lxmf_duplicate_received, 0,
        "B got the text once; second copies: {}",
        b.lxmf_duplicate_received
    );
}
