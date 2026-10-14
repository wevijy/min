// SPDX-License-Identifier: Apache-2.0
//! TASK-341: one outbox row goes onto the propagation node once.
//!
//! Scene: A(0) sender, C(1) propagation node, B(2) recipient, on a line
//! 0—1—2 where C is not a relay. B is offline when A sends, so the message
//! waits out the session's establish window and then goes to C as an
//! offline envelope. Two paths hand that row to the node: the establish
//! timeout and the outbox tick. Before the fix both uploaded it, about 8 ms
//! apart, and C stored two envelopes of one message.
//!
//! The instrument is A's `StoredOnNode` receipts: the sender emits one per
//! verdict the node accepted, so the count is the number of envelopes C
//! took for the row.

use std::time::Duration;

use min_node::config::Config;
use min_node::events::SendStatus;
use min_node::NodeEvent;
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, PropagationRoles, Scenario,
    ScheduledAction, ScheduledEvent, SpawnArgs, Topology, Workload,
};

const A: NodeId = NodeId(0);
const C: NodeId = NodeId(1);
const B: NodeId = NodeId(2);

/// A has heard C's announce by then.
const SEND_AT_MS: u64 = 10_000;

/// Virtual time watched after the send: past the establish window and
/// many outbox ticks, so a second upload would have happened.
const WATCH: Duration = Duration::from_secs(240);

fn config(tick_secs: u64) -> impl Fn(NodeId) -> Config {
    move |id| {
        let mut c = Config::default();
        c.announce.self_interval_secs = 2;
        c.outbox.tick_interval_secs = tick_secs;
        if id == C {
            c.propagation.file_disk_reserve_bytes = 0;
        }
        c
    }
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

/// How many envelopes of the one message C accepted from A.
async fn uploads_of_one_row(action: ScheduledAction, tick_secs: u64) -> u32 {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let at = |at_ms, action| ScheduledEvent { at_ms, action };
    let scenario = Scenario {
        seed: 341,
        nodes: 3,
        topology: Topology::Line,
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule: vec![
            at(1_000, ScheduledAction::NodeOffline { id: B }),
            at(SEND_AT_MS, action),
        ],
        medium: None,
        propagation: Some(PropagationRoles::single(C, vec![A])),
        // The offline envelope needs B's pre-key at A, and B takes content
        // only from a sender it knows (see `propagation_offline.toml`).
        known_peers: vec![KnownPeer { who: A, peer: B }, KnownPeer { who: B, peer: A }],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config_fn = config(tick_secs);
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    let mut stored = 0;
    let watch = async {
        while let Some((node, _, ev)) = run.next_event().await {
            if let NodeEvent::SendReceipt {
                status: SendStatus::StoredOnNode,
                ..
            } = ev
            {
                assert_eq!(node, A, "only the sender uploads");
                stored += 1;
            }
        }
    };
    let _ = tokio::time::timeout(WATCH, watch).await;
    run.shutdown().await;
    stored
}

#[tokio::test(start_paused = true)]
async fn an_offline_text_goes_onto_the_node_once() {
    let action = ScheduledAction::Send {
        who: A,
        to: B,
        payload_bytes: 128,
    };
    assert_eq!(uploads_of_one_row(action, 1).await, 1);
}

/// The outbox tick at its default: the two paths still meet.
#[tokio::test(start_paused = true)]
async fn an_offline_text_goes_onto_the_node_once_at_the_default_tick() {
    let tick = Config::default().outbox.tick_interval_secs;
    let action = ScheduledAction::Send {
        who: A,
        to: B,
        payload_bytes: 128,
    };
    assert_eq!(uploads_of_one_row(action, tick).await, 1);
}

/// A message with a file: the row that names the holder goes up once too.
#[tokio::test(start_paused = true)]
async fn an_offline_message_with_a_file_goes_onto_the_node_once() {
    let action = ScheduledAction::SendFile {
        who: A,
        to: B,
        bytes: 1 << 20,
    };
    assert_eq!(uploads_of_one_row(action, 1).await, 1);
}
