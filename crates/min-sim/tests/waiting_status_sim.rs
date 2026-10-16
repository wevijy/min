// SPDX-License-Identifier: Apache-2.0
//! TASK-374: what the sender's bubble says about a message the peer never
//! confirms.
//!
//! Scene: two nodes that know each other on a LAN edge. A sends one text;
//! B receives it, but every delivery-ACK frame B sends is lost, so the
//! message is never delivered as far as A knows. The scene keeps the last
//! status A reports for the text, the one a live bubble shows.
//!
//! Decision 2026-10-16, variant (b): a message undelivered past
//! [`DEFAULT_OUTBOX_WAITING_STATUS_AFTER_SECS`] reads "recipient offline,
//! waiting" ([`SendStatus::WaitingForPeer`]) until it is delivered or dies.

use std::time::Duration;

use min_node::config::{Config, DEFAULT_OUTBOX_WAITING_STATUS_AFTER_SECS};
use min_node::{NodeEvent, SendStatus};
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, NodeId, Scenario, ScheduledAction, ScheduledEvent,
    SpawnArgs, Topology, Workload,
};

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);

/// The text, virtual ms.
const SENT_AT_MS: u64 = 10_000;

/// Virtual time the scene runs: twice the waiting threshold.
const STAGE: Duration = Duration::from_secs(2 * DEFAULT_OUTBOX_WAITING_STATUS_AFTER_SECS);

/// Retries that disable the hand-off to a propagation node within the
/// stage: the lever `config.rs` names for this.
const NO_HANDOFF: u32 = 1000;

/// The statuses A reported for the text, with their virtual ms.
async fn statuses(handoff: bool) -> Vec<(u64, SendStatus)> {
    let scenario = Scenario {
        seed: 1,
        nodes: 2,
        topology: Topology::Line,
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        schedule: vec![ScheduledEvent {
            at_ms: SENT_AT_MS,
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
    let config_fn = move |_id: NodeId| {
        let mut c = Config::default();
        if !handoff {
            c.outbox.offline_handoff_after_attempts = NO_HANDOFF;
        }
        c
    };
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    run.net.drop_pkts_from_matching(B, min_sim::is_delivery_ack);
    let mut seen = Vec::new();
    let mut received = 0u32;
    let watch = async {
        while let Some((node, t, ev)) = run.next_event().await {
            match ev {
                NodeEvent::SendReceipt { status, .. } if node == A => seen.push((t, status)),
                NodeEvent::LxmfReceived { .. } if node == B => received += 1,
                _ => {}
            }
        }
    };
    let _ = tokio::time::timeout(STAGE, watch).await;
    run.shutdown().await;
    assert_eq!(received, 1, "B gets the text; only its ACKs are lost");
    assert!(
        !seen
            .iter()
            .any(|(_, s)| matches!(s, SendStatus::Delivered { .. })),
        "every ACK is lost: {seen:?}"
    );
    seen
}

fn waiting(s: &SendStatus) -> bool {
    matches!(s, SendStatus::WaitingForPeer)
}

/// Without a hand-off to refuse, only the age of the message can say
/// "waiting": nothing before the threshold, and the bubble stays there.
#[tokio::test(start_paused = true)]
async fn an_unconfirmed_message_reads_waiting_after_the_threshold() {
    let seen = statuses(false).await;
    let threshold_ms = SENT_AT_MS + DEFAULT_OUTBOX_WAITING_STATUS_AFTER_SECS * 1000;
    let early: Vec<_> = seen
        .iter()
        .filter(|(t, s)| *t < threshold_ms && waiting(s))
        .collect();
    assert!(early.is_empty(), "waiting before the threshold: {early:?}");
    assert!(
        seen.iter().any(|(t, s)| *t >= threshold_ms && waiting(s)),
        "waiting after the threshold: {seen:?}"
    );
    let last = seen.last().map(|(_, s)| s);
    assert!(last.is_some_and(waiting), "the bubble ends on {last:?}");
}

/// With the hand-off refused (no propagation node) "waiting" comes early, as
/// before; a retry must not turn the bubble back to "sending".
#[tokio::test(start_paused = true)]
async fn a_retry_does_not_take_the_waiting_status_back() {
    let seen = statuses(true).await;
    let last = seen.last().map(|(_, s)| s);
    assert!(last.is_some_and(waiting), "the bubble ends on {last:?}");
}
