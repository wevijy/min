// SPDX-License-Identifier: Apache-2.0
//! TASK-384: how many handshakes a peer that answers the handshake but
//! drops every ACK costs, by the number of queued messages.
//!
//! Scene: two nodes that know each other on a LAN edge. A sends `texts`
//! texts to B; B receives them all, but every delivery-ACK frame B sends is
//! lost ([`SimNet::drop_pkts_from_matching`]). That is how an old version, a
//! node with a locked store or a relay that drops only ACKs look to A. Since
//! TASK-371 a row that outlives its ACK window on a session the peer never
//! confirmed drops the session and asks for a new handshake, at the row's
//! backoff, so the count of handshakes is what this scene reads.
//!
//! [`SimNet::drop_pkts_from_matching`]: min_sim::SimNet::drop_pkts_from_matching

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_node::config::Config;
use min_node::{NodeEvent, SendStatus};
use min_packet::{DataPacket, CONTEXT_RATCHET};
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, NodeId, Scenario, ScheduledAction, ScheduledEvent,
    SpawnArgs, Topology, Workload,
};

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);

/// The first text, virtual ms; the rest follow a second apart.
const FIRST_AT_MS: u64 = 10_000;

/// A delivery-ACK frame: a ratchet data packet whose cleartext wrapper flag
/// byte carries [`min_node::F_DELIVERY_ACK`].
fn is_delivery_ack(wire: &[u8]) -> bool {
    DataPacket::from_bytes(wire).is_ok_and(|p| {
        p.context == CONTEXT_RATCHET
            && p.encrypted_token
                .first()
                .is_some_and(|flags| flags & min_node::F_DELIVERY_ACK != 0)
    })
}

fn config(_id: NodeId) -> Config {
    Config::default()
}

fn sends(texts: u64) -> Vec<ScheduledEvent> {
    (0..texts)
        .map(|i| ScheduledEvent {
            at_ms: FIRST_AT_MS + i * 1_000,
            action: ScheduledAction::Send {
                who: A,
                to: B,
                payload_bytes: 64,
            },
        })
        .collect()
}

/// What the scene saw.
#[derive(Debug)]
struct Seen {
    /// Sessions A brought up with B.
    handshakes: u64,
    /// Texts B received, duplicates included.
    received: u64,
    /// A's texts marked delivered; every ACK is lost, so this must stay 0.
    delivered: u64,
}

async fn handshakes(texts: u64, stage: Duration) -> Seen {
    let scenario = Scenario {
        seed: 1,
        nodes: 2,
        topology: Topology::Line,
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        schedule: sends(texts),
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
    run.net.drop_pkts_from_matching(B, is_delivery_ack);
    let mut seen = Seen {
        handshakes: 0,
        received: 0,
        delivered: 0,
    };
    let watch = async {
        while let Some((node, _, ev)) = run.next_event().await {
            match ev {
                NodeEvent::SecureSessionEstablished { .. } if node == A => seen.handshakes += 1,
                NodeEvent::LxmfReceived { .. } if node == B => seen.received += 1,
                NodeEvent::SendReceipt {
                    status: SendStatus::Delivered { .. },
                    ..
                } if node == A => seen.delivered += 1,
                _ => {}
            }
        }
    };
    let _ = tokio::time::timeout(stage, watch).await;
    run.shutdown().await;
    seen
}

/// Sessions A brings up when every ACK is lost: the first handshake, then
/// one more when TASK-371 drops the session nobody confirmed. That second
/// one resumes the persisted session (no BUNDLE), and a resumed session
/// carries no unconfirmed-WELCOME mark, so TASK-371 never fires on it again.
/// A week measured 2 at 1, 10 and 50 queued texts (TASK-384).
const SESSIONS_WITHOUT_ACKS: u64 = 2;

/// TASK-384: the handshakes a peer that drops ACKs costs do not grow with
/// the queue. On the per-row reading of TASK-371 ten texts would bring a
/// handshake per row each backoff, dozens in six hours.
#[tokio::test(start_paused = true)]
async fn lost_acks_cost_no_handshake_per_queued_text() {
    let texts = 10;
    let seen = handshakes(texts, Duration::from_secs(6 * 3600)).await;
    assert_eq!(seen.received, texts, "B gets every text: {seen:?}");
    assert_eq!(seen.delivered, 0, "every ACK is lost: {seen:?}");
    assert_eq!(seen.handshakes, SESSIONS_WITHOUT_ACKS, "{seen:?}");
}

/// TASK-384 AC#1: a week per queue size, for the record.
async fn week(texts: u64) {
    let started = std::time::Instant::now();
    let seen = handshakes(texts, Duration::from_secs(7 * 24 * 3600)).await;
    println!(
        "week, {texts} texts: {seen:?}, wall {:?}",
        started.elapsed()
    );
}

#[tokio::test(start_paused = true)]
#[ignore = "measurement, minutes of wall time"]
async fn week_1() {
    week(1).await;
}

#[tokio::test(start_paused = true)]
#[ignore = "measurement, minutes of wall time"]
async fn week_10() {
    week(10).await;
}

#[tokio::test(start_paused = true)]
#[ignore = "measurement, minutes of wall time"]
async fn week_50() {
    week(50).await;
}
