// SPDX-License-Identifier: Apache-2.0
//! TASK-384: how many handshakes a peer that answers the handshake but
//! drops every ACK costs, by the number of queued messages.
//!
//! Scene: two nodes that know each other on a LAN edge. A sends `texts`
//! texts to B; B receives them all, but every frame B sends under the
//! session after the handshake is lost: its delivery ACKs and its profile
//! (TASK-619), which would confirm the session to A as well
//! ([`SimNet::drop_pkts_from_matching`], `min_sim::is_session_payload`).
//! That is how an old version or a node with a locked store look to A. Since
//! TASK-371 a row that outlives its ACK window on a session the peer never
//! confirmed drops the session and asks for a new handshake, at the row's
//! backoff, so the count of handshakes is what this scene reads.
//!
//! [`SimNet::drop_pkts_from_matching`]: min_sim::SimNet::drop_pkts_from_matching

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_node::config::{Config, RedriveOnAnnounce};
use min_node::wire_ctx::WireCtx;
use min_node::{NodeEvent, SendStatus};
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, NodeId, Scenario, ScheduledAction, ScheduledEvent,
    SpawnArgs, Topology, Workload,
};

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);

/// The first text, virtual ms; the rest follow a second apart.
const FIRST_AT_MS: u64 = 10_000;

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
    /// A's `SendReceipt { Sending }`: the first send of a row and every retry
    /// (TASK-385).
    sending: u64,
    /// Ratchet frames A handed its transport: texts, retries, handshakes.
    ratchet_frames: u64,
}

async fn handshakes(texts: u64, stage: Duration, redrive: RedriveOnAnnounce) -> Seen {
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
    let config = |_id: NodeId| {
        let mut config = Config::default();
        config.outbox.redrive_on_announce = redrive;
        config
    };
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config,
    })
    .expect("spawn");
    run.net
        .drop_pkts_from_matching(B, min_sim::is_session_payload);
    let mut seen = Seen {
        handshakes: 0,
        received: 0,
        delivered: 0,
        sending: 0,
        ratchet_frames: 0,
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
                NodeEvent::SendReceipt {
                    status: SendStatus::Sending,
                    ..
                } if node == A => seen.sending += 1,
                _ => {}
            }
        }
    };
    let _ = tokio::time::timeout(stage, watch).await;
    let report = run.shutdown().await;
    seen.ratchet_frames = report.node_metrics[A.0 as usize]
        .tx_by_ctx
        .get(WireCtx::Ratchet)
        .frames;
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
    let stage = Duration::from_secs(6 * 3600);
    let seen = handshakes(texts, stage, RedriveOnAnnounce::All).await;
    assert_eq!(seen.received, texts, "B gets every text: {seen:?}");
    assert_eq!(seen.delivered, 0, "every ACK is lost: {seen:?}");
    // TASK-600: a pair's Link closes at the end of each rendezvous period
    // and the queued rows raise a new one: one handshake per period ended
    // within the stage, whatever the length of the queue.
    let period_ms = min_node::rendezvous::RENDEZVOUS_PERIOD_SECS * 1000;
    let start = min_sim::SIM_WALL_EPOCH_MS;
    let end = start + stage.as_millis() as u64;
    let periods_ended = end / period_ms - start / period_ms;
    assert_eq!(
        seen.handshakes,
        SESSIONS_WITHOUT_ACKS + periods_ended,
        "{seen:?}"
    );
}

/// TASK-385: an announce from a peer that never left is no news, so it
/// does not pull the queue forward. Every ACK is lost here and B announces
/// every 240 s; before the fix each announce sent every queued row again,
/// 3 627 sends a day for ten texts against 300 for the backoff ladder alone
/// (`RedriveOnAnnounce::Off`). The bound leaves room for one pull of the
/// whole queue: B's first announce, when A has heard none before it.
#[tokio::test(start_paused = true)]
async fn an_announce_from_a_peer_that_never_left_does_not_pull_the_queue() {
    let texts = 10;
    let stage = Duration::from_secs(6 * 3600);
    let default = handshakes(texts, stage, RedriveOnAnnounce::All).await;
    let ladder = handshakes(texts, stage, RedriveOnAnnounce::Off).await;
    for seen in [&default, &ladder] {
        assert_eq!(seen.received, texts, "B gets every text: {seen:?}");
        assert_eq!(seen.delivered, 0, "every ACK is lost: {seen:?}");
    }
    // Execution proof: the ladder retried, so the comparison is about retries.
    assert!(ladder.sending > 2 * texts, "{ladder:?}");
    assert!(
        default.sending <= ladder.sending + texts,
        "announces pulled the queue: {default:?} against the ladder {ladder:?}"
    );
}

/// TASK-384 AC#1: a week per queue size, for the record.
async fn week(texts: u64) {
    let started = std::time::Instant::now();
    let seen = handshakes(
        texts,
        Duration::from_secs(7 * 24 * 3600),
        RedriveOnAnnounce::All,
    )
    .await;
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

/// TASK-385 AC#1: retries a day per queue size, read against the outcomes
/// pre-registered in the task.
async fn day(texts: u64, redrive: RedriveOnAnnounce) {
    let started = std::time::Instant::now();
    let seen = handshakes(texts, Duration::from_secs(24 * 3600), redrive).await;
    println!(
        "day, {texts} texts, {redrive:?}: {seen:?}, wall {:?}",
        started.elapsed()
    );
}

#[tokio::test(start_paused = true)]
#[ignore = "measurement, minutes of wall time"]
async fn day_1() {
    day(1, RedriveOnAnnounce::All).await;
}

#[tokio::test(start_paused = true)]
#[ignore = "measurement, minutes of wall time"]
async fn day_10() {
    day(10, RedriveOnAnnounce::All).await;
}

#[tokio::test(start_paused = true)]
#[ignore = "measurement, minutes of wall time"]
async fn day_50() {
    day(50, RedriveOnAnnounce::All).await;
}

#[tokio::test(start_paused = true)]
#[ignore = "measurement, minutes of wall time"]
async fn day_10_retried() {
    day(10, RedriveOnAnnounce::Retried).await;
}

#[tokio::test(start_paused = true)]
#[ignore = "measurement, minutes of wall time"]
async fn day_10_off() {
    day(10, RedriveOnAnnounce::Off).await;
}
