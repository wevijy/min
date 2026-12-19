// SPDX-License-Identifier: Apache-2.0
//! TASK-837: the first frame of a queued text, lost right after the session
//! with the peer comes up, is retried as soon as a fresh text's would be.
//!
//! While there is no session, every due tick of the row counts an attempt
//! (`Store::outbox_reschedule_unacked`) and the row climbs the backoff
//! ladder (`min_store::retry`): 30 s, 60 s, 120 s… The session comes up,
//! PKT-F19 makes the row due now and the delivery tick sends its first frame
//! on that session. Before TASK-837 the tick then deferred the row by the
//! rung it had climbed while nobody could hear it, not by the ACK window
//! that same send had just opened (TASK-350): graph 24 under scene seed 290
//! (TASK-601) lost that frame at 103 s and retried it at 220 s.
//!
//! Scene: two nodes that know each other on a LAN edge. The edge is down
//! when A sends one text and for two minutes after, so the row climbs the
//! ladder; then the edge comes back, the session comes up, and the first
//! frames A sends under it are lost — the text's among them.

// The air measurement prints its numbers, read by hand.
#![allow(clippy::print_stdout)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use min_node::config::{
    Config, DEFAULT_OUTBOX_TICK_INTERVAL_SECS, DEFAULT_OUTBOX_UNACKED_DEADLINE_SECS,
};
use min_node::{NodeEvent, SendStatus};
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, NodeId, Scenario, ScheduledAction, ScheduledEvent,
    SpawnArgs, Topology, Workload,
};

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);

/// The edge goes down, virtual ms.
const DOWN_AT_MS: u64 = 5_000;
/// The text, virtual ms.
const SENT_AT_MS: u64 = 10_000;
/// The edge comes back, virtual ms: past three rungs of the ladder.
const UP_AT_MS: u64 = 130_000;
/// Virtual time the scene runs: the edge's return plus the longest rung
/// the row can stand on by then, and room for the delivery after it.
const STAGE: Duration = Duration::from_secs(600);

/// How long, from the first frame A sends under the session, its session
/// frames are lost: the text's first frame on the session and the profile
/// that goes with the Link (TASK-619) leave within a tick of each other,
/// and a retry comes no sooner than an ACK window later.
const LOSS_WINDOW: Duration = Duration::from_secs(DEFAULT_OUTBOX_TICK_INTERVAL_SECS);

/// The retry period of a fresh text: a frame unacknowledged by its ACK
/// deadline goes again at the first delivery tick after it.
const FRESH_ROW_RETRY: Duration =
    Duration::from_secs(DEFAULT_OUTBOX_UNACKED_DEADLINE_SECS + DEFAULT_OUTBOX_TICK_INTERVAL_SECS);

/// When A's first session frame went out, and how many were lost.
static LOSS: Mutex<(Option<tokio::time::Instant>, u32)> = Mutex::new((None, 0));

/// Loses A's session frames (texts, ACKs, profile — not the handshake) for
/// [`LOSS_WINDOW`] from the first of them.
fn lost_after_session_up(wire: &[u8]) -> bool {
    if !min_sim::is_session_payload(wire) {
        return false;
    }
    let now = tokio::time::Instant::now();
    let mut loss = LOSS.lock().expect("loss window");
    let first = *loss.0.get_or_insert(now);
    if now.duration_since(first) < LOSS_WINDOW {
        loss.1 += 1;
        true
    } else {
        false
    }
}

/// What A reported for the text and when B got it, virtual ms.
#[derive(Debug, Default)]
struct Seen {
    /// A's `Sending` for the text: its first send and every retry.
    sending: Vec<u64>,
    /// B's receipt of the text.
    received: Vec<u64>,
    /// A's `Delivered` for the text.
    delivered: Option<u64>,
    /// A's session frames the loss window took.
    lost: u32,
}

async fn scene() -> Seen {
    let scenario = Scenario {
        seed: 1,
        nodes: 2,
        topology: Topology::Line,
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        schedule: vec![
            ScheduledEvent {
                at_ms: DOWN_AT_MS,
                action: ScheduledAction::LinkDown { a: A, b: B },
            },
            ScheduledEvent {
                at_ms: SENT_AT_MS,
                action: ScheduledAction::Send {
                    who: A,
                    to: B,
                    payload_bytes: 64,
                },
            },
            ScheduledEvent {
                at_ms: UP_AT_MS,
                action: ScheduledAction::LinkUp {
                    a: A,
                    b: B,
                    link: LinkModel::preset_tcp_lan(),
                },
            },
        ],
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
    run.net.drop_pkts_from_matching(A, lost_after_session_up);
    let mut seen = Seen::default();
    let mut text: Option<String> = None;
    let watch = async {
        while let Some((node, t, ev)) = run.next_event().await {
            match ev {
                NodeEvent::SendReceipt { send_id, status } if node == A => {
                    // The text is the first thing A sends; the profile
                    // waits for a Link.
                    if *text.get_or_insert_with(|| send_id.clone()) != send_id {
                        continue;
                    }
                    match status {
                        SendStatus::Sending => seen.sending.push(t),
                        SendStatus::Delivered { .. } => {
                            seen.delivered.get_or_insert(t);
                        }
                        _ => {}
                    }
                }
                NodeEvent::LxmfReceived { .. } if node == B => seen.received.push(t),
                _ => {}
            }
        }
    };
    let _ = tokio::time::timeout(STAGE, watch).await;
    run.shutdown().await;
    seen.lost = LOSS.lock().expect("loss window").1;
    seen
}

/// TASK-837 AC#2: the text's first frame on the new session is lost, and
/// the next one goes within [`FRESH_ROW_RETRY`] of it, whatever rung the
/// row climbed while the edge was down.
#[tokio::test(start_paused = true)]
async fn first_frame_lost_after_the_session_comes_up_is_retried_like_a_fresh_one() {
    let seen = scene().await;
    println!("{seen:?}");
    let up = UP_AT_MS;
    // Execution proof: the text went under the session, after the edge came
    // back, and the loss window took it — B has nothing before the retry.
    let after_up: Vec<u64> = seen.sending.iter().copied().filter(|&t| t >= up).collect();
    assert!(
        after_up.len() >= 2,
        "a send and a retry after the edge came back: {seen:?}"
    );
    assert!(seen.lost >= 1, "the loss window took a frame: {seen:?}");
    let (first, retry) = (after_up[0], after_up[1]);
    assert!(
        seen.received.iter().all(|&t| t >= retry),
        "the text's first frame on the session was lost: {seen:?}"
    );
    assert!(
        seen.delivered.is_some(),
        "the retry delivers the text: {seen:?}"
    );
    let gap = Duration::from_millis(retry - first);
    assert!(
        gap <= FRESH_ROW_RETRY,
        "the first frame on the session was retried after {gap:?}, a fresh text after \
         {FRESH_ROW_RETRY:?} at most: {seen:?}"
    );
}

/// What A put on the air in a flapping hour.
struct Air {
    /// Sessions A brought up with B.
    handshakes: u64,
    /// A's `Sending` for its texts: first sends and retries.
    sending: u64,
    /// Ratchet frames A sent: texts, retries, handshakes.
    ratchet_frames: u64,
    /// Every frame A sent.
    frames: u64,
    /// Rows whose first frame on a session kept its ACK window (the
    /// TASK-837 line of the delivery tick): proof the path ran.
    first_frames: u64,
}

/// The first text, virtual ms; the rest follow a second apart.
const FLAP_TEXTS_AT_MS: u64 = 10_000;

/// The line the delivery tick logs when a row's first frame on a session
/// keeps its ACK window.
const FIRST_FRAME_LINE: &str = "TASK-837: first frame on the session";

/// A log held in memory, shared with the subscriber of one scene.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A sends `texts` texts to B; from `flap_from_ms` the edge between them
/// goes down and up every `flap` for the rest of an hour, and every frame
/// B sends under a session is lost, so no text is ever acknowledged: each
/// row stays on the ladder and every session that comes up is a new chance
/// to send — the worst case for a first frame on a session that is not
/// deferred by its rung. With the edge down before the texts, no row has a
/// frame before its first session.
async fn flapping_hour(flap: Duration, texts: u64, flap_from_ms: u64) -> Air {
    let hour = Duration::from_secs(3600);
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(
            "min_node::node::delivery=debug",
        ))
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _log_guard = tracing::subscriber::set_default(subscriber);
    let mut schedule: Vec<ScheduledEvent> = (0..texts)
        .map(|i| ScheduledEvent {
            at_ms: FLAP_TEXTS_AT_MS + i * 1_000,
            action: ScheduledAction::Send {
                who: A,
                to: B,
                payload_bytes: 64,
            },
        })
        .collect();
    let flap_ms = flap.as_millis() as u64;
    let mut at_ms = flap_from_ms;
    let mut down = true;
    while at_ms < hour.as_millis() as u64 {
        let action = if down {
            ScheduledAction::LinkDown { a: A, b: B }
        } else {
            ScheduledAction::LinkUp {
                a: A,
                b: B,
                link: LinkModel::preset_tcp_lan(),
            }
        };
        schedule.push(ScheduledEvent { at_ms, action });
        down = !down;
        at_ms += flap_ms;
    }
    let scenario = Scenario {
        seed: 1,
        nodes: 2,
        topology: Topology::Line,
        default_link: LinkModel::preset_tcp_lan(),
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
    let config_fn = |_id: NodeId| Config::default();
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    run.net
        .drop_pkts_from_matching(B, min_sim::is_session_payload);
    let mut handshakes = 0;
    let mut sending = 0;
    let watch = async {
        while let Some((node, _, ev)) = run.next_event().await {
            match ev {
                NodeEvent::SecureSessionEstablished { .. } if node == A => handshakes += 1,
                NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Sending,
                } if node == A && !send_id.starts_with("profile-") => sending += 1,
                _ => {}
            }
        }
    };
    let _ = tokio::time::timeout(hour, watch).await;
    let report = run.shutdown().await;
    let tx = &report.node_metrics[A.0 as usize].tx_by_ctx;
    let first_frames = String::from_utf8_lossy(&log.0.lock().expect("log"))
        .matches(FIRST_FRAME_LINE)
        .count() as u64;
    Air {
        handshakes,
        sending,
        ratchet_frames: tx.get(min_node::wire_ctx::WireCtx::Ratchet).frames,
        frames: tx.sent().map(|(_, t)| t.frames).sum(),
        first_frames,
    }
}

/// TASK-837 AC#2, the air: an hour of a flapping edge, ten texts never
/// acknowledged, by flap period; the edge starts flapping after the texts
/// went out (30 s) or before them (5 s). Read before and after the cure.
#[tokio::test(start_paused = true)]
#[ignore = "measurement, run by hand"]
async fn flapping_link_air_per_hour() {
    for flap_from_ms in [30_000, 5_000] {
        for flap_secs in [10, 30, 60, 120, 300] {
            let air = flapping_hour(Duration::from_secs(flap_secs), 10, flap_from_ms).await;
            println!(
                "flap {flap_secs} s from {flap_from_ms} ms, 10 texts, 1 h: handshakes {} \
                 sending {} ratchet_frames {} frames {} first_frames {}",
                air.handshakes, air.sending, air.ratchet_frames, air.frames, air.first_frames
            );
        }
    }
}
