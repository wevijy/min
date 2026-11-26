// SPDX-License-Identifier: Apache-2.0
//! TASK-352: what a delivery ACK costs on the wire.
//!
//! Scene: two nodes that know each other. A's first text at 10 s brings up
//! the Link, its PQ upgrade and the ratchet session; then A sends
//! [`TEXTS`] more texts a second apart over that session. B sends no text
//! of its own; besides its ACKs it sends its profile under the session
//! (TASK-619), so an ACK is counted by the flag its frame carries in the
//! clear (`min_sim::is_delivery_ack`), not by being B's ratchet frame.
//!
//! Before TASK-352 an ACK was a full ratchet message, LXMF under MLS under
//! the Link: 363 B a text on this scene (11 frames, 3993 B, tree `d01a8517`).
//! The burst scene sent 11 frames of 77 B (847 B) before ACKs were batched
//! (tree `2c9e35b9`).

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_node::config::Config;
use min_node::{NodeEvent, SendStatus};
use min_sim::trace::{PktCtx, PktOutcome, TraceEvent, TraceRecord};
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, NodeId, Scenario, ScheduledAction, ScheduledEvent,
    SpawnArgs, Topology, Workload,
};

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);

/// The first text, which sets the session up, virtual ms.
const FIRST_AT_MS: u64 = 10_000;

/// When the texts after the first start.
const MORE_FROM_MS: u64 = 20_000;

/// Texts sent after the first, one per second from [`MORE_FROM_MS`].
const TEXTS: u64 = 10;

/// Virtual time the scene may take.
const STAGE: Duration = Duration::from_secs(120);

/// An ACK frame without hashes: the Link packet without a body (header 19,
/// flags 1, suite 1, nonce 24, tag 16).
const ACK_FRAME_EMPTY_BYTES: u64 = 61;

/// One acknowledged message hash in the frame.
const ACK_HASH_BYTES: u64 = 16;

/// The ACK frame for `n` hashes.
fn ack_frame_bytes(n: u64) -> u64 {
    ACK_FRAME_EMPTY_BYTES + n * ACK_HASH_BYTES
}

fn config(_id: NodeId) -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 2;
    c
}

fn send(at_ms: u64) -> ScheduledEvent {
    ScheduledEvent {
        at_ms,
        action: ScheduledAction::Send {
            who: A,
            to: B,
            payload_bytes: 64,
        },
    }
}

/// The first text, then [`TEXTS`] a second apart from [`MORE_FROM_MS`].
fn texts_a_second_apart() -> Vec<ScheduledEvent> {
    let mut schedule = vec![send(FIRST_AT_MS)];
    schedule.extend((0..TEXTS).map(|i| send(MORE_FROM_MS + i * 1_000)));
    schedule
}

/// What the scene saw.
struct Seen {
    /// Texts B received.
    received: u64,
    /// A's texts marked delivered by B's ACK.
    delivered: u64,
    /// ACK frames on the wire.
    frames: u64,
    /// Their bytes.
    bytes: u64,
    /// When B received each text, virtual ms.
    received_at: Vec<u64>,
    /// When B sent a ratchet frame from the first text on, its profile
    /// included; for the reading only.
    frames_at: Vec<u64>,
}

async fn ack_frames(schedule: Vec<ScheduledEvent>, link: LinkModel) -> Seen {
    let scenario = Scenario {
        seed: 1,
        nodes: 2,
        topology: Topology::Line,
        default_link: link,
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
    run.net.tap_wire();
    let (mut received, mut delivered) = (0u64, 0u64);
    let mut received_at = Vec::new();
    let mut first_open_ms = u64::MAX;
    let watch = async {
        while let Some((node, t, ev)) = run.next_event().await {
            if node == B && matches!(ev, NodeEvent::LxmfReceived { .. }) {
                first_open_ms = first_open_ms.min(t);
                received += 1;
                received_at.push(t);
            }
            if node == A
                && matches!(
                    ev,
                    NodeEvent::SendReceipt {
                        status: SendStatus::Delivered { .. },
                        ..
                    }
                )
            {
                delivered += 1;
            }
            if received == TEXTS + 1 && delivered == TEXTS + 1 {
                break;
            }
        }
    };
    let _ = tokio::time::timeout(STAGE, watch).await;
    // Room for the last ACK to cross.
    tokio::time::sleep(Duration::from_secs(5)).await;
    // TASK-619: B's profile is a frame under the session too, so the ACKs
    // are told apart by the flag their frame carries in the clear, not by
    // being B's.
    let acks: Vec<Vec<u8>> = run
        .net
        .tapped_wire()
        .into_iter()
        .filter(|(ctx, frame)| *ctx == PktCtx::Ratchet && min_sim::is_delivery_ack(frame))
        .map(|(_, frame)| frame)
        .collect();
    run.shutdown().await;

    let frames = acks.len() as u64;
    let bytes = acks.iter().map(|frame| frame.len() as u64).sum();
    let mut frames_at = Vec::new();
    while let Ok(rec) = trace_rx.try_recv() {
        let TraceEvent::Pkt {
            from, outcome, ctx, ..
        } = rec.event
        else {
            continue;
        };
        if rec.t >= first_open_ms
            && from == B.0
            && !matches!(outcome, PktOutcome::Loss)
            && matches!(ctx, Some(PktCtx::Ratchet))
        {
            frames_at.push(rec.t);
        }
    }
    Seen {
        received,
        delivered,
        frames,
        bytes,
        received_at,
        frames_at,
    }
}

/// Every text gets an ACK, each a hash under the Link, and each one lands.
#[tokio::test(start_paused = true)]
async fn a_delivery_ack_costs_a_hash_under_the_link() {
    let Seen {
        received,
        delivered,
        frames,
        bytes,
        ..
    } = ack_frames(texts_a_second_apart(), LinkModel::preset_tcp_lan()).await;
    println!(
        "delivery ack: {received} texts received, {delivered} delivered; \
         {frames} ACK frames, {bytes} B"
    );
    assert_eq!(received, TEXTS + 1, "every text arrives");
    assert_eq!(delivered, TEXTS + 1, "every ACK marks its text delivered");
    // Under load a text can be resent and is ACKed again, so counts are a
    // floor; that every frame is whole hashes under the Link is exact.
    let hash_bytes = bytes - frames * ACK_FRAME_EMPTY_BYTES;
    assert_eq!(hash_bytes % ACK_HASH_BYTES, 0, "whole hashes, {bytes} B");
    assert!(frames > TEXTS, "an ACK for every text, {frames} frames");
    assert!(
        hash_bytes / ACK_HASH_BYTES >= frames,
        "a hash in every frame"
    );
}

/// B is offline while A sends; back after [`OFFLINE_FOR_MS`].
const OFFLINE_FOR_MS: u64 = 40_000;

/// After an offline spell the queued texts arrive in one burst, and their
/// ACKs leave as one frame: the first text's own ACK, then one for the [`TEXTS`].
#[tokio::test(start_paused = true)]
async fn the_acks_of_a_burst_go_as_one_frame() {
    let mut schedule = vec![
        send(FIRST_AT_MS),
        ScheduledEvent {
            at_ms: FIRST_AT_MS + 5_000,
            action: ScheduledAction::NodeOffline { id: B },
        },
    ];
    schedule.extend((0..TEXTS).map(|i| send(MORE_FROM_MS + i * 1_000)));
    schedule.push(ScheduledEvent {
        at_ms: FIRST_AT_MS + 5_000 + OFFLINE_FOR_MS,
        action: ScheduledAction::NodeOnline { id: B },
    });
    let seen = ack_frames(schedule, LinkModel::preset_tcp_lan()).await;
    println!(
        "burst: {} received at {:?}, {} delivered; B sent {} frames at {:?}, {} B",
        seen.received, seen.received_at, seen.delivered, seen.frames, seen.frames_at, seen.bytes
    );
    assert_eq!(seen.received, TEXTS + 1, "every text arrives");
    assert_eq!(
        seen.delivered,
        TEXTS + 1,
        "every ACK marks its text delivered"
    );
    assert_eq!(seen.frames, 2, "the first text's ACK and one for the burst");
    assert_eq!(seen.bytes, ack_frame_bytes(1) + ack_frame_bytes(TEXTS));
}
