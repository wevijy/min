// SPDX-License-Identifier: Apache-2.0
//! TASK-352: what a delivery ACK costs on the wire.
//!
//! Scene: two nodes that know each other. A's first text at 10 s brings up
//! the Link, its PQ upgrade and the ratchet session; then A sends
//! [`TEXTS`] more texts a second apart over that session. B sends nothing
//! of its own, and its part of the handshake ends before the first text
//! opens, so every ratchet frame B transmits from then on is an ACK.
//!
//! Before TASK-352 an ACK was a full ratchet message, LXMF under MLS under
//! the Link: 363 B a text on this scene (11 frames, 3993 B, tree `d01a8517`).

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
const STAGE: Duration = Duration::from_secs(90);

/// One ACK frame with one hash: the Link packet without a body is 61 B
/// (header 19, flags 1, suite 1, nonce 24, tag 16), plus the 16-byte hash.
const ONE_ACK_FRAME_BYTES: u64 = 77;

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

/// What the scene saw.
struct Seen {
    /// Texts B received.
    received: u64,
    /// A's texts marked delivered by B's ACK.
    delivered: u64,
    /// B's ratchet frames from the first text on.
    frames: u64,
    /// Their bytes.
    bytes: u64,
}

async fn ack_frames() -> Seen {
    let mut schedule = vec![send(FIRST_AT_MS)];
    schedule.extend((0..TEXTS).map(|i| send(MORE_FROM_MS + i * 1_000)));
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
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config,
    })
    .expect("spawn");
    let (trace_tx, mut trace_rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
    run.set_trace(trace_tx);
    let (mut received, mut delivered) = (0u64, 0u64);
    let mut first_open_ms = u64::MAX;
    let watch = async {
        while let Some((node, t, ev)) = run.next_event().await {
            if node == B && matches!(ev, NodeEvent::LxmfReceived { .. }) {
                first_open_ms = first_open_ms.min(t);
                received += 1;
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
    run.shutdown().await;

    let (mut frames, mut bytes) = (0u64, 0u64);
    while let Ok(rec) = trace_rx.try_recv() {
        let TraceEvent::Pkt {
            from,
            bytes: len,
            outcome,
            ctx,
            ..
        } = rec.event
        else {
            continue;
        };
        if rec.t >= first_open_ms
            && from == B.0
            && !matches!(outcome, PktOutcome::Loss)
            && matches!(ctx, Some(PktCtx::Ratchet))
        {
            frames += 1;
            bytes += len;
        }
    }
    Seen {
        received,
        delivered,
        frames,
        bytes,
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
    } = ack_frames().await;
    println!(
        "delivery ack: {received} texts received, {delivered} delivered; \
         B sent {frames} ratchet frames, {bytes} B"
    );
    assert_eq!(received, TEXTS + 1, "every text arrives");
    assert_eq!(delivered, TEXTS + 1, "every ACK marks its text delivered");
    // Under load a text can be resent and is ACKed again, so the count is a
    // floor; the size of every frame is the instrument.
    assert!(frames > TEXTS, "an ACK for every text, {frames} frames");
    assert_eq!(
        bytes,
        frames * ONE_ACK_FRAME_BYTES,
        "an ACK is a hash under the Link"
    );
}
