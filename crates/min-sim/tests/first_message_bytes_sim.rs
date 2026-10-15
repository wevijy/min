// SPDX-License-Identifier: Apache-2.0
//! TASK-366: what the first message to a known peer costs on the wire.
//!
//! Scene (TASK-350): two nodes that know each other, no session yet; A sends
//! one 64 B text to B at 10 s over `tcp_lan`. The instrument is the bytes of
//! every packet sent from 10 s on, announces excluded: the Link, its PQ
//! upgrade, the ratchet handshake and the message with its ACK.
//!
//! The ratchet handshake ran a second PQXDH (X25519 ∧ ML-KEM-1024) over the
//! upgraded Link: a 1601 B bundle out and a 1601 B response back. Its MLS PSK
//! now comes from the Link's upgraded base, so both are gone.

#![allow(clippy::print_stdout)]

use std::collections::BTreeMap;
use std::time::Duration;

use min_node::config::Config;
use min_node::NodeEvent;
use min_sim::trace::{PktCtx, PktOutcome, TraceEvent, TraceRecord};
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, NodeId, Scenario, ScheduledAction, ScheduledEvent,
    SpawnArgs, Topology, Workload,
};

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);

/// When A sends, virtual ms.
const SEND_AT_MS: u64 = 10_000;

/// Virtual time the scene may take.
const STAGE: Duration = Duration::from_secs(60);

/// The scene's bytes before TASK-366, at `3dd2865c` (seed 1).
const BYTES_BEFORE: u64 = 23_805;

/// The two PQXDH halves the handshake no longer carries: bundle and response.
const PQXDH_HALVES: u64 = 2 * 1601;

fn config(_id: NodeId) -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 2;
    c
}

/// Bytes sent from [`SEND_AT_MS`] on, announces excluded, by context.
async fn first_message_bytes() -> (bool, BTreeMap<String, u64>) {
    let scenario = Scenario {
        seed: 1,
        nodes: 2,
        topology: Topology::Line,
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        schedule: vec![ScheduledEvent {
            at_ms: SEND_AT_MS,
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
    let (trace_tx, mut trace_rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
    run.set_trace(trace_tx);
    let mut received = false;
    let watch = async {
        while let Some((node, _, ev)) = run.next_event().await {
            if node == B && matches!(ev, NodeEvent::LxmfReceived { .. }) {
                received = true;
                break;
            }
        }
    };
    let _ = tokio::time::timeout(STAGE, watch).await;
    // Room for the ACK and the last proofs to cross.
    tokio::time::sleep(Duration::from_secs(5)).await;
    run.shutdown().await;

    let mut by_ctx = BTreeMap::new();
    while let Ok(rec) = trace_rx.try_recv() {
        let TraceEvent::Pkt {
            bytes,
            outcome,
            ctx,
            ..
        } = rec.event
        else {
            continue;
        };
        if rec.t < SEND_AT_MS
            || matches!(outcome, PktOutcome::Loss)
            || matches!(ctx, Some(PktCtx::Announce | PktCtx::PathResponse))
        {
            continue;
        }
        *by_ctx.entry(format!("{ctx:?}")).or_insert(0) += bytes;
    }
    (received, by_ctx)
}

/// The first message no longer pays for a second PQ key exchange.
#[tokio::test(start_paused = true)]
async fn the_first_message_does_not_carry_a_second_pq_exchange() {
    let (received, by_ctx) = first_message_bytes().await;
    let total: u64 = by_ctx.values().sum();
    println!("first message: {total} B after {SEND_AT_MS} ms; by context {by_ctx:?}");
    assert!(received, "the text arrives");
    assert!(
        total + PQXDH_HALVES <= BYTES_BEFORE,
        "{total} B: the handshake still carries its own PQXDH (before: {BYTES_BEFORE} B)"
    );
}
