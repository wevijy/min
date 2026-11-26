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
//! The instruments are B's count of dropped second copies, one on the old
//! code, and the bytes of the scene. The send restarts the row's ACK window
//! now, so the tick no longer finds it due.
//!
//! TASK-362: the wire is slow and B announces every second, so an announce
//! always lands while the session comes up. On `tcp_lan` with a 2 s
//! interval the session came up in 251 ms once TASK-366 dropped the second
//! PQXDH, no announce landed in the wait, and the scene stayed green with
//! the TASK-350 fix taken out.

#![allow(clippy::print_stdout)]

use std::collections::BTreeMap;
use std::time::Duration;

use min_node::config::Config;
use min_node::{MetricsSnapshot, NodeEvent};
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

/// Wire speed: the session's PQ upgrade takes over a second at it, longer
/// than B's announce interval.
const WIRE_BPS: u64 = 20_000;

/// TASK-362: ceiling of the scene's bytes from [`SEND_AT_MS`] on, announces
/// and path responses excluded. Measured 2026-10-16 on `a7413bc6`: 18 887 B
/// on three runs. With the TASK-350 fix taken out the second copy and its
/// ACK add 414 B (19 301 B on two runs); the margin is under that.
///
/// TASK-619: each side tells the other its profile once the pair's
/// session is up, one packet inside it each way: 19 804 B on three runs
/// (2026-11-26), against 19 078 B with the profile sends taken out — the
/// 726 B are two 363 B packets, all in `Ratchet`. The margin stays the
/// earlier 213 B, under the 414 B of a second copy.
///
/// Re-measure: `cargo nextest run -p min-sim --no-capture -E
/// 'binary(first_message_once_sim)'` prints the bytes by context.
const BYTES_CEILING: u64 = 20_017;

fn config(_id: NodeId) -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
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
        default_link: LinkModel {
            bandwidth_bps: WIRE_BPS,
            ..LinkModel::preset_tcp_lan()
        },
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
        *by_ctx.entry(ctx).or_insert(0u64) += bytes;
    }
    let total: u64 = by_ctx.values().sum();
    println!("first message: {total} B after {SEND_AT_MS} ms; by context {by_ctx:?}");

    assert_eq!(received, 1, "the text arrives");
    assert_eq!(
        b.lxmf_duplicate_received, 0,
        "B got the text once; second copies: {}",
        b.lxmf_duplicate_received
    );
    assert!(
        total <= BYTES_CEILING,
        "{total} B, ceiling {BYTES_CEILING} B: the first message costs more than \
         it did; a second copy is the known way (TASK-350). By context: {by_ctx:?}"
    );
}
