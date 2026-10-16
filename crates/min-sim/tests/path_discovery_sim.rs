// SPDX-License-Identifier: Apache-2.0
//! TASK-376: a path request is answered from behind two and three relays.
//!
//! Scene: a line, the requester at one end, the target at the other, every
//! node between a relay. The network converges, then the requester and the
//! relays named by the scene forget the target, and the requester sends to it.
//! The target announces rarely, so a card that reaches the requester inside
//! the window can only be an answer to its path request.

use std::time::Duration;

use min_node::config::{Config, TransportMode};
use min_node::NodeEvent;
use min_sim::trace::{PktCtx, PktOutcome, TraceEvent, TraceRecord};
use min_sim::{
    spawn_scenario, LinkModel, LossModel, MtuPolicy, NodeId, Scenario, SpawnArgs, Topology,
    Workload,
};

/// The target's announce interval: no periodic card lands in the window.
const TARGET_ANNOUNCE_SECS: u64 = 120;

/// How long the requester waits for an answer after its send: two
/// pathfinder rounds and many times the relays' answer grace.
const ANSWER_WINDOW: Duration = Duration::from_secs(10);

fn wired_link() -> LinkModel {
    LinkModel {
        latency_ms: 10,
        bandwidth_bps: 1_000_000,
        loss: LossModel::Uniform { p: 0.0 },
        dup_p: 0.0,
        reorder_p: 0.0,
        mtu: 65_536,
        mtu_policy: MtuPolicy::Drop,
    }
}

/// Room after the answer for any further answer of the same round to land.
const SETTLE: Duration = Duration::from_secs(2);

/// What one run saw after the requester's send.
struct Round {
    /// The requester got the target's card back inside [`ANSWER_WINDOW`].
    answered: bool,
    /// Path requests the requester put on the air.
    requests: u32,
    /// Path-response frames heard on an edge toward the requester.
    answers_toward: u32,
    /// Path-response frames heard on an edge away from the requester.
    answers_away: u32,
}

/// Whether the requester (node 0) gets the target's card back inside
/// [`ANSWER_WINDOW`], on a line of `nodes` with `forgetting` relays that lost
/// the target before the request. `target_leaves` cuts the target off before
/// the send, so only a relay's table can answer.
async fn answered(nodes: u32, forgetting: &[NodeId], target_leaves: bool) -> bool {
    round(nodes, forgetting, target_leaves).await.answered
}

/// One run of the scene, with the path-request and path-response frames
/// counted on the edges of the line from the send on.
async fn round(nodes: u32, forgetting: &[NodeId], target_leaves: bool) -> Round {
    let target = NodeId(nodes - 1);
    let scenario = Scenario {
        seed: 7,
        nodes,
        topology: Topology::Line,
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        medium: None,
        propagation: None,
        known_peers: Vec::new(),
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config_fn = move |id: NodeId| {
        let mut c = Config::default();
        if id == target {
            c.announce.self_interval_secs = TARGET_ANNOUNCE_SECS;
        } else {
            c.announce.self_interval_secs = 1;
        }
        if id != NodeId(0) && id != target {
            c.transport.mode = TransportMode::On;
        }
        c
    };
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn line");
    let target_dest = run.nodes[target.0 as usize].dest_hash;

    // The network converged: the target's card reached the requester.
    let card_at_requester = |node: NodeId, ev: &NodeEvent| {
        node == NodeId(0)
            && matches!(ev, NodeEvent::AnnounceReceived { destination_hash, .. }
                if *destination_hash == target_dest)
    };
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let (node, _, ev) = run.next_event().await.expect("events alive");
            if card_at_requester(node, &ev) {
                break;
            }
        }
    })
    .await
    .expect("the target's card crosses the line");

    for who in std::iter::once(NodeId(0)).chain(forgetting.iter().copied()) {
        run.nodes[who.0 as usize]
            .cmd_tx
            .send(min_node::NodeCommand::ForgetContact {
                peer_hash: target_dest,
            })
            .await
            .expect("ForgetContact accepted");
    }
    if target_leaves {
        run.net.disconnect(NodeId(target.0 - 1), target);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    while (tokio::time::timeout(Duration::from_millis(1), run.next_event()).await).is_ok() {}

    let (trace_tx, mut trace_rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
    run.set_trace(trace_tx);
    run.nodes[0]
        .cmd_tx
        .send(min_sim::plain_send_lxmf(
            "pr",
            target_dest,
            b"ping".to_vec(),
        ))
        .await
        .expect("SendLxmf accepted");
    let got = tokio::time::timeout(ANSWER_WINDOW, async {
        loop {
            let (node, _, ev) = run.next_event().await.expect("events alive");
            if card_at_requester(node, &ev) {
                break;
            }
        }
    })
    .await
    .is_ok();
    tokio::time::sleep(SETTLE).await;
    run.shutdown().await;

    let mut seen = Round {
        answered: got,
        requests: 0,
        answers_toward: 0,
        answers_away: 0,
    };
    while let Ok(rec) = trace_rx.try_recv() {
        let TraceEvent::Pkt {
            from,
            to,
            outcome,
            ctx: Some(ctx),
            ..
        } = rec.event
        else {
            continue;
        };
        if matches!(outcome, PktOutcome::Loss) {
            continue;
        }
        match ctx {
            PktCtx::PathRequest if from == 0 => seen.requests += 1,
            PktCtx::PathResponse if to < from => seen.answers_toward += 1,
            PktCtx::PathResponse => seen.answers_away += 1,
            _ => {}
        }
    }
    seen
}

/// One relay that knows the path; the target hears the request too and
/// answers it at once.
#[tokio::test(start_paused = true)]
async fn one_relay_that_knows_the_path_answers() {
    assert!(answered(3, &[], false).await);
}

/// The nearest relay forgot the target; the one behind it knows.
#[tokio::test(start_paused = true)]
async fn the_answer_crosses_a_relay_that_did_not_know() {
    assert!(answered(4, &[NodeId(1)], false).await);
}

/// No relay knows the target: only its own answer exists, three relays away.
#[tokio::test(start_paused = true)]
async fn the_target_answer_crosses_three_relays() {
    assert!(answered(5, &[NodeId(1), NodeId(2), NodeId(3)], false).await);
}

/// Live control of the scene: the target is gone, nothing cancels the
/// relay's answer from its table (PKT-F15), and the requester gets it.
#[tokio::test(start_paused = true)]
async fn a_silent_target_is_answered_from_the_relay_table() {
    assert!(answered(3, &[], true).await);
}

/// One answer of the target does not multiply on its way back: every relay
/// that waited passes it on once, to the neighbour that asked, and to no one
/// else (RNS `Transport.py:1969–1995`).
#[tokio::test(start_paused = true)]
async fn a_waiting_relay_answers_only_the_neighbour_that_asked() {
    let nodes = 5;
    let seen = round(nodes, &[NodeId(1), NodeId(2), NodeId(3)], false).await;
    assert!(seen.answered);
    assert!(seen.requests > 0, "the requester's path request is seen");
    assert_eq!(
        seen.answers_away, 0,
        "no answer travels away from the requester"
    );
    assert!(
        seen.answers_toward <= (nodes - 1) * seen.requests,
        "{} answers for {} requests on a line of {nodes}",
        seen.answers_toward,
        seen.requests
    );
}
