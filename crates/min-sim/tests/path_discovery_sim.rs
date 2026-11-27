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

/// Pause after convergence: relays' rebroadcasts of the target's card are
/// over, so the requester cannot relearn the path except by asking.
const QUIET: Duration = Duration::from_secs(10);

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
    /// Path-response transmissions, one per frame put on the air.
    answers_sent: u64,
    /// Path-request transmissions, the requester's own and relayed ones.
    requests_sent: u64,
    /// Path-response frames of the target lost on the way to the requester.
    target_answers_lost: u32,
}

/// Whether the requester (node 0) gets the target's card back inside
/// [`ANSWER_WINDOW`], on a line of `nodes` with `forgetting` relays that lost
/// the target before the request. `target_leaves` cuts the target off before
/// the send, so only a relay's table can answer.
async fn answered(nodes: u32, forgetting: &[NodeId], target_leaves: bool) -> bool {
    round(Topology::Line, nodes, forgetting, target_leaves)
        .await
        .answered
}

/// Transmissions of `ctx` so far, one per frame put on the air.
fn sent(report: &min_sim::SimReport, ctx: PktCtx) -> u64 {
    report.tx_by_ctx.get(&ctx).copied().unwrap_or(0)
}

/// One run of the scene, with the path-request and path-response frames
/// counted on the edges of the line from the send on.
async fn round(
    topology: Topology,
    nodes: u32,
    forgetting: &[NodeId],
    target_leaves: bool,
) -> Round {
    round_with_one_way(topology, nodes, forgetting, target_leaves, None).await
}

/// [`round`] with the `(from, to)` direction of one edge blocked for the
/// whole run (TASK-382).
async fn round_with_one_way(
    topology: Topology,
    nodes: u32,
    forgetting: &[NodeId],
    target_leaves: bool,
    blocked: Option<(NodeId, NodeId)>,
) -> Round {
    let target = NodeId(nodes - 1);
    let scenario = Scenario {
        seed: 7,
        nodes,
        topology,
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
        // TASK-592: the subject is the announce and the permanent address.
        min_sim::met_by_announce(&mut c);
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
    if let Some((from, to)) = blocked {
        run.net.block_direction(from, to);
    }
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
    // Rebroadcasts of that card die out before anyone forgets it.
    tokio::time::sleep(QUIET).await;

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
    let answers_before = sent(&run.net.report(), PktCtx::PathResponse);
    let requests_before = sent(&run.net.report(), PktCtx::PathRequest);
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
    let answers_sent = sent(&run.net.report(), PktCtx::PathResponse) - answers_before;
    let requests_sent = sent(&run.net.report(), PktCtx::PathRequest) - requests_before;
    run.shutdown().await;

    let mut seen = Round {
        answered: got,
        requests: 0,
        answers_toward: 0,
        answers_away: 0,
        answers_sent,
        requests_sent,
        target_answers_lost: 0,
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
            if ctx == PktCtx::PathResponse && from == target.0 && to == 0 {
                seen.target_answers_lost += 1;
            }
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
    let seen = round(
        Topology::Line,
        nodes,
        &[NodeId(1), NodeId(2), NodeId(3)],
        false,
    )
    .await;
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

/// TASK-381: a relay that can answer from its table keeps the request; on a
/// line where every relay knows the target only the requester's frame is on
/// the air. Passing it on regardless put 4 frames there.
#[tokio::test(start_paused = true)]
async fn a_relay_that_knows_the_path_keeps_the_request() {
    let seen = round(Topology::Line, 5, &[], false).await;
    assert!(seen.answered);
    assert_eq!(seen.requests_sent, 1, "path requests on the air");
}

/// Path-response frames on a full mesh of 5 for one request before TASK-376
/// (`74de6198`): the target answered the request and each relay's copy of it.
const FULL_MESH_ANSWERS_BEFORE: u64 = 4;

/// TASK-376 AC #2: answers on a full mesh are no more than before. The target
/// answers once, each relay once from its table; the flood of 381 on top of
/// the narrower cancel made it 7.
#[tokio::test(start_paused = true)]
async fn a_full_mesh_answers_no_more_than_before() {
    let seen = round(Topology::FullMesh, 5, &[], false).await;
    assert!(seen.answered);
    assert!(
        seen.answers_sent <= FULL_MESH_ANSWERS_BEFORE,
        "{} path-response frames, {FULL_MESH_ANSWERS_BEFORE} before",
        seen.answers_sent
    );
}

/// TASK-382 AC#2: the target hears the requester, the requester does not
/// hear the target, and a relay between them knows the path. On a ring of 3
/// the target's direct answer is lost; only the relay's answer from its
/// table can reach the requester, and the target's own card must not cancel
/// it. Cancelling on any verified card of the target, as RNS does not,
/// would leave the requester without an answer here.
#[tokio::test(start_paused = true)]
async fn a_target_the_requester_cannot_hear_leaves_the_relay_answer() {
    let (requester, target) = (NodeId(0), NodeId(2));
    let seen = round_with_one_way(Topology::Ring, 3, &[], false, Some((target, requester))).await;
    assert!(
        seen.target_answers_lost > 0,
        "the target's direct answer is lost on the one-way edge"
    );
    assert!(seen.answered, "the relay's answer reaches the requester");
}
