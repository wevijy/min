// SPDX-License-Identifier: Apache-2.0
//! TASK-836, CB-9: peers who meet only through the storage node (internet
//! mode, phones apart) get each other's service messages through it, as
//! they get messages.
//!
//! Scene, after `mailbox_sim`: A(0), the storage node C(1), B(2) on a line
//! 0—1—2 where C is no relay, so A and B never have a path to each other,
//! and, as in the app, neither announces itself. B writes A a text while A
//! is away; A comes back and collects it from C. B leaves; A then reacts to
//! the text, reads it and forbids screenshots. B comes back and collects.
//!
//! Before the node leg each of the three waited for a path to B that never
//! comes: B saw none of them.

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_node::config::Config;
use min_node::{NodeCommand, NodeEvent};
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, PropagationRoles, Scenario,
    ScheduledAction, ScheduledEvent, SimRun, SpawnArgs, Topology, Workload,
};

const A: NodeId = NodeId(0);
const C: NodeId = NodeId(1);
const B: NodeId = NodeId(2);

/// A leaves after its start-of-session sync.
const A_LEAVES_AT_MS: u64 = 4_000;
/// B writes A; the text goes to C after the establish window.
const TEXT_AT_MS: u64 = 10_000;
/// A comes back and collects the text.
const A_BACK_AT_MS: u64 = 120_000;
/// B leaves once A has the text.
const B_LEAVES_AT_MS: u64 = 200_000;
/// A sends its three service messages here.
const SERVICE_AT_MS: u64 = 210_000;
/// B comes back and collects.
const B_BACK_AT_MS: u64 = 600_000;
/// How long after B is back the three may take.
const AFTER_B_BACK_MS: u64 = 300_000;

const EMOJI: &str = "+1";

fn config(id: NodeId) -> Config {
    let mut c = Config::default();
    min_sim::met_by_announce(&mut c);
    c.announce.self_interval_secs = 2;
    if id == C {
        c.propagation.file_disk_reserve_bytes = 0;
    } else {
        // The app's node: no name on the air, no answer on the permanent
        // address.
        c.announce.personal = false;
        c.announce.answers_permanent = false;
    }
    c
}

fn wired_link() -> LinkModel {
    LinkModel {
        latency_ms: 10,
        bandwidth_bps: 10_000_000,
        loss: LossModel::Uniform { p: 0.0 },
        dup_p: 0.0,
        reorder_p: 0.0,
        mtu: 65_536,
        mtu_policy: MtuPolicy::Drop,
    }
}

async fn wait_for<R>(
    run: &mut SimRun,
    until_ms: u64,
    mut pick: impl FnMut(NodeId, &NodeEvent) -> Option<R>,
) -> Option<(u64, R)> {
    loop {
        let left = until_ms.saturating_sub(run.net.now_ms());
        let next = tokio::time::timeout(Duration::from_millis(left), run.next_event()).await;
        let Ok(Some((node, at_ms, ev))) = next else {
            return None;
        };
        if let Some(r) = pick(node, &ev) {
            return Some((at_ms, r));
        }
    }
}

/// What B saw of A's three service messages.
#[derive(Debug, Default)]
struct Seen {
    reactions: usize,
    reads: usize,
    policies: usize,
}

/// AC#4: a reaction, a read receipt and a screen policy reach a peer met
/// only through the storage node, each once.
#[tokio::test(start_paused = true)]
async fn service_messages_reach_a_peer_met_only_through_the_storage_node() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let at = |at_ms, action| ScheduledEvent { at_ms, action };
    let scenario = Scenario {
        seed: 8364,
        nodes: 3,
        topology: Topology::Line,
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule: vec![
            at(A_LEAVES_AT_MS, ScheduledAction::NodeOffline { id: A }),
            at(
                TEXT_AT_MS,
                ScheduledAction::Send {
                    who: B,
                    to: A,
                    payload_bytes: 64,
                },
            ),
            at(A_BACK_AT_MS, ScheduledAction::NodeOnline { id: A }),
            at(B_LEAVES_AT_MS, ScheduledAction::NodeOffline { id: B }),
            at(B_BACK_AT_MS, ScheduledAction::NodeOnline { id: B }),
            // Never reached: naming the nodes in a lock gives them a store
            // on disk, which the instruments read.
            at(B_BACK_AT_MS * 10, ScheduledAction::NodeLock { id: A }),
            at(B_BACK_AT_MS * 10, ScheduledAction::NodeLock { id: B }),
        ],
        medium: None,
        propagation: Some(PropagationRoles::single(C, vec![A, B])),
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
    let b_addr = run.nodes[B.0 as usize].dest_hash;
    let (_, text_ts) = wait_for(&mut run, B_LEAVES_AT_MS, |node, ev| match ev {
        NodeEvent::LxmfReceived { timestamp, .. } if node == A => Some(*timestamp),
        _ => None,
    })
    .await
    .expect("execution: A collects B's text from the node");
    let left = SERVICE_AT_MS.saturating_sub(run.net.now_ms());
    tokio::time::sleep(Duration::from_millis(left)).await;
    {
        let store = run.open_store(A).expect("durable").expect("open");
        assert!(
            store.known_dest_get(b_addr).expect("read").is_some(),
            "execution: A knows B"
        );
    }
    let a = &run.nodes[A.0 as usize].cmd_tx;
    for cmd in [
        NodeCommand::SendReaction {
            peer_hash: b_addr,
            target_ts_f64: text_ts,
            emoji: EMOJI.to_string(),
        },
        NodeCommand::SendReadReceipt {
            peer_hash: b_addr,
            read_to_f64: text_ts,
        },
        NodeCommand::SendScreenPolicy {
            peer_hash: b_addr,
            no_screenshot: true,
            no_forward: false,
        },
    ] {
        a.send(cmd).await.expect("A alive");
    }
    let mut seen = Seen::default();
    let counted = wait_for(&mut run, B_BACK_AT_MS + AFTER_B_BACK_MS, |node, ev| {
        (node == B).then_some(())?;
        match ev {
            NodeEvent::ReactionApplied { side, emoji, .. }
                if *side == min_store::ReactionSide::Theirs && emoji == EMOJI =>
            {
                seen.reactions += 1;
            }
            NodeEvent::ReadReceiptApplied { count, .. } if *count > 0 => seen.reads += 1,
            NodeEvent::ScreenPolicyReceived { .. } => seen.policies += 1,
            _ => {}
        }
        None::<()>
    })
    .await;
    assert!(counted.is_none(), "the pick never picks");
    let owed_rows = {
        let store = run.open_store(A).expect("durable").expect("open");
        store.owed_service_ladders(&b_addr).expect("read").len()
    };
    // A service message is applied, not kept as a message.
    let b_inbox = {
        let store = run.open_store(B).expect("durable").expect("open");
        store.inbox_list(100).expect("inbox").len()
    };
    run.shutdown().await;
    println!("B saw {seen:?}; rows A still owes B: {owed_rows}; B's inbox: {b_inbox}");
    assert_eq!(b_inbox, 0, "nothing of A's lands in B's inbox as a message");
    assert_eq!(
        (seen.reactions, seen.reads, seen.policies),
        (1, 1, 1),
        "each service message reaches B through the node, once"
    );
}
