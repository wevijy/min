// SPDX-License-Identifier: Apache-2.0
//! TASK-609 (plan §0.1 П10): the answer to a path request for a pair's
//! rendezvous address goes to the neighbour that asked, and no other.
//!
//! Scene: `S — R — T`, the sender, a relay and the target, plus a bystander
//! beside each of the two that answer: `B` next to the target, `B2` next to
//! the relay. Both ends hold the pair's secret; nobody announces a personal
//! address. The sender's text makes it ask for a path to the pair's address;
//! the target answers, the relay passes the answer back.
//!
//! Read before the run: on the broadcast code a bystander hears at least one
//! `PathResponse` (the target's answer went to every neighbour, `receivers=2`
//! in the field round of 2026-11-15); on the asker-only code it hears none.
//! The text arriving is the live control that the answer still reached the
//! one who asked.

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_node::config::{Config, TransportMode};
use min_node::events::SecretBytes;
use min_node::{NodeCommand, NodeEvent};
use min_sim::trace::{PktCtx, PktOutcome, TraceEvent, TraceRecord};
use min_sim::{
    KnownPeer, LinkModel, NodeId, Scenario, ScheduledAction, ScheduledEvent, SpawnArgs, Topology,
    Workload,
};

const SENDER: NodeId = NodeId(0);
const RELAY: NodeId = NodeId(1);
const TARGET: NodeId = NodeId(2);
const BYSTANDER: NodeId = NodeId(3);
const RELAY_BYSTANDER: NodeId = NodeId(4);

const SECRET: [u8; 32] = [0x5A; 32];
const SEND_AT_MS: u64 = 5_000;
const WINDOW: Duration = Duration::from_secs(90);

#[tokio::test(start_paused = true)]
async fn a_rendezvous_path_answer_reaches_only_the_asker() {
    let scenario = Scenario {
        seed: 7,
        nodes: 5,
        topology: Topology::Graph {
            edges: vec![
                (SENDER, RELAY),
                (RELAY, TARGET),
                (TARGET, BYSTANDER),
                (RELAY, RELAY_BYSTANDER),
            ],
        },
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        schedule: vec![ScheduledEvent {
            at_ms: SEND_AT_MS,
            action: ScheduledAction::Send {
                who: SENDER,
                to: TARGET,
                payload_bytes: 64,
            },
        }],
        medium: None,
        propagation: None,
        known_peers: vec![
            KnownPeer {
                who: SENDER,
                peer: TARGET,
            },
            KnownPeer {
                who: TARGET,
                peer: SENDER,
            },
        ],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config_fn = |id: NodeId| {
        let mut c = Config::default();
        c.announce.personal = false;
        if id == RELAY {
            c.transport.mode = TransportMode::On;
        }
        c
    };
    let mut run = min_sim::spawn_scenario_by_bare_address(
        SpawnArgs {
            scenario: &scenario,
            config_fn: &config_fn,
        },
        0,
    )
    .expect("spawn");
    let (trace_tx, mut trace_rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
    run.set_trace(trace_tx);
    let address = |id: NodeId| run.nodes[id.0 as usize].dest_hash;
    let (sender_addr, target_addr) = (address(SENDER), address(TARGET));
    for (who, peer_hash) in [(SENDER, target_addr), (TARGET, sender_addr)] {
        run.nodes[who.0 as usize]
            .cmd_tx
            .send(NodeCommand::SetRendezvousSecret {
                peer_hash,
                secret: SecretBytes::from(SECRET),
            })
            .await
            .expect("SetRendezvousSecret accepted");
    }
    let received = tokio::time::timeout(WINDOW, async {
        while let Some((node, _, ev)) = run.next_event().await {
            if node == TARGET && matches!(ev, NodeEvent::LxmfReceived { .. }) {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    run.shutdown().await;

    let mut answers_to = std::collections::BTreeMap::<u32, u64>::new();
    while let Ok(rec) = trace_rx.try_recv() {
        if let TraceEvent::Pkt {
            to,
            outcome: PktOutcome::Ok,
            ctx: Some(PktCtx::PathResponse),
            ..
        } = rec.event
        {
            *answers_to.entry(to).or_default() += 1;
        }
    }
    println!("path responses delivered, by receiver: {answers_to:?}; text received: {received}");
    assert!(
        received,
        "control: the answer reached the asker, and the text the target"
    );
    assert!(
        answers_to.get(&SENDER.0).copied().unwrap_or(0) >= 1,
        "control: the instrument sees the answer that reached the sender: {answers_to:?}"
    );
    let heard_by_bystanders: u64 = [BYSTANDER.0, RELAY_BYSTANDER.0]
        .iter()
        .map(|b| answers_to.get(b).copied().unwrap_or(0))
        .sum();
    assert_eq!(
        heard_by_bystanders, 0,
        "a bystander heard the pair's path answer: {answers_to:?}"
    );
}
