// SPDX-License-Identifier: Apache-2.0
//! TASK-593: a contact next to a node gets the "nearby" mark; a blocked, a
//! deleted contact and a stranger do not.
//!
//! Scene: A(0) and four nodes that come to it over Bluetooth — B(1) a live
//! contact, C(2) a contact A blocked, D(3) a contact A deleted, E(4) a
//! stranger. Every contact pair was made through a card, so both sides hold
//! the pair's meeting secret; A's block and delete erase A's copy, the other
//! side keeps its own. Nobody announces itself or answers on its permanent
//! address, as in the app: the exchange of tags is the only way to tell.
//!
//! Instrument: the `ContactNearby` events at A and at each of its
//! neighbours, and A's `PeerConnected` count, which shows all four
//! neighbours did connect. The control arm blocks and deletes nothing: A then
//! marks B, C and D, which shows the arm with the erasures reached the check.

use std::collections::BTreeSet;
use std::time::Duration;

use min_identity::ADDRESS_LEN;
use min_node::config::Config;
use min_node::{NodeCommand, NodeEvent};
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, Scenario, SpawnArgs,
    Topology, Workload,
};
use min_transport::InterfaceKind;

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);
const C: NodeId = NodeId(2);
const D: NodeId = NodeId(3);
const E: NodeId = NodeId(4);

/// When the neighbours come, after A's commands are taken.
const MEET_AT: Duration = Duration::from_secs(5);
/// Virtual time watched after they come.
const WATCH: Duration = Duration::from_secs(30);

fn hidden(_: NodeId) -> Config {
    let mut c = Config::default();
    c.announce.personal = false;
    c.announce.answers_permanent = false;
    c
}

/// A Bluetooth edge without loss: the scene asks who is marked, not how
/// often a lost part costs a mark.
fn radio() -> LinkModel {
    LinkModel {
        latency_ms: 30,
        bandwidth_bps: 700_000,
        loss: LossModel::Uniform { p: 0.0 },
        dup_p: 0.0,
        reorder_p: 0.0,
        mtu: 65_536,
        mtu_policy: MtuPolicy::Drop,
    }
}

#[derive(Debug, Default)]
struct Outcome {
    /// The contacts A was told are next to it.
    marked_at_a: BTreeSet<NodeId>,
    /// The neighbours that were told A is next to them.
    marked_a: BTreeSet<NodeId>,
    /// Neighbours that connected to A.
    connected_to_a: usize,
}

async fn run_scene(erase: bool) -> Outcome {
    let pair = |who, peer| KnownPeer { who, peer };
    let scenario = Scenario {
        seed: 593,
        nodes: 5,
        topology: Topology::Graph { edges: Vec::new() },
        default_link: radio(),
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        medium: None,
        propagation: None,
        known_peers: vec![
            pair(A, B),
            pair(B, A),
            pair(A, C),
            pair(C, A),
            pair(A, D),
            pair(D, A),
        ],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &hidden,
    })
    .expect("spawn");
    let addr = |id: NodeId| run.nodes[id.0 as usize].dest_hash;
    let ids: Vec<([u8; ADDRESS_LEN], NodeId)> = [A, B, C, D, E]
        .into_iter()
        .map(|id| (addr(id), id))
        .collect();
    let id_of = |hash: &[u8; ADDRESS_LEN]| {
        ids.iter()
            .find(|(h, _)| h == hash)
            .map(|(_, id)| *id)
            .expect("a node of the scene")
    };
    if erase {
        let a = &run.nodes[A.0 as usize].cmd_tx;
        a.send(NodeCommand::BlockContact { peer_hash: addr(C) })
            .await
            .expect("BlockContact accepted");
        a.send(NodeCommand::ForgetContact { peer_hash: addr(D) })
            .await
            .expect("ForgetContact accepted");
    }
    let mut outcome = Outcome::default();
    let _ =
        tokio::time::timeout(MEET_AT, async { while run.next_event().await.is_some() {} }).await;
    for other in [B, C, D, E] {
        run.net.connect_via(A, other, radio(), InterfaceKind::Ble);
    }
    let _ = tokio::time::timeout(WATCH, async {
        while let Some((node, _, ev)) = run.next_event().await {
            match ev {
                NodeEvent::ContactNearby { peer, .. } if node == A => {
                    outcome.marked_at_a.insert(id_of(&peer));
                }
                NodeEvent::ContactNearby { peer, .. } => {
                    assert_eq!(id_of(&peer), A, "{node:?} marked a non-neighbour");
                    outcome.marked_a.insert(node);
                }
                NodeEvent::PeerConnected { .. } if node == A => outcome.connected_to_a += 1,
                _ => {}
            }
        }
    })
    .await;
    run.shutdown().await;
    outcome
}

/// AC#1: only the live contact is marked, on both sides.
#[tokio::test(start_paused = true)]
async fn nearby_mark_only_for_live_contacts() {
    let o = run_scene(true).await;
    assert_eq!(o.connected_to_a, 4, "all four neighbours connected: {o:?}");
    assert_eq!(o.marked_at_a, BTreeSet::from([B]), "{o:?}");
    assert_eq!(o.marked_a, BTreeSet::from([B]), "{o:?}");
}

/// The control: with nothing erased every contact is marked both ways, and
/// the stranger still is not.
#[tokio::test(start_paused = true)]
async fn every_contact_holding_the_secret_is_marked() {
    let o = run_scene(false).await;
    assert_eq!(o.connected_to_a, 4, "{o:?}");
    assert_eq!(o.marked_at_a, BTreeSet::from([B, C, D]), "{o:?}");
    assert_eq!(o.marked_a, BTreeSet::from([B, C, D]), "{o:?}");
}
