// SPDX-License-Identifier: Apache-2.0
use super::*;

const SPEC: GraphSpec = GraphSpec {
    nodes: 8,
    mean_degree: 3.0,
    max_loss_p: 0.05,
    cuts: 3,
    sends: 10,
};

const LIMITS: Limits = Limits {
    bytes_per_hop: 1_000,
    repeats_per_send: 2,
    repeats_floor: 4,
};

#[test]
fn generated_graph_is_connected_and_has_the_degree() {
    for seed in 0..50 {
        let g = generate(seed, SPEC);
        let Topology::Graph { edges } = &g.scenario.topology else {
            panic!("seed {seed}: not a graph");
        };
        assert!(g.scenario.validate().is_ok(), "seed {seed}");
        assert_eq!(edges.len(), 12, "seed {seed}: 8 × 3 / 2 edges");
        assert!(
            g.hops.iter().flatten().all(|h| *h != u32::MAX),
            "seed {seed}: disconnected"
        );
        assert_eq!(g.sends.len(), 10);
        assert!(g.sends.iter().all(|s| s.from != s.to));
    }
}

#[test]
fn same_seed_same_graph_other_seed_other_graph() {
    let edges = |seed| match generate(seed, SPEC).scenario.topology {
        Topology::Graph { edges } => edges,
        _ => unreachable!(),
    };
    assert_eq!(edges(7), edges(7));
    assert_ne!(edges(7), edges(8));
    assert_eq!(generate(7, SPEC).sends, generate(7, SPEC).sends);
}

/// Every cut keeps the graph connected: the cut edge is no bridge, and the
/// next cut starts only after the previous one healed.
#[test]
fn cuts_never_disconnect_the_graph() {
    for seed in 0..50 {
        let g = generate(seed, SPEC);
        let Topology::Graph { edges } = &g.scenario.topology else {
            unreachable!()
        };
        let mut down: Option<(NodeId, NodeId)> = None;
        let mut events = g.scenario.schedule.clone();
        events.sort_by_key(|e| e.at_ms);
        assert_eq!(events.len(), 6, "seed {seed}: three cuts, down and up");
        for ev in &events {
            match ev.action {
                ScheduledAction::LinkDown { a, b } => {
                    assert!(down.is_none(), "seed {seed}: two cuts at once");
                    let rest: Vec<_> = edges.iter().copied().filter(|&e| e != (a, b)).collect();
                    assert!(
                        all_pairs_hops(8, &rest)[0].iter().all(|h| *h != u32::MAX),
                        "seed {seed}: cut of a bridge"
                    );
                    down = Some((a, b));
                }
                ScheduledAction::LinkUp { a, b, .. } => {
                    assert_eq!(down.take(), Some((a, b)), "seed {seed}");
                }
                _ => panic!("seed {seed}: unexpected action"),
            }
        }
    }
}

#[test]
fn hops_are_shortest_paths() {
    let line = [
        (NodeId(0), NodeId(1)),
        (NodeId(1), NodeId(2)),
        (NodeId(2), NodeId(3)),
    ];
    let hops = all_pairs_hops(4, &line);
    assert_eq!(hops[0], vec![0, 1, 2, 3]);
    let ring: Vec<_> = line
        .iter()
        .copied()
        .chain([(NodeId(3), NodeId(0))])
        .collect();
    assert_eq!(all_pairs_hops(4, &ring)[0], vec![0, 1, 2, 1]);
    assert_eq!(all_pairs_hops(3, &line[..1])[0][2], u32::MAX);
}

fn send(id: &str, to: u32, at_ms: u64, hops: u32) -> Sent {
    Sent {
        id: id.to_string(),
        plan: PlannedSend {
            at_ms,
            from: NodeId(0),
            to: NodeId(to),
        },
        hops,
    }
}

fn arrival(id: &str, node: u32, at_ms: u64) -> Delivery {
    Delivery {
        id: id.to_string(),
        node: NodeId(node),
        at_ms,
    }
}

/// A clean observation: two sends, each arrived once, traffic and repeats
/// under the ceilings.
fn clean() -> Observation {
    Observation {
        seed: 1,
        sent: vec![send("a", 1, 1_000, 2), send("b", 2, 2_000, 1)],
        deliveries: vec![arrival("a", 1, 1_500), arrival("b", 2, 2_100)],
        send_bytes: 3 * 900,
        repeats: vec![0, 3, 8],
        receipts: Vec::new(),
    }
}

#[test]
fn clean_observation_breaks_nothing() {
    assert_eq!(check(&clean(), LIMITS), Vec::new());
}

/// Counterfactual of invariant 1: a send without an arrival, an arrival
/// after the deadline, and an arrival at the wrong node are all losses.
#[test]
fn lost_send_is_red() {
    let mut obs = clean();
    obs.deliveries.retain(|d| d.id != "a");
    assert_eq!(
        check(&obs, LIMITS),
        vec![Violation::Lost { id: "a".into() }]
    );

    let mut late = clean();
    late.deliveries[0].at_ms = 1_000 + DELIVERY_DEADLINE_MS + 1;
    assert_eq!(
        check(&late, LIMITS),
        vec![Violation::Lost { id: "a".into() }]
    );

    let mut astray = clean();
    astray.deliveries[0].node = NodeId(3);
    assert_eq!(
        check(&astray, LIMITS),
        vec![Violation::Lost { id: "a".into() }]
    );
}

/// Counterfactual of invariant 2: the second copy at the recipient.
#[test]
fn duplicate_arrival_is_red() {
    let mut obs = clean();
    obs.deliveries.push(arrival("b", 2, 9_000));
    assert_eq!(
        check(&obs, LIMITS),
        vec![Violation::Duplicate {
            id: "b".into(),
            copies: 2
        }]
    );
}

/// A marker sent twice is one send: it is checked once, so a double send
/// shows as a duplicate, not as two losses or two duplicates.
#[test]
fn double_sent_marker_is_one_send() {
    let mut obs = clean();
    obs.sent.push(send("b", 2, 2_000, 1));
    obs.deliveries.push(arrival("b", 2, 2_200));
    assert_eq!(
        check(&obs, LIMITS),
        vec![Violation::Duplicate {
            id: "b".into(),
            copies: 2
        }]
    );
}

/// Counterfactual of invariant 3: the same deliveries at twice the bytes.
#[test]
fn multiplied_traffic_is_red() {
    let mut obs = clean();
    obs.send_bytes *= 2;
    assert_eq!(
        check(&obs, LIMITS),
        vec![Violation::Multiplied {
            bytes_per_hop: 1_800,
            ceiling: 1_000
        }]
    );
}

/// Counterfactual of invariant 4: one node repeating past the ceiling
/// (`floor + per_send × sends` = 4 + 2 × 2).
#[test]
fn runaway_repeats_are_red() {
    let mut obs = clean();
    obs.repeats[1] = 9;
    assert_eq!(
        check(&obs, LIMITS),
        vec![Violation::RunawayRepeats {
            node: NodeId(1),
            repeats: 9,
            ceiling: 8
        }]
    );
}

#[test]
fn replay_command_names_the_seed() {
    let cmd = replay_command(42);
    assert!(cmd.starts_with("MIN_SIM_GRAPH_SEEDS=42 "), "{cmd}");
    assert!(cmd.contains("--exact graph_seed_sweep"), "{cmd}");
}
