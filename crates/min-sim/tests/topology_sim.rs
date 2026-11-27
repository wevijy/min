// SPDX-License-Identifier: Apache-2.0
//! SIM-1 S2 — multi-node topologies over the harness: relay delivery through
//! a chain, the all-to-one star, edge break/restore.
//!
//! `#[tokio::test(start_paused = true)]` without multi_thread — see the crate docs of
//! min-sim. Before S1b (Clock injection in node.rs) some internal deadlines of
//! min-node live on real clocks ⇒ a parallel run can flake
//! (in isolation the tests are stable) — a known limit, lifted by S1b.

use std::time::Duration;

use min_node::config::{Config, TransportMode};
use min_node::NodeEvent;
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, PairSelection, RateScaling,
    Scenario, SpawnArgs, Topology, TraceEvent, TraceRecord, Workload,
};

/// Fast announce (1 s) — the same accelerated convergence as in
/// `loopback_sim.rs` / `group_5node_scale.rs`.
fn fast_announce() -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
    c
}

/// TASK-592: a scene whose subject is the announce or the permanent address
/// runs in the world before cards (`min_sim::met_by_announce`).
fn announced(mut c: Config) -> Config {
    min_sim::met_by_announce(&mut c);
    c
}

/// TASK-592: the workload's pairs know each other through a card, both ways,
/// as contacts in the app do.
fn cards(pairs: &[(u32, u32)]) -> Vec<KnownPeer> {
    pairs
        .iter()
        .flat_map(|&(a, b)| {
            [
                KnownPeer {
                    who: NodeId(a),
                    peer: NodeId(b),
                },
                KnownPeer {
                    who: NodeId(b),
                    peer: NodeId(a),
                },
            ]
        })
        .collect()
}

/// Fast announce + relay (`TransportMode::On`) — for transit nodes.
fn fast_announce_relay() -> Config {
    let mut c = fast_announce();
    c.transport.mode = TransportMode::On;
    c
}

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

/// Line-3, B = relay: the announce of node C reaches A in transit through B
/// (2 hops). A pure transport+relay level — it does not depend on the semantics of the
/// 1-1 body (PQ-BODY). This is a prerequisite of any 2-hop delivery.
#[tokio::test(start_paused = true)]
async fn announce_relays_across_line3() {
    let scenario = Scenario {
        seed: 3,
        nodes: 3,
        topology: Topology::Line,
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        medium: None,
        propagation: None,
        known_peers: Vec::new(),
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 30_000,
        workload: Workload::None,
    };
    let config_fn = |id: NodeId| {
        if id == NodeId(1) {
            announced(fast_announce_relay())
        } else {
            announced(fast_announce())
        }
    };
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn line-3");

    let c_dest = run.nodes[2].dest_hash;
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let (node, _, ev) = run.next_event().await.expect("events alive");
            if node == NodeId(0) {
                if let NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } = ev
                {
                    if destination_hash == c_dest {
                        break;
                    }
                }
            }
        }
    })
    .await
    .expect("announce C must reach A through relay B within 20s");

    run.shutdown().await;
}

/// Line-3 `A—B—C`, B = relay: the workload sends A→C, delivery is possible only
/// in transit through B (there is no direct edge). Ideal links ⇒ ratio == 1.0.
#[tokio::test(start_paused = true)]
async fn line3_relay_delivers_end_to_end() {
    let scenario = Scenario {
        seed: 11,
        nodes: 3,
        topology: Topology::Line,
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        medium: None,
        propagation: None,
        known_peers: cards(&[(0, 2)]),
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 20_000,
        workload: Workload::Uniform {
            warmup_ms: 15_000,
            period_ms: 2_000,
            payload_bytes: 64,
            pairs: PairSelection::Fixed(vec![(NodeId(0), NodeId(2))]),
            rate: RateScaling::PerNetwork,
        },
    };
    let config_fn = |id: NodeId| {
        if id == NodeId(1) {
            fast_announce_relay()
        } else {
            fast_announce()
        }
    };
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn line-3");

    run.run().await.expect("workload run");
    let report = run.shutdown().await;

    let e2e = report.e2e.expect("Uniform workload gives an e2e report");
    assert!(
        e2e.sent >= 5,
        "within 20s/2s at least 5 sends must go out, got {}",
        e2e.sent
    );
    assert_eq!(
        e2e.delivered, e2e.sent,
        "ideal links ⇒ full delivery A→C through relay B (ratio={})",
        e2e.delivery_ratio
    );
    let latency = e2e.latency.expect("latency samples present");
    assert!(
        latency.p50_ms >= 20,
        "2 hops of 10ms ⇒ p50 >= 20ms, got {}",
        latency.p50_ms
    );
}

/// `SECURE-BODY-GATE-PAST-RELAY-MTU`: a 1-1 body whose secure packet is past
/// the relay budget crosses the relay all the same.
///
/// The secure packet costs 206–207 B over its body
/// (`secure_path_overhead_is_measured`), so a body of 269 B or more no longer
/// fits `ORIGINATOR_WIRE_MAX` and the relay drops it (`RELAY-OVERSIZE`). The
/// sender must carry it as a Resource instead. 300 B of content make a body of
/// about 430 B: under the old gate of 440 B, so it went as one packet and never
/// arrived through B, while it arrived when the nodes were neighbours.
#[tokio::test(start_paused = true)]
async fn line3_relay_delivers_a_body_past_the_packet_budget() {
    let scenario = Scenario {
        seed: 12,
        nodes: 3,
        topology: Topology::Line,
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        medium: None,
        propagation: None,
        known_peers: cards(&[(0, 2)]),
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 30_000,
        workload: Workload::Uniform {
            warmup_ms: 15_000,
            period_ms: 3_000,
            payload_bytes: 300,
            pairs: PairSelection::Fixed(vec![(NodeId(0), NodeId(2))]),
            rate: RateScaling::PerNetwork,
        },
    };
    let config_fn = |id: NodeId| {
        if id == NodeId(1) {
            fast_announce_relay()
        } else {
            fast_announce()
        }
    };
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn line-3");

    run.run().await.expect("workload run");
    let report = run.shutdown().await;

    let e2e = report.e2e.expect("Uniform workload gives an e2e report");
    assert!(e2e.sent >= 4, "at least 4 sends go out, got {}", e2e.sent);
    assert_eq!(
        e2e.delivered, e2e.sent,
        "every long body crosses relay B (ratio={})",
        e2e.delivery_ratio
    );
}

/// PKT-F15, line-3 `A—B—C`: the path to a SILENT addressee is handed out by the transit node
/// from its own table.
///
/// **Why the scene is exactly this.** Before F15 a node answered a foreign path-request with
/// "not own — relay-only", so only the addressee itself could hand out the path. While
/// the addressee is on the air, there is no difference — it answers (in measurements on live
/// scenes our deferred answer was cancelled each time by its own card:
/// 24 plans, 0 sends on `ble_sparse` r=30). The difference appears exactly when
/// the addressee is silent.
///
/// **The counterfactual is built into the construction, not into the run:** C is cut off
/// from the network, and
/// A has just forgotten all about it (`ForgetContact` clears both the path table and
/// `known_destinations`). So the card of C that reaches A after this can have
/// exactly one source — the table of B. There is no other path in the code.
#[tokio::test(start_paused = true)]
async fn path_request_answered_from_relay_table_when_destination_is_silent() {
    use min_sim::{ScheduledAction, ScheduledEvent};
    let scenario = Scenario {
        seed: 17,
        nodes: 3,
        topology: Topology::Line,
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule: vec![ScheduledEvent {
            at_ms: 10_000,
            action: ScheduledAction::NodeOffline { id: NodeId(2) },
        }],
        medium: None,
        propagation: None,
        known_peers: Vec::new(),
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 60_000,
        workload: Workload::None,
    };
    // C is announced LESS often than its neighbours. The reason is not cosmetic: SEC-10 keeps a
    // per-source cap of 10 cards of one author per minute, and at a one-second
    // interval C itself exhausts it in phase 1 — then B's answer is honestly
    // suppressed by the limiter at A, and the scene checks not what was intended. In
    // the product the interval is 240 s, and this cap is unreachable.
    let config_fn = |id: NodeId| match id {
        NodeId(1) => announced(fast_announce_relay()),
        NodeId(2) => {
            let mut c = announced(Config::default());
            c.announce.self_interval_secs = 4;
            c
        }
        _ => announced(fast_announce()),
    };
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn line-3");

    let c_dest = run.nodes[2].dest_hash;

    // Phase 1: the network converged — the card of C reached A in transit through B, so
    // B has stored it too.
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let (node, _, ev) = run.next_event().await.expect("events alive");
            if node == NodeId(0) {
                if let NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } = ev
                {
                    if destination_hash == c_dest {
                        break;
                    }
                }
            }
        }
    })
    .await
    .expect("phase 1: card of C must reach A through B");

    // Phase 2: C leaves the network (schedule, 10 s), and A forgets all about it.
    tokio::time::sleep(Duration::from_millis(11_000)).await;
    run.nodes[0]
        .cmd_tx
        .send(min_node::NodeCommand::ForgetContact { peer_hash: c_dest })
        .await
        .expect("ForgetContact accepted");
    tokio::time::sleep(Duration::from_millis(500)).await;

    // DRAIN the event queue. During phase 2 it accumulated the cards of C that arrived
    // WHILE he was online. Without this, phase 3 would "find" an answer that did not exist:
    // checked by a counterfactual — the test passed also on code WITHOUT F15, because it
    // read an old event.
    while (tokio::time::timeout(Duration::from_millis(1), run.next_event()).await).is_ok() {}

    // Phase 3: A sends to C ⇒ path MISS ⇒ PathRequest. Only B can answer.
    run.nodes[0]
        .cmd_tx
        .send(min_sim::plain_send_lxmf("f15", c_dest, b"ping".to_vec()))
        .await
        .expect("SendLxmf accepted");

    tokio::time::timeout(Duration::from_secs(25), async {
        loop {
            let (node, _, ev) = run.next_event().await.expect("events alive");
            if node == NodeId(0) {
                if let NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } = ev
                {
                    if destination_hash == c_dest {
                        break;
                    }
                }
            }
        }
    })
    .await
    .expect("F15: path to silent C must come from B's table");

    run.shutdown().await;
}

/// Star-4 (hub=0, relay): hub + leaves 2/3 send to sink-leaf 1 — the path
/// 2→1 and 3→1 goes in transit through the hub. Ideal links ⇒ ratio == 1.0.
#[tokio::test(start_paused = true)]
async fn star4_all_to_one_via_hub() {
    let scenario = Scenario {
        seed: 23,
        nodes: 4,
        topology: Topology::Star { hub: NodeId(0) },
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        medium: None,
        propagation: None,
        known_peers: cards(&[(0, 1), (2, 1), (3, 1)]),
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 18_000,
        workload: Workload::Uniform {
            warmup_ms: 15_000,
            period_ms: 2_000,
            payload_bytes: 48,
            pairs: PairSelection::AllToOne { sink: NodeId(1) },
            rate: RateScaling::PerNetwork,
        },
    };
    let config_fn = |id: NodeId| {
        if id == NodeId(0) {
            fast_announce_relay()
        } else {
            fast_announce()
        }
    };
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn star-4");

    run.run().await.expect("workload run");
    let report = run.shutdown().await;

    let e2e = report.e2e.expect("Uniform workload gives an e2e report");
    assert!(e2e.sent >= 5, "sent={}", e2e.sent);
    assert_eq!(
        e2e.delivered, e2e.sent,
        "ideal links ⇒ full delivery all-to-one (ratio={})",
        e2e.delivery_ratio
    );
}

/// `SimNet::disconnect`: after the break of the only edge the announce flow
/// stops; after a repeated `connect` it resumes.
///
/// The test deliberately lives at the announce level (transport primitive), not at
/// the 1-1 LXMF delivery: the semantics of the 1-1 body are being moved right now to the
/// secure default (PQ-BODY-1 P1, fail-closed) — the app layer is checked here by the
/// workload tests above.
#[tokio::test(start_paused = true)]
async fn disconnect_stops_delivery_reconnect_resumes() {
    let scenario = Scenario {
        seed: 5,
        nodes: 2,
        topology: Topology::Direct,
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        duration_ms: 60_000,
        workload: Workload::None,
        medium: None,
        propagation: None,
        known_peers: Vec::new(),
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
    };
    let config_fn = |_: NodeId| announced(fast_announce());
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn direct-2");

    // Wait for mutual announce convergence (both sides see the peer).
    let b_dest = run.nodes[1].dest_hash;
    let a_dest = run.nodes[0].dest_hash;
    let mut a_sees_b = false;
    let mut b_sees_a = false;
    tokio::time::timeout(Duration::from_secs(15), async {
        while !(a_sees_b && b_sees_a) {
            let (node, _, ev) = run.next_event().await.expect("events alive");
            if let NodeEvent::AnnounceReceived {
                destination_hash, ..
            } = ev
            {
                if node == NodeId(0) && destination_hash == b_dest {
                    a_sees_b = true;
                }
                if node == NodeId(1) && destination_hash == a_dest {
                    b_sees_a = true;
                }
            }
        }
    })
    .await
    .expect("announce convergence direct-2");

    // Break: packets "in flight" still arrive (by the disconnect contract) —
    // give them 2 s to settle and drain the event queue.
    run.net.disconnect(NodeId(0), NodeId(1));
    tokio::time::sleep(Duration::from_secs(2)).await;
    while tokio::time::timeout(Duration::from_millis(1), run.next_event())
        .await
        .is_ok()
    {}

    // Announce ticks every 1 s — no reception for 10 s = the channel is dead.
    let got = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let (node, _, ev) = run.next_event().await.expect("events alive");
            if node == NodeId(0) {
                if let NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } = ev
                {
                    if destination_hash == b_dest {
                        break;
                    }
                }
            }
        }
    })
    .await;
    assert!(
        got.is_err(),
        "after disconnect, announce from B must not reach A"
    );

    // Edge restore: the announce flow resumes.
    run.net.connect(NodeId(0), NodeId(1), wired_link());
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let (node, _, ev) = run.next_event().await.expect("events alive");
            if node == NodeId(0) {
                if let NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } = ev
                {
                    if destination_hash == b_dest {
                        break;
                    }
                }
            }
        }
    })
    .await
    .expect("after reconnect, announce from B reaches A again");

    run.shutdown().await;
}

/// Schedule executor (S3): NodeOffline cuts the edges of a node per schedule,
/// NodeOnline restores them — the criterion is on the announce flow (transport
/// level, independent of the PQ-BODY semantics of 1-1).
///
/// Timings are compressed (offline@6s / online@18s): the SEC-10 announce rate limiter
/// lives on std clocks (wall) — under paused time a long phase 1 burns the
/// wall budget of the source and silences phase 3 (S1b class; after Clock injection
/// the long windows can be restored).
#[tokio::test(start_paused = true)]
async fn schedule_offline_online_cycles_announce_flow() {
    use min_sim::{ScheduledAction, ScheduledEvent};
    let scenario = Scenario {
        seed: 13,
        nodes: 2,
        topology: Topology::Direct,
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule: vec![
            ScheduledEvent {
                at_ms: 6_000,
                action: ScheduledAction::NodeOffline { id: NodeId(1) },
            },
            ScheduledEvent {
                at_ms: 18_000,
                action: ScheduledAction::NodeOnline { id: NodeId(1) },
            },
        ],
        duration_ms: 60_000,
        workload: Workload::None,
        medium: None,
        propagation: None,
        known_peers: Vec::new(),
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
    };
    let config_fn = |_: NodeId| announced(fast_announce());
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn direct-2 with schedule");

    let b_dest = run.nodes[1].dest_hash;

    // Phase 1 (up to 20 s): the announce of B reaches A.
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let (node, _, ev) = run.next_event().await.expect("events alive");
            if node == NodeId(0) {
                if let NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } = ev
                {
                    if destination_hash == b_dest {
                        break;
                    }
                }
            }
        }
    })
    .await
    .expect("phase 1: announce B→A before offline");

    // Phase 2 (offline from 6 s to 18 s): wait until 8 s of virtual time
    // (offline has already fired), drain the queue, and see no announce for 6 s.
    tokio::time::sleep(Duration::from_secs(8)).await;
    while tokio::time::timeout(Duration::from_millis(1), run.next_event())
        .await
        .is_ok()
    {}
    let during_offline = tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let (node, _, ev) = run.next_event().await.expect("events alive");
            if node == NodeId(0) {
                if let NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } = ev
                {
                    if destination_hash == b_dest {
                        break;
                    }
                }
            }
        }
    })
    .await;
    assert!(
        during_offline.is_err(),
        "phase 2: in the offline window announce B must not arrive"
    );

    // Phase 3 (after 40 s NodeOnline): the flow resumes.
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let (node, _, ev) = run.next_event().await.expect("events alive");
            if node == NodeId(0) {
                if let NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } = ev
                {
                    if destination_hash == b_dest {
                        break;
                    }
                }
            }
        }
    })
    .await
    .expect("phase 3: after NodeOnline announce B→A resumed");

    run.shutdown().await;
}

/// Length of the send window of the determinism scene, ms.
const DET_DURATION_MS: u64 = 20_000;
/// Send period of the determinism scene, ms.
const DET_PERIOD_MS: u64 = 1_000;
/// Spread of `transport.bytes_on_wire` between two loss-free runs that the instrument
/// accepts as normal. Measured 2026-08-31 (nine runs, seed 7) gives
/// 0.99%; the threshold is taken with a fivefold margin — it guards against LOSS OF
/// COMPARABILITY of the runs, not against jitter. It cannot be replaced by equality: full
/// byte-determinism is closed by `SIM-DET-RNG` (OsRng in the crypto path — red-line, and
/// the iteration order of `HashMap` in min-node).
const BYTES_ON_WIRE_SPREAD_CEIL: f64 = 0.05;

/// Facts of one run of the determinism scene — laid out by what the instrument
/// pins, and what it does not pin.
struct DetFacts {
    /// e2e `sent`. **Schedule arithmetic**, see step 1 of the test.
    sent: u64,
    delivered: u64,
    /// Send plan: `(sender, addressee)` in command order. The only quantity of the scene
    /// chosen by the workload RNG — it is what determinism is checked on.
    plan: Vec<(u32, u32)>,
    /// Transport layer: NOT pinned, guarded by a band.
    bytes_on_wire: u64,
}

/// One run of mesh-4 with a given seed and losses; the send plan is taken
/// from the trace, not inferred — otherwise the arm would assert about a path it did not
/// execute.
async fn determinism_run(seed: u64, loss_p: f64) -> DetFacts {
    // S1b telemetry: sum(node_metrics.rx) must converge with e2e delivered
    // (rx is incremented on LxmfReceived — all workload LXMF are marked,
    // there are no duplicates on a wired link).
    let scenario = Scenario {
        seed,
        nodes: 4,
        topology: Topology::FullMesh,
        default_link: LinkModel {
            loss: LossModel::Uniform { p: loss_p },
            ..wired_link()
        },
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        medium: None,
        propagation: None,
        known_peers: cards(&[(0, 1), (0, 2), (0, 3), (1, 2), (1, 3), (2, 3)]),
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: DET_DURATION_MS,
        workload: Workload::Uniform {
            warmup_ms: 10_000,
            period_ms: DET_PERIOD_MS,
            payload_bytes: 64,
            pairs: PairSelection::RandomPairs,
            rate: RateScaling::PerNetwork,
        },
    };
    let config_fn = |_: NodeId| fast_announce();
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn mesh-4");
    let (trace_tx, mut trace_rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
    run.set_trace(trace_tx);
    run.run().await.expect("workload run");
    let report = run.shutdown().await;
    let e2e = report.e2e.expect("e2e");
    let rx_sum: u64 = report.node_metrics.iter().map(|m| m.rx).sum();
    assert_eq!(
        rx_sum, e2e.delivered,
        "node telemetry diverges from the e2e report"
    );

    let mut plan = Vec::new();
    while let Ok(record) = trace_rx.try_recv() {
        if let TraceEvent::LxmfSent { node, to, .. } = record.event {
            plan.push((node, to));
        }
    }
    DetFacts {
        sent: e2e.sent,
        delivered: e2e.delivered,
        plan,
        bytes_on_wire: report.transport.bytes_on_wire,
    }
}

/// Determinism of the instrument: what is pinned — and, separately, what is NOT pinned.
///
/// **`SIM-SENT-IS-ARITHMETIC-NOT-EVIDENCE`.** The former edition pinned
/// "one seed ⇒ identical `sent` under loss". That is an identity, not
/// evidence: `sent` is incremented exactly once per iteration of the loop with a
/// fixed `period_ms` (`harness.rs`, `run_uniform`), i.e.
/// `sent = duration_ms / period_ms` under ANY RNG — the RNG chooses WHO sends,
/// not HOW MANY. The counterfactual "replace `seed_from_u64` with `from_entropy`"
/// would have left that assert green, i.e. the arm did not execute the claimed path.
/// Here the arithmetic is named arithmetic (step 1), and determinism is checked on
/// the quantity the RNG really chooses — on the SEND PLAN (step 2),
/// and step 3 is a positive control: another seed must give another plan,
/// otherwise step 2 guards an empty set.
///
/// **`SIM-LOSS-FREE-RUNS-ARE-NOT-IDENTICAL`.** The former edition claimed
/// "loss-free ⇒ runs identical as a whole", while comparing the pair
/// `(sent, delivered)`, both halves of which are pinned on a loss-free scene.
/// Measured 2026-08-31: nine runs (`tcp_lan`, `loss_p = 0.0`, full_mesh 4,
/// seed 7) give identical `sent`/`delivered`/`lost`/`p50`/`p95`, but
/// `transport.bytes_on_wire` — TWO different values (509429 ×7, 514490 ×2,
/// spread 0.99%), and `transport.delivered` — 1613/1616. Therefore step 4
/// pins exactly what holds, and guards the bytes with a band.
/// [`BYTES_ON_WIRE_SPREAD_CEIL`].
///
/// **SIM-FIND-2 (2026-07-13):** `delivered` UNDER LOSS does NOT match across two runs
/// (16 vs 9 observed at p=0.1), and this is NOT the clock: the residual
/// non-determinism = the node's OsRng (link_id/ephemeral keys/ML-KEM —
/// crypto-RNG must not be changed, red-line) + the iteration order of HashMap ⇒
/// the order of packets differs between runs ⇒ the seeded loss stream hits
/// different packets. Full byte-determinism under loss = a separate carry (`SIM-DET-RNG`
/// within `SIM-1`, both entries internal), NOT a guarantee of S1b.
#[tokio::test(start_paused = true)]
async fn same_seed_same_send_plan() {
    const SEED: u64 = 42;
    /// A second seed for the positive control — any other.
    const OTHER_SEED: u64 = 43;
    let expected_sent = DET_DURATION_MS / DET_PERIOD_MS;

    // Step 1: `sent` is schedule arithmetic. It is named explicitly so that its equality
    // between runs is no longer read as evidence about the RNG.
    let lossy_a = determinism_run(SEED, 0.1).await;
    assert_eq!(
        lossy_a.sent, expected_sent,
        "sent must equal duration_ms/period_ms — if this stopped \
         being an identity, the send schedule is no longer a metronome, and \
         step 2 must be re-read"
    );

    // Step 2: under loss the send PLAN is deterministic. Execution evidence —
    // a non-empty plan of exactly `sent` entries: an empty trace would give a green
    // comparison of two empty vectors.
    let lossy_b = determinism_run(SEED, 0.1).await;
    assert_eq!(
        lossy_a.plan.len() as u64,
        expected_sent,
        "the trace did not see the declared sends — the arm did not walk the path"
    );
    assert_eq!(lossy_b.sent, expected_sent);
    assert_eq!(
        lossy_a.plan, lossy_b.plan,
        "one seed ⇒ one send plan (workload RNG seeded by the seed \
         of the scene via WORKLOAD_SEED_SALT)"
    );

    // Step 3: positive control. Without it, step 2 would also turn green on an
    // unseeded RNG, if the plan happened to be degenerate.
    let lossy_other = determinism_run(OTHER_SEED, 0.1).await;
    assert_ne!(
        lossy_a.plan, lossy_other.plan,
        "another seed must give another plan: if the plans match, the workload RNG \
         takes no part in choosing pairs and step 2 guards nothing"
    );

    // Step 4: loss-free. Pinned — `sent`, delivery and the plan; NOT pinned
    // the bytes on the wire and the number of transport transmissions.
    let clean_a = determinism_run(SEED, 0.0).await;
    let clean_b = determinism_run(SEED, 0.0).await;
    assert_eq!(
        clean_a.delivered, clean_a.sent,
        "loss-free ⇒ delivered == sent (no establish-timeout on real-clock)"
    );
    assert_eq!(
        (clean_a.sent, clean_a.delivered),
        (clean_b.sent, clean_b.delivered),
        "loss-free ⇒ sent and delivery are stable"
    );
    assert_eq!(clean_a.plan, clean_b.plan, "loss-free ⇒ plan is stable");
    let spread = (clean_a.bytes_on_wire as f64 - clean_b.bytes_on_wire as f64).abs()
        / clean_a.bytes_on_wire.max(1) as f64;
    assert!(
        spread <= BYTES_ON_WIRE_SPREAD_CEIL,
        "bytes_on_wire spread {spread:.4} exceeded the band \
         {BYTES_ON_WIRE_SPREAD_CEIL}: {} versus {} — the instrument does not \
         promise equality (SIM-DET-RNG), but such a divergence means loss of comparability \
         runs",
        clean_a.bytes_on_wire,
        clean_b.bytes_on_wire
    );
}
