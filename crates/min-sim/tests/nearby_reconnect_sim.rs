// SPDX-License-Identifier: Apache-2.0
//! TASK-574 AC#2: a contact the transport sees is marked "nearby" at once,
//! not at the other side's next announce — on the first connection and
//! again after the link went down and came back (Wi-Fi off and on, the
//! field case of 2026-11-03: the phone was not new to the PC, which sent its
//! card only to new neighbours, and "Nearby" stayed empty ~93 s).
//!
//! Scene: A(0) and B(1), contacts through a card, over Wi-Fi
//! (AutoInterface). Nobody announces itself, as in the app. The edge comes
//! up, goes down, comes up again.
//!
//! Instrument: the virtual time from each `PeerConnected` at A to the next
//! `ContactNearby` for B at A, and the same at B. The bound [`MARK_WITHIN`]
//! is far below the announce period (240 s), so a mark that waited for an
//! announce could not pass; with no announce at all it would never come.

use std::time::Duration;

use min_node::config::Config;
use min_node::NodeEvent;
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, Scenario, SpawnArgs,
    Topology, Workload,
};
use min_transport::InterfaceKind;
use tokio::time::Instant;

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);

/// When the edge first comes up, after the nodes started.
const MEET_AT: Duration = Duration::from_secs(5);
/// How long each phase of the edge is watched.
const PHASE: Duration = Duration::from_secs(20);
/// How soon after a connection the mark must come.
const MARK_WITHIN: Duration = Duration::from_secs(5);

/// TASK-395: the share of packets the lossy Wi-Fi arm loses, and its runs.
const LOSS: f64 = 0.25;
const LOSSY_SEEDS: u64 = 20;

fn hidden(_: NodeId) -> Config {
    let mut c = Config::default();
    c.announce.personal = false;
    c.announce.answers_permanent = false;
    c
}

fn wifi(loss: f64) -> LinkModel {
    LinkModel {
        latency_ms: 5,
        bandwidth_bps: 10_000_000,
        loss: LossModel::Uniform { p: loss },
        dup_p: 0.0,
        reorder_p: 0.0,
        mtu: 65_536,
        mtu_policy: MtuPolicy::Drop,
    }
}

/// How long after a connection each side was told the other is next to it,
/// per connection; `None` for a side never told.
#[derive(Debug, Default)]
struct Phase {
    connected: bool,
    a_marked_b: Option<Duration>,
    b_marked_a: Option<Duration>,
}

async fn watch(run: &mut min_sim::SimRun, since: Instant) -> Phase {
    let mut phase = Phase::default();
    let _ = tokio::time::timeout(PHASE, async {
        while let Some((node, _, ev)) = run.next_event().await {
            match ev {
                NodeEvent::PeerConnected { .. } if node == A => phase.connected = true,
                NodeEvent::ContactNearby { .. } if node == A => {
                    phase.a_marked_b.get_or_insert(since.elapsed());
                }
                NodeEvent::ContactNearby { .. } if node == B => {
                    phase.b_marked_a.get_or_insert(since.elapsed());
                }
                _ => {}
            }
        }
    })
    .await;
    phase
}

/// The two contacts, apart, [`MEET_AT`] after their start.
async fn apart(seed: u64) -> min_sim::SimRun {
    let pair = |who, peer| KnownPeer { who, peer };
    let scenario = Scenario {
        seed,
        nodes: 2,
        topology: Topology::Graph { edges: Vec::new() },
        default_link: wifi(0.0),
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        medium: None,
        propagation: None,
        known_peers: vec![pair(A, B), pair(B, A)],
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
    let _ =
        tokio::time::timeout(MEET_AT, async { while run.next_event().await.is_some() {} }).await;
    run
}

/// AC#2 (TASK-574): marked within [`MARK_WITHIN`] of the first connection
/// and of the reconnection, both ways.
#[tokio::test(start_paused = true)]
async fn contact_marked_on_connect_and_again_after_reconnect() {
    let mut run = apart(574).await;

    run.net.connect_via(A, B, wifi(0.0), InterfaceKind::Auto);
    let first = watch(&mut run, Instant::now()).await;

    run.net.disconnect(A, B);
    let _ = tokio::time::timeout(PHASE, async { while run.next_event().await.is_some() {} }).await;

    run.net.connect_via(A, B, wifi(0.0), InterfaceKind::Auto);
    let again = watch(&mut run, Instant::now()).await;
    run.shutdown().await;

    for (name, phase) in [("first", &first), ("again", &again)] {
        assert!(
            phase.connected,
            "{name}: the edge did not come up: {phase:?}"
        );
        for marked in [phase.a_marked_b, phase.b_marked_a] {
            let at = marked.unwrap_or_else(|| panic!("{name}: a side never marked: {phase:?}"));
            assert!(at <= MARK_WITHIN, "{name}: marked late: {phase:?}");
        }
    }
}

/// TASK-395: Wi-Fi loses packets (the phones, 2026-12-27: up to 10 of 15 parts of
/// a voice sent again while Bluetooth is on), and each packet of the exchange used
/// to go once: a lost one left the contact unmarked for as long as the connection
/// held. The exchange runs again until the neighbour's whole set has come.
#[tokio::test(start_paused = true)]
async fn contact_marked_over_a_lossy_wifi() {
    let mut late = Vec::new();
    for seed in 0..LOSSY_SEEDS {
        let mut run = apart(seed).await;
        run.net.connect_via(A, B, wifi(LOSS), InterfaceKind::Auto);
        let phase = watch(&mut run, Instant::now()).await;
        run.shutdown().await;
        assert!(phase.connected, "seed {seed}: the edge did not come up");
        if phase.a_marked_b.is_none() || phase.b_marked_a.is_none() {
            late.push((seed, phase));
        }
    }
    assert!(
        late.is_empty(),
        "{} of {LOSSY_SEEDS} not marked both ways in {PHASE:?}: {late:?}",
        late.len()
    );
}
