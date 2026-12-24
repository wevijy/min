// SPDX-License-Identifier: Apache-2.0
//! TASK-847: how far apart may the wall clocks of two contacts be before
//! they stop finding each other? A pair's address is a function of the hour
//! (`min_crypto::rendezvous`), and a node listens on the previous, current
//! and next one. Briar's transport protocol allows a day (BTP §1.5).
//!
//! Scene: A(0) and B(1), contacts through a card, one direct Wi-Fi edge,
//! nobody announces itself or answers on its permanent address, as in the
//! app. A's clock stands at 20 minutes past an hour, so that no period ends
//! in the run; B's is off A's by the arm. One text each way, [`RUN`] to
//! arrive.

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_node::config::{Config, TransportMode};
use min_node::events::SecretBytes;
use min_node::rendezvous::RENDEZVOUS_PERIOD_SECS;
use min_node::{NodeCommand, NodeEvent};
use min_sim::{
    plain_send_lxmf, spawn_scenario, KnownPeer, LinkModel, NodeId, Scenario, ScheduledAction,
    ScheduledEvent, SpawnArgs, Topology, Workload, SIM_WALL_EPOCH_MS,
};

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);

/// Where in the hour A's clock stands at the start.
const INTO_THE_HOUR: Duration = Duration::from_secs(20 * 60);
/// The run, well inside the rest of the hour.
const RUN: Duration = Duration::from_secs(15 * 60);
const MINUTE_MS: i64 = 60_000;
/// When B's clock is set in [`Way::InternetClockSetLater`].
const CLOCK_SET_AT_MS: u64 = 120_000;

fn hidden(_: NodeId) -> Config {
    let mut c = Config::default();
    c.announce.personal = false;
    c.announce.answers_permanent = false;
    c
}

/// How the pair's two nodes come to each other.
#[derive(Clone, Copy, PartialEq)]
enum Way {
    /// Connected over the internet from the start.
    Internet,
    /// Next to each other by Bluetooth, met after the clocks were set.
    Beside,
    /// Connected over the internet, met before; ten minutes in B's clock is
    /// set, and its app tells the node. The texts go after.
    InternetClockSetLater,
}

/// Texts that arrived: A to B, B to A.
async fn run_scene(way: Way, skew_min: i64) -> (u32, u32) {
    let period_ms = RENDEZVOUS_PERIOD_SECS * 1_000;
    let next_hour = (SIM_WALL_EPOCH_MS / period_ms + 1) * period_ms;
    let base = (next_hour - SIM_WALL_EPOCH_MS) as i64 + INTO_THE_HOUR.as_millis() as i64;
    let later = way == Way::InternetClockSetLater;
    let shift = |id, at_ms, wall_shift_ms| ScheduledEvent {
        at_ms,
        action: ScheduledAction::ClockShift { id, wall_shift_ms },
    };
    let text = |who, to, at_ms| ScheduledEvent {
        at_ms,
        action: ScheduledAction::Send {
            who,
            to,
            payload_bytes: 64,
        },
    };
    let skewed = base + skew_min * MINUTE_MS;
    let mut schedule = vec![shift(A, 0, base)];
    if later {
        schedule.push(shift(B, 0, base));
        schedule.push(shift(B, CLOCK_SET_AT_MS, skewed));
        // A knows nothing of B's new clock. B is silent until it hears A.
        schedule.push(text(A, B, CLOCK_SET_AT_MS + 60_000));
    } else {
        schedule.push(shift(B, 0, skewed));
        schedule.push(text(A, B, 60_000));
        schedule.push(text(B, A, 90_000));
    }
    let radio = LinkModel {
        mtu: 65_536,
        loss: min_sim::LossModel::Uniform { p: 0.0 },
        ..LinkModel::preset_tcp_lan()
    };
    let scenario = Scenario {
        seed: 847,
        nodes: 2,
        topology: match way {
            Way::Beside => Topology::Graph { edges: Vec::new() },
            _ => Topology::Line,
        },
        default_link: LinkModel::preset_wifi_adhoc(),
        link_overrides: Vec::new(),
        schedule,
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
        config_fn: &hidden,
    })
    .expect("spawn");
    let start = tokio::time::Instant::now();
    if way == Way::Beside {
        tokio::time::sleep(Duration::from_secs(5)).await;
        run.net
            .connect_via(A, B, radio, min_transport::InterfaceKind::Ble);
    }
    let b_cmd = run.nodes[B.0 as usize].cmd_tx.clone();
    let a_addr = run.nodes[A.0 as usize].dest_hash;
    let app_of_b = async {
        if later {
            tokio::time::sleep_until(start + Duration::from_millis(CLOCK_SET_AT_MS + 10)).await;
            b_cmd
                .send(NodeCommand::OwnClockSet {
                    by_secs: skew_min * 60,
                })
                .await
                .expect("OwnClockSet accepted");
        }
    };
    let mut got = (0, 0);
    let watch = tokio::time::timeout_at(start + RUN, async {
        while let Some((node, _, ev)) = run.next_event().await {
            if let NodeEvent::LxmfReceived { .. } = ev {
                if node == A {
                    got.1 += 1;
                } else {
                    got.0 += 1;
                    if later {
                        let answer = plain_send_lxmf("answer", a_addr, b"answer".to_vec());
                        b_cmd.send(answer).await.expect("the answer accepted");
                    }
                }
            }
        }
    });
    let _ = tokio::join!(app_of_b, watch);
    run.shutdown().await;
    got
}

/// TASK-871: clocks a few hours, days and more than a year apart, ahead and
/// behind.
const WRONG_CLOCKS_MIN: [i64; 6] = [120, -120, 300, -300, 3 * 1440, -400 * 1440];

/// Clocks up to an hour apart still meet.
#[tokio::test(start_paused = true)]
async fn contacts_an_hour_apart_by_their_clocks_still_meet() {
    for skew in [0, 60, -60] {
        assert_eq!(
            run_scene(Way::Internet, skew).await,
            (1, 1),
            "skew {skew} min"
        );
    }
}

/// The texts of `way` that did not both arrive, per wrong clock.
async fn lost_on(way: Way) -> Vec<(i64, (u32, u32))> {
    let mut lost = Vec::new();
    for skew in WRONG_CLOCKS_MIN {
        let got = run_scene(way, skew).await;
        if got != (1, 1) {
            lost.push((skew, got));
        }
    }
    lost
}

/// TASK-871. Two contacts side by side, however far apart their clocks are:
/// each learns the other's clock on the connection and seeks it by that.
#[tokio::test(start_paused = true)]
async fn contacts_side_by_side_meet_whatever_their_clocks_say() {
    let lost = lost_on(Way::Beside).await;
    assert!(lost.is_empty(), "(skew min, (A->B, B->A)): {lost:?}");
}

/// TASK-871. Two contacts who only have the internet between them, and one
/// sets its clock, a traveller who moves the hour by hand: neither the text
/// of the one who was not told nor the answer is lost.
#[tokio::test(start_paused = true)]
async fn contacts_apart_still_meet_after_one_sets_its_clock() {
    let lost = lost_on(Way::InternetClockSetLater).await;
    assert!(lost.is_empty(), "(skew min, (A->B, B->A)): {lost:?}");
}

/// The card's secret of the first-contact scene.
const CARD: [u8; 32] = [0x5A; 32];

/// TASK-871: the first contact by a link, over a relay and with nobody next
/// to the other: the holder writes, the owner answers. The owner's clock is
/// off the holder's by `skew_min`. Texts that arrived: holder's, owner's.
async fn first_contact(public: bool, skew_min: i64) -> (u32, u32) {
    const OWNER: NodeId = NodeId(2);
    let scenario = Scenario {
        seed: 871,
        nodes: 3,
        topology: Topology::Line,
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        schedule: vec![
            ScheduledEvent {
                at_ms: 0,
                action: ScheduledAction::ClockShift {
                    id: OWNER,
                    wall_shift_ms: skew_min * MINUTE_MS,
                },
            },
            ScheduledEvent {
                at_ms: 60_000,
                action: ScheduledAction::Send {
                    who: A,
                    to: OWNER,
                    payload_bytes: 64,
                },
            },
        ],
        medium: None,
        propagation: None,
        known_peers: vec![KnownPeer {
            who: A,
            peer: OWNER,
        }],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config_fn = |id: NodeId| {
        let mut c = hidden(id);
        if id == B {
            c.transport.mode = TransportMode::On;
        }
        c
    };
    let start = tokio::time::Instant::now();
    let mut run = min_sim::spawn_scenario_unpaired(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    let address = |id: NodeId| run.nodes[id.0 as usize].dest_hash;
    let (holder, owner) = (address(A), address(OWNER));
    let secret = || SecretBytes::from(CARD);
    let owner_cmd = run.nodes[OWNER.0 as usize].cmd_tx.clone();
    // After the clock is set, as a card is handed out by a phone whose
    // clock is wrong already.
    tokio::time::sleep(Duration::from_secs(5)).await;
    owner_cmd
        .send(if public {
            NodeCommand::SetPublicCardSecret { secret: secret() }
        } else {
            NodeCommand::AddCardSecret { secret: secret() }
        })
        .await
        .expect("the owner's card");
    run.nodes[A.0 as usize]
        .cmd_tx
        .send(NodeCommand::SetRendezvousSecretFromCard {
            peer_hash: owner,
            secret: secret(),
        })
        .await
        .expect("the holder's card");
    let mut got = (0, 0);
    let _ = tokio::time::timeout_at(start + RUN, async {
        while let Some((node, _, ev)) = run.next_event().await {
            match ev {
                NodeEvent::ContactRequest { peer } => owner_cmd
                    .send(NodeCommand::AcceptContactRequest { peer_hash: peer })
                    .await
                    .expect("AcceptContactRequest accepted"),
                NodeEvent::LxmfReceived { .. } if node == OWNER => {
                    got.0 += 1;
                    owner_cmd
                        .send(plain_send_lxmf("answer", holder, b"answer".to_vec()))
                        .await
                        .expect("the answer accepted");
                }
                NodeEvent::LxmfReceived { .. } if node == A => got.1 += 1,
                _ => {}
            }
        }
    })
    .await;
    run.shutdown().await;
    got
}

/// TASK-871. A link, one-shot or public, brings its holder to the owner
/// whatever their clocks say, and the owner's answer back.
#[tokio::test(start_paused = true)]
async fn a_link_works_whatever_the_clocks_say() {
    let mut lost = Vec::new();
    for public in [false, true] {
        assert_eq!(first_contact(public, 0).await, (1, 1), "control, {public}");
        for skew in WRONG_CLOCKS_MIN {
            let got = first_contact(public, skew).await;
            if got != (1, 1) {
                lost.push((public, skew, got));
            }
        }
    }
    assert!(lost.is_empty(), "(public, skew min, texts): {lost:?}");
}

/// The table for `plans/unlinkable-addresses.md` §8.
#[tokio::test(start_paused = true)]
#[ignore = "measurement"]
async fn measure_the_clock_skew_a_pair_survives() {
    for skew in [0, 30, 60, 90, 99, 100, 120, 180, 1440, -60, -79, -81, -120] {
        let got = run_scene(Way::Internet, skew).await;
        println!(
            "TASK-847 skew {skew:>5} min: A->B {}, B->A {}",
            got.0, got.1
        );
    }
}
