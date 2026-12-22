// SPDX-License-Identifier: Apache-2.0
//! TASK-860: contacts that took each other's cards are marked "nearby"
//! before either writes.
//!
//! The finding of 2026-12-22 (stand of three emulators): two phones swapped
//! cards, stood side by side connected over Wi-Fi and Bluetooth, and the
//! Contacts tab said "none of your contacts is nearby" until the first
//! message. A card's secret is not told in the nearby tags, and only the
//! first session moves the pair to a secret of its own.
//!
//! Scene: nodes joined as each arm says take cards as a scan leaves them;
//! nobody writes anything. Instrument: `ContactNearby` and `ContactRequest`
//! events, and the path requests on the wire. A pair whose contact is not a
//! direct neighbour is the control: no session is raised for it, so the
//! holder of a public link is not told to its owner across the network.

use std::time::Duration;

use min_node::config::{Config, TransportMode};
use min_node::events::SecretBytes;
use min_node::{NodeCommand, NodeEvent};
use min_sim::trace::PktCtx;
use min_sim::{
    KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, Scenario, ScheduledAction, ScheduledEvent,
    SimRun, SpawnArgs, Topology, Workload,
};
use min_transport::InterfaceKind;

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);
const C: NodeId = NodeId(2);

/// The connections are up and their first exchange of tags is over by then.
const BEFORE_CARDS: Duration = Duration::from_secs(5);
/// Virtual time within which a mark must come: a session and one exchange.
const MARK_WITHIN: Duration = Duration::from_secs(30);
/// Path requests one card contact that is away may cost a neighbour in an
/// hour: six rungs up to the top step, then one each ten minutes.
const ASKS_PER_HOUR_MAX: usize = 10;

/// Personal nodes, as the app runs them; C also relays for others.
fn hidden(node: NodeId) -> Config {
    let mut c = Config::default();
    if node == C {
        c.transport.mode = TransportMode::On;
    }
    c.announce.personal = false;
    c.announce.answers_permanent = false;
    c
}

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

fn spawn(schedule: Vec<ScheduledEvent>) -> SimRun {
    let scenario = Scenario {
        seed: 860,
        nodes: 3,
        topology: Topology::Graph { edges: Vec::new() },
        default_link: radio(),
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
    min_sim::spawn_scenario_unpaired(SpawnArgs {
        scenario: &scenario,
        config_fn: &hidden,
    })
    .expect("spawn")
}

#[derive(Debug, Default, PartialEq)]
struct Seen {
    /// Marks told at A and at B.
    marked: (u32, u32),
    /// Contact requests told at B.
    requests_at_b: u32,
    /// Texts received at B.
    texts_at_b: u32,
    /// Profiles received at A and at B (TASK-864).
    profiles: (u32, u32),
}

async fn watch(run: &mut SimRun, seen: &mut Seen, span: Duration) {
    let _ = tokio::time::timeout(span, async {
        while let Some((node, _, ev)) = run.next_event().await {
            match ev {
                NodeEvent::ContactNearby { .. } if node == A => seen.marked.0 += 1,
                NodeEvent::ContactNearby { .. } if node == B => seen.marked.1 += 1,
                NodeEvent::ContactRequest { .. } if node == B => seen.requests_at_b += 1,
                NodeEvent::LxmfReceived { .. } if node == B => seen.texts_at_b += 1,
                NodeEvent::ProfileReceived { .. } if node == A => seen.profiles.0 += 1,
                NodeEvent::ProfileReceived { .. } if node == B => seen.profiles.1 += 1,
                _ => {}
            }
        }
    })
    .await;
}

/// `owner` handed out the card with `secret` and `holder` took it in.
async fn takes_card(run: &SimRun, holder: NodeId, owner: NodeId, secret: u8) {
    run.nodes[owner.0 as usize]
        .cmd_tx
        .send(NodeCommand::AddCardSecret {
            secret: SecretBytes::from([secret; 32]),
        })
        .await
        .expect("AddCardSecret accepted");
    run.nodes[holder.0 as usize]
        .cmd_tx
        .send(NodeCommand::SetRendezvousSecretFromCard {
            peer_hash: run.nodes[owner.0 as usize].dest_hash,
            secret: SecretBytes::from([secret; 32]),
        })
        .await
        .expect("SetRendezvousSecretFromCard accepted");
}

/// `who` deleted `peer` from its contacts.
async fn forgets(run: &SimRun, who: NodeId, peer: NodeId) {
    run.nodes[who.0 as usize]
        .cmd_tx
        .send(NodeCommand::ForgetContact {
            peer_hash: run.nodes[peer.0 as usize].dest_hash,
        })
        .await
        .expect("ForgetContact accepted");
}

/// Path requests `who` put on the air since the wire was tapped.
fn asks(run: &SimRun, who: NodeId) -> usize {
    run.net
        .tapped_wire_from()
        .iter()
        .filter(|(from, ctx, _)| *from == who && *ctx == PktCtx::PathRequest)
        .count()
}

/// AC#1: both took the other's card, side by side, and wrote nothing.
#[tokio::test(start_paused = true)]
async fn contacts_by_cards_are_marked_nearby_before_any_message() {
    let mut run = spawn(Vec::new());
    let mut seen = Seen::default();
    run.net.connect_via(A, B, radio(), InterfaceKind::Ble);
    watch(&mut run, &mut seen, BEFORE_CARDS).await;
    takes_card(&run, A, B, 0x2B).await;
    takes_card(&run, B, A, 0x1A).await;
    watch(&mut run, &mut seen, MARK_WITHIN).await;
    run.shutdown().await;
    assert_eq!(seen.texts_at_b, 0, "nobody writes in this scene");
    assert!(seen.marked.0 > 0 && seen.marked.1 > 0, "{seen:?}");
}

/// The cards were taken far apart; the two meet later.
#[tokio::test(start_paused = true)]
async fn contacts_by_cards_are_marked_when_they_meet_later() {
    let mut run = spawn(Vec::new());
    let mut seen = Seen::default();
    takes_card(&run, A, B, 0x2B).await;
    takes_card(&run, B, A, 0x1A).await;
    watch(&mut run, &mut seen, Duration::from_secs(600)).await;
    assert_eq!(seen.marked, (0, 0), "apart: {seen:?}");
    run.net.connect_via(A, B, radio(), InterfaceKind::Ble);
    watch(&mut run, &mut seen, MARK_WITHIN).await;
    run.shutdown().await;
    assert!(seen.marked.0 > 0 && seen.marked.1 > 0, "{seen:?}");
}

/// TASK-864: a contact deleted and added again by a new card hears the
/// profile again. Deleting it wiped the name the other side had sent, and a
/// node that counted its peer as told in this run left it nameless: on the
/// stand the owner of a card saw a request from "9e1de5fc".
#[tokio::test(start_paused = true)]
async fn a_contact_added_again_hears_the_profile_again() {
    /// A lock that never comes: it keeps A's store on disk for the scene.
    const NEVER_MS: u64 = 1_000_000_000;
    for both_forget in [true, false] {
        let mut run = spawn(vec![ScheduledEvent {
            at_ms: NEVER_MS,
            action: ScheduledAction::NodeLock { id: A },
        }]);
        let mut seen = Seen::default();
        run.net.connect_via(A, B, radio(), InterfaceKind::Ble);
        watch(&mut run, &mut seen, BEFORE_CARDS).await;
        takes_card(&run, A, B, 0x2B).await;
        takes_card(&run, B, A, 0x1A).await;
        watch(&mut run, &mut seen, 2 * MARK_WITHIN).await;
        assert!(
            seen.profiles.0 > 0 && seen.profiles.1 > 0,
            "scene: {seen:?}"
        );

        let store = run.open_store(A).expect("A is durable").expect("store");
        let owner = run.nodes[B.0 as usize].dest_hash;
        let identity = store.known_dest_get(owner).unwrap().expect("B is known");
        forgets(&run, A, B).await;
        if both_forget {
            forgets(&run, B, A).await;
        }
        watch(&mut run, &mut Seen::default(), MARK_WITHIN).await;
        // The new card brings the owner's identity back, as its import does.
        store.known_dest_upsert(&identity).unwrap();
        takes_card(&run, A, B, 0x3C).await;
        let mut again = Seen::default();
        watch(&mut run, &mut again, 2 * MARK_WITHIN).await;
        drop(store);
        run.shutdown().await;
        assert_eq!(again.requests_at_b, u32::from(both_forget), "{again:?}");
        assert!(
            again.profiles.1 > 0,
            "B, both_forget={both_forget}: {again:?}"
        );
        // With both forgetting, A is a request at B, and hears nothing until
        // it is accepted (TASK-619).
        assert_eq!(
            again.profiles.0 > 0,
            !both_forget,
            "A, both_forget={both_forget}: {again:?}"
        );
    }
}

/// Only A took a card: B, next to it, is told of one request.
#[tokio::test(start_paused = true)]
async fn a_card_taken_one_way_nearby_is_one_request_to_its_owner() {
    let mut run = spawn(Vec::new());
    let mut seen = Seen::default();
    run.net.connect_via(A, B, radio(), InterfaceKind::Ble);
    watch(&mut run, &mut seen, BEFORE_CARDS).await;
    takes_card(&run, A, B, 0x2B).await;
    watch(&mut run, &mut seen, MARK_WITHIN).await;
    run.shutdown().await;
    assert_eq!(seen.requests_at_b, 1, "{seen:?}");
}

/// AC#2: B is reached over a server or through C, and C is next to A. The
/// owner of a card is not told who took it until that person writes.
#[tokio::test(start_paused = true)]
async fn a_card_owner_out_of_the_room_is_not_told_who_took_the_card() {
    for through_c in [false, true] {
        let mut run = spawn(Vec::new());
        let mut seen = Seen::default();
        run.net.connect_via(A, C, radio(), InterfaceKind::Ble);
        if through_c {
            run.net.connect_via(C, B, radio(), InterfaceKind::Ble);
        } else {
            run.net.connect_via(A, B, radio(), InterfaceKind::Tcp);
        }
        watch(&mut run, &mut seen, BEFORE_CARDS).await;
        run.net.tap_wire();
        takes_card(&run, A, B, 0x2B).await;
        watch(&mut run, &mut seen, Duration::from_secs(600)).await;
        let (asked, passed_on) = (asks(&run, A), asks(&run, C));
        run.shutdown().await;
        assert!(asked > 0, "A asked nobody: the scene is empty");
        if through_c {
            assert!(passed_on > 0, "C passed nothing on: B was never asked");
        }
        assert_eq!(seen.requests_at_b, 0, "through_c={through_c}: {seen:?}");
    }
}

/// AC#3: a card contact that is away costs a neighbour a bounded number of
/// requests, however often the neighbour's connection flaps.
#[tokio::test(start_paused = true)]
async fn an_absent_card_contact_costs_a_neighbour_a_few_requests_an_hour() {
    let mut run = spawn(Vec::new());
    let mut seen = Seen::default();
    run.net.tap_wire();
    takes_card(&run, A, B, 0x2B).await;
    for _ in 0..60 {
        run.net.connect_via(A, C, radio(), InterfaceKind::Ble);
        watch(&mut run, &mut seen, Duration::from_secs(50)).await;
        run.net.disconnect(A, C);
        watch(&mut run, &mut seen, Duration::from_secs(10)).await;
    }
    let asked = asks(&run, A);
    run.shutdown().await;
    assert!(
        (1..=ASKS_PER_HOUR_MAX).contains(&asked),
        "{asked} path requests in an hour"
    );
}

/// The quiet request goes to neighbours only and must not stand in for the
/// one a message needs: B, reached over a server, gets A's first text as
/// soon with a neighbour in the room as without one.
#[tokio::test(start_paused = true)]
async fn the_quiet_request_does_not_delay_a_first_message() {
    let send = ScheduledEvent {
        at_ms: 6_000,
        action: ScheduledAction::Send {
            who: A,
            to: B,
            payload_bytes: 64,
        },
    };
    for neighbour in [false, true] {
        let mut run = spawn(vec![send.clone()]);
        let mut seen = Seen::default();
        run.net.connect_via(A, B, radio(), InterfaceKind::Tcp);
        if neighbour {
            run.net.connect_via(A, C, radio(), InterfaceKind::Ble);
        }
        watch(&mut run, &mut seen, BEFORE_CARDS).await;
        takes_card(&run, A, B, 0x2B).await;
        // The text goes a second after the card; five more for the session.
        watch(&mut run, &mut seen, Duration::from_secs(6)).await;
        run.shutdown().await;
        assert_eq!(seen.texts_at_b, 1, "neighbour={neighbour}: {seen:?}");
    }
}
