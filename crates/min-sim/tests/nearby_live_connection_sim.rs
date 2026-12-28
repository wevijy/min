// SPDX-License-Identifier: Apache-2.0
//! TASK-854: a contact made while the two phones were already connected is
//! marked "nearby" on that connection, without a reconnect; and a delete or
//! block on either side takes the mark off the other side's connection too
//! (`plans/unlinkable-addresses.md` P3).
//!
//! The field case of 2026-12-20: Pixel and Redmi were joined over Bluetooth
//! before they swapped cards over NFC; the pair moved from the card's secret
//! to its own on its first session, and the "nearby" block stayed empty for
//! 3.5 hours over the same connection. The one mark each phone logged came
//! 0.7 s after a new Wi-Fi connection.
//!
//! Scene: A(0) and B(1), strangers, joined over Bluetooth. Then they swap
//! cards, as the NFC tap leaves them (each holds its own card unused and the
//! other's as the pair's secret, known to come from a card), and write to
//! each other: the first session moves the pair to a secret of its own.
//! Nobody announces itself or answers on its permanent address, as in the
//! app. The connection never drops in the live arms.
//!
//! Instrument: the `ContactNearby` and `ContactNotNearby` events at A and B,
//! the texts each received (the session happened), and A's
//! `PeerDisconnected` count (the connection held). The control arm drops and
//! restores the connection after the session: a new connection marks the
//! pair, which shows the pair did move to its own secret and the instrument
//! sees a mark.

use std::time::Duration;

use min_identity::ADDRESS_LEN;
use min_node::config::Config;
use min_node::events::SecretBytes;
use min_node::{NodeCommand, NodeEvent};
use min_sim::trace::PktCtx;
use min_sim::{
    KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, Scenario, ScheduledAction, ScheduledEvent,
    SpawnArgs, Topology, Workload,
};
use min_transport::InterfaceKind;

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);

/// The cards each side handed out: A's, B's.
const CARDS: [[u8; 32]; 2] = [[0x1A; 32], [0x2B; 32]];

/// When the two connect, after the nodes started.
const CONNECT_AT: Duration = Duration::from_secs(1);
/// How long the connection runs before the cards are swapped: its first
/// exchange of tags is over by then.
const BEFORE_CARDS: Duration = Duration::from_secs(5);
/// When each writes to the other, virtual time since the start.
const SEND_AT_MS: u64 = 10_000;
/// Virtual time watched after the cards: the session and what follows it.
const WATCH: Duration = Duration::from_secs(90);
/// A nearby frame at least this long is a part of a set; a hello is 17
/// bytes of payload, a clock (TASK-871) over 80, a part 378.
const PART_FRAME_FLOOR: usize = 200;
/// A nearby frame at least this long, below [`PART_FRAME_FLOOR`], is a clock.
const CLOCK_FRAME_FLOOR: usize = 80;
/// Virtual time watched after an erase.
const AFTER_ERASE: Duration = Duration::from_secs(30);
/// TASK-894: when A writes with B gone, virtual time since the start: just
/// past the end of [`WATCH`].
const LATE_SEND_AT_MS: u64 = 98_000;
/// How long after the two meet B dies: from the first request to the text.
const DIES_AFTER_MS: [u64; 8] = [250, 500, 750, 1_000, 1_250, 1_500, 2_000, 2_500];
/// When the two meet again after it.
const MEET_AT_MS: u64 = 100_000;
/// How long the connection that carries nothing stands before its ends hear
/// it is gone, and how long after that the good one comes (Redmi Note 8 Pro
/// and Pixel 6a, 2026-12-27: 4 s and 3 s).
const DEAD_FOR: Duration = Duration::from_secs(4);
const NEXT_AFTER: Duration = Duration::from_secs(3);
/// How much longer the second connection to a B that died stands: the phones
/// drop their two in the same moment or seconds apart.
const SECOND_OUTLIVES: Duration = Duration::from_millis(50);
/// How long after the meeting A writes: across a period of the queue's slow
/// tick.
const WRITES_AFTER_MS: [u64; 5] = [2_000, 4_000, 6_000, 8_000, 10_000];
/// TASK-900: a body well over one Link packet.
const LONG_BODY: usize = 8_000;

fn hidden(_: NodeId) -> Config {
    let mut c = Config::default();
    c.announce.personal = false;
    c.announce.answers_permanent = false;
    c
}

/// [`hidden`], but B announces itself to its neighbours.
fn heard(id: NodeId) -> Config {
    let mut c = hidden(id);
    c.announce.personal = id == B;
    c
}

/// A Bluetooth edge without loss: the scene asks whether a mark comes, not
/// how often a lost part costs one.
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

#[derive(Clone, Copy, Debug, PartialEq)]
enum Arm {
    /// The connection holds; nothing more happens.
    Live,
    /// The connection drops after the session and comes back.
    Reconnect,
    /// The connection holds; after the marks B blocks A.
    BBlocksA,
    /// The connection holds; after the marks A deletes B.
    AForgetsB,
    /// TASK-894: the connection drops, A writes, and the first connection
    /// after that carries nothing and dies; the next one is good.
    LostRequest,
    /// TASK-894: the connection drops, A writes, and this long after the two
    /// connect again B dies, its Min restarted; they meet once more.
    DiesInHandshake { after_ms: u64 },
    /// TASK-894: as [`Arm::DiesInHandshake`] with a second connection between
    /// the two that outlives the first by [`SECOND_OUTLIVES`].
    DiesOnTwo { after_ms: u64 },
    /// TASK-894: B's Min restarts while the two are apart, and A writes only
    /// `after_ms` past their meeting, on the Link B no longer has.
    WritesAfterMeeting { after_ms: u64 },
    /// TASK-900: the same with a body that goes as a Resource.
    WritesLongAfterMeeting { after_ms: u64 },
}

#[derive(Debug, Default)]
struct Outcome {
    /// Texts A and B received.
    texts: (u32, u32),
    /// Whether each side was told the other is next to it before the
    /// erase (or the reconnect): A of B, B of A.
    marked: (bool, bool),
    /// Whether each side was told the other is no longer next to it after
    /// the erase: A of B, B of A.
    unmarked: (bool, bool),
    /// Whether each side was told the other is next to it after the
    /// reconnect: A of B, B of A.
    marked_again: (bool, bool),
    /// `PeerDisconnected` at A before the end (or the reconnect).
    drops_at_a: u32,
    /// Nearby hellos A and B sent from the cards to the end of the watch.
    hellos: (u32, u32),
    /// TASK-894: how long after the good connection A's late text reached B;
    /// zero when it did before B died.
    late_text: Option<Duration>,
    /// Clocks A and B sent in the same time (TASK-871).
    clocks: (u32, u32),
    /// Nearby set parts A and B sent in the same time.
    parts: (u32, u32),
}

fn note(o: &mut Outcome, node: NodeId, ev: &NodeEvent, phase: u8) {
    let side = |pair: &mut (bool, bool)| {
        if node == A {
            pair.0 = true;
        } else if node == B {
            pair.1 = true;
        }
    };
    match ev {
        NodeEvent::LxmfReceived { .. } if node == A => o.texts.0 += 1,
        NodeEvent::LxmfReceived { .. } if node == B => o.texts.1 += 1,
        NodeEvent::ContactNearby { .. } if phase == 0 => side(&mut o.marked),
        NodeEvent::ContactNearby { .. } if phase == 2 => side(&mut o.marked_again),
        NodeEvent::ContactNotNearby { .. } if phase == 1 => side(&mut o.unmarked),
        NodeEvent::PeerDisconnected { .. } if node == A && phase == 0 => o.drops_at_a += 1,
        _ => {}
    }
}

/// Lets `ms` of virtual time pass; whether B received a text in it.
async fn silent(run: &mut min_sim::SimRun, ms: u64) -> bool {
    let mut received = false;
    let _ = tokio::time::timeout(Duration::from_millis(ms), async {
        while let Some((node, _, ev)) = run.next_event().await {
            received |= node == B && matches!(ev, NodeEvent::LxmfReceived { .. });
        }
    })
    .await;
    received
}

async fn run_scene(arm: Arm) -> Outcome {
    let send = |who, to| ScheduledEvent {
        at_ms: SEND_AT_MS,
        action: ScheduledAction::Send {
            who,
            to,
            payload_bytes: 64,
        },
    };
    // On the phones A had heard B itself: the distance to it reads 0, and
    // TASK-654 leaves the Link to such a neighbour alone when it goes.
    let on_phones = matches!(
        arm,
        Arm::WritesAfterMeeting { .. } | Arm::WritesLongAfterMeeting { .. }
    );
    let mut schedule = vec![send(A, B), send(B, A)];
    if arm == Arm::LostRequest {
        schedule.push(ScheduledEvent {
            at_ms: LATE_SEND_AT_MS,
            ..send(A, B)
        });
    }
    let restarts_at_ms = match arm {
        Arm::DiesInHandshake { after_ms } | Arm::DiesOnTwo { after_ms } => {
            Some(MEET_AT_MS + after_ms)
        }
        Arm::WritesAfterMeeting { .. } | Arm::WritesLongAfterMeeting { .. } => {
            Some(LATE_SEND_AT_MS)
        }
        _ => None,
    };
    if let Some(at_ms) = restarts_at_ms {
        let (written_at_ms, payload_bytes) = match arm {
            Arm::WritesAfterMeeting { after_ms } => (MEET_AT_MS + after_ms, 64),
            Arm::WritesLongAfterMeeting { after_ms } => (MEET_AT_MS + after_ms, LONG_BODY),
            _ => (LATE_SEND_AT_MS, 64),
        };
        schedule.push(ScheduledEvent {
            at_ms: written_at_ms,
            action: ScheduledAction::Send {
                who: A,
                to: B,
                payload_bytes,
            },
        });
        schedule.push(ScheduledEvent {
            at_ms,
            action: ScheduledAction::NodeRestart {
                id: B,
                forget_pairs: false,
                forget_prekeys: false,
                backup_prekeys: false,
                restore_prekeys: false,
            },
        });
    }
    let scenario = Scenario {
        seed: 854,
        nodes: 2,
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
    let mut run = min_sim::spawn_scenario_unpaired(SpawnArgs {
        scenario: &scenario,
        config_fn: if on_phones { &heard } else { &hidden },
    })
    .expect("spawn");
    let mut o = Outcome::default();
    let _ = tokio::time::timeout(CONNECT_AT, async {
        while run.next_event().await.is_some() {}
    })
    .await;
    run.net.connect_via(A, B, radio(), InterfaceKind::Ble);
    let _ = tokio::time::timeout(BEFORE_CARDS, async {
        while let Some((node, _, ev)) = run.next_event().await {
            note(&mut o, node, &ev, 0);
        }
    })
    .await;
    assert_eq!(o.marked, (false, false), "strangers marked: {o:?}");

    run.net.tap_wire();
    for (me, other, own, taken) in [(A, B, CARDS[0], CARDS[1]), (B, A, CARDS[1], CARDS[0])] {
        let peer_hash = run.nodes[other.0 as usize].dest_hash;
        let cmd = &run.nodes[me.0 as usize].cmd_tx;
        cmd.send(NodeCommand::AddCardSecret {
            secret: SecretBytes::from(own),
        })
        .await
        .expect("AddCardSecret accepted");
        cmd.send(NodeCommand::SetRendezvousSecretFromCard {
            peer_hash,
            secret: SecretBytes::from(taken),
        })
        .await
        .expect("SetRendezvousSecretFromCard accepted");
    }
    let _ = tokio::time::timeout(WATCH, async {
        while let Some((node, _, ev)) = run.next_event().await {
            note(&mut o, node, &ev, 0);
        }
    })
    .await;
    for (from, ctx, frame) in run.net.tapped_wire_from() {
        if ctx != PktCtx::Nearby {
            continue;
        }
        let (hellos, clocks, parts) = if from == A {
            (&mut o.hellos.0, &mut o.clocks.0, &mut o.parts.0)
        } else {
            (&mut o.hellos.1, &mut o.clocks.1, &mut o.parts.1)
        };
        if frame.len() < CLOCK_FRAME_FLOOR {
            *hellos += 1;
        } else if frame.len() < PART_FRAME_FLOOR {
            *clocks += 1;
        } else {
            *parts += 1;
        }
    }

    let erase = match arm {
        Arm::BBlocksA => Some((
            B,
            NodeCommand::BlockContact {
                peer_hash: run.nodes[A.0 as usize].dest_hash,
            },
        )),
        Arm::AForgetsB => Some((
            A,
            NodeCommand::ForgetContact {
                peer_hash: run.nodes[B.0 as usize].dest_hash,
            },
        )),
        Arm::Live
        | Arm::Reconnect
        | Arm::LostRequest
        | Arm::DiesInHandshake { .. }
        | Arm::DiesOnTwo { .. }
        | Arm::WritesAfterMeeting { .. }
        | Arm::WritesLongAfterMeeting { .. } => None,
    };
    if let Some((who, command)) = erase {
        run.nodes[who.0 as usize]
            .cmd_tx
            .send(command)
            .await
            .expect("the erase accepted");
        let _ = tokio::time::timeout(AFTER_ERASE, async {
            while let Some((node, _, ev)) = run.next_event().await {
                note(&mut o, node, &ev, 1);
            }
        })
        .await;
    }
    if arm == Arm::Reconnect {
        run.net.disconnect(A, B);
        let _ = tokio::time::timeout(BEFORE_CARDS, async {
            while run.next_event().await.is_some() {}
        })
        .await;
        run.net.connect_via(A, B, radio(), InterfaceKind::Ble);
        let _ = tokio::time::timeout(AFTER_ERASE, async {
            while let Some((node, _, ev)) = run.next_event().await {
                note(&mut o, node, &ev, 2);
            }
        })
        .await;
    }
    if matches!(
        arm,
        Arm::LostRequest
            | Arm::DiesInHandshake { .. }
            | Arm::DiesOnTwo { .. }
            | Arm::WritesAfterMeeting { .. }
            | Arm::WritesLongAfterMeeting { .. }
    ) {
        run.net.disconnect(A, B);
        let wait_ms = MEET_AT_MS - run.net.now_ms();
        silent(&mut run, wait_ms).await;
        run.net.connect_via(A, B, radio(), InterfaceKind::Ble);
        match arm {
            Arm::DiesInHandshake { after_ms } | Arm::DiesOnTwo { after_ms } => {
                if matches!(arm, Arm::DiesOnTwo { .. }) {
                    run.net.connect_via(A, B, radio(), InterfaceKind::Auto);
                }
                if silent(&mut run, after_ms).await {
                    o.late_text = Some(Duration::ZERO);
                }
                run.net.disconnect_via(A, B, InterfaceKind::Ble);
                silent(&mut run, SECOND_OUTLIVES.as_millis() as u64).await;
                run.net.disconnect(A, B);
            }
            Arm::LostRequest => {
                run.net
                    .disconnect_via_detected_after(A, B, InterfaceKind::Ble, DEAD_FOR);
                silent(&mut run, DEAD_FOR.as_millis() as u64).await;
            }
            _ => {}
        }
        // The meeting itself is the good connection of those arms.
        if !on_phones {
            silent(&mut run, NEXT_AFTER.as_millis() as u64).await;
            run.net.connect_via(A, B, radio(), InterfaceKind::Ble);
        }
        let back = run.net.now_ms();
        let _ = tokio::time::timeout(3 * AFTER_ERASE, async {
            while o.late_text.is_none() {
                let Some((node, _, ev)) = run.next_event().await else {
                    return;
                };
                if node == B && matches!(ev, NodeEvent::LxmfReceived { .. }) {
                    o.late_text = Some(Duration::from_millis(run.net.now_ms() - back));
                }
            }
        })
        .await;
    }
    run.shutdown().await;
    o
}

/// TASK-894: A's request for B went into a connection already dead, and the
/// queue's one pull per 30 s was spent on it. B next to A again is asked at
/// once (measured on the phones before: 29 s after the good connection).
#[tokio::test(start_paused = true)]
async fn a_contact_back_nearby_is_asked_again_when_the_first_request_was_lost() {
    let o = run_scene(Arm::LostRequest).await;
    assert_eq!(o.marked, (true, true), "scene: {o:?}");
    assert!(
        o.late_text.is_some_and(|t| t <= Duration::from_secs(5)),
        "{o:?}"
    );
}

/// TASK-894: B's Min restarted while A was raising the Link to it again. The
/// handshake died with that connection, and A does not sit out its deadline
/// (measured on the phones before: 58 s).
#[tokio::test(start_paused = true)]
async fn a_contact_that_died_in_the_handshake_is_asked_again_when_back() {
    let mut late = Vec::new();
    for after_ms in DIES_AFTER_MS {
        let o = run_scene(Arm::DiesInHandshake { after_ms }).await;
        assert_eq!(o.marked, (true, true), "scene: {o:?}");
        late.push((after_ms, o.late_text));
    }
    assert!(
        late.iter()
            .all(|(_, t)| t.is_some_and(|t| t <= Duration::from_secs(5))),
        "{late:?}"
    );
}

/// TASK-894: the same with two connections between them. The one the Link was
/// bound to went first, and the far end counted as still there on the second
/// (measured on the phones before: 59 and 61 s).
#[tokio::test(start_paused = true)]
async fn a_contact_that_died_on_two_connections_is_asked_again_when_back() {
    let mut late = Vec::new();
    for after_ms in DIES_AFTER_MS {
        let o = run_scene(Arm::DiesOnTwo { after_ms }).await;
        assert_eq!(o.marked, (true, true), "scene: {o:?}");
        late.push((after_ms, o.late_text));
    }
    assert!(
        late.iter()
            .all(|(_, t)| t.is_some_and(|t| t <= Duration::from_secs(5))),
        "{late:?}"
    );
}

/// TASK-894: B restarted out of reach, so nothing was unanswered when the two
/// met; A's text goes on a Link B does not have and waits for its ACK no
/// longer than that takes (measured on the phones before: 14 to 17 s).
#[tokio::test(start_paused = true)]
async fn a_text_written_after_the_meeting_does_not_wait_for_the_slow_tick() {
    let mut late = Vec::new();
    for after_ms in WRITES_AFTER_MS {
        let o = run_scene(Arm::WritesAfterMeeting { after_ms }).await;
        assert_eq!(o.marked, (true, true), "scene: {o:?}");
        let took = o.late_text.map(|t| t - Duration::from_millis(after_ms));
        late.push((after_ms, took));
    }
    assert!(
        late.iter()
            .all(|(_, t)| t.is_some_and(|t| t <= Duration::from_secs(8))),
        "{late:?}"
    );
}

/// TASK-900: the same with a voice's worth of body. Its transfer on the dead
/// Link gets no answer, and must not hold the row back until it gives up by
/// itself (46 s on the phones, 2026-12-28).
#[tokio::test(start_paused = true)]
async fn a_long_body_written_after_the_meeting_leaves_the_dead_link_as_soon() {
    let mut late = Vec::new();
    for after_ms in WRITES_AFTER_MS {
        let o = run_scene(Arm::WritesLongAfterMeeting { after_ms }).await;
        assert_eq!(o.marked, (true, true), "scene: {o:?}");
        let took = o.late_text.map(|t| t - Duration::from_millis(after_ms));
        late.push((after_ms, took));
    }
    assert!(
        late.iter()
            .all(|(_, t)| t.is_some_and(|t| t <= Duration::from_secs(12))),
        "{late:?}"
    );
}

/// AC#1/AC#2 (TASK-854): two who were connected before they became
/// contacts are marked on that connection once the pair has a secret of its
/// own, both ways, without a reconnect.
#[tokio::test(start_paused = true)]
async fn contact_made_on_a_live_connection_is_marked_nearby() {
    let o = run_scene(Arm::Live).await;
    assert_eq!(o.texts, (1, 1), "the session did not happen: {o:?}");
    assert_eq!(o.drops_at_a, 0, "the connection dropped: {o:?}");
    assert_eq!(o.marked, (true, true), "{o:?}");
    // The pair's move is one change of the pairs at each end: one
    // exchange each way, as on a new connection.
    assert_eq!(o.hellos, (1, 1), "{o:?}");
    assert_eq!(o.clocks, (1, 1), "{o:?}");
    assert_eq!(o.parts, (3, 3), "{o:?}");
}

/// The control: the same pair after a reconnect is marked both ways — the
/// pair did move to its own secret, and the instrument sees a mark.
#[tokio::test(start_paused = true)]
async fn the_same_pair_is_marked_after_a_reconnect() {
    let o = run_scene(Arm::Reconnect).await;
    assert_eq!(o.texts, (1, 1), "the session did not happen: {o:?}");
    assert_eq!(o.marked_again, (true, true), "{o:?}");
}

/// P3 (TASK-854): a block on one side takes the mark off at the other side
/// on the same connection, and the blocking side's own mark goes too.
#[tokio::test(start_paused = true)]
async fn a_block_takes_the_mark_off_on_a_live_connection() {
    let o = run_scene(Arm::BBlocksA).await;
    assert_eq!(o.marked, (true, true), "scene: {o:?}");
    assert_eq!(o.unmarked, (true, true), "{o:?}");
}

/// P3 (TASK-854): the same for a delete, from the other side.
#[tokio::test(start_paused = true)]
async fn a_delete_takes_the_mark_off_on_a_live_connection() {
    let o = run_scene(Arm::AForgetsB).await;
    assert_eq!(o.marked, (true, true), "scene: {o:?}");
    assert_eq!(o.unmarked, (true, true), "{o:?}");
}

/// New pairs A takes in the burst.
const BURST: u8 = 5;
/// The gap between two of them: longer than two of the node's ticks
/// (500 ms each), so each change is seen and could be acted on on its own,
/// and shorter than the settling time (`SETTLE`, 2 s).
const BURST_GAP: Duration = Duration::from_millis(1_200);

/// The bound (TASK-854): A and B, contacts on their own secret, connected
/// and marked; then A takes [`BURST`] new pairs one after another. B costs
/// A one exchange for the lot — one hello and one set each way — and the
/// mark stays.
#[tokio::test(start_paused = true)]
async fn a_burst_of_new_pairs_costs_one_exchange_per_neighbour() {
    let scenario = Scenario {
        seed: 854,
        nodes: 2,
        topology: Topology::Graph { edges: Vec::new() },
        default_link: radio(),
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        medium: None,
        propagation: None,
        known_peers: vec![KnownPeer { who: A, peer: B }, KnownPeer { who: B, peer: A }],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let mut run = min_sim::spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &hidden,
    })
    .expect("spawn");
    let mut o = Outcome::default();
    let _ = tokio::time::timeout(CONNECT_AT, async {
        while run.next_event().await.is_some() {}
    })
    .await;
    run.net.connect_via(A, B, radio(), InterfaceKind::Ble);
    let _ = tokio::time::timeout(BEFORE_CARDS, async {
        while let Some((node, _, ev)) = run.next_event().await {
            note(&mut o, node, &ev, 0);
        }
    })
    .await;
    assert_eq!(o.marked, (true, true), "scene: {o:?}");

    run.net.tap_wire();
    for i in 0..BURST {
        run.nodes[A.0 as usize]
            .cmd_tx
            .send(NodeCommand::SetRendezvousSecret {
                peer_hash: [0xC0 + i; ADDRESS_LEN],
                secret: SecretBytes::from([0x40 + i; 32]),
            })
            .await
            .expect("SetRendezvousSecret accepted");
        let _ = tokio::time::timeout(BURST_GAP, async {
            while let Some((node, _, ev)) = run.next_event().await {
                note(&mut o, node, &ev, 1);
            }
        })
        .await;
    }
    let _ = tokio::time::timeout(AFTER_ERASE, async {
        while let Some((node, _, ev)) = run.next_event().await {
            note(&mut o, node, &ev, 1);
        }
    })
    .await;
    for (from, ctx, frame) in run.net.tapped_wire_from() {
        if ctx != PktCtx::Nearby {
            continue;
        }
        let (hellos, clocks, parts) = if from == A {
            (&mut o.hellos.0, &mut o.clocks.0, &mut o.parts.0)
        } else {
            (&mut o.hellos.1, &mut o.clocks.1, &mut o.parts.1)
        };
        if frame.len() < CLOCK_FRAME_FLOOR {
            *hellos += 1;
        } else if frame.len() < PART_FRAME_FLOOR {
            *clocks += 1;
        } else {
            *parts += 1;
        }
    }
    run.shutdown().await;
    assert_eq!(o.unmarked, (false, false), "a mark went: {o:?}");
    assert_eq!(o.hellos, (1, 0), "hellos after the burst: {o:?}");
    assert_eq!(o.clocks, (1, 1), "clocks after the burst: {o:?}");
    assert_eq!(o.parts, (3, 3), "set parts after the burst: {o:?}");
}
