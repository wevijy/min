// SPDX-License-Identifier: Apache-2.0
//! TASK-917: a message to a contact whose Min was restarted and has said
//! nothing since.
//!
//! B forgets its Links with its process, over Wi-Fi A hears nothing of it (the
//! address and the port are the same), and A's message goes into the dead
//! Link. When A had raised that Link, its probes find it dead in seconds
//! (TASK-233). When B had, nothing on A's side probes, and the message stood
//! until the Link's idle limit, 725 s. On the stand of 2026-12-29 texts
//! written while the contact's Min was being restarted were still waiting
//! after three minutes, the two phones side by side.

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_node::config::Config;
use min_node::events::SecretBytes;
use min_node::{NodeCommand, NodeEvent};
use min_sim::{
    plain_send_lxmf, KnownPeer, LinkModel, NodeId, PktCtx, Scenario, ScheduledAction,
    ScheduledEvent, SimRun, SpawnArgs, Topology, Workload,
};
use min_transport::InterfaceKind;

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);
const SECRET: [u8; 32] = [0x5A; 32];
/// The session comes up for these; the second is A's either way, so that A
/// has timed an ACK of B's.
const FIRST_AT_MS: u64 = 5_000;
const SECOND_AT_MS: u64 = 10_000;
/// Out of the crossing window (30 s) of the Link before.
const RESTART_AT_MS: u64 = 60_000;
const LATE_AT_MS: u64 = 63_000;
const END_MS: u64 = 1_200_000;
/// Between texts, so that each stands on its own.
const CALM: Duration = Duration::from_secs(40);
/// From the text to B's return on Bluetooth, as on the stand.
const BACK_AFTER: Duration = Duration::from_millis(2_500);
/// The shortest wait (3 s), a new Link and the text.
const SEEN_BACK_WITHIN: Duration = Duration::from_secs(5);
/// Four times the ACK assumed while none was timed (5 s), and a new Link.
const UNTIMED_WITHIN: Duration = Duration::from_secs(23);
const AWAY_WINDOW: Duration = Duration::from_secs(300);
/// Measured with the rule 1332 B (A had raised the Link) and 1131 B (B had),
/// without it 1265 B and 2388 B: a request for the path is smaller than the
/// message it takes the place of.
const AWAY_BYTES: usize = 1_600;
/// The early retry (3 s), as long again, and a new Link.
const TEXT_WITHIN: Duration = Duration::from_secs(10);

/// How long A's message to the restarted B took, the Link raised by `opener`.
async fn late_message(opener: NodeId, payload_bytes: usize, seed: u64) -> Option<Duration> {
    let send = |at_ms, who, to, payload_bytes| ScheduledEvent {
        at_ms,
        action: ScheduledAction::Send {
            who,
            to,
            payload_bytes,
        },
    };
    let other = if opener == A { B } else { A };
    let scenario = Scenario {
        seed,
        nodes: 2,
        topology: Topology::Line,
        default_link: LinkModel::preset_tcp_lan(),
        link_overrides: Vec::new(),
        schedule: vec![
            send(FIRST_AT_MS, opener, other, 64),
            send(SECOND_AT_MS, A, B, 64),
            ScheduledEvent {
                at_ms: RESTART_AT_MS,
                action: ScheduledAction::NodeRestart {
                    id: B,
                    forget_pairs: false,
                    forget_prekeys: false,
                    backup_prekeys: false,
                    restore_prekeys: false,
                },
            },
            send(LATE_AT_MS, A, B, payload_bytes),
        ],
        medium: None,
        propagation: None,
        known_peers: vec![KnownPeer { who: A, peer: B }, KnownPeer { who: B, peer: A }],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config_fn = |_: NodeId| {
        let mut c = Config::default();
        c.announce.personal = false;
        c
    };
    let mut run = min_sim::spawn_scenario_by_bare_address(
        SpawnArgs {
            scenario: &scenario,
            config_fn: &config_fn,
        },
        0,
    )
    .expect("spawn pair");
    let address = |id: NodeId| run.nodes[id.0 as usize].dest_hash;
    for (who, peer_hash) in [(A, address(B)), (B, address(A))] {
        run.nodes[who.0 as usize]
            .cmd_tx
            .send(NodeCommand::SetRendezvousSecret {
                peer_hash,
                secret: SecretBytes::from(SECRET),
            })
            .await
            .expect("SetRendezvousSecret accepted");
    }
    let mut before = 0;
    let mut took = None;
    while run.net.now_ms() < END_MS && took.is_none() {
        let next = tokio::time::timeout(Duration::from_millis(500), run.next_event()).await;
        let Ok(Some((node, at_ms, NodeEvent::LxmfReceived { .. }))) = next else {
            continue;
        };
        if at_ms < RESTART_AT_MS {
            before += 1;
        } else if node == B {
            took = Some(Duration::from_millis(at_ms.saturating_sub(LATE_AT_MS)));
        }
    }
    run.shutdown().await;
    assert_eq!(before, 2, "scene: both first texts are in");
    println!("TASK-917 opener {opener:?} {payload_bytes} B seed {seed}: {took:?}");
    took
}

async fn each_opener(payload_bytes: usize, within: Duration) {
    let mut slow = Vec::new();
    for opener in [A, B] {
        for seed in 1..=3 {
            let took = late_message(opener, payload_bytes, seed).await;
            if took.is_none_or(|t| t > within) {
                slow.push((opener, seed, took));
            }
        }
    }
    assert!(slow.is_empty(), "{payload_bytes} B slow: {slow:?}");
}

#[tokio::test(start_paused = true)]
async fn a_text_to_a_restarted_contact_does_not_wait_for_the_dead_link() {
    each_opener(64, TEXT_WITHIN).await;
}

#[tokio::test(start_paused = true)]
async fn a_voice_to_a_restarted_contact_does_not_wait_for_the_dead_link() {
    each_opener(13_000, TEXT_WITHIN).await;
}

/// What A puts on the air in [`AWAY_WINDOW`] after a text to B, which went
/// out of reach without a word: (`LinkRequest`s, all frames, bytes).
async fn air_for_an_absent_contact(opener: NodeId) -> (usize, usize, usize) {
    let scenario = Scenario {
        seed: 917,
        nodes: 2,
        topology: Topology::Graph { edges: Vec::new() },
        default_link: LinkModel::preset_tcp_lan(),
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
    let config_fn = |_: NodeId| {
        let mut c = Config::default();
        c.announce.personal = false;
        c
    };
    let mut run = min_sim::spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn pair");
    let kind = InterfaceKind::Auto;
    run.net.connect_via(A, B, LinkModel::preset_tcp_lan(), kind);
    let other = if opener == A { B } else { A };
    for (n, (from, to)) in [(opener, other), (A, B)].into_iter().enumerate() {
        assert!(pass(&mut run, B, CALM).await == 0, "scene: a quiet start");
        text(&run, from, to, &format!("before-{n}")).await;
        assert_eq!(pass(&mut run, to, CALM).await, 1, "scene: text {n} is in");
    }
    // Longer than the window: A never hears of it.
    run.net
        .disconnect_via_detected_after(A, B, kind, AWAY_WINDOW * 2);
    run.net.tap_wire();
    text(&run, A, B, "away").await;
    assert_eq!(pass(&mut run, B, AWAY_WINDOW).await, 0, "B is away");
    let sent: Vec<_> = run
        .net
        .tapped_wire_from()
        .into_iter()
        .filter(|(from, ..)| *from == A)
        .collect();
    run.shutdown().await;
    let asked = sent
        .iter()
        .filter(|(_, ctx, _)| *ctx == PktCtx::LinkRequest)
        .count();
    let mut by: std::collections::BTreeMap<String, usize> = Default::default();
    for (_, ctx, _) in &sent {
        *by.entry(format!("{ctx:?}")).or_default() += 1;
    }
    println!("TASK-917 away, opener {opener:?}: {by:?}");
    (asked, sent.len(), sent.iter().map(|(.., f)| f.len()).sum())
}

/// Drives the run for `window`; how many texts `node` received.
async fn pass(run: &mut SimRun, node: NodeId, window: Duration) -> usize {
    let mut got = 0;
    let _ = tokio::time::timeout(window, async {
        while let Some((who, _, ev)) = run.next_event().await {
            got += usize::from(who == node && matches!(ev, NodeEvent::LxmfReceived { .. }));
        }
    })
    .await;
    got
}

async fn text(run: &SimRun, from: NodeId, to: NodeId, id: &str) {
    let peer = run.nodes[to.0 as usize].dest_hash;
    run.nodes[from.0 as usize]
        .cmd_tx
        .send(plain_send_lxmf(id, peer, vec![b'x'; 64]))
        .await
        .expect("sender alive");
}

#[tokio::test(start_paused = true)]
async fn a_contact_that_is_away_costs_no_more_air() {
    for opener in [A, B] {
        let (asked, frames, bytes) = air_for_an_absent_contact(opener).await;
        println!("TASK-917 away, opener {opener:?}: {asked} LR, {frames} frames, {bytes} B");
        assert!(
            asked <= 1 && bytes <= AWAY_BYTES,
            "opener {opener:?}: {asked} LR, {frames} frames, {bytes} B"
        );
    }
}

/// How long A's first text took to a B restarted while the two hold a Link
/// over Wi-Fi, B back on Bluetooth [`BACK_AFTER`] the send. A has timed no ACK
/// of B's, so its own waits are the long ones.
async fn first_text_to_a_contact_seen_back(back: bool) -> Option<Duration> {
    let scenario = Scenario {
        seed: 9170,
        nodes: 2,
        topology: Topology::Graph { edges: Vec::new() },
        default_link: LinkModel::preset_ble(),
        link_overrides: Vec::new(),
        schedule: vec![ScheduledEvent {
            at_ms: RESTART_AT_MS,
            action: ScheduledAction::NodeRestart {
                id: B,
                forget_pairs: false,
                forget_prekeys: false,
                backup_prekeys: false,
                restore_prekeys: false,
            },
        }],
        medium: None,
        propagation: None,
        known_peers: vec![KnownPeer { who: A, peer: B }, KnownPeer { who: B, peer: A }],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config_fn = |_: NodeId| {
        let mut c = Config::default();
        c.announce.personal = false;
        c.announce.answers_permanent = false;
        c
    };
    let mut run = min_sim::spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn pair");
    run.net
        .connect_via(A, B, LinkModel::preset_wifi_adhoc(), InterfaceKind::Auto);
    let _ = pass(&mut run, B, Duration::from_secs(10)).await;
    text(&run, B, A, "before").await;
    assert_eq!(pass(&mut run, A, CALM).await, 1, "scene: B's text is in");
    let until_restart = RESTART_AT_MS + 1_000 - run.net.now_ms();
    let _ = pass(&mut run, B, Duration::from_millis(until_restart)).await;
    text(&run, A, B, "late").await;
    let mut before = Duration::ZERO;
    if back {
        assert_eq!(pass(&mut run, B, BACK_AFTER).await, 0, "scene: not in yet");
        run.net
            .connect_via(A, B, LinkModel::preset_ble(), InterfaceKind::Ble);
        before = BACK_AFTER;
    }
    let start = tokio::time::Instant::now();
    let took = tokio::time::timeout(Duration::from_secs(600), async {
        while let Some((who, _, ev)) = run.next_event().await {
            if who == B && matches!(ev, NodeEvent::LxmfReceived { .. }) {
                return Some(before + start.elapsed());
            }
        }
        None
    })
    .await
    .ok()
    .flatten();
    run.shutdown().await;
    println!("TASK-917 first text, seen back {back}: {took:?}");
    took
}

/// The contact that comes back into reach with the message unanswered was
/// most likely restarted: a few seconds of silence are enough then. The arm
/// without the meeting shows what the wait is otherwise.
#[tokio::test(start_paused = true)]
async fn a_contact_seen_back_gets_the_unanswered_text_at_once() {
    let took = first_text_to_a_contact_seen_back(true).await;
    assert!(took.is_some_and(|t| t <= SEEN_BACK_WITHIN), "{took:?}");
    let blind = first_text_to_a_contact_seen_back(false).await;
    assert!(
        blind.is_some_and(|t| t > SEEN_BACK_WITHIN && t <= UNTIMED_WITHIN),
        "{blind:?}"
    );
}
