// SPDX-License-Identifier: Apache-2.0
//! TASK-849: does a pair's Link, kept busy by a live chat, cross the end of
//! the rendezvous period it was raised in? A `link_id` on the air in two
//! periods would tie the pair's address of the old period to its traffic in
//! the new one (`plans/unlinkable-addresses.md` §0.1 П8; the Link closes at
//! its period's end once nothing is under way on it, TASK-600).
//!
//! Scene: A(0) and B(1), contacts through a card (each holds the pair's
//! meeting secret), one direct edge. Both nodes' wall clocks are moved so
//! the period ends [`BOUNDARY`] into the run. From [`CHAT_FROM`] to
//! [`CHAT_TO`] they write to each other, one text every [`GAP`],
//! alternating. The control arm stops writing [`PAUSE`] either side of the
//! boundary. A third arm has no chat: a file of [`FILE_BYTES`] starts
//! [`FILE_LEAD`] before the boundary and is still crossing it — the case
//! the Link is kept open for by design (nothing under way, TASK-600). A
//! fourth arm writes one text early and one [`LATE_LEAD`] before the
//! boundary, inside the last [`SPEAK_AHEAD_SECS`] of the period (TASK-849).
//!
//! Instrument: the air is tapped from the start and taken at three marks:
//! [`SPEAK_AHEAD_SECS`] before the boundary, at it, and at the end. Each
//! frame addressed to a Link (`min_packet::link_target`) gives its
//! `link_id`, each `LinkRequest` the id it raises and the address it names.
//! A Link of the old period's address is one heard before the first mark,
//! or raised after it on an address asked before it; one of them heard
//! after the boundary crossed it. The frames of such an id after the
//! boundary are counted by mechanism (`WireCtx`). The texts each side
//! received show the chat went through.
//!
//! Until TASK-849 the instrument split the air at the boundary alone: a
//! Link raised in the last seconds on the next period's address read as a
//! crossing then.

#![allow(clippy::print_stdout)]

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use min_node::config::Config;
use min_node::events::FileTransferStatus;
use min_node::rendezvous::SPEAK_AHEAD_SECS;
use min_node::{NodeCommand, NodeEvent};
use min_sim::trace::PktCtx;
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, NodeId, Scenario, ScheduledAction, ScheduledEvent,
    SpawnArgs, Topology, Workload, SIM_WALL_EPOCH_MS,
};

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);

/// When the period ends, virtual time since the start.
const BOUNDARY: Duration = Duration::from_secs(200);
/// The chat, virtual time since the start.
const CHAT_FROM: Duration = Duration::from_secs(60);
const CHAT_TO: Duration = Duration::from_secs(340);
/// One text every this, the two sides in turn.
const GAP: Duration = Duration::from_secs(2);
/// The control's silence on either side of the boundary.
const PAUSE: Duration = Duration::from_secs(60);
/// The end of the run.
const END: Duration = Duration::from_secs(400);
/// The file of the third arm, and how long before the boundary it is sent:
/// before the last [`SPEAK_AHEAD_SECS`], so its Link is on the old period's
/// address, and big enough to be still crossing at the boundary.
const FILE_BYTES: u64 = 32 << 20;
const FILE_LEAD: Duration = Duration::from_secs(15);
/// The late text of [`Arm::LastSeconds`], before the boundary: inside the
/// last [`SPEAK_AHEAD_SECS`], and after the watchdog tick (5 s) that closes
/// the old Link.
const LATE_LEAD: Duration = Duration::from_secs(4);

#[derive(Clone, Copy, Debug, PartialEq)]
enum Arm {
    /// Texts both ways across the boundary.
    Chat,
    /// The same with a silence of [`PAUSE`] on either side of it.
    Pause,
    /// No texts; a file crosses the boundary.
    FileAcross,
    /// One text at [`CHAT_FROM`], one [`LATE_LEAD`] before the boundary.
    LastSeconds,
}

fn hidden(_: NodeId) -> Config {
    let mut c = Config::default();
    c.announce.personal = false;
    c.announce.answers_permanent = false;
    c
}

/// The wall-clock shift that puts a period's end [`BOUNDARY`] into the run.
fn shift_ms() -> i64 {
    let period_ms = min_node::rendezvous::RENDEZVOUS_PERIOD_SECS * 1_000;
    let next_end = (SIM_WALL_EPOCH_MS / period_ms + 1) * period_ms;
    next_end as i64 - SIM_WALL_EPOCH_MS as i64 - BOUNDARY.as_millis() as i64
}

#[derive(Debug, Default)]
struct Outcome {
    /// Texts sent each way, and received: A to B, B to A.
    sent: (u32, u32),
    received: (u32, u32),
    /// Link frames before and after the boundary.
    link_frames: (usize, usize),
    /// Distinct `link_id`s before and after.
    links: (usize, usize),
    /// Links counted as of the old period's address.
    old: usize,
    /// Links of the old period's address on the air after the boundary.
    shared: usize,
    /// Frames of a shared `link_id` after the boundary, by mechanism.
    shared_after: BTreeMap<String, usize>,
    /// The file arm: the recipient's `Done`, virtual ms since the start.
    file_done_ms: Option<u64>,
    /// When B received its last text, virtual ms since the start.
    last_text_ms: Option<u64>,
    /// `LinkRequest`s raised between the first mark and the boundary, and
    /// of them those on an address asked before the first mark.
    late_requests: (usize, usize),
}

/// Counts a text received, answers a file's ask, notes its `Done`.
async fn note(run: &min_sim::SimRun, o: &mut Outcome, node: NodeId, at_ms: u64, ev: NodeEvent) {
    match ev {
        NodeEvent::LxmfReceived { .. } if node == B => {
            o.received.0 += 1;
            o.last_text_ms = Some(at_ms);
        }
        NodeEvent::LxmfReceived { .. } if node == A => o.received.1 += 1,
        NodeEvent::FileTransfer { file_id, status } if node == B => match status {
            FileTransferStatus::AskToDownload | FileTransferStatus::AskSlow { .. } => {
                run.nodes[B.0 as usize]
                    .cmd_tx
                    .send(NodeCommand::FileDownload {
                        file_id,
                        accept_slow: true,
                    })
                    .await
                    .expect("recipient alive");
            }
            FileTransferStatus::Done => o.file_done_ms = Some(at_ms),
            _ => {}
        },
        _ => {}
    }
}

async fn run_scene(arm: Arm) -> Outcome {
    let mut schedule = vec![
        ScheduledEvent {
            at_ms: 0,
            action: ScheduledAction::ClockShift {
                id: A,
                wall_shift_ms: shift_ms(),
            },
        },
        ScheduledEvent {
            at_ms: 0,
            action: ScheduledAction::ClockShift {
                id: B,
                wall_shift_ms: shift_ms(),
            },
        },
    ];
    let mut o = Outcome::default();
    if arm == Arm::FileAcross {
        schedule.push(ScheduledEvent {
            at_ms: (BOUNDARY - FILE_LEAD).as_millis() as u64,
            action: ScheduledAction::SendFile {
                who: A,
                to: B,
                bytes: FILE_BYTES,
            },
        });
        // The file goes as a message with its reference.
        o.sent.0 += 1;
    }
    if arm == Arm::LastSeconds {
        for at in [CHAT_FROM, BOUNDARY - LATE_LEAD] {
            schedule.push(ScheduledEvent {
                at_ms: at.as_millis() as u64,
                action: ScheduledAction::Send {
                    who: A,
                    to: B,
                    payload_bytes: 64,
                },
            });
            o.sent.0 += 1;
        }
    }
    let mut at = CHAT_FROM;
    let mut turn = 0u32;
    while matches!(arm, Arm::Chat | Arm::Pause) && at < CHAT_TO {
        let quiet = arm == Arm::Pause && at + PAUSE > BOUNDARY && at < BOUNDARY + PAUSE;
        if !quiet {
            let (who, to) = if turn.is_multiple_of(2) {
                (A, B)
            } else {
                (B, A)
            };
            if who == A {
                o.sent.0 += 1;
            } else {
                o.sent.1 += 1;
            }
            schedule.push(ScheduledEvent {
                at_ms: at.as_millis() as u64,
                action: ScheduledAction::Send {
                    who,
                    to,
                    payload_bytes: 64,
                },
            });
            turn += 1;
        }
        at += GAP;
    }
    let scenario = Scenario {
        seed: 849,
        nodes: 2,
        topology: Topology::Line,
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
    let start = tokio::time::Instant::now();
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &hidden,
    })
    .expect("spawn");
    run.net.tap_wire();
    let mark = BOUNDARY - Duration::from_secs(SPEAK_AHEAD_SECS);
    let mut taps = Vec::new();
    for until in [mark, BOUNDARY, END] {
        let _ = tokio::time::timeout_at(start + until, async {
            while let Some((node, at_ms, ev)) = run.next_event().await {
                note(&run, &mut o, node, at_ms, ev).await;
            }
        })
        .await;
        taps.push(run.net.tapped_wire());
        run.net.tap_wire();
    }
    run.shutdown().await;
    let after = taps.pop().expect("three taps");
    let late = taps.pop().expect("three taps");
    let early = taps.pop().expect("three taps");

    let ids = |frames: &[(PktCtx, Vec<u8>)]| -> BTreeSet<[u8; min_packet::LINK_ID_LEN]> {
        frames
            .iter()
            .filter_map(|(_, frame)| min_packet::link_target(frame))
            .collect()
    };
    let requests = |frames: &[(PktCtx, Vec<u8>)]| -> Vec<(
        [u8; min_packet::LINK_ID_LEN],
        [u8; min_identity::ADDRESS_LEN],
    )> {
        frames
            .iter()
            .filter(|(ctx, _)| *ctx == PktCtx::LinkRequest)
            .filter_map(|(_, frame)| min_packet::LinkRequest::from_bytes(frame).ok())
            .map(|lr| (min_packet::compute_link_id(&lr), lr.destination_hash))
            .collect()
    };
    let old_addrs: BTreeSet<[u8; min_identity::ADDRESS_LEN]> =
        requests(&early).into_iter().map(|(_, a)| a).collect();
    let mut old = ids(&early);
    old.extend(requests(&early).into_iter().map(|(id, _)| id));
    let late_requests = requests(&late);
    o.late_requests = (
        late_requests.len(),
        late_requests
            .iter()
            .filter(|(_, addr)| old_addrs.contains(addr))
            .count(),
    );
    old.extend(
        late_requests
            .iter()
            .filter(|(_, addr)| old_addrs.contains(addr))
            .map(|(id, _)| *id),
    );
    o.old = old.len();
    let before: Vec<_> = early.iter().chain(&late).cloned().collect();
    let new = ids(&after);
    o.link_frames = (
        before
            .iter()
            .filter(|(_, f)| min_packet::link_target(f).is_some())
            .count(),
        after
            .iter()
            .filter(|(_, f)| min_packet::link_target(f).is_some())
            .count(),
    );
    o.links = (ids(&before).len(), new.len());
    let shared: BTreeSet<_> = old.intersection(&new).copied().collect();
    o.shared = shared.len();
    for (ctx, frame) in &after {
        if min_packet::link_target(frame).is_some_and(|id| shared.contains(&id)) {
            *o.shared_after.entry(format!("{ctx:?}")).or_default() += 1;
        }
    }
    o
}

/// TASK-849 AC#1: a live chat across the end of a period puts the old
/// Link's id on the air after it only in the Link's close, the same as a
/// chat that pauses there; every text after the boundary goes over a new
/// Link. A file under way crosses with its parts — the Link is kept for it
/// by design (TASK-600) — which shows the instrument sees a crossing.
#[tokio::test(start_paused = true)]
async fn measure_pair_link_across_a_period_boundary() {
    let live = run_scene(Arm::Chat).await;
    println!("TASK-849 live chat: {live:?}");
    let quiet = run_scene(Arm::Pause).await;
    println!("TASK-849 pause at the boundary: {quiet:?}");
    let file = run_scene(Arm::FileAcross).await;
    println!("TASK-849 file across the boundary: {file:?}");
    for o in [&live, &quiet, &file] {
        assert_eq!(o.received, o.sent, "a text did not go through: {o:?}");
        assert!(
            o.link_frames.0 > 0 && o.link_frames.1 > 0,
            "no Link on the air: {o:?}"
        );
    }
    for o in [&live, &quiet] {
        assert!(
            o.shared_after.keys().all(|ctx| ctx == "LinkClose"),
            "the old Link carried more than its close: {o:?}"
        );
    }
    assert!(
        file.file_done_ms.is_some(),
        "the file did not arrive: {file:?}"
    );
    assert!(
        file.shared_after.contains_key("ResourcePart"),
        "control: the instrument saw no file crossing: {file:?}"
    );
}

/// TASK-849 AC#2 (decision 2026-12-20): a pair's Link that carries no
/// Resource closes before its period ends, so no frame with its id, its
/// close included, goes on the air after the boundary; the chat across the
/// boundary all goes through. A file under way still crosses with its Link
/// (decision 2026-11-27) — the control that the instrument sees a crossing.
#[tokio::test(start_paused = true)]
async fn an_active_pair_link_does_not_cross_a_rendezvous_period() {
    let live = run_scene(Arm::Chat).await;
    println!("TASK-849 live chat: {live:?}");
    assert_eq!(
        live.received, live.sent,
        "a text did not go through: {live:?}"
    );
    assert!(
        live.link_frames.0 > 0 && live.link_frames.1 > 0,
        "no Link on the air: {live:?}"
    );
    assert_eq!(
        live.shared, 0,
        "a Link's id on the air on both sides of the boundary: {live:?}"
    );
    let file = run_scene(Arm::FileAcross).await;
    println!("TASK-849 file across the boundary: {file:?}");
    assert!(
        file.file_done_ms.is_some(),
        "the file did not arrive: {file:?}"
    );
    assert!(
        file.shared_after.contains_key("ResourcePart"),
        "control: the instrument saw no file crossing: {file:?}"
    );
}

/// TASK-849: a text sent in the last [`SPEAK_AHEAD_SECS`] of a period goes to
/// the next period's address, and the recipient, which listens on the next
/// period too, takes it before the boundary. No Link of the old address is
/// on the air after the boundary.
#[tokio::test(start_paused = true)]
async fn a_text_in_the_last_seconds_of_a_period_is_delivered() {
    let o = run_scene(Arm::LastSeconds).await;
    println!("TASK-849 a text in the last seconds: {o:?}");
    assert_eq!(o.received, o.sent, "a text did not go through: {o:?}");
    assert!(
        o.last_text_ms
            .is_some_and(|at| at < BOUNDARY.as_millis() as u64),
        "the late text was not taken before the boundary: {o:?}"
    );
    assert!(
        o.late_requests.0 > 0 && o.late_requests.1 == 0,
        "the late text did not raise its Link on another address: {o:?}"
    );
    assert_eq!(o.shared, 0, "an old Link crossed the boundary: {o:?}");
}
