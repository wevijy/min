// SPDX-License-Identifier: Apache-2.0
//! TASK-692: a Link settled on a wire whose path then moves onto BLE.
//!
//! TASK-354 settles a Link's MTU on the path its LinkRequest took (TCP 4096,
//! BLE 500) and lets a relay carry a Link packet up to the largest MTU, so
//! a Link whose route later moves to a narrower hop keeps its parts. This
//! file measures what that costs a file pull, against the same pull on a
//! Link born on BLE, and holds the cure: the initiator raises such a Link
//! again (`min_node` `node::link_narrowed`).
//!
//! Two shapes, both of a sender A and a recipient B joined by a wire:
//! - `direct`: A and B also share BLE (two phones with both radios);
//! - `relay`: A and B each reach a relay R over BLE (the path the task
//!   names: the wire drops and the path goes through a BLE relay).
//!
//! Arms of each, the same scene but for when the wire drops:
//! - `born`: [`BORN_DROP_BEFORE_MS`] before the file is sent, so every Link
//!   of the pull is raised over BLE — the reference;
//! - `moved`: at the sender's first segment request (`FilePeerProgress`),
//!   so the pull's Link was raised and upgraded on the wire and the segment
//!   crosses after the wire is gone;
//! - `reused`: at the recipient's first word of the file (the offer
//!   crossed the wire), so the pull starts after the drop on whatever Link
//!   the offer left;
//! - `kept`: never, the control.
//!
//! The anchor of each run is the sender's first segment request. Two times
//! are told: from the anchor to `Done`, and from the send to `Done` (what
//! the user waits); the bytes are every packet on every edge after the
//! anchor.

#![allow(clippy::print_stdout)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use min_node::config::{Config, TransportMode};
use min_node::events::FileTransferStatus;
use min_node::{NodeCommand, NodeEvent};
use min_sim::trace::{TraceEvent, TraceRecord};
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, PktCtx, Scenario,
    ScheduledAction, ScheduledEvent, SpawnArgs, Topology, Workload,
};
use min_transport::InterfaceKind;

const KIB: u64 = 1 << 10;
const SEND_AT_MS: u64 = 15_000;
/// The `born` arm's wire drops this long before the file is sent.
const BORN_DROP_BEFORE_MS: u64 = 5_000;

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);
const R: NodeId = NodeId(2);

/// Where the path goes once the wire is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    Direct,
    Relay,
}

/// When the wire drops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arm {
    Born,
    Moved,
    Reused,
    Kept,
}

fn config(relay: bool) -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
    c.announce.personal = false;
    c.announce.answers_permanent = false;
    c.outbox.tick_interval_secs = 1;
    if relay {
        c.transport.mode = TransportMode::On;
    }
    c
}

fn wired_link() -> LinkModel {
    LinkModel {
        latency_ms: 10,
        bandwidth_bps: 100_000_000,
        loss: LossModel::Uniform { p: 0.0 },
        dup_p: 0.0,
        reorder_p: 0.0,
        mtu: 65_536,
        mtu_policy: MtuPolicy::Drop,
    }
}

fn scenario(seed: u64, shape: Shape, bytes: u64) -> Scenario {
    let nodes = match shape {
        Shape::Direct => 2,
        Shape::Relay => 3,
    };
    Scenario {
        seed,
        nodes,
        topology: Topology::Graph {
            edges: vec![(A, B)],
        },
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule: vec![ScheduledEvent {
            at_ms: SEND_AT_MS,
            action: ScheduledAction::SendFile {
                who: A,
                to: B,
                bytes,
            },
        }],
        medium: None,
        propagation: None,
        known_peers: vec![KnownPeer { who: A, peer: B }, KnownPeer { who: B, peer: A }],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    }
}

/// What one run measured.
#[derive(Debug, Default, Clone, Copy)]
struct Measured {
    /// The sender's first segment request, virtual ms.
    anchor_ms: Option<u64>,
    /// `Done` at the recipient, virtual ms.
    done_ms: Option<u64>,
    /// Bytes of every packet on every edge after the anchor.
    wire_after: u64,
    /// Resource parts after the anchor, and the longest.
    parts_after: u64,
    longest_part_after: u64,
    /// Parts after the anchor above the Reticulum floor: a Link MTU above
    /// what BLE carries in one frame.
    wide_parts_after: u64,
    /// LinkRequests after the anchor (a new Link was raised).
    link_requests_after: u64,
    /// LINKCLOSE packets over the whole run.
    link_closes: u64,
    /// Bytes of every packet on every edge over the whole run.
    wire_total: u64,
    /// The sender's Resource retransmits.
    retransmits: u64,
    /// TASK-701: legs the recipient put on a Link it had raised before
    /// (`client_link_reused`): each time a pull sat again on its old Link.
    reattached: u64,
    /// TASK-701: the recipient's first LinkRequest after the anchor, ms
    /// after the anchor: how long the pull stayed on the Link it had.
    first_lr_from_b_ms: Option<u64>,
    /// TASK-701: keepalives the recipient sent after the anchor.
    keepalives_from_b: u64,
    /// TASK-701: the recipient's first LINKCLOSE after the anchor, ms
    /// after the anchor: when it gave a Link up.
    first_close_from_b_ms: Option<u64>,
}

impl Measured {
    /// Seconds from the anchor to `Done`; `None` when the pull did not end.
    fn secs(&self) -> Option<f64> {
        Some((self.done_ms? - self.anchor_ms?) as f64 / 1000.0)
    }

    /// Seconds from the file's send to `Done`, what the user waits.
    fn secs_from_send(&self) -> Option<f64> {
        Some((self.done_ms? - SEND_AT_MS) as f64 / 1000.0)
    }
}

async fn measure(seed: u64, shape: Shape, arm: Arm, bytes: u64, deadline: Duration) -> Measured {
    let scenario = scenario(seed, shape, bytes);
    let config_fn = move |id: NodeId| config(shape == Shape::Relay && id == R);
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    match shape {
        Shape::Direct => run
            .net
            .connect_via(A, B, LinkModel::preset_ble(), InterfaceKind::Ble),
        Shape::Relay => {
            run.net
                .connect_via(A, R, LinkModel::preset_ble(), InterfaceKind::Ble);
            run.net
                .connect_via(R, B, LinkModel::preset_ble(), InterfaceKind::Ble);
        }
    }
    let (trace_tx, mut trace_rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
    run.set_trace(trace_tx);
    let net = run.net.clone();
    let drop_wire = move || net.disconnect_via(A, B, InterfaceKind::Tcp);

    let mut m = Measured::default();
    let born_drop = tokio::time::sleep(Duration::from_millis(SEND_AT_MS - BORN_DROP_BEFORE_MS));
    tokio::pin!(born_drop);
    let mut born_dropped = arm != Arm::Born;
    let mut reused_dropped = arm != Arm::Reused;
    let drive = async {
        loop {
            let ev = tokio::select! {
                _ = &mut born_drop, if !born_dropped => {
                    born_dropped = true;
                    drop_wire();
                    continue;
                }
                ev = run.next_event() => ev,
            };
            let Some((node, at_ms, ev)) = ev else {
                return;
            };
            if !reused_dropped && node == B && matches!(ev, NodeEvent::FileTransfer { .. }) {
                reused_dropped = true;
                drop_wire();
            }
            match ev {
                NodeEvent::FilePeerProgress { .. } if m.anchor_ms.is_none() => {
                    assert_eq!(node, A, "only the sender serves");
                    m.anchor_ms = Some(at_ms);
                    if arm == Arm::Moved {
                        drop_wire();
                    }
                }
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
                    FileTransferStatus::Done => {
                        m.done_ms = Some(at_ms);
                        return;
                    }
                    FileTransferStatus::Refused { reason } => panic!("refused: {reason:?}"),
                    _ => {}
                },
                _ => {}
            }
        }
    };
    let _ = tokio::time::timeout(deadline, drive).await;
    m.retransmits = run.nodes[A.0 as usize]
        .metrics
        .snapshot()
        .resource_retransmits;
    m.reattached = run.nodes[B.0 as usize]
        .metrics
        .snapshot()
        .client_link_reused;
    run.shutdown().await;

    let anchor = m.anchor_ms.unwrap_or(u64::MAX);
    while let Ok(record) = trace_rx.try_recv() {
        let TraceEvent::Pkt {
            bytes, ctx, from, ..
        } = record.event
        else {
            continue;
        };
        m.wire_total += bytes;
        if ctx == Some(PktCtx::LinkClose) {
            m.link_closes += 1;
        }
        if record.t < anchor {
            continue;
        }
        if ctx == Some(PktCtx::LinkClose) && from == B.0 && m.first_close_from_b_ms.is_none() {
            m.first_close_from_b_ms = Some(record.t - anchor);
        }
        m.wire_after += bytes;
        match ctx {
            Some(PktCtx::ResourcePart) => {
                m.parts_after += 1;
                m.longest_part_after = m.longest_part_after.max(bytes);
                if bytes > u64::from(min_packet::RNS_MTU) {
                    m.wide_parts_after += 1;
                }
            }
            Some(PktCtx::LinkRequest) => {
                m.link_requests_after += 1;
                if from == B.0 && m.first_lr_from_b_ms.is_none() {
                    m.first_lr_from_b_ms = Some(record.t - anchor);
                }
            }
            Some(PktCtx::Keepalive) if from == B.0 => m.keepalives_from_b += 1,
            _ => {}
        }
    }
    m
}

fn print(shape: Shape, arm: Arm, seed: u64, bytes: u64, m: &Measured) {
    let fmt = |t: Option<f64>| t.map_or_else(|| "STALL".into(), |s| format!("{s:.1}"));
    println!(
        "MEASURE shape={shape:?} arm={arm:?} seed={seed} file={bytes} time_s={} \
         from_send_s={} wire_after={} wire_total={} parts_after={} longest_part={} \
         wide_parts={} lr_after={} link_closes={} retransmits={}",
        fmt(m.secs()),
        fmt(m.secs_from_send()),
        m.wire_after,
        m.wire_total,
        m.parts_after,
        m.longest_part_after,
        m.wide_parts_after,
        m.link_requests_after,
        m.link_closes,
        m.retransmits
    );
}

/// The seeds of the AC. The power was decided before the first run:
/// TASK-354 measured a 512 KiB pull over BLE at MTU 4096 against 500 as
/// 61.2 s (48.1–78.1) against 27.0 s (22.1–40.5) over 10 seeds, ranges
/// apart; a 2× gap at a spread of about a quarter of the mean is told by
/// 3–4 runs a side (two-sample, α 0.05, power 0.8, on log time), so 10 a
/// side leave room for a gap half as large.
const SEEDS: std::ops::RangeInclusive<u64> = 1..=10;

const FILE_BYTES: u64 = 512 * KIB;

/// One arm over [`SEEDS`].
async fn series(shape: Shape, arm: Arm, deadline: Duration) -> Vec<Measured> {
    let mut out = Vec::new();
    for seed in SEEDS {
        let m = measure(seed, shape, arm, FILE_BYTES, deadline).await;
        print(shape, arm, seed, FILE_BYTES, &m);
        out.push(m);
    }
    out
}

fn mean(xs: &[f64]) -> f64 {
    xs.iter().sum::<f64>() / xs.len().max(1) as f64
}

/// Summary of a series: done of all, mean and range of both times, mean
/// wire after the anchor.
fn summary(shape: Shape, arm: Arm, runs: &[Measured]) {
    let range = |xs: &[f64]| {
        let min = xs.iter().copied().fold(f64::INFINITY, f64::min);
        let max = xs.iter().copied().fold(0.0, f64::max);
        format!("{:.1} ({min:.1}..{max:.1})", mean(xs))
    };
    let times: Vec<f64> = runs.iter().filter_map(Measured::secs).collect();
    let sent: Vec<f64> = runs.iter().filter_map(Measured::secs_from_send).collect();
    let wire = runs.iter().map(|m| m.wire_after).sum::<u64>() / runs.len() as u64;
    println!(
        "SUMMARY shape={shape:?} arm={arm:?} done={}/{} from_anchor_s={} from_send_s={} \
         wire_after_mean={wire}",
        times.len(),
        runs.len(),
        range(&times),
        range(&sent),
    );
}

/// TASK-692 AC#1: the measurement, both shapes, every arm, [`SEEDS`].
/// Run: `cargo test -p min-sim --test link_mtu_reroute_sim -- --ignored
/// --nocapture`.
#[tokio::test(start_paused = true)]
#[ignore = "measurement probe, TASK-692; run by hand"]
async fn a_link_moved_to_ble_measures_against_one_born_on_ble() {
    for shape in [Shape::Direct, Shape::Relay] {
        for arm in [Arm::Born, Arm::Moved, Arm::Reused, Arm::Kept] {
            let runs = series(shape, arm, Duration::from_secs(1_800)).await;
            summary(shape, arm, &runs);
        }
    }
}

/// Parts above the Reticulum floor a moved Link may still put on the
/// narrow hop: the cure waits `NARROW_CONFIRM` (2 s) of the peer heard
/// over the narrow hop alone, BLE carries about 43 parts of 4096 B in that
/// time at 700 kbit/s, and what the sender's window holds crosses before
/// its `LINKCLOSE` lands. Measured 8–26 with the cure; 205–864 without it.
const WIDE_PARTS_AFTER_THE_DROP_MAX: u64 = 64;

/// "No worse" in time, against the Link born on BLE: the moved arm's mean
/// time from the send may exceed the born arm's by this share. Runs of one
/// seed vary by up to a fifth between builds (the scene is seeded, the
/// schedule of the node tasks is not); the gap without the cure is 1.7×
/// (direct) and 4.6× (relay).
const NO_WORSE_SLACK: f64 = 1.2;

/// How long a run of the AC#2 test may take; the born arm over the relay
/// took up to 138 s from the send.
const AC2_DEADLINE: Duration = Duration::from_secs(300);

/// TASK-692 AC#2: with the cure, a Link whose path moved onto BLE pulls the
/// file no worse than a Link born on BLE: every run that should finish
/// does, in no more time from the send, and the moved Link stops putting
/// parts above the floor on the narrow hop within a window.
///
/// Over the relay a share of the moved runs lose the Link at the drop
/// instead of moving it (the relay holds no path for it). Such a pull is
/// another defect, judged by
/// [`a_pull_does_not_ride_a_link_that_stopped_answering`] (TASK-701), and
/// only told here: a run counts as moved when parts above the floor
/// crossed after the drop.
#[tokio::test(start_paused = true)]
async fn a_link_moved_to_a_narrow_hop_slices_for_it() {
    for shape in [Shape::Direct, Shape::Relay] {
        let born = series(shape, Arm::Born, AC2_DEADLINE).await;
        summary(shape, Arm::Born, &born);
        let moved = series(shape, Arm::Moved, AC2_DEADLINE).await;
        summary(shape, Arm::Moved, &moved);

        assert!(
            born.iter().all(|m| m.done_ms.is_some()),
            "{shape:?}: every pull on a Link born on BLE finishes"
        );
        assert!(
            born.iter().all(|m| m.wide_parts_after == 0),
            "{shape:?}: the born arm's Link is at the floor"
        );
        let carried: Vec<&Measured> = moved.iter().filter(|m| m.wide_parts_after > 0).collect();
        println!(
            "{shape:?}: the Link moved in {} of {} runs; the rest lost it at the drop",
            carried.len(),
            moved.len()
        );
        if shape == Shape::Direct {
            assert_eq!(carried.len(), moved.len(), "the Link moved in every run");
        } else {
            assert!(
                carried.len() * 2 > moved.len(),
                "the scene: the relay carried the Link in most runs"
            );
        }
        for m in &carried {
            assert!(
                m.done_ms.is_some(),
                "{shape:?}: a moved pull finishes: {m:?}"
            );
            assert!(
                m.wide_parts_after <= WIDE_PARTS_AFTER_THE_DROP_MAX,
                "{shape:?}: {} parts above the floor after the drop",
                m.wide_parts_after
            );
            assert!(
                m.link_requests_after > 0,
                "{shape:?}: the pull went on over a new Link: {m:?}"
            );
        }
        let born_secs: Vec<f64> = born.iter().filter_map(Measured::secs_from_send).collect();
        let moved_secs: Vec<f64> = carried.iter().filter_map(|m| m.secs_from_send()).collect();
        assert!(
            mean(&moved_secs) <= mean(&born_secs) * NO_WORSE_SLACK,
            "{shape:?}: moved {:.1} s against born {:.1} s from the send",
            mean(&moved_secs),
            mean(&born_secs)
        );
    }
}

/// The pull's bytes from the anchor to `Done` over the wire, with the
/// wire kept: the parts at the TCP MTU and the Resource's own packets.
/// Measured with and without the cure, byte for byte the same in each of
/// the 20 runs of both shapes (TASK-692 executor report); 19 of them, seed
/// 1 of both shapes among them, came to this number.
///
/// TASK-793 (the window doubles until the first loss): seed 1 of the two
/// shapes no longer comes to one number: 535 216 → 534 913 direct and
/// → 534 652 over the relay.
///
/// TASK-796 (the fast tier at 2 fast rounds, not 4): both shapes come to
/// one number again, 534 913 → 534 464 direct and 534 652 → 534 464 over
/// the relay.
///
/// TASK-871 (the ends of a pair Link tell each other their clocks): two
/// packets of 72 B more, 534 464 → 534 608 on both shapes.
fn kept_pull_wire_bytes(shape: Shape) -> u64 {
    match shape {
        Shape::Direct => 534_608,
        Shape::Relay => 534_608,
    }
}

/// TASK-692 AC#3: with the path unchanged, a pull over the wire is as
/// before the cure: no Link is closed or raised again, the parts ride at
/// the TCP MTU, and the pull's bytes are the pinned ones.
#[tokio::test(start_paused = true)]
async fn a_pull_over_a_wire_that_stays_keeps_its_link() {
    for shape in [Shape::Direct, Shape::Relay] {
        let m = measure(1, shape, Arm::Kept, FILE_BYTES, AC2_DEADLINE).await;
        print(shape, Arm::Kept, 1, FILE_BYTES, &m);
        assert!(m.done_ms.is_some(), "{shape:?}: the pull finishes");
        assert_eq!(m.link_closes, 0, "{shape:?}: no Link closed");
        assert_eq!(m.link_requests_after, 0, "{shape:?}: no Link raised again");
        assert!(
            m.longest_part_after > u64::from(min_packet::RNS_MTU),
            "{shape:?}: the parts ride above the floor"
        );
        assert_eq!(
            m.wire_after,
            kept_pull_wire_bytes(shape),
            "{shape:?}: the pull's bytes"
        );
    }
}

/// TASK-701: the seeds of the `relay` shape on which the `moved` arm loses
/// its Link at the drop instead of moving it (the relay holds no path for
/// it), measured by the TASK-692 executor at `866355ff`.
///
/// TASK-738 (the wire serialises its packets) moved the set: over seeds
/// 1..=16 the Link dies on 8, 10, 11 and 13, and seed 2 now moves it.
///
/// Seed 11 was left out at first: 113, 251 or 262 s from the send against a
/// bound of about 148 s. The long mode, also on a Link that moves (seed 2:
/// 94 or 225 s) and on one born on BLE (seed 9: 213 s), was a trap of the
/// Resource window, not the scene: losses brought the receiver's ceiling to
/// two parts before the fast tier fired, and a two-part round over this
/// relay is priced at 6169 B/s against `RATE_FAST` 6250, so the ceiling
/// never rose again (the 1198-part pull sat at two parts a round for
/// 190 s). The serialising wire put the round on that edge. With the cure
/// (`b03c71078`: a whole round raises a ceiling a loss lowered) seed 11
/// took 98.0-112.5 s against bounds of 120.0-123.6 s, green in 5 of 5 runs,
/// and is back in the set.
///
/// TASK-871 (two more packets on the pair's Link) moved the loss draw: over
/// seeds 1..=16 the Link dies on 2, 3, 11, 13 and 14. Seed 13 is not here but
/// in [`LOST_KEYS_SEEDS`]: its relay has no key of the sender at first, so
/// the pull waits out one more Link (TASK-872).
const DEAD_LINK_SEEDS: [u64; 4] = [2, 3, 11, 14];

/// TASK-701: how much longer than the mean of the Link born on BLE a pull
/// whose Link died at the drop may take, from the send. Before the cure it
/// waited out the Link's watchdog: 826–892 s against about 100 s.
///
/// TASK-794 (the part timer's grace 0.25 → 0.1 s) made every pull of the
/// scene faster and the born one most: born mean 82.9 → 73.4 s, dead seeds
/// 8, 10, 11, 13 89.4/90.7/117.0/122.1 → 80.5/84.1/103.8/115.2 s. Seed 13,
/// already the nearest at 1.47 of the born mean, went to 1.57 against 1.5.
/// The slack is 1.75 now; the uncured run still sits 11× over the born mean.
const DEAD_LINK_SLACK: f64 = 1.75;

/// How long a run with a dead Link may take: enough for the watchdog's
/// 725 s and the pull after it, so the measurement without the cure ends.
const DEAD_LINK_DEADLINE: Duration = Duration::from_secs(1_800);

/// TASK-701: a pull whose Link died at the drop does not sit on it again.
///
/// AC#1 is the print of this test without the cure: the time, how many
/// times the pull sat again on the old Link (`reattached`) and when the
/// recipient raised a new one (`first_lr_from_b_ms`). AC#2 is its
/// assertion: the transfer takes no longer than [`DEAD_LINK_SLACK`] times
/// the mean of the Link born on BLE over the relay.
#[tokio::test(start_paused = true)]
async fn a_pull_does_not_ride_a_link_that_stopped_answering() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let born = series(Shape::Relay, Arm::Born, AC2_DEADLINE).await;
    summary(Shape::Relay, Arm::Born, &born);
    assert!(
        born.iter().all(|m| m.done_ms.is_some()),
        "every pull on a Link born on BLE finishes"
    );
    let born_mean = mean(
        &born
            .iter()
            .filter_map(Measured::secs_from_send)
            .collect::<Vec<_>>(),
    );
    let mut dead = Vec::new();
    for seed in DEAD_LINK_SEEDS {
        let m = measure(
            seed,
            Shape::Relay,
            Arm::Moved,
            FILE_BYTES,
            DEAD_LINK_DEADLINE,
        )
        .await;
        print(Shape::Relay, Arm::Moved, seed, FILE_BYTES, &m);
        println!(
            "DEAD-LINK seed={seed} from_send_s={:?} reattached={} first_lr_from_b_ms={:?} \
             first_close_from_b_ms={:?} keepalives_from_b={} born_mean_s={born_mean:.1}",
            m.secs_from_send(),
            m.reattached,
            m.first_lr_from_b_ms,
            m.first_close_from_b_ms,
            m.keepalives_from_b
        );
        dead.push((seed, m));
    }
    for (seed, m) in dead {
        assert_eq!(
            m.wide_parts_after, 0,
            "seed {seed}: the scene — the Link died at the drop rather than moved: {m:?}"
        );
        let secs = m.secs_from_send().expect("the pull finishes");
        assert!(
            secs <= born_mean * DEAD_LINK_SLACK,
            "seed {seed}: {secs:.1} s from the send against born {born_mean:.1} s"
        );
    }
}

/// TASK-872: the seeds of 1..=100 whose pull never ended: the relay lost the
/// sender's path answer on BLE, the recipient had its copy off the wire and
/// asked no more, so the relay dropped the proof of every new Link.
const LOST_KEYS_SEEDS: [u64; 5] = [13, 34, 40, 60, 95];

/// TASK-872: a relay that missed the key of the sender's address gets it with
/// the next Link, and the pull ends. The bound is under the 900 s pause a
/// pull takes after its quick tries ran out.
#[tokio::test(start_paused = true)]
async fn a_pull_over_a_relay_that_lost_the_keys_ends() {
    let mut left = Vec::new();
    for seed in LOST_KEYS_SEEDS {
        let m = measure(
            seed,
            Shape::Relay,
            Arm::Moved,
            FILE_BYTES,
            DEAD_LINK_DEADLINE,
        )
        .await;
        print(Shape::Relay, Arm::Moved, seed, FILE_BYTES, &m);
        if m.secs_from_send().is_none_or(|secs| secs > 900.0) {
            left.push((seed, m.secs_from_send()));
        }
    }
    assert!(left.is_empty(), "pulls that did not end in time: {left:?}");
}

/// TASK-766: runs of one seed in the determinism test. Three, not two: on
/// the code before the cure no three runs of seed 2 in one process
/// coincided (0 of 12 triples, arm A0 in the TASK-766 task file).
const SAME_SEED_RUNS: usize = 3;

/// TASK-766 AC#2: one seed gives the same numbers in every run of one
/// process — the time from the send and the bytes on the wire — so a speed
/// change is accepted on numbers, not on a spread (TASK-765).
///
/// Three of the scene's runs: the Link born on BLE (seed 2, the one
/// measured), and two pulls whose Link died at the drop — seed 13, the one
/// nearest its bound in [`a_pull_does_not_ride_a_link_that_stopped_answering`],
/// and seed 10, where receivers on two Links ask again in one tick.
///
/// What the numbers hung on, measured by arms (TASK-766 task file): the
/// jitter of the delivery backoff, the order the node loop picks ready arms
/// in, the order of the Links whose receivers ask again (a map's) and the moment
/// blocking work wakes the loop (an OS thread's). The crypto layer's
/// `OsRng` stays random and did not move a number.
#[tokio::test(start_paused = true)]
async fn one_seed_gives_the_same_numbers_in_every_run() {
    for (arm, seed) in [(Arm::Born, 2), (Arm::Moved, 13), (Arm::Moved, 10)] {
        let mut runs = Vec::new();
        for _ in 0..SAME_SEED_RUNS {
            let m = measure(seed, Shape::Relay, arm, FILE_BYTES, DEAD_LINK_DEADLINE).await;
            print(Shape::Relay, arm, seed, FILE_BYTES, &m);
            runs.push((m.done_ms, m.wire_after, m.wire_total, m.parts_after));
        }
        assert!(
            runs.iter().all(|r| *r == runs[0]),
            "{arm:?} seed {seed}: (done_ms, wire_after, wire_total, parts_after) differ \
             between runs: {runs:?}"
        );
    }
}

/// How long the silent sender is watched, from its first silence.
const SILENT_WINDOW_MS: u64 = 600_000;

/// TASK-701 (security review): the most LinkRequests the recipient may
/// send a silent sender within [`SILENT_WINDOW_MS`], set before the run
/// from the backoff: the first stale restart is at once, the next ones wait
/// 30, 60, 120, 240 and 480 s (`min_node::file_pull::stale_pause`), so the
/// restarts come no earlier than 0, 30, 90, 210, 450 and 930 s after the
/// first silence, however short each Link lives. Five fit the window.
/// Without the backoff a Link lives about 20 s: some 27 of them.
const SILENT_LINK_REQUESTS_MAX: u64 = 5;

/// TASK-701 (security review): a sender that accepts each Link, upgrades
/// it and then answers nothing does not make the recipient raise a Link,
/// with its full PQ handshake, every time the last one goes stale.
///
/// The scene: A and B on a wire, A sends a file. Each time A serves a
/// request (`FilePeerProgress`), its direction to B is blocked: the Link is
/// up and upgraded, and nothing A sends reaches B after it, the answer and
/// the keepalive replies alike. Each new try of B's pull (`Connecting`,
/// told as its LinkRequest goes out and before it lands) lifts the block,
/// so the next Link is proved and upgraded as well. Counted: B's
/// LinkRequests within [`SILENT_WINDOW_MS`] of the first silence.
#[tokio::test(start_paused = true)]
async fn a_peer_that_goes_silent_after_the_upgrade_is_not_redialled_without_pause() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let scenario = scenario(1, Shape::Direct, FILE_BYTES);
    let config_fn = |_: NodeId| config(false);
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    let (trace_tx, mut trace_rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
    run.set_trace(trace_tx);
    let net = run.net.clone();

    let mut first_silence_ms: Option<u64> = None;
    let mut silences = 0u64;
    let mut lr_times: Vec<u64> = Vec::new();
    let mut done = false;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            ev = run.next_event() => {
                let Some((node, at_ms, ev)) = ev else { break };
                match ev {
                    NodeEvent::FilePeerProgress { .. } if node == A => {
                        net.block_direction(A, B);
                        silences += 1;
                        first_silence_ms.get_or_insert(at_ms);
                    }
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
                        FileTransferStatus::Connecting { .. } => net.unblock_direction(A, B),
                        FileTransferStatus::Done => done = true,
                        _ => {}
                    },
                    _ => {}
                }
            }
            record = trace_rx.recv() => {
                let Some(record) = record else { break };
                if let TraceEvent::Pkt { from, ctx: Some(PktCtx::LinkRequest), .. } = record.event {
                    if from == B.0 {
                        lr_times.push(record.t);
                    }
                }
            }
            _ = tick.tick() => {}
        }
        if first_silence_ms.is_some_and(|at| net.now_ms() >= at + SILENT_WINDOW_MS) {
            break;
        }
    }
    run.shutdown().await;

    let first = first_silence_ms.expect("the scene: A served a request");
    let in_window: Vec<u64> = lr_times
        .iter()
        .filter(|t| **t > first && **t <= first + SILENT_WINDOW_MS)
        .map(|t| (t - first) / 1000)
        .collect();
    println!(
        "SILENT first_silence_ms={first} silences={silences} lr_in_window={} lr_s={in_window:?} \
         lr_total={} done={done}",
        in_window.len(),
        lr_times.len()
    );
    assert!(
        !done,
        "the scene: the silent sender never delivers the file"
    );
    assert!(
        in_window.len() >= 2,
        "the scene: the recipient redials a sender it lost: {in_window:?}"
    );
    assert!(
        in_window.len() as u64 <= SILENT_LINK_REQUESTS_MAX,
        "{} LinkRequests to a silent sender in {} s: {in_window:?}",
        in_window.len(),
        SILENT_WINDOW_MS / 1000
    );
}

/// TASK-706: how long each misbehaving sender below is watched.
const MISBEHAVING_WINDOW_MS: u64 = 600_000;

/// TASK-706: the run ends by then whatever happened, so a scene that never
/// starts the pull fails instead of running on.
const MISBEHAVING_DEADLINE_MS: u64 = SEND_AT_MS + 2 * MISBEHAVING_WINDOW_MS;

/// TASK-706: the most pull restarts after the first try within
/// [`MISBEHAVING_WINDOW_MS`] of it, set before the run from the TASK-701
/// backoff: restarts come no earlier than 0, 30, 90, 210, 450 and 930 s,
/// so at most five fit the window.
const MISBEHAVING_RESTARTS_MAX: usize = 5;

/// TASK-706 case 1: A loses every PQ-upgrade word it sends once on.
static BREAK_UPGRADE: AtomicBool = AtomicBool::new(false);

fn upgrade_word_while_broken(wire: &[u8]) -> bool {
    BREAK_UPGRADE.load(Ordering::SeqCst)
        && min_packet::DataPacket::from_bytes(wire)
            .is_ok_and(|p| p.context == min_ratchet::link_upgrade::CONTEXT_LINK_PQ_UPGRADE)
}

/// TASK-706 case 2: B's file requests are lost once on; when each went out.
static LOSE_REQUESTS: AtomicBool = AtomicBool::new(false);
static REQUESTS_AT: Mutex<Vec<tokio::time::Instant>> = Mutex::new(Vec::new());

fn request_while_lost(wire: &[u8]) -> bool {
    if !LOSE_REQUESTS.load(Ordering::SeqCst) {
        return false;
    }
    let is_request = min_packet::DataPacket::from_bytes(wire)
        .is_ok_and(|p| p.context == min_packet::REQUEST_CONTEXT);
    if is_request {
        REQUESTS_AT
            .lock()
            .expect("requests")
            .push(tokio::time::Instant::now());
    }
    is_request
}

/// What one misbehaving-sender run saw, in ms of the sim clock.
struct Misbehaved {
    /// B's LinkRequests once the misbehaviour is on.
    link_requests: Vec<u64>,
    /// B's `Waiting` bubbles: a pull ended and waits for its retry.
    waits: Vec<u64>,
    /// B's file requests (case 2 only).
    requests: Vec<u64>,
    done: bool,
}

/// TASK-706: A sends a file to B over a wire. When B's pull first connects,
/// `misbehave` is switched on: the frames `from` sends that `matches` are
/// lost from then on. Watched for [`MISBEHAVING_WINDOW_MS`] from then.
async fn misbehaving_sender(
    misbehave: &'static AtomicBool,
    from: NodeId,
    matches: fn(&[u8]) -> bool,
) -> Misbehaved {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let scenario = scenario(1, Shape::Direct, FILE_BYTES);
    let config_fn = |_: NodeId| config(false);
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    let (trace_tx, mut trace_rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
    run.set_trace(trace_tx);
    let net = run.net.clone();
    net.drop_pkts_from_matching(from, matches);
    let clock_base = (tokio::time::Instant::now(), net.now_ms());

    let mut on_at_ms: Option<u64> = None;
    let mut seen = Misbehaved {
        link_requests: Vec::new(),
        waits: Vec::new(),
        requests: Vec::new(),
        done: false,
    };
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            ev = run.next_event() => {
                let Some((node, at_ms, ev)) = ev else { break };
                if let NodeEvent::FileTransfer { file_id, status } = ev {
                    if node == B {
                        match status {
                            FileTransferStatus::Connecting { .. } => {
                                misbehave.store(true, Ordering::SeqCst);
                                on_at_ms.get_or_insert(at_ms);
                            }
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
                            FileTransferStatus::Waiting { .. } => seen.waits.push(at_ms),
                            FileTransferStatus::Done => seen.done = true,
                            _ => {}
                        }
                    }
                }
            }
            record = trace_rx.recv() => {
                let Some(record) = record else { break };
                if let TraceEvent::Pkt { from, ctx: Some(PktCtx::LinkRequest), .. } = record.event {
                    if from == B.0 && on_at_ms.is_some() {
                        seen.link_requests.push(record.t);
                    }
                }
            }
            _ = tick.tick() => {}
        }
        if on_at_ms.is_some_and(|at| net.now_ms() >= at + MISBEHAVING_WINDOW_MS)
            || net.now_ms() >= MISBEHAVING_DEADLINE_MS
        {
            break;
        }
    }
    assert!(on_at_ms.is_some(), "the scene: B's pull started");
    run.shutdown().await;
    misbehave.store(false, Ordering::SeqCst);
    seen.requests = REQUESTS_AT
        .lock()
        .expect("requests")
        .iter()
        .map(|at| clock_base.1 + at.duration_since(clock_base.0).as_millis() as u64)
        .collect();
    seen
}

/// The items of `times` after the first one and within
/// [`MISBEHAVING_WINDOW_MS`] of it, in seconds from it.
fn after_first(times: &[u64]) -> Vec<u64> {
    let Some(first) = times.first().copied() else {
        return Vec::new();
    };
    times
        .iter()
        .filter(|t| **t > first && **t <= first + MISBEHAVING_WINDOW_MS)
        .map(|t| (t - first) / 1000)
        .collect()
}

/// TASK-706 case 1: a sender that accepts each LinkRequest but breaks the
/// PQ upgrade (its upgrade words are lost) does not make the recipient
/// raise a Link, with its handshake, at a fixed pace for as long as it
/// does. Counted: B's LinkRequests after its first, within
/// [`MISBEHAVING_WINDOW_MS`] of it.
#[tokio::test(start_paused = true)]
async fn a_peer_that_breaks_the_upgrade_is_not_redialled_at_a_fixed_pace() {
    let seen = misbehaving_sender(&BREAK_UPGRADE, A, upgrade_word_while_broken).await;
    let restarts = after_first(&seen.link_requests);
    println!(
        "BROKEN_UPGRADE lr_total={} restarts_in_window={} restarts_s={restarts:?} waits={} \
         done={}",
        seen.link_requests.len(),
        restarts.len(),
        seen.waits.len(),
        seen.done
    );
    assert!(!seen.done, "the scene: the upgrade never succeeds");
    assert!(
        !restarts.is_empty(),
        "the scene: the recipient redials a sender whose upgrade failed"
    );
    assert!(
        restarts.len() <= MISBEHAVING_RESTARTS_MAX,
        "{} LinkRequests after the first to a sender that breaks the upgrade in {} s: \
         {restarts:?}",
        restarts.len(),
        MISBEHAVING_WINDOW_MS / 1000
    );
}

/// TASK-706 case 2: a sender that keeps its Link alive but never answers
/// the file request does not get the request again at a fixed pace for as
/// long as it does. A round of the pull starts with the first request after
/// a `Waiting` bubble; counted: the rounds after the first, within
/// [`MISBEHAVING_WINDOW_MS`] of it. Also told: all requests and Links.
#[tokio::test(start_paused = true)]
async fn a_peer_that_never_answers_the_request_is_not_asked_at_a_fixed_pace() {
    let seen = misbehaving_sender(&LOSE_REQUESTS, B, request_while_lost).await;
    let mut rounds: Vec<u64> = Vec::new();
    let mut prev: Option<u64> = None;
    for at in seen.requests.iter().copied() {
        let new_round = prev.is_none_or(|p| seen.waits.iter().any(|w| *w > p && *w < at));
        if new_round {
            rounds.push(at);
        }
        prev = Some(at);
    }
    let restarts = after_first(&rounds);
    let first = seen.requests.first().copied().unwrap_or(0);
    let requests_s: Vec<u64> = seen
        .requests
        .iter()
        .map(|t| t.saturating_sub(first) / 1000)
        .collect();
    println!(
        "UNANSWERED requests={} requests_s={requests_s:?} rounds_after_first={} \
         restarts_s={restarts:?} waits={} lr_total={} done={}",
        seen.requests.len(),
        restarts.len(),
        seen.waits.len(),
        seen.link_requests.len(),
        seen.done
    );
    assert!(!seen.done, "the scene: the request is never answered");
    assert!(
        !restarts.is_empty(),
        "the scene: the recipient asks again after a stall"
    );
    assert!(
        restarts.len() <= MISBEHAVING_RESTARTS_MAX,
        "{} rounds after the first of a request never answered in {} s: {restarts:?}",
        restarts.len(),
        MISBEHAVING_WINDOW_MS / 1000
    );
}
