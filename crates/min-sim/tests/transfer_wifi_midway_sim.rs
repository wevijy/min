// SPDX-License-Identifier: Apache-2.0
//! TASK-856: a file pull that started over Bluetooth, and a Wi-Fi
//! connection to the same neighbour that comes up halfway through it.
//!
//! The field case of 2026-12-20: 17 MB between two phones took ~20 minutes
//! over Bluetooth; Wi-Fi switched on in the middle did not speed it up, and
//! the same file sent again over Wi-Fi took 1–1.5 minutes.
//!
//! Scene: A(0) sends, B(1) pulls; the two know each other and are joined by
//! one Bluetooth edge (`preset_ble`, Link MTU 500). Arms:
//! - `ble_only`: nothing else happens;
//! - `wifi_midway`: once B holds half the file, a Wi-Fi edge
//!   (`preset_wifi_adhoc`, AutoInterface) joins the same two;
//! - `wifi_from_start`: the Wi-Fi edge is there before the send (the
//!   field's "sent again over Wi-Fi");
//! - `wifi_midway_gone`: as `wifi_midway`, and once B holds three quarters
//!   the Wi-Fi edge stops carrying, heard gone after AutoInterface's
//!   peering timeout;
//! - `wifi_midway_slow` (TASK-911): as `wifi_midway`, but the Wi-Fi edge
//!   takes longer than the Bluetooth one ([`LAG_MS`]);
//! - `wifi_midway_deaf`, `wifi_midway_always_deaf` (TASK-911): the Wi-Fi edge
//!   loses the first LinkRequests put on it ([`DEAF_FOR`]), or all of them,
//!   and nobody hears of a break.
//!
//! No medium: one medium per scene, and the scene has two kinds of edge, so
//! each edge is its preset alone (as the `mixed` row of
//! `transfer_speed_sim`). The numbers are the presets', not the phones'.
//!
//! Instrument: virtual time from the send to B's `Done`, and from the Wi-Fi
//! edge to `Done`; the file's Resource parts that crossed after the Wi-Fi
//! edge came up, split by edge by their delay (a Bluetooth packet takes at
//! least the edge's 30 ms, a Wi-Fi one ~3 ms; [`WIFI_DELAY_CEIL_MS`]). The
//! control of the split: before the Wi-Fi edge every part reads Bluetooth.
//! Beside it, the segments A served (the Resource advertisements A put on
//! the air on a Link B raised, but the first on each: that one is A's half
//! of the Link's post-quantum upgrade, a Resource too) against the file's
//! segment count, and B's file byte for byte
//! against A's, with its hash against the one A declared.
//!
//! The bench is `measure_transfer_wifi_midway` (ignored, prints `MIDWAY`
//! lines; `SEED`, `SEEDS`, `FILE_MIB`).

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_node::config::Config;
use min_node::events::FileTransferStatus;
use min_node::file_pull::segment_count;
use min_node::{NodeCommand, NodeEvent};
use min_sim::trace::{TraceEvent, TraceRecord};
use min_sim::{
    detection_delay, spawn_scenario, KnownPeer, LinkModel, NodeId, PktCtx, PktOutcome, Scenario,
    ScheduledAction, ScheduledEvent, SimRun, SpawnArgs, Topology, Workload,
};
use min_store::files::FILE_READ_MAX;
use min_transport::InterfaceKind;

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);

const MIB: u64 = 1 << 20;
/// The field's file, 17 MB.
const FILE_MIB: u64 = 17;
/// When the edges are up and A sends, virtual time since the start.
const SEND_AT_MS: u64 = 10_000;
/// When the Bluetooth edge (and, `wifi_from_start`, the Wi-Fi one) comes up.
const CONNECT_AT: Duration = Duration::from_secs(1);
/// The virtual time a pull may take before the arm reads `STALL`.
const DEADLINE: Duration = Duration::from_secs(3 * 3_600);
/// A Resource part delivered within this is the Wi-Fi edge's: a Bluetooth
/// one takes at least the edge's latency, 30 ms.
const WIFI_DELAY_CEIL_MS: u64 = 15;

/// TASK-911: the latency of a Wi-Fi edge that loses the race to Bluetooth.
/// On the phones (2026-12-28) the LinkRequest came over Wi-Fi 139 ms after
/// the same one over Bluetooth.
const LAG_MS: u64 = 140;
/// TASK-911: the LinkRequests the Wi-Fi edge of `wifi_midway_deaf` loses: the
/// move's own, and the copy of the one asked everywhere after it.
const DEAF_FOR: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Arm {
    BleOnly,
    WifiMidway,
    WifiFromStart,
    WifiMidwayGone,
    WifiMidwaySlow,
    WifiMidwayDeaf,
    WifiMidwayAlwaysDeaf,
}

impl Arm {
    fn wifi_comes_midway(self) -> bool {
        !matches!(self, Self::BleOnly | Self::WifiFromStart)
    }

    /// Whether a part delivered after `delay_ms` crossed the Wi-Fi edge.
    fn over_wifi(self, delay_ms: u64) -> bool {
        if self == Self::WifiMidwaySlow {
            delay_ms >= LAG_MS
        } else {
            delay_ms <= WIFI_DELAY_CEIL_MS
        }
    }

    /// The LinkRequests the Wi-Fi edge loses.
    fn deaf_for(self) -> Option<usize> {
        match self {
            Self::WifiMidwayDeaf => Some(DEAF_FOR),
            Self::WifiMidwayAlwaysDeaf => Some(usize::MAX),
            _ => None,
        }
    }

    /// The Wi-Fi edge as it comes up midway.
    fn midway_wifi(self) -> LinkModel {
        let mut wifi = LinkModel::preset_wifi_adhoc();
        if self == Self::WifiMidwaySlow {
            wifi.latency_ms = LAG_MS;
        }
        wifi
    }

    fn name(self) -> &'static str {
        match self {
            Self::BleOnly => "ble_only",
            Self::WifiMidway => "wifi_midway",
            Self::WifiFromStart => "wifi_from_start",
            Self::WifiMidwayGone => "wifi_midway_gone",
            Self::WifiMidwaySlow => "wifi_midway_slow",
            Self::WifiMidwayDeaf => "wifi_midway_deaf",
            Self::WifiMidwayAlwaysDeaf => "wifi_midway_always_deaf",
        }
    }
}

#[derive(Debug, Default)]
struct Outcome {
    /// B's `Done`, virtual ms since the start.
    done_ms: Option<u64>,
    /// When the Wi-Fi edge came up, virtual ms since the start.
    wifi_ms: Option<u64>,
    /// `wifi_midway_gone`: when the Wi-Fi edge stopped carrying.
    wifi_gone_ms: Option<u64>,
    /// Segments A served: its Resource advertisements on Links B raised.
    served: u64,
    /// TASK-911: Links B raised to pull: the first one and one per move.
    links: usize,
    /// Segments in the file.
    segments: u64,
    /// B's file is A's byte for byte and hashes to the hash A declared.
    same_content: Option<bool>,
    /// Resource parts (A to B) delivered before the Wi-Fi edge: over
    /// Bluetooth, over Wi-Fi by the delay.
    parts_before: (u64, u64),
    /// The same after the Wi-Fi edge.
    parts_after: (u64, u64),
}

fn config(_: NodeId) -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
    c.announce.personal = false;
    c.announce.answers_permanent = false;
    c.outbox.tick_interval_secs = 1;
    c
}

async fn run_arm(arm: Arm, bytes: u64, seed: u64) -> Outcome {
    let scenario = Scenario {
        seed,
        nodes: 2,
        topology: Topology::Graph { edges: Vec::new() },
        default_link: LinkModel::preset_ble(),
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
    };
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config,
    })
    .expect("spawn");
    let (trace_tx, mut trace_rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
    run.set_trace(trace_tx);
    let mut o = Outcome::default();
    let mut file = None;
    run.net.tap_wire();
    let _ = tokio::time::timeout(CONNECT_AT, async {
        while run.next_event().await.is_some() {}
    })
    .await;
    run.net
        .connect_via(A, B, LinkModel::preset_ble(), InterfaceKind::Ble);
    if arm == Arm::WifiFromStart {
        run.net
            .connect_via(A, B, LinkModel::preset_wifi_adhoc(), InterfaceKind::Auto);
        o.wifi_ms = Some(0);
    }
    let drive = async {
        loop {
            let Some((node, at_ms, ev)) = run.next_event().await else {
                return;
            };
            let NodeEvent::FileTransfer { file_id, status } = ev else {
                continue;
            };
            if node != B {
                continue;
            }
            file = Some(file_id);
            match status {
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
                FileTransferStatus::Progress { received, size, .. }
                    if arm.wifi_comes_midway() && o.wifi_ms.is_none() && 2 * received >= size =>
                {
                    if let Some(count) = arm.deaf_for() {
                        run.net.drop_pkts_over_with_ctx(
                            InterfaceKind::Auto,
                            PktCtx::LinkRequest,
                            count,
                        );
                    }
                    run.net
                        .connect_via(A, B, arm.midway_wifi(), InterfaceKind::Auto);
                    o.wifi_ms = Some(at_ms);
                }
                FileTransferStatus::Progress { received, size, .. }
                    if arm == Arm::WifiMidwayGone
                        && o.wifi_ms.is_some()
                        && o.wifi_gone_ms.is_none()
                        && 4 * received >= 3 * size =>
                {
                    run.net.disconnect_via_detected_after(
                        A,
                        B,
                        InterfaceKind::Auto,
                        detection_delay(InterfaceKind::Auto),
                    );
                    o.wifi_gone_ms = Some(at_ms);
                }
                FileTransferStatus::Done => {
                    o.done_ms = Some(at_ms);
                    return;
                }
                FileTransferStatus::Refused { reason } => panic!("refused: {reason:?}"),
                _ => {}
            }
        }
    };
    let _ = tokio::time::timeout(DEADLINE, drive).await;
    if let Some(file_id) = file {
        let sender = run.open_store(A).expect("durable").expect("open");
        let info = sender.file_info(&file_id).unwrap().expect("own file");
        o.segments = segment_count(info.size, info.chunk_len);
        if o.done_ms.is_some() {
            o.same_content = Some(same_content(&run, &file_id, bytes));
        }
    }
    let frames = run.net.tapped_wire_from();
    run.shutdown().await;
    let raised_by_b: std::collections::HashSet<_> = frames
        .iter()
        .filter(|(who, ctx, _)| *who == B && *ctx == PktCtx::LinkRequest)
        .filter_map(|(_, _, frame)| min_packet::LinkRequest::from_bytes(frame).ok())
        .map(|lr| min_packet::compute_link_id(&lr))
        .collect();
    o.links = raised_by_b.len();
    let mut upgraded = std::collections::HashSet::new();
    o.served = frames
        .iter()
        .filter(|(who, ctx, _)| *who == A && *ctx == PktCtx::ResourceAdv)
        .filter_map(|(_, _, frame)| min_packet::link_target(frame))
        .filter(|id| raised_by_b.contains(id) && !upgraded.insert(*id))
        .count() as u64;
    let wifi_at = o.wifi_ms.unwrap_or(u64::MAX);
    while let Ok(record) = trace_rx.try_recv() {
        let TraceEvent::Pkt {
            from,
            outcome,
            delay_ms,
            ctx: Some(ctx),
            ..
        } = record.event
        else {
            continue;
        };
        if NodeId(from) != A
            || ctx != PktCtx::ResourcePart
            || !matches!(outcome, PktOutcome::Ok | PktOutcome::Dup)
        {
            continue;
        }
        let side = if record.t < wifi_at {
            &mut o.parts_before
        } else {
            &mut o.parts_after
        };
        if arm.over_wifi(delay_ms) {
            side.1 += 1;
        } else {
            side.0 += 1;
        }
    }
    o
}

/// B holds what A sealed, byte for byte, and its plaintext hashes to the
/// hash A declared.
fn same_content(run: &SimRun, file_id: &[u8; 32], bytes: u64) -> bool {
    let sender = run.open_store(A).expect("durable").expect("open");
    let recipient = run.open_store(B).expect("durable").expect("open");
    let declared = sender.file_info(file_id).unwrap().expect("own file");
    let mut whole = Vec::with_capacity(bytes as usize);
    let mut offset = 0;
    while offset < bytes {
        let len = FILE_READ_MAX.min(bytes - offset);
        let want = sender.file_read(file_id, offset, len).unwrap();
        let Ok(got) = recipient.file_read(file_id, offset, len) else {
            return false;
        };
        if got != want {
            return false;
        }
        whole.extend_from_slice(&got);
        offset += len;
    }
    min_identity::full_hash(&whole) == declared.content_hash
}

fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name).ok()?.parse().ok()
}

fn line(arm: Arm, bytes: u64, seed: u64, o: &Outcome) -> String {
    let secs =
        |ms: Option<u64>| ms.map_or_else(|| "STALL".into(), |ms| format!("{:.1}", ms as f64 / 1e3));
    let wifi = o.wifi_ms.filter(|_| arm.wifi_comes_midway());
    format!(
        "MIDWAY arm={} file_mib={} seed={} time_s={} wifi_at_s={} after_wifi_s={} \
         parts_before_ble={} parts_before_wifi={} parts_after_ble={} parts_after_wifi={} \
         served={} links={} segments={} same_content={:?} wifi_gone_at_s={}",
        arm.name(),
        bytes / MIB,
        seed,
        secs(o.done_ms.map(|d| d.saturating_sub(SEND_AT_MS))),
        wifi.map_or_else(|| "-".into(), |w| secs(Some(w.saturating_sub(SEND_AT_MS)))),
        wifi.map_or_else(
            || "-".into(),
            |w| secs(o.done_ms.map(|d| d.saturating_sub(w)))
        ),
        o.parts_before.0,
        o.parts_before.1,
        o.parts_after.0,
        o.parts_after.1,
        o.served,
        o.links,
        o.segments,
        o.same_content,
        o.wifi_gone_ms
            .map_or_else(|| "-".into(), |g| secs(Some(g.saturating_sub(SEND_AT_MS)))),
    )
}

/// TASK-856 AC#1: the three arms, `SEEDS` seeds from `SEED` (default 1,
/// 3), a file of `FILE_MIB` MiB (default 17).
#[tokio::test(start_paused = true)]
#[ignore = "bench: minutes of wall time; prints MIDWAY lines"]
async fn measure_transfer_wifi_midway() {
    let first = env_u64("SEED").unwrap_or(1);
    let seeds = env_u64("SEEDS").unwrap_or(3);
    let bytes = env_u64("FILE_MIB").unwrap_or(FILE_MIB) * MIB;
    for seed in first..first + seeds {
        for arm in [
            Arm::BleOnly,
            Arm::WifiMidway,
            Arm::WifiFromStart,
            Arm::WifiMidwayGone,
            Arm::WifiMidwaySlow,
            Arm::WifiMidwayDeaf,
            Arm::WifiMidwayAlwaysDeaf,
        ] {
            let o = run_arm(arm, bytes, seed).await;
            println!("{}", line(arm, bytes, seed, &o));
        }
    }
}

/// The instrument on a small file: the pull ends in every arm, and before
/// the Wi-Fi edge every part reads Bluetooth while from the start of
/// `wifi_from_start` some read Wi-Fi — the split by delay sees both edges.
#[tokio::test(start_paused = true)]
async fn the_midway_instrument_sees_both_edges() {
    let bytes = 2 * MIB;
    let ble = run_arm(Arm::BleOnly, bytes, 1).await;
    assert!(ble.done_ms.is_some(), "{ble:?}");
    assert!(ble.parts_before.0 > 0, "{ble:?}");
    assert_eq!(
        ble.parts_before.1, 0,
        "a Bluetooth part read Wi-Fi: {ble:?}"
    );
    assert_eq!(
        ble.served, ble.segments,
        "the count of served segments: {ble:?}"
    );
    let wifi = run_arm(Arm::WifiFromStart, bytes, 1).await;
    assert!(wifi.done_ms.is_some(), "{wifi:?}");
    assert!(wifi.parts_after.1 > 0, "no part read Wi-Fi: {wifi:?}");
    assert_eq!(
        wifi.served, wifi.segments,
        "the count of served segments: {wifi:?}"
    );
}

/// TASK-856 AC#2: Wi-Fi to the same peer comes up halfway through a pull
/// over Bluetooth, and the rest of the file goes over it. Pre-registered
/// (maintainer, 2026-12-20): the pull ends within twice the time the whole file
/// takes over Wi-Fi from the start, counted from the Wi-Fi edge; parts cross
/// it after it came up; A serves at most one segment more than the file
/// has (the one under way on Bluetooth, asked again from its start); the
/// file arrives whole. Before the cure nothing moved: every part after the
/// Wi-Fi edge crossed Bluetooth.
#[tokio::test(start_paused = true)]
async fn a_transfer_moves_to_wifi_when_it_comes_up() {
    let bytes = 6 * MIB;
    let fast = run_arm(Arm::WifiFromStart, bytes, 1).await;
    println!("{}", line(Arm::WifiFromStart, bytes, 1, &fast));
    let midway = run_arm(Arm::WifiMidway, bytes, 1).await;
    println!("{}", line(Arm::WifiMidway, bytes, 1, &midway));
    let fast_ms = fast.done_ms.expect("done over Wi-Fi") - SEND_AT_MS;
    assert_eq!(
        fast.served, fast.segments,
        "the count of served segments: {fast:?}"
    );
    let (Some(done), Some(wifi)) = (midway.done_ms, midway.wifi_ms) else {
        panic!("the pull did not end: {midway:?}");
    };
    assert!(
        midway.parts_after.1 > 0,
        "no part crossed Wi-Fi after it came up: {midway:?}"
    );
    assert!(
        done - wifi <= 2 * fast_ms,
        "{} ms after Wi-Fi came up, against {fast_ms} ms for the whole file over it: {midway:?}",
        done - wifi
    );
    assert!(
        midway.served <= midway.segments + 1,
        "segments served again: {midway:?}"
    );
    assert_eq!(midway.same_content, Some(true), "{midway:?}");
}

/// TASK-856: the Wi-Fi a pull moved to stops carrying before the file is
/// whole; the pull is not lost, the rest goes over what is still up.
/// Parts crossed Wi-Fi: the pull did move before it went.
#[tokio::test(start_paused = true)]
async fn a_transfer_that_moved_to_wifi_outlives_the_wifi() {
    let bytes = 6 * MIB;
    let o = run_arm(Arm::WifiMidwayGone, bytes, 1).await;
    println!("{}", line(Arm::WifiMidwayGone, bytes, 1, &o));
    assert!(o.wifi_gone_ms.is_some(), "Wi-Fi was not cut: {o:?}");
    assert!(o.parts_after.1 > 0, "the pull never moved to Wi-Fi: {o:?}");
    assert!(o.done_ms.is_some(), "the pull did not end: {o:?}");
    assert_eq!(o.same_content, Some(true), "{o:?}");
}

/// TASK-911: a Wi-Fi edge slower to answer than Bluetooth still takes the
/// pull, at the first move: the LinkRequest of a move goes over Wi-Fi alone.
/// Asked over both, as on the phones, the new Link was bound where the
/// request came first, on Bluetooth. A part of this Wi-Fi edge takes at least
/// [`LAG_MS`], and so do the few Bluetooth ones that waited in its queue.
#[tokio::test(start_paused = true)]
async fn a_transfer_moves_to_a_wifi_that_answers_after_bluetooth() {
    let bytes = 18 * MIB;
    let o = run_arm(Arm::WifiMidwaySlow, bytes, 1).await;
    println!("{}", line(Arm::WifiMidwaySlow, bytes, 1, &o));
    assert!(o.done_ms.is_some(), "the pull did not end: {o:?}");
    assert_eq!(o.links, 2, "one move: {o:?}");
    let (ble, wifi) = o.parts_after;
    assert!(wifi > 9 * ble, "the rest took Bluetooth: {o:?}");
    assert_eq!(o.same_content, Some(true), "{o:?}");
}

/// TASK-911: the Wi-Fi edge loses the LinkRequest as the pull moves to it,
/// and the new Link comes up on Bluetooth; its ends never hear a break. The
/// pull moves once more, and parts cross Wi-Fi. Before the cure one move per
/// connection was all, and the rest of the file went over Bluetooth.
#[tokio::test(start_paused = true)]
async fn a_transfer_the_wifi_missed_once_moves_to_it_later() {
    let bytes = 18 * MIB;
    let o = run_arm(Arm::WifiMidwayDeaf, bytes, 1).await;
    println!("{}", line(Arm::WifiMidwayDeaf, bytes, 1, &o));
    assert!(o.done_ms.is_some(), "the pull did not end: {o:?}");
    assert!(
        o.parts_after.0 > 1_000,
        "control: the first move reached Wi-Fi at once: {o:?}"
    );
    assert!(o.parts_after.1 > 0, "the pull never reached Wi-Fi: {o:?}");
    assert_eq!(o.same_content, Some(true), "{o:?}");
}

/// TASK-911: a Wi-Fi edge deaf for good does not wear the pull out: the moves
/// thin out, and the file arrives. The time after Wi-Fi came up holds four
/// moves (at once, then after 60, 120 and 240 s), each a Link asked over
/// Wi-Fi in vain and one that came up on Bluetooth. Counted in Links and not
/// in `served`, which also counts an advertisement sent again.
#[tokio::test(start_paused = true)]
async fn a_wifi_that_never_takes_the_transfer_does_not_wear_it_out() {
    let bytes = 18 * MIB;
    let o = run_arm(Arm::WifiMidwayAlwaysDeaf, bytes, 1).await;
    println!("{}", line(Arm::WifiMidwayAlwaysDeaf, bytes, 1, &o));
    assert!(o.done_ms.is_some(), "the pull did not end: {o:?}");
    assert!(o.parts_after.1 == 0, "control: Wi-Fi took it: {o:?}");
    assert!((3..=9).contains(&o.links), "moves in a loop: {o:?}");
    assert_eq!(o.same_content, Some(true), "{o:?}");
}
