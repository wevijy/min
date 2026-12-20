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
//!   field's "sent again over Wi-Fi").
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
//!
//! The bench is `measure_transfer_wifi_midway` (ignored, prints `MIDWAY`
//! lines; `SEED`, `SEEDS`, `FILE_MIB`).

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_node::config::Config;
use min_node::events::FileTransferStatus;
use min_node::{NodeCommand, NodeEvent};
use min_sim::trace::{TraceEvent, TraceRecord};
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, NodeId, PktCtx, PktOutcome, Scenario, ScheduledAction,
    ScheduledEvent, SpawnArgs, Topology, Workload,
};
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

#[derive(Clone, Copy, Debug, PartialEq)]
enum Arm {
    BleOnly,
    WifiMidway,
    WifiFromStart,
}

impl Arm {
    fn name(self) -> &'static str {
        match self {
            Self::BleOnly => "ble_only",
            Self::WifiMidway => "wifi_midway",
            Self::WifiFromStart => "wifi_from_start",
        }
    }
}

#[derive(Debug, Default)]
struct Outcome {
    /// B's `Done`, virtual ms since the start.
    done_ms: Option<u64>,
    /// When the Wi-Fi edge came up, virtual ms since the start.
    wifi_ms: Option<u64>,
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
                    if arm == Arm::WifiMidway && o.wifi_ms.is_none() && 2 * received >= size =>
                {
                    run.net
                        .connect_via(A, B, LinkModel::preset_wifi_adhoc(), InterfaceKind::Auto);
                    o.wifi_ms = Some(at_ms);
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
    run.shutdown().await;
    let wifi_at = o.wifi_ms.unwrap_or(u64::MAX);
    while let Ok(record) = trace_rx.try_recv() {
        let TraceEvent::Pkt {
            from,
            outcome,
            delay_ms,
            ctx: Some(PktCtx::ResourcePart),
            ..
        } = record.event
        else {
            continue;
        };
        if NodeId(from) != A || !matches!(outcome, PktOutcome::Ok | PktOutcome::Dup) {
            continue;
        }
        let side = if record.t < wifi_at {
            &mut o.parts_before
        } else {
            &mut o.parts_after
        };
        if delay_ms <= WIFI_DELAY_CEIL_MS {
            side.1 += 1;
        } else {
            side.0 += 1;
        }
    }
    o
}

fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name).ok()?.parse().ok()
}

fn line(arm: Arm, bytes: u64, seed: u64, o: &Outcome) -> String {
    let secs =
        |ms: Option<u64>| ms.map_or_else(|| "STALL".into(), |ms| format!("{:.1}", ms as f64 / 1e3));
    let wifi = o.wifi_ms.filter(|_| arm == Arm::WifiMidway);
    format!(
        "MIDWAY arm={} file_mib={} seed={} time_s={} wifi_at_s={} after_wifi_s={} \
         parts_before_ble={} parts_before_wifi={} parts_after_ble={} parts_after_wifi={}",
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
        for arm in [Arm::BleOnly, Arm::WifiMidway, Arm::WifiFromStart] {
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
    let wifi = run_arm(Arm::WifiFromStart, bytes, 1).await;
    assert!(wifi.done_ms.is_some(), "{wifi:?}");
    assert!(wifi.parts_after.1 > 0, "no part read Wi-Fi: {wifi:?}");
}
