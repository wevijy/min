// SPDX-License-Identifier: Apache-2.0
//! TASK-354: what the Link MTU costs a file pull, measured.
//!
//! The probes print the wire bytes per byte of file, the transfer time and the
//! mean Resource part on the wire (which names the arm's MTU). A raised MTU
//! is measured by rebuilding with a larger SDU on a branch; these probes stay
//! the same.
//!
//! Scenes, fixed and seeded:
//! - `tcp`: two nodes, one wire of 100 Mbit/s and 10 ms, no loss, 8 MiB.
//! - `ble`: two nodes, `LinkModel::preset_ble` (700 kbit/s, 2 % loss per
//!   180 B fragment), 512 KiB.
//! - `bridge`: a line BLE — relay — wire (the TASK-643 shape), 512 KiB from
//!   the wire's end to the BLE end.
//!
//! Run: `cargo nextest run -p min-sim --no-capture --run-ignored only
//! -E 'binary(link_mtu_measure_sim)'`.
//!
//! The three tests at the end hold the negotiated Link MTU on smaller scenes
//! of the same shape: a wire carries parts above the Reticulum floor, a BLE
//! edge and a BLE relay keep the floor.

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_node::config::{Config, TransportMode};
use min_node::events::FileTransferStatus;
use min_node::{NodeCommand, NodeEvent};
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, LinkOverride, LossModel, MtuPolicy, NodeId, PktCtx,
    Scenario, ScheduledAction, ScheduledEvent, SimRun, SpawnArgs, Topology, Workload,
};

const MIB: u64 = 1 << 20;
const SEND_AT_MS: u64 = 15_000;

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

struct Measured {
    done_ms: Option<u64>,
    wire: u64,
    parts: u64,
    part_bytes: u64,
}

#[allow(clippy::too_many_arguments)]
async fn measure(
    seed: u64,
    nodes: u32,
    default_link: LinkModel,
    link_overrides: Vec<LinkOverride>,
    from: NodeId,
    to: NodeId,
    relay: Option<NodeId>,
    bytes: u64,
    deadline: Duration,
) -> Measured {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let scenario = Scenario {
        seed,
        nodes,
        topology: Topology::Line,
        default_link,
        link_overrides,
        schedule: vec![ScheduledEvent {
            at_ms: SEND_AT_MS,
            action: ScheduledAction::SendFile {
                who: from,
                to,
                bytes,
            },
        }],
        medium: None,
        propagation: None,
        known_peers: vec![
            KnownPeer {
                who: from,
                peer: to,
            },
            KnownPeer {
                who: to,
                peer: from,
            },
        ],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    let config_fn = move |id: NodeId| config(Some(id) == relay);
    let mut run: SimRun = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    let drive = async {
        loop {
            let (_node, at_ms, ev) = run.next_event().await?;
            let NodeEvent::FileTransfer { file_id, status } = ev else {
                continue;
            };
            match status {
                FileTransferStatus::AskToDownload | FileTransferStatus::AskSlow { .. } => {
                    run.nodes[to.0 as usize]
                        .cmd_tx
                        .send(NodeCommand::FileDownload {
                            file_id,
                            accept_slow: true,
                        })
                        .await
                        .expect("recipient alive");
                }
                FileTransferStatus::Done => return Some(at_ms),
                FileTransferStatus::Refused { reason } => panic!("refused: {reason:?}"),
                _ => {}
            }
        }
    };
    let done_ms = tokio::time::timeout(deadline, drive).await.ok().flatten();
    let report = run.net.report();
    let measured = Measured {
        done_ms,
        wire: report.bytes_on_wire,
        parts: report
            .tx_by_ctx
            .get(&PktCtx::ResourcePart)
            .copied()
            .unwrap_or(0),
        part_bytes: report
            .tx_bytes_by_ctx
            .get(&PktCtx::ResourcePart)
            .copied()
            .unwrap_or(0),
    };
    run.shutdown().await;
    measured
}

fn print(scene: &str, seed: u64, bytes: u64, m: &Measured) {
    let secs = m
        .done_ms
        .map(|t| format!("{:.1}", (t - SEND_AT_MS) as f64 / 1000.0))
        .unwrap_or_else(|| "STALL".into());
    println!(
        "MEASURE scene={scene} seed={seed} file={bytes} wire={} per_byte={:.4} \
         parts={} part_bytes={} mean_part={} time_s={secs}",
        m.wire,
        m.wire as f64 / bytes as f64,
        m.parts,
        m.part_bytes,
        m.part_bytes.checked_div(m.parts).unwrap_or(0),
    );
}

#[tokio::test(start_paused = true)]
#[ignore = "measurement probe, TASK-354; run by hand"]
async fn measure_tcp_8_mib() {
    let bytes = 8 * MIB;
    for seed in [333, 334] {
        let m = measure(
            seed,
            2,
            wired_link(),
            Vec::new(),
            NodeId(0),
            NodeId(1),
            None,
            bytes,
            Duration::from_secs(600),
        )
        .await;
        print("tcp", seed, bytes, &m);
    }
}

#[tokio::test(start_paused = true)]
#[ignore = "measurement probe, TASK-354; run by hand"]
async fn measure_ble_512_kib() {
    let bytes = MIB / 2;
    for seed in 1..=10 {
        let m = measure(
            seed,
            2,
            LinkModel::preset_ble(),
            Vec::new(),
            NodeId(0),
            NodeId(1),
            None,
            bytes,
            Duration::from_secs(900),
        )
        .await;
        print("ble", seed, bytes, &m);
    }
}

#[tokio::test(start_paused = true)]
#[ignore = "measurement probe, TASK-354; run by hand"]
async fn measure_bridge_512_kib() {
    let bytes = MIB / 2;
    for seed in 1..=5 {
        // 0 —BLE— 1 (relay) —wire— 2; the file goes from 2 to 0.
        let m = measure(
            seed,
            3,
            wired_link(),
            vec![LinkOverride {
                a: NodeId(0),
                b: NodeId(1),
                link: LinkModel::preset_ble(),
            }],
            NodeId(2),
            NodeId(0),
            Some(NodeId(1)),
            bytes,
            Duration::from_secs(900),
        )
        .await;
        print("bridge", seed, bytes, &m);
    }
}

/// TASK-354: the mean Resource part on the wire of a finished pull.
fn mean_part(m: &Measured) -> u64 {
    assert!(m.done_ms.is_some(), "the pull finished");
    assert!(m.parts > 0, "the transfer went by Resource");
    m.part_bytes / m.parts
}

/// TASK-354: over one TCP wire the Link settles above the Reticulum floor,
/// and the file costs fewer wire bytes. With the MTU fixed at 500 the mean
/// part on the wire is 498 B and the wire 1.17 B per byte of file
/// (`measure_tcp_8_mib`).
#[tokio::test(start_paused = true)]
async fn a_pull_over_a_wire_rides_parts_above_the_floor() {
    let bytes = MIB;
    let m = measure(
        333,
        2,
        wired_link(),
        Vec::new(),
        NodeId(0),
        NodeId(1),
        None,
        bytes,
        Duration::from_secs(300),
    )
    .await;
    print("tcp", 333, bytes, &m);
    let part = mean_part(&m);
    assert!(
        part > u64::from(min_packet::RNS_MTU),
        "mean part {part} B: the Link stayed at the floor"
    );
    assert!(
        m.wire * 100 < bytes * 110,
        "{} B on the wire for {bytes} B of file",
        m.wire
    );
}

/// TASK-354: one BLE edge keeps the Link at the floor; the responder clamps
/// the offer to the hop the request came by.
#[tokio::test(start_paused = true)]
async fn a_pull_over_ble_keeps_parts_at_the_floor() {
    let bytes = MIB / 8;
    let m = measure(
        1,
        2,
        LinkModel::preset_ble(),
        Vec::new(),
        NodeId(0),
        NodeId(1),
        None,
        bytes,
        Duration::from_secs(600),
    )
    .await;
    print("ble", 1, bytes, &m);
    let part = mean_part(&m);
    assert!(
        part <= u64::from(min_packet::RNS_MTU),
        "mean part {part} B over BLE"
    );
}

/// TASK-354, the TASK-643 shape: the file comes from the wire's end to the
/// BLE end across a relay. The relay clamps the request to the BLE hop it
/// heard it on, so the Link settles at the floor although the responder's
/// own hop is a wire.
#[tokio::test(start_paused = true)]
async fn a_pull_across_a_ble_relay_keeps_parts_at_the_floor() {
    let bytes = MIB / 8;
    let m = measure(
        1,
        3,
        wired_link(),
        vec![LinkOverride {
            a: NodeId(0),
            b: NodeId(1),
            link: LinkModel::preset_ble(),
        }],
        NodeId(2),
        NodeId(0),
        Some(NodeId(1)),
        bytes,
        Duration::from_secs(600),
    )
    .await;
    print("bridge", 1, bytes, &m);
    let part = mean_part(&m);
    assert!(
        part <= u64::from(min_packet::RNS_MTU),
        "mean part {part} B across the BLE relay"
    );
}
