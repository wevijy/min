// SPDX-License-Identifier: Apache-2.0
//! TASK-835: a pair bug-report request asked with no path to the peer
//! waits, as a message does, and goes when the peer is back.
//!
//! The phone run of 2026-12-18: the Pixel asked with Wi-Fi off and BLE
//! down; its journal says `SendDiagPair: no path — silent drop`, and the
//! peer never heard of it, nor did the person who asked.
//!
//! Each arm: the asker restarts with no path to the peer while the peer is
//! out of reach, asks, and the peer comes back. The control: the peer
//! never leaves.

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_node::config::Config;
use min_node::{NodeCommand, NodeEvent};
use min_sim::{
    KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, Scenario, ScheduledAction, ScheduledEvent,
    SimRun, SpawnArgs, Topology, Workload,
};

const PEER: NodeId = NodeId(0);
const ASKER: NodeId = NodeId(1);
/// The peer's text: the pair has met before the request.
const TEXT_AT_MS: u64 = 5_000;
/// The no-path arm restarts the asker here, so it starts without a path.
const RESTART_AT_MS: u64 = 15_000;
/// The asker asks for the report.
const ASK_AT_MS: u64 = 20_000;
/// The peer is back in reach.
const BACK_AT_MS: u64 = 40_000;
/// The nodes' announce period, as the read-receipt scene's (TASK-418).
const ANNOUNCE_SECS: u64 = 10;
/// How long the peer may take to get the request once it could: the
/// asker hears the peer's first card.
const ASK_WITHIN_MS: u64 = 15_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arm {
    /// The peer never leaves.
    Control,
    /// The peer leaves, and the asker restarts without a path to it.
    NoPath,
}

fn wire() -> LinkModel {
    LinkModel {
        latency_ms: 10,
        bandwidth_bps: 1_000_000,
        loss: LossModel::Uniform { p: 0.0 },
        dup_p: 0.0,
        reorder_p: 0.0,
        mtu: 65_536,
        mtu_policy: MtuPolicy::Drop,
    }
}

fn config() -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = ANNOUNCE_SECS;
    c.announce.personal = true;
    c.announce.answers_permanent = true;
    c.outbox.tick_interval_secs = 1;
    c
}

fn scenario(arm: Arm) -> Scenario {
    let mut schedule = vec![ScheduledEvent {
        at_ms: TEXT_AT_MS,
        action: ScheduledAction::Send {
            who: PEER,
            to: ASKER,
            payload_bytes: 64,
        },
    }];
    if arm == Arm::NoPath {
        schedule.push(ScheduledEvent {
            at_ms: RESTART_AT_MS,
            action: ScheduledAction::NodeRestart {
                id: ASKER,
                forget_pairs: false,
                forget_prekeys: false,
                backup_prekeys: false,
                restore_prekeys: false,
            },
        });
    }
    Scenario {
        seed: 835,
        nodes: 2,
        topology: Topology::Line,
        default_link: wire(),
        link_overrides: Vec::new(),
        schedule,
        medium: None,
        propagation: None,
        known_peers: vec![
            KnownPeer {
                who: PEER,
                peer: ASKER,
            },
            KnownPeer {
                who: ASKER,
                peer: PEER,
            },
        ],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    }
}

/// Events until `pick` names one, or `until_ms` of the scene passes. Every
/// event seen on the way goes to `seen`.
async fn wait_for<R>(
    run: &mut SimRun,
    until_ms: u64,
    seen: &mut Vec<(NodeId, u64, NodeEvent)>,
    mut pick: impl FnMut(NodeId, &NodeEvent) -> Option<R>,
) -> Option<(u64, R)> {
    loop {
        let left = until_ms.saturating_sub(run.net.now_ms());
        let next = tokio::time::timeout(Duration::from_millis(left), run.next_event()).await;
        let Ok(Some((node, at_ms, ev))) = next else {
            return None;
        };
        let picked = pick(node, &ev);
        seen.push((node, at_ms, ev));
        if let Some(r) = picked {
            return Some((at_ms, r));
        }
    }
}

async fn sleep_until(run: &SimRun, at_ms: u64) {
    let left = at_ms.saturating_sub(run.net.now_ms());
    tokio::time::sleep(Duration::from_millis(left)).await;
}

/// The peer's identity row in the asker's store, with no path: what Wi-Fi
/// off and BLE down leave on a phone that restarts.
fn forget_path(run: &SimRun) {
    let store = run.open_store(ASKER).expect("durable").expect("open");
    let peer = run.nodes[PEER.0 as usize].dest_hash;
    let mut row = store
        .known_dest_get(peer)
        .expect("read")
        .expect("the asker knows the peer");
    row.hops = min_node::pq_bundle_session::NO_PATH_HOPS;
    row.next_hop = None;
    store.known_dest_upsert(&row).expect("write");
}

/// What one arm showed.
#[derive(Debug)]
struct Outcome {
    /// Ms from the moment the request could first arrive (the ask, or the
    /// peer's return) to the peer's `DiagPairRequested` with the asked
    /// code; `None` when it never came.
    asked_after_ms: Option<u64>,
    /// The asker was told the request waits.
    told_waiting: bool,
    /// The asker was told the request went, after waiting.
    told_sent: bool,
}

async fn run_arm(arm: Arm) -> Outcome {
    let scenario = scenario(arm);
    let config_fn = |_: NodeId| config();
    let mut run = min_sim::spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    let mut seen = Vec::new();
    wait_for(&mut run, RESTART_AT_MS, &mut seen, |node, ev| match ev {
        NodeEvent::LxmfReceived { .. } if node == ASKER => Some(()),
        _ => None,
    })
    .await
    .expect("the text arrives: the pair has met");
    if arm == Arm::NoPath {
        run.net.disconnect(PEER, ASKER);
        forget_path(&run);
    }
    sleep_until(&run, ASK_AT_MS).await;
    let peer = run.nodes[PEER.0 as usize].dest_hash;
    if arm == Arm::NoPath {
        // Execution note: the restarted asker holds the row without a path.
        let store = run.open_store(ASKER).expect("durable").expect("open");
        let row = store.known_dest_get(peer).expect("read").expect("row");
        assert_eq!(row.hops, min_node::pq_bundle_session::NO_PATH_HOPS);
    }
    let code = [0x35; min_node::DIAG_PAIR_CODE_LEN];
    run.nodes[ASKER.0 as usize]
        .cmd_tx
        .send(NodeCommand::SendDiagPair {
            peer_hash: peer,
            code,
        })
        .await
        .expect("asker alive");
    let from_ms = if arm == Arm::Control {
        ASK_AT_MS
    } else {
        sleep_until(&run, BACK_AT_MS).await;
        run.net.connect(PEER, ASKER, wire());
        BACK_AT_MS
    };
    let asked = wait_for(
        &mut run,
        from_ms + ASK_WITHIN_MS * 4,
        &mut seen,
        |node, ev| match ev {
            NodeEvent::DiagPairRequested { code: c, .. } if node == PEER && *c == code => Some(()),
            _ => None,
        },
    )
    .await;
    // The asker's word that it went comes in the same pass as the send.
    let settle_ms = run.net.now_ms() + 2_000;
    wait_for(&mut run, settle_ms, &mut seen, |_, _| None::<()>).await;
    run.shutdown().await;
    let told = |want: fn(&NodeEvent) -> bool| {
        seen.iter()
            .any(|(node, at_ms, ev)| *node == ASKER && *at_ms >= ASK_AT_MS && want(ev))
    };
    Outcome {
        asked_after_ms: asked.map(|(at_ms, ())| at_ms - from_ms),
        told_waiting: told(|ev| matches!(ev, NodeEvent::DiagPairWaiting { .. })),
        told_sent: told(|ev| matches!(ev, NodeEvent::DiagPairSent { .. })),
    }
}

/// AC#1 and AC#2: a request asked with no path waits and goes once the
/// peer is back, and the asker is told both; the control goes at once and
/// is told nothing.
#[tokio::test(start_paused = true)]
async fn a_report_request_waits_for_a_path() {
    let control = run_arm(Arm::Control).await;
    let no_path = run_arm(Arm::NoPath).await;
    println!("control: {control:?}");
    println!("no path: {no_path:?}");
    assert!(
        control.asked_after_ms.is_some_and(|ms| ms <= ASK_WITHIN_MS),
        "control: the request goes at once: {control:?}"
    );
    assert!(
        !control.told_waiting && !control.told_sent,
        "control: a request that went at once tells nothing: {control:?}"
    );
    assert!(
        no_path.asked_after_ms.is_some_and(|ms| ms <= ASK_WITHIN_MS),
        "no path: the request reaches the peer once it is back: {no_path:?}"
    );
    assert!(
        no_path.told_waiting && no_path.told_sent,
        "no path: the asker is told it waits, then that it went: {no_path:?}"
    );
}
