// SPDX-License-Identifier: Apache-2.0
//! TASK-418: a read receipt that could not reach the peer when it was sent
//! goes when the peer is heard again.
//!
//! A read receipt has no ACK and no retry (MSGR-READ: the cursor is
//! volatile). Two ways it was lost for good, until the chat was opened
//! again or the next message came in — on the phones, an hour later:
//!
//! - **No path.** The peer is known, but this node has no path to it (its
//!   card is older than the path TTL, or it was met over a Link only); the
//!   receipt was dropped silently.
//! - **The peer is away.** The path is there, but the peer is out of reach;
//!   the receipt went into nothing.
//!
//! Each arm: node 0 writes node 1, node 1 reads it while node 0 is out of
//! reach, then node 0 comes back. The control: node 0 never leaves.

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_node::config::Config;
use min_node::{NodeCommand, NodeEvent};
use min_sim::trace::{PktCtx, PktOutcome, TraceEvent, TraceRecord};
use min_sim::{
    KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, Scenario, ScheduledAction, ScheduledEvent,
    SimRun, SpawnArgs, Topology, Workload,
};

const WRITER: NodeId = NodeId(0);
const READER: NodeId = NodeId(1);
/// The writer's text.
const TEXT_AT_MS: u64 = 5_000;
/// The no-path arm restarts the reader here, so it starts without a path.
const RESTART_AT_MS: u64 = 15_000;
/// The reader reads the chat.
const READ_AT_MS: u64 = 20_000;
/// The writer is back in reach.
const BACK_AT_MS: u64 = 40_000;
/// The nodes' announce period. Within the per-author announce budget
/// (10 a minute): at one a second most cards are dropped there, a peer
/// heard all along looks away, and the control would get its receipt twice.
const ANNOUNCE_SECS: u64 = 10;
/// How long the writer waits for the receipt after it is back, or after
/// the read in the control: the reader hears the writer's first card.
const RECEIPT_WITHIN_MS: u64 = 15_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arm {
    /// The writer never leaves.
    Control,
    /// The writer leaves; the reader keeps its path.
    Away,
    /// The writer leaves, and the reader restarts without a path to it.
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

fn config(wire: Wire) -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = ANNOUNCE_SECS;
    c.announce.personal = wire == Wire::Announced;
    c.announce.answers_permanent = wire == Wire::Announced;
    c.outbox.tick_interval_secs = 1;
    c
}

/// How the two find each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wire {
    /// Each announces its personal address, the pair holds no secret.
    Announced,
    /// TASK-592: nobody announces; the pair holds a rendezvous secret and
    /// asks for a path to its address.
    Rendezvous,
}

/// The pair's rendezvous secret, the same bytes at both ends.
const SECRET: [u8; 32] = [0x5A; 32];

fn scenario(arm: Arm) -> Scenario {
    let mut schedule = vec![ScheduledEvent {
        at_ms: TEXT_AT_MS,
        action: ScheduledAction::Send {
            who: WRITER,
            to: READER,
            payload_bytes: 64,
        },
    }];
    if arm == Arm::NoPath {
        schedule.push(ScheduledEvent {
            at_ms: RESTART_AT_MS,
            action: ScheduledAction::NodeRestart {
                id: READER,
                forget_pairs: false,
                forget_prekeys: false,
                backup_prekeys: false,
                restore_prekeys: false,
            },
        });
    }
    Scenario {
        seed: 418,
        nodes: 2,
        topology: Topology::Line,
        default_link: wire(),
        link_overrides: Vec::new(),
        schedule,
        medium: None,
        propagation: None,
        known_peers: vec![
            KnownPeer {
                who: WRITER,
                peer: READER,
            },
            KnownPeer {
                who: READER,
                peer: WRITER,
            },
        ],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    }
}

/// Events until `pick` names one, or `until_ms` of the scene passes.
async fn wait_for<R>(
    run: &mut SimRun,
    until_ms: u64,
    mut pick: impl FnMut(NodeId, &NodeEvent) -> Option<R>,
) -> Option<(u64, R)> {
    loop {
        let left = until_ms.saturating_sub(run.net.now_ms());
        let next = tokio::time::timeout(Duration::from_millis(left), run.next_event()).await;
        let Ok(Some((node, at_ms, ev))) = next else {
            return None;
        };
        if let Some(r) = pick(node, &ev) {
            return Some((at_ms, r));
        }
    }
}

async fn sleep_until(run: &SimRun, at_ms: u64) {
    let left = at_ms.saturating_sub(run.net.now_ms());
    tokio::time::sleep(Duration::from_millis(left)).await;
}

/// The writer's identity row in the reader's store, with no path: what a
/// card older than the path TTL, or a peer met over a Link only, leaves.
fn forget_path(run: &SimRun) {
    let store = run.open_store(READER).expect("durable").expect("open");
    let writer = run.nodes[WRITER.0 as usize].dest_hash;
    let mut row = store
        .known_dest_get(writer)
        .expect("read")
        .expect("the reader knows the writer");
    row.hops = min_node::pq_bundle_session::NO_PATH_HOPS;
    row.next_hop = None;
    store.known_dest_upsert(&row).expect("write");
}

/// Ms from the moment the receipt could first arrive (the read, or the
/// writer's return) to the writer's `ReadReceiptApplied`; `None` when it
/// never came.
async fn receipt_ms(arm: Arm) -> Option<u64> {
    receipt_ms_over(arm, Wire::Announced).await.0
}

/// As [`receipt_ms`], with the receipts that reached the writer.
async fn receipt_ms_over(arm: Arm, wire_arm: Wire) -> (Option<u64>, u64) {
    let scenario = scenario(arm);
    let config_fn = move |_: NodeId| config(wire_arm);
    // The arm decides who holds the secret; the harness seeds none.
    let mut run = min_sim::spawn_scenario_by_bare_address(
        SpawnArgs {
            scenario: &scenario,
            config_fn: &config_fn,
        },
        0,
    )
    .expect("spawn");
    if wire_arm == Wire::Rendezvous {
        for (who, peer) in [(WRITER, READER), (READER, WRITER)] {
            let peer_hash = run.nodes[peer.0 as usize].dest_hash;
            run.nodes[who.0 as usize]
                .cmd_tx
                .send(NodeCommand::SetRendezvousSecret {
                    peer_hash,
                    secret: min_node::events::SecretBytes::from(SECRET),
                })
                .await
                .expect("SetRendezvousSecret accepted");
        }
    }
    let (_, read_to_f64) = wait_for(&mut run, READ_AT_MS, |node, ev| match ev {
        NodeEvent::LxmfReceived { timestamp, .. } if node == READER => Some(*timestamp),
        _ => None,
    })
    .await
    .expect("the text arrives before the read");
    if arm != Arm::Control {
        run.net.disconnect(WRITER, READER);
    }
    if arm == Arm::NoPath {
        forget_path(&run);
    }
    sleep_until(&run, READ_AT_MS).await;
    let writer = run.nodes[WRITER.0 as usize].dest_hash;
    if arm == Arm::NoPath {
        // Execution note: the restarted reader still holds the row without a
        // path, so its warm-up raised none (`warm_up_path_table`).
        let store = run.open_store(READER).expect("durable").expect("open");
        let row = store.known_dest_get(writer).expect("read").expect("row");
        assert_eq!(row.hops, min_node::pq_bundle_session::NO_PATH_HOPS);
    }
    let (trace_tx, mut trace_rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
    run.set_trace(trace_tx);
    run.nodes[READER.0 as usize]
        .cmd_tx
        .send(NodeCommand::SendReadReceipt {
            peer_hash: writer,
            read_to_f64,
        })
        .await
        .expect("reader alive");
    let from_ms = if arm == Arm::Control {
        READ_AT_MS
    } else {
        sleep_until(&run, BACK_AT_MS).await;
        run.net.connect(WRITER, READER, wire());
        BACK_AT_MS
    };
    let applied = wait_for(
        &mut run,
        from_ms + RECEIPT_WITHIN_MS * 6,
        |node, ev| match ev {
            NodeEvent::ReadReceiptApplied { count, .. } if node == WRITER => Some(*count),
            _ => None,
        },
    )
    .await;
    // The cost side: the owed cursor goes once. Two more cards of the
    // writer reach the reader inside this window. A second copy marks
    // nothing and so tells the writer's UI nothing (TASK-541): it is
    // counted on the wire, as LXMF from the reader that reached the writer.
    if let Some((at_ms, _)) = applied {
        let window_ms = 25_000;
        wait_for(&mut run, at_ms + window_ms, |_, _| None::<()>).await;
    }
    run.shutdown().await;
    let receipts_delivered = receipts_on_the_wire(&mut trace_rx);
    let ms = applied.map(|(at_ms, count)| {
        assert_eq!(count, 1, "{arm:?}: the receipt marked the writer's text");
        // Exactly 1: the receipt that was applied is one of them (the
        // instrument sees it), and a second one is the receipt going twice.
        if wire_arm == Wire::Announced {
            assert_eq!(
                receipts_delivered, 1,
                "{arm:?}: LXMF packets from the reader that reached the writer"
            );
        }
        at_ms - from_ms
    });
    (ms, receipts_delivered)
}

/// LXMF packets from the reader that reached the writer, from the trace.
fn receipts_on_the_wire(trace_rx: &mut tokio::sync::mpsc::UnboundedReceiver<TraceRecord>) -> u64 {
    let mut delivered = 0;
    while let Ok(rec) = trace_rx.try_recv() {
        if let TraceEvent::Pkt {
            from,
            to,
            outcome: PktOutcome::Ok,
            ctx: Some(PktCtx::Lxmf),
            ..
        } = rec.event
        {
            if from == READER.0 && to == WRITER.0 {
                delivered += 1;
            }
        }
    }
    delivered
}

#[tokio::test(start_paused = true)]
async fn a_read_receipt_reaches_a_peer_that_was_out_of_reach() {
    let arms = [Arm::Control, Arm::Away, Arm::NoPath];
    let mut late = Vec::new();
    for arm in arms {
        let ms = receipt_ms(arm).await;
        println!("{arm:?}: receipt applied after {ms:?} ms");
        if ms.is_none_or(|ms| ms > RECEIPT_WITHIN_MS) {
            late.push((arm, ms));
        }
    }
    assert!(
        late.is_empty(),
        "receipts late or lost (ms after it could arrive): {late:?}, of {} arms",
        arms.len()
    );
}

/// TASK-592: the same with no personal announce — the pair holds a
/// rendezvous secret, and the reader asks for the writer's path instead of
/// waiting for its card. The no-path arm is the announce's own (a row
/// without a path) and has no counterpart here.
///
/// The cost is printed, not asserted: a path answer does not say whether
/// the writer got the first copy, so the cursor may go twice.
#[tokio::test(start_paused = true)]
async fn an_owed_read_receipt_goes_without_announce() {
    let arms = [Arm::Control, Arm::Away];
    let mut late = Vec::new();
    for arm in arms {
        let (ms, copies) = receipt_ms_over(arm, Wire::Rendezvous).await;
        println!("{arm:?}: receipt applied after {ms:?} ms, {copies} on the wire");
        if ms.is_none_or(|ms| ms > RECEIPT_WITHIN_MS) {
            late.push((arm, ms));
        }
    }
    assert!(
        late.is_empty(),
        "receipts late or lost (ms after it could arrive): {late:?}, of {} arms",
        arms.len()
    );
}
