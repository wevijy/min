// SPDX-License-Identifier: Apache-2.0
//! TASK-834: the read tick, step by step, as the phones run it.
//!
//! The writer sends a text with `SendLxmf` (the app's send, not the
//! scene's plain one). The reader does what `mark_chat_read` does when the
//! chat comes on screen: marks the chat read in its store, takes the
//! cursor from its inbox, and sends `SendReadReceipt`. Each step of the
//! chain is checked where it lives: the text arrived, the cursor exists,
//! the receipt reached the writer, the writer's store marked its text read.

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_identity::ADDRESS_LEN;
use min_node::config::Config;
use min_node::{NodeCommand, NodeEvent};
use min_sim::{
    KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, Scenario, ScheduledAction, ScheduledEvent,
    SimRun, SpawnArgs, Topology, Workload,
};

const WRITER: NodeId = NodeId(0);
const READER: NodeId = NodeId(1);
/// The writer sends its text.
const TEXT_AT_MS: u64 = 5_123;
/// How long each step may take.
const STEP_MS: u64 = 60_000;
/// Far past the scene: a lock that never fires, scheduled only so the
/// harness keeps both stores on disk for the test to read.
const NEVER_MS: u64 = 1_000_000_000;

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

fn scenario() -> Scenario {
    Scenario {
        seed: 834,
        nodes: 2,
        topology: Topology::Line,
        default_link: wire(),
        link_overrides: Vec::new(),
        schedule: [WRITER, READER]
            .into_iter()
            .map(|id| ScheduledEvent {
                at_ms: NEVER_MS,
                action: ScheduledAction::NodeLock { id },
            })
            .collect(),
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

fn send_text(recipient_hash: [u8; ADDRESS_LEN]) -> NodeCommand {
    NodeCommand::SendLxmf {
        send_id: "834".to_string(),
        recipient_hash,
        title: Vec::new(),
        content: b"read me".to_vec(),
        ttl_secs: None,
        reply_to: None,
        reply_quote: None,
        image: None,
        files: Vec::new(),
        channel_id_hex: None,
        rel_from_hex: None,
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

/// How the two find each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wire {
    /// Each announces its personal address.
    Announced,
    /// TASK-592, as the phones run: nobody announces; the pair holds a
    /// rendezvous secret and asks for a path to its address.
    Rendezvous,
    /// As [`Self::Rendezvous`], with the secure session the app raises for a
    /// chat up before the text, as the phones' texts all went over it.
    Secure,
}

/// The pair's rendezvous secret, the same bytes at both ends.
const SECRET: [u8; 32] = [0x5A; 32];

fn config(wire: Wire) -> Config {
    let mut c = Config::default();
    c.announce.personal = wire == Wire::Announced;
    c.announce.answers_permanent = wire == Wire::Announced;
    c
}

/// Each step of the chain as the test saw it.
#[derive(Debug)]
struct Chain {
    arrived: bool,
    cursor: Option<f64>,
    applied: Option<u64>,
    read_rows: usize,
}

async fn chain(wire_arm: Wire) -> Chain {
    let scenario = scenario();
    let config_fn = move |_: NodeId| config(wire_arm);
    let mut run = min_sim::spawn_scenario_by_bare_address(
        SpawnArgs {
            scenario: &scenario,
            config_fn: &config_fn,
        },
        0,
    )
    .expect("spawn");
    let writer = run.nodes[WRITER.0 as usize].dest_hash;
    let reader = run.nodes[READER.0 as usize].dest_hash;
    if wire_arm != Wire::Announced {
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

    if wire_arm == Wire::Secure {
        run.nodes[WRITER.0 as usize]
            .cmd_tx
            .send(NodeCommand::EstablishSecureSession { dest_hash: reader })
            .await
            .expect("writer alive");
        let up = wait_for(&mut run, TEXT_AT_MS, |node, ev| match ev {
            NodeEvent::SecureSessionEstablished { .. } if node == WRITER => Some(()),
            _ => None,
        })
        .await;
        println!("{wire_arm:?} step 0: the secure session is up: {up:?}");
    }
    sleep_until(&run, TEXT_AT_MS).await;
    run.nodes[WRITER.0 as usize]
        .cmd_tx
        .send(send_text(reader))
        .await
        .expect("writer alive");

    // Step 1: the text arrived.
    let arrived = wait_for(&mut run, TEXT_AT_MS + STEP_MS, |node, ev| match ev {
        NodeEvent::LxmfReceived {
            source_hash,
            timestamp,
            ..
        } if node == READER => Some((*source_hash, *timestamp)),
        _ => None,
    })
    .await;
    println!("{wire_arm:?} step 1: arrived {arrived:?}");
    if arrived.is_none() {
        run.shutdown().await;
        return Chain {
            arrived: false,
            cursor: None,
            applied: None,
            read_rows: 0,
        };
    }

    // Step 2: the chat comes on screen: `mark_chat_read`'s store half.
    let cursor = {
        let store = run.open_store(READER).expect("durable").expect("open");
        store.inbox_mark_peer_read(writer).expect("mark");
        store.inbox_max_lxmf_timestamp(writer).expect("cursor")
    };
    println!("{wire_arm:?} step 2: the reader's cursor for the writer's chat: {cursor:?}");
    let Some(read_to_f64) = cursor else {
        run.shutdown().await;
        return Chain {
            arrived: true,
            cursor: None,
            applied: None,
            read_rows: 0,
        };
    };

    // Step 3: the receipt goes and is applied by the writer.
    run.nodes[READER.0 as usize]
        .cmd_tx
        .send(NodeCommand::SendReadReceipt {
            peer_hash: writer,
            read_to_f64,
        })
        .await
        .expect("reader alive");
    let sent_ms = run.net.now_ms();
    let applied = wait_for(&mut run, sent_ms + STEP_MS, |node, ev| match ev {
        NodeEvent::ReadReceiptApplied { count, .. } if node == WRITER => Some(*count),
        _ => None,
    })
    .await;
    println!("{wire_arm:?} step 3: the writer applied {applied:?}");

    // Step 4: the writer's store holds the mark the UI reads on restart.
    let read_rows = {
        let store = run.open_store(WRITER).expect("durable").expect("open");
        let row = store
            .outbox_get_by_send_id("834")
            .expect("outbox")
            .expect("step 4: the writer's outbox holds its text");
        println!(
            "{wire_arm:?} step 4: the writer's row: stamp {:?}, read at {:?}",
            row.lxmf_timestamp_f64, row.read_at_ms
        );
        usize::from(row.read_at_ms.is_some())
    };
    run.shutdown().await;
    Chain {
        arrived: true,
        cursor: Some(read_to_f64),
        applied: applied.map(|(_, count)| count),
        read_rows,
    }
}

#[tokio::test(start_paused = true)]
async fn a_read_chat_ticks_the_writers_text() {
    for wire_arm in [Wire::Announced, Wire::Rendezvous, Wire::Secure] {
        let c = chain(wire_arm).await;
        println!("{wire_arm:?}: {c:?}");
        assert!(
            c.arrived,
            "{wire_arm:?} step 1: the text reaches the reader"
        );
        assert!(
            c.cursor.is_some(),
            "{wire_arm:?} step 2: the reader's inbox holds the writer's text"
        );
        assert_eq!(
            c.applied,
            Some(1),
            "{wire_arm:?} step 3: the receipt reaches the writer and marks its text"
        );
        assert_eq!(
            c.read_rows, 1,
            "{wire_arm:?} step 4: the writer's store marks its text read"
        );
    }
}
