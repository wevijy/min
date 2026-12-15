// SPDX-License-Identifier: Apache-2.0
//! TASK-771: a message that carries only a file reference (no caption, as
//! `min run`'s `/file` sends it) is confirmed to its sender like a text, and
//! the sender stops sending it again.
//!
//! Emulator, 2026-12-15 (`target/gate-logs/an756/pc-node.log`): the text got
//! its ACK, the two file messages stayed "waiting for the peer" and went out
//! again every 30–70 s, while the phone logged `duplicate incoming … (link/
//! resource)` for each copy.
//!
//! Scene: two nodes on one wire that know each other. Node 0 sends node 1 a
//! file message, then a text (the control). The measure is the sender's
//! `Delivered` for each, the file row's attempts once the scene is over, and
//! the copies the recipient took. A second arm loses the first ACK, so the
//! recipient takes a copy, which must be confirmed too.
//!
//! Cause: the receiver queued the ACK only for a body with text
//! (`node/app_recv.rs`, `ingest_secure_app_body`); before the cure both arms
//! end with the file row in flight after 4 tries and 3 copies taken.

#![allow(clippy::print_stdout)]

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::Duration;

use min_node::config::Config;
use min_node::events::SendStatus;
use min_node::NodeEvent;
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, PktCtx, Scenario,
    ScheduledAction, ScheduledEvent, SpawnArgs, Topology, Workload,
};

/// The moment the file goes: announces have converged by then.
const FILE_AT_MS: u64 = 15_000;
/// The control text goes after the file, on the same session.
const TEXT_AT_MS: u64 = 20_000;
/// The scene's file, the size of the emulator's clip.
const FILE_BYTES: u64 = 40 * 1024;
/// How long the scene runs: past several of the sender's ACK windows, so an
/// unconfirmed row has been sent again by its end.
const SCENE: Duration = Duration::from_secs(240);

fn config() -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = 1;
    c.outbox.tick_interval_secs = 1;
    c
}

fn scenario() -> Scenario {
    let (from, to) = (NodeId(0), NodeId(1));
    Scenario {
        seed: 771,
        nodes: 2,
        topology: Topology::Line,
        default_link: LinkModel {
            latency_ms: 10,
            bandwidth_bps: 10_000_000,
            loss: LossModel::Uniform { p: 0.0 },
            dup_p: 0.0,
            reorder_p: 0.0,
            mtu: 65_536,
            mtu_policy: MtuPolicy::Drop,
        },
        link_overrides: Vec::new(),
        schedule: vec![
            ScheduledEvent {
                at_ms: FILE_AT_MS,
                action: ScheduledAction::SendFile {
                    who: from,
                    to,
                    bytes: FILE_BYTES,
                },
            },
            ScheduledEvent {
                at_ms: TEXT_AT_MS,
                action: ScheduledAction::Send {
                    who: from,
                    to,
                    payload_bytes: 64,
                },
            },
        ],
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
    }
}

/// One message of the sender: its send_id, the scene's ms of its
/// `Delivered` (`None` when there was none), and its outbox row's
/// `(status, attempts)` at the end.
type Row = (
    String,
    Option<u64>,
    Option<(min_store::outbox::Status, u32)>,
);

/// What one scene measured.
#[derive(Debug)]
struct Seen {
    /// Per message of the sender.
    rows: Vec<Row>,
    /// How many times the recipient was told of a new message.
    received: u32,
    /// Packets the network lost: the drop hook's, on a lossless wire.
    lost: u64,
    /// Copies the recipient took as duplicates of a message it holds.
    duplicates: u64,
}

impl Seen {
    fn row(&self, prefix: &str) -> Option<&Row> {
        self.rows.iter().find(|(id, _, _)| id.starts_with(prefix))
    }

    fn confirmed(&self, prefix: &str) -> bool {
        self.row(prefix).is_some_and(|(_, at, _)| at.is_some())
    }

    fn attempts(&self, prefix: &str) -> Option<u32> {
        self.row(prefix)
            .and_then(|(_, _, row)| row.as_ref().map(|(_, attempts)| *attempts))
    }
}

/// Run the scene. `lose_first_ack`: the first secure-session frame to the
/// sender after its file message left is lost, which is the recipient's ACK
/// of it, so the sender sends the message again and the recipient takes a
/// copy.
async fn run_scene(lose_first_ack: bool) -> Seen {
    let scenario = scenario();
    let config_fn = |_: NodeId| config();
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    let mut delivered: HashMap<String, Option<u64>> = HashMap::new();
    let mut received = 0u32;
    let drive = async {
        while let Some((node, at_ms, ev)) = run.next_event().await {
            match ev {
                NodeEvent::SendReceipt { send_id, status } if node == NodeId(0) => {
                    let at = delivered.entry(send_id).or_insert(None);
                    if matches!(status, SendStatus::Delivered { .. }) && at.is_none() {
                        *at = Some(at_ms);
                    }
                }
                NodeEvent::LxmfReceived { .. } if node == NodeId(1) => {
                    // The file message is the first the recipient takes; its
                    // ACK is the next secure-session frame back.
                    if lose_first_ack && received == 0 {
                        run.net.drop_pkts_to_with_ctx(NodeId(0), PktCtx::Ratchet, 1);
                    }
                    received += 1;
                }
                _ => {}
            }
        }
    };
    // The scene ends by its clock, not by an event: the measure is what the
    // sender did over the whole of it.
    let _ = tokio::time::timeout(SCENE, drive).await;

    let sender = run.open_store(NodeId(0)).expect("durable").expect("open");
    let rows = delivered
        .iter()
        .map(|(id, at)| {
            let row = sender.outbox_get_by_send_id(id).unwrap();
            (id.clone(), *at, row.map(|r| (r.status, r.attempts)))
        })
        .collect();
    let lost = run.net.report().lost;
    let duplicates = run.nodes[1]
        .metrics
        .lxmf_duplicate_received
        .load(Ordering::Relaxed);
    run.shutdown().await;
    let seen = Seen {
        rows,
        received,
        lost,
        duplicates,
    };
    println!("lose_first_ack={lose_first_ack}: {seen:?}");
    seen
}

#[tokio::test(start_paused = true)]
async fn a_file_message_is_confirmed_and_not_sent_again() {
    let seen = run_scene(false).await;
    assert_eq!(
        seen.received, 2,
        "control: the recipient got both messages once"
    );
    assert!(
        seen.confirmed("s-"),
        "control: the text is confirmed: {seen:?}"
    );
    assert!(
        seen.confirmed("f-"),
        "the file message is confirmed to its sender: {seen:?}"
    );
    // Confirmed at the first try, it is not sent again, as the text is not
    // (before the cure: still in flight after 4 tries).
    assert_eq!(seen.attempts("s-"), Some(1), "control: the text went once");
    assert_eq!(
        seen.attempts("f-"),
        Some(1),
        "the file message went once: {seen:?}"
    );
    assert_eq!(
        seen.duplicates, 0,
        "no copy reached the recipient: {seen:?}"
    );
}

/// AC#2: the first ACK is lost, the sender sends the file message again, and
/// the recipient's copy is a duplicate: it is proved all the same, so the
/// sender stops at it.
#[tokio::test(start_paused = true)]
async fn a_copy_of_a_file_message_is_confirmed() {
    let seen = run_scene(true).await;
    assert_eq!(
        seen.lost, 1,
        "control: the hook lost exactly one frame: {seen:?}"
    );
    assert_eq!(seen.received, 2, "control: the copy is not shown again");
    assert!(
        seen.confirmed("s-"),
        "control: the text is confirmed: {seen:?}"
    );
    assert!(
        seen.confirmed("f-"),
        "the copy of the file message is confirmed: {seen:?}"
    );
    assert_eq!(
        seen.duplicates, 1,
        "the ACK of the first copy was lost, the second copy was proved: {seen:?}"
    );
}
