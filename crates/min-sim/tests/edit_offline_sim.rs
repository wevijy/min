// SPDX-License-Identifier: Apache-2.0
//! TASK-432: an edit reaches an offline peer the way the message did,
//! through the storage node, and survives the sender's restart.
//!
//! Scene: A(0) sender, C(1) propagation node, B(2) recipient, on a line
//! 0—1—2 where C is not a relay, so nothing reaches B but through C. B is
//! offline when A sends; the message waits out the establish window and goes
//! to C as an offline envelope. A then edits it and restarts at once, so the
//! edit has only what A's store kept; B comes back and takes what C holds.
//!
//! Instruments: A's `StoredOnNode` receipts by send id (the node accepted
//! that row's envelope), and B's inbox row at the end, read from its store.
//! The control arm sends the same message and edits nothing: B must hold it
//! unedited, which shows the message itself came through C.

use std::time::Duration;

use min_node::config::Config;
use min_node::events::SendStatus;
use min_node::NodeEvent;
use min_sim::{
    spawn_scenario_by_bare_address, KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId,
    PropagationRoles, Scenario, ScheduledAction, ScheduledEvent, SpawnArgs, Topology, Workload,
    EDITED_PREFIX,
};

const A: NodeId = NodeId(0);
const C: NodeId = NodeId(1);
const B: NodeId = NodeId(2);

const SEND_AT_MS: u64 = 10_000;
/// The message is on C by then: the establish window is 30 s.
const EDIT_AT_MS: u64 = 120_000;
/// Before the edit's first resend, so nothing of it is left in memory.
const RESTART_AT_MS: u64 = 121_000;
const BACK_AT_MS: u64 = 300_000;
/// Virtual time watched: B back and served, with room to spare.
const WATCH: Duration = Duration::from_secs(600);

fn config(id: NodeId) -> Config {
    let mut c = Config::default();
    min_sim::met_by_announce(&mut c);
    c.announce.self_interval_secs = 2;
    if id == C {
        c.propagation.file_disk_reserve_bytes = 0;
    }
    c
}

fn wired_link() -> LinkModel {
    LinkModel {
        latency_ms: 10,
        bandwidth_bps: 10_000_000,
        loss: LossModel::Uniform { p: 0.0 },
        dup_p: 0.0,
        reorder_p: 0.0,
        mtu: 65_536,
        mtu_policy: MtuPolicy::Drop,
    }
}

/// What the scene ended with.
#[derive(Debug, Default)]
struct Outcome {
    /// The message's envelopes C accepted from A.
    message_on_node: u32,
    /// The edit's envelopes C accepted from A.
    edit_on_node: u32,
    /// Rows in B's inbox at the end.
    at_b: usize,
    /// The edited text of B's row, if any.
    edit_at_b: Option<String>,
}

async fn run_scene(edit: bool) -> Outcome {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let at = |at_ms, action| ScheduledEvent { at_ms, action };
    // The control's "edit" is B's of a chat where B sent nothing: skipped,
    // and the store kinds are the same in both arms.
    let (who, to) = if edit { (A, B) } else { (B, A) };
    let schedule = vec![
        at(1_000, ScheduledAction::NodeOffline { id: B }),
        at(
            SEND_AT_MS,
            ScheduledAction::Send {
                who: A,
                to: B,
                payload_bytes: 128,
            },
        ),
        at(EDIT_AT_MS, ScheduledAction::EditLastSent { who, to }),
        at(
            RESTART_AT_MS,
            ScheduledAction::NodeRestart {
                id: A,
                forget_pairs: false,
                forget_prekeys: false,
                backup_prekeys: false,
                restore_prekeys: false,
            },
        ),
        at(BACK_AT_MS, ScheduledAction::NodeOnline { id: B }),
    ];
    let scenario = Scenario {
        seed: 432,
        nodes: 3,
        topology: Topology::Line,
        default_link: wired_link(),
        link_overrides: Vec::new(),
        schedule,
        medium: None,
        propagation: Some(PropagationRoles::single(C, vec![A])),
        known_peers: vec![KnownPeer { who: A, peer: B }, KnownPeer { who: B, peer: A }],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    };
    // TASK-594: the node hands this mail over when the recipient announces,
    // which it can do only for mail filed under the recipient's address:
    // the contact is made by a bare address. Mail of a pair with a meeting
    // secret lies in a mailbox and is collected (`propagation_sim`).
    let mut run = spawn_scenario_by_bare_address(
        SpawnArgs {
            scenario: &scenario,
            config_fn: &config,
        },
        0,
    )
    .expect("spawn");
    let mut outcome = Outcome::default();
    let watch = async {
        while let Some((node, _, ev)) = run.next_event().await {
            if let NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::StoredOnNode,
            } = ev
            {
                assert_eq!(node, A, "only the sender uploads");
                if send_id.starts_with("edit:") {
                    outcome.edit_on_node += 1;
                } else {
                    outcome.message_on_node += 1;
                }
            }
        }
    };
    let _ = tokio::time::timeout(WATCH, watch).await;
    // A is B's only correspondent in the scene.
    let store = run.open_store(B).expect("durable").expect("open");
    let inbox = store.inbox_list(100).expect("inbox");
    outcome.at_b = inbox.len();
    outcome.edit_at_b = inbox
        .iter()
        .find_map(|r| r.edit_content.as_deref())
        .map(|e| String::from_utf8_lossy(e).into_owned());
    drop(store);
    run.shutdown().await;
    outcome
}

/// Main arm: the message and then the edit go onto C, the edit from A's
/// store after its restart; B comes back and holds the edited message.
#[tokio::test(start_paused = true)]
async fn an_edit_follows_the_message_through_the_node_across_a_restart() {
    let outcome = run_scene(true).await;
    assert_eq!(outcome.message_on_node, 1, "{outcome:?}");
    assert_eq!(outcome.edit_on_node, 1, "{outcome:?}");
    assert_eq!(outcome.at_b, 1, "{outcome:?}");
    assert!(
        outcome
            .edit_at_b
            .as_deref()
            .is_some_and(|e| e.starts_with(EDITED_PREFIX)),
        "the edit reached B: {outcome:?}"
    );
}

/// Control: the same message, no edit. B holds it unedited, so it came
/// through C.
#[tokio::test(start_paused = true)]
async fn without_an_edit_the_message_reaches_the_peer_through_the_node() {
    let outcome = run_scene(false).await;
    assert_eq!(outcome.message_on_node, 1, "{outcome:?}");
    assert_eq!(outcome.edit_on_node, 0, "{outcome:?}");
    assert_eq!(outcome.at_b, 1, "the message reached B: {outcome:?}");
    assert_eq!(outcome.edit_at_b, None, "{outcome:?}");
}
