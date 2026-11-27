// SPDX-License-Identifier: Apache-2.0
//! TASK-245 AC#2: a group copy to a member who stays away longer than
//! `PAIR_RESEND_HORIZON` (1 h) and `GROUP_CATCHUP_MAX_AGE_MS` (49 h) is kept
//! by a propagation node and reaches the member when they come back.
//!
//! **Scene.** Three nodes, full mesh, lossless: owner A (0), propagation node
//! N (1), member B (2). A uses N for offline copies; A and B know each other
//! (`known_peers`). A forms the group with B, B answers once (so the pair
//! A→B carries the next message), then B leaves, A sends one message, and B
//! comes back after `AWAY_MS`.
//!
//! **Pre-registered reading.**
//! * Main arm: A tells `GroupCopyStatus::OnNode` for B, and B gets the
//!   message after it is back. If B does not, the parked copy did not reach
//!   the node, the node did not deliver it, or B refused it on receive.
//! * Counterfactual arm, same scene, A has no node: A tells `Lost`, and B
//!   gets nothing. If B does get it, the scene measures some other path
//!   (a resend, a retry), not the parking.
//!
//! **Measured 2026-10-08**, each arm once, temporary patches in `node.rs`
//! (reverted):
//!
//! | arm                                          | B gets it | owner told       |
//! |----------------------------------------------|-----------|------------------|
//! | main                                         | yes       | `Sent`, `OnNode` |
//! | no node (this file)                          | no        | `Sent`, `Lost`   |
//! | parking off (`park_on_node` returns at once) | no        | `Sent`           |
//! | node copy aged by 49 h, not `PROP_TTL_MS`    | no        | `Sent`, `OnNode` |
//!
//! B got it 30 ms after it was back. An arm costs about 85 s of wall time
//! (50 h of virtual time); the two run in parallel.

use min_node::config::Config;
use min_node::{GroupCopy, NodeCommand, NodeEvent};
use min_sim::{load_scenario_str, spawn_scenario, NodeId, SimRun, SpawnArgs};
use std::time::Duration;

const OWNER: u32 = 0;
const MEMBER: u32 = 2;

const FORM_AT_MS: u64 = 20_000;
const ANSWER_AT_MS: u64 = 40_000;
const LEAVE_AT_MS: u64 = 60_000;
const SEND_AT_MS: u64 = 70_000;
/// Past `PAIR_RESEND_HORIZON` (1 h), when the owner forgets the copy, and
/// past `GROUP_CATCHUP_MAX_AGE_MS` (49 h), the age limit of a catch-up that
/// did not come from a node.
const AWAY_MS: u64 = 50 * 60 * 60 * 1000;
const BACK_AT_MS: u64 = LEAVE_AT_MS + AWAY_MS;
/// Time for B's announce to reach N and N to deliver.
const DELIVERY_SLACK_MS: u64 = 120_000;

const MESSAGE: &[u8] = b"while you were away";

fn scene_toml(with_node: bool) -> String {
    let clients = if with_node { "[0]" } else { "[]" };
    format!(
        r#"
schema_version = 1
name = "group_store_forward"
seed = 1
nodes = 3
duration_ms = {duration}

[topology]
kind = "full_mesh"

[link]
preset = "tcp_lan"

[workload]
kind = "none"

[propagation]
enabled = true
node = 1
clients = {clients}

[node_config]
known_peers = [[0, 2], [2, 0]]
personal_announce = true
answers_permanent = true

[[schedule]]
at_ms = {LEAVE_AT_MS}
action = "node_offline"
node = 2

[[schedule]]
at_ms = {BACK_AT_MS}
action = "node_online"
node = 2
"#,
        duration = BACK_AT_MS + 2 * DELIVERY_SLACK_MS,
    )
}

struct Scene {
    run: SimRun,
    log: Vec<(u32, u64, NodeEvent)>,
}

impl Scene {
    fn spawn(with_node: bool) -> Self {
        let loaded = load_scenario_str(&scene_toml(with_node)).expect("scene parses");
        let config_fn = |_id: NodeId| {
            let mut c = Config::default();
            min_sim::met_by_announce(&mut c);
            c.announce.self_interval_secs = 5;
            c
        };
        let run = spawn_scenario(SpawnArgs {
            scenario: &loaded.scenario,
            config_fn: &config_fn,
        })
        .expect("scene starts");
        Self {
            run,
            log: Vec::new(),
        }
    }

    async fn pump_until(&mut self, at_ms: u64) {
        let now = self.run.net.now_ms();
        if at_ms <= now {
            return;
        }
        let deadline = tokio::time::sleep(Duration::from_millis(at_ms - now));
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                _ = &mut deadline => break,
                ev = self.run.next_event() => match ev {
                    Some((who, at, ev)) => self.log.push((who.0, at, ev)),
                    None => break,
                },
            }
        }
    }

    async fn command(&self, node: u32, cmd: NodeCommand) {
        self.run.nodes[node as usize]
            .cmd_tx
            .send(cmd)
            .await
            .expect("node accepts commands");
    }

    fn dest(&self, node: u32) -> [u8; min_identity::ADDRESS_LEN] {
        self.run.nodes[node as usize].dest_hash
    }

    fn group_id(&self) -> Vec<u8> {
        self.log
            .iter()
            .find_map(|(who, _, ev)| match ev {
                NodeEvent::GroupCreated { group_id, .. } if *who == OWNER => Some(group_id.clone()),
                _ => None,
            })
            .expect("owner created the group")
    }

    fn copy_statuses(&self) -> Vec<GroupCopy> {
        let member = self.dest(MEMBER);
        self.log
            .iter()
            .filter_map(|(who, _, ev)| match ev {
                NodeEvent::GroupCopyStatus {
                    member_dest_hash,
                    status,
                    ..
                } if *who == OWNER && *member_dest_hash == member => Some(*status),
                _ => None,
            })
            .collect()
    }

    /// Virtual ms when B got the message, if it did.
    fn member_got_at(&self) -> Option<u64> {
        self.log.iter().find_map(|(who, at, ev)| match ev {
            NodeEvent::GroupMessageReceived { plaintext, .. }
                if *who == MEMBER && plaintext.ends_with(MESSAGE) =>
            {
                Some(*at)
            }
            _ => None,
        })
    }

    /// The whole scene; returns it for the arm's reading.
    async fn play(mut self) -> Self {
        self.pump_until(FORM_AT_MS).await;
        let initial_members = vec![self.dest(MEMBER)];
        self.command(
            OWNER,
            NodeCommand::CreateGroup {
                name: "away".into(),
                initial_members,
            },
        )
        .await;
        self.pump_until(ANSWER_AT_MS).await;
        assert!(
            self.log
                .iter()
                .any(|(who, _, ev)| *who == MEMBER && matches!(ev, NodeEvent::GroupCreated { .. })),
            "precondition: B did not join on a lossless link"
        );
        let group_id = self.group_id();
        self.command(
            MEMBER,
            NodeCommand::SendGroupMessage {
                send_id: "answer".into(),
                group_id: group_id.clone(),
                plaintext: b"here".to_vec(),
            },
        )
        .await;
        self.pump_until(SEND_AT_MS).await;
        self.command(
            OWNER,
            NodeCommand::SendGroupMessage {
                send_id: "away".into(),
                group_id,
                plaintext: MESSAGE.to_vec(),
            },
        )
        .await;
        self.pump_until(BACK_AT_MS).await;
        assert_eq!(
            self.member_got_at(),
            None,
            "precondition: B got the message while away"
        );
        self.pump_until(BACK_AT_MS + DELIVERY_SLACK_MS).await;
        self
    }
}

fn block_on_paused<T>(scene: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime")
        .block_on(scene)
}

#[test]
fn a_member_away_past_the_horizon_gets_the_copy_from_the_node() {
    let scene = block_on_paused(async { Scene::spawn(true).play().await });
    let statuses = scene.copy_statuses();
    let got_at = scene.member_got_at();
    assert!(
        got_at.is_some_and(|at| at >= BACK_AT_MS),
        "B back at {BACK_AT_MS} ms did not get the message: got at {got_at:?}, \
         owner told {statuses:?}"
    );
    assert!(
        statuses.contains(&GroupCopy::OnNode),
        "B got the message, but not by a parked copy: {statuses:?}"
    );
    assert_eq!(
        scene.run.nodes[MEMBER as usize]
            .metrics
            .snapshot()
            .group_catchup_past_dedup,
        1,
        "B took the copy past the 49 h limit, so the counter tells it"
    );
}

#[test]
fn without_a_node_the_member_away_past_the_horizon_gets_nothing() {
    let scene = block_on_paused(async { Scene::spawn(false).play().await });
    let statuses = scene.copy_statuses();
    assert!(
        statuses.contains(&GroupCopy::Lost),
        "with no node the parked copy is lost: {statuses:?}"
    );
    assert_eq!(
        scene.member_got_at(),
        None,
        "B got the message with no node: the scene measures another path"
    );
}
