// SPDX-License-Identifier: Apache-2.0
//! TASK-245 AC#2: a group copy to a member who stays away longer than
//! `PAIR_RESEND_HORIZON` (1 h) and `GROUP_CATCHUP_MAX_AGE_MS` (49 h) is kept
//! by a propagation node and reaches the member when they come back.
//!
//! **Scene.** Three nodes, full mesh, lossless: owner A (0), propagation node
//! N (1), member B (2). A uses N for offline copies and B pulls its mail
//! from N (TASK-798: before it, only A was N's client and N pushed the copy
//! to B's permanent address); A and B know each other (`known_peers`). A
//! forms the group with B, B answers once (so the pair A→B carries the next
//! message), then B leaves, A sends one message, and B comes back after
//! `AWAY_MS`.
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
//! B got it 30 ms after it was back (TASK-798: N pushed it then; now B
//! pulls it by its own sync, which its neighbours' return starts at once,
//! TASK-818). An arm costs about 85 s of wall time
//! (50 h of virtual time); the two run in parallel.

use min_node::config::Config;
use min_node::sync_debt::{SYNC_RETRY_BASE, SYNC_RETRY_MAX};
use min_node::{GroupCopy, NodeCommand, NodeEvent};
use min_sim::{load_scenario_str, spawn_scenario, NodeId, SimRun, SpawnArgs};
use std::time::Duration;

const OWNER: u32 = 0;
const NODE: u32 = 1;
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
/// TASK-798: B pulls the copy by its own sync. Its syncs failed all the time
/// it was away, so their pause grew to `SYNC_RETRY_MAX`; before TASK-818 the
/// next one came that much after it was back at most (measured: 703 s,
/// seeds 1, 2, 3). The scene still waits that long, so a late pull reads as
/// late, not as lost.
const PULL_SLACK_MS: u64 = SYNC_RETRY_MAX.as_millis() as u64 + DELIVERY_SLACK_MS;

const MESSAGE: &[u8] = b"while you were away";

/// `by_announce`: the world before cards (`met_by_announce`), where B
/// answers on its permanent address; otherwise A and B met by card only and
/// B is hidden, its mail filed under the pair's mailbox (TASK-798).
///
/// `blip`: B is also back for a moment before its return, `(ms before
/// BACK_AT_MS, ms online)` (TASK-818 probe).
fn scene_toml(with_node: bool, by_announce: bool, seed: u64, blip: Option<(u64, u64)>) -> String {
    // TASK-798: B uses the node too. The parked copy lies under the pair's
    // mailbox, which only B can name, so B takes it by its own sync; the
    // node no longer pushes it to B's permanent address.
    let clients = if with_node { "[0, 2]" } else { "[]" };
    let world = if by_announce {
        "personal_announce = true\nanswers_permanent = true"
    } else {
        "personal_announce = false\nanswers_permanent = false"
    };
    let blip = blip.map_or(String::new(), |(before, online)| {
        let on = BACK_AT_MS - before;
        format!(
            "[[schedule]]\nat_ms = {on}\naction = \"node_online\"\nnode = 2\n\n\
             [[schedule]]\nat_ms = {off}\naction = \"node_offline\"\nnode = 2\n",
            off = on + online
        )
    });
    format!(
        r#"
schema_version = 1
name = "group_store_forward"
seed = {seed}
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
{world}

[[schedule]]
at_ms = {LEAVE_AT_MS}
action = "node_offline"
node = 2

{blip}
[[schedule]]
at_ms = {BACK_AT_MS}
action = "node_online"
node = 2
"#,
        duration = BACK_AT_MS + PULL_SLACK_MS + DELIVERY_SLACK_MS,
    )
}

struct Scene {
    run: SimRun,
    log: Vec<(u32, u64, NodeEvent)>,
}

impl Scene {
    fn spawn(with_node: bool) -> Self {
        Self::spawn_with(with_node, true)
    }

    fn spawn_with(with_node: bool, by_announce: bool) -> Self {
        Self::spawn_seeded(with_node, by_announce, 1, None)
    }

    fn spawn_seeded(
        with_node: bool,
        by_announce: bool,
        seed: u64,
        blip: Option<(u64, u64)>,
    ) -> Self {
        let loaded = load_scenario_str(&scene_toml(with_node, by_announce, seed, blip))
            .expect("scene parses");
        let config_fn = |_id: NodeId| {
            let mut c = Config::default();
            if by_announce {
                min_sim::met_by_announce(&mut c);
            }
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
        self.pump_until(BACK_AT_MS + PULL_SLACK_MS).await;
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

/// The storage node's upgrades that proved the owner's own address, after
/// the owner's message went (virtual ms).
fn node_named_owner(scene: &Scene) -> Vec<u64> {
    let owner = scene.dest(OWNER);
    scene
        .log
        .iter()
        .filter_map(|(who, at, ev)| match ev {
            NodeEvent::LinkPqUpgraded { peer, .. }
                if *who == NODE && *at >= SEND_AT_MS && *peer == owner =>
            {
                Some(*at)
            }
            _ => None,
        })
        .collect()
}

/// TASK-798: the same scene in the world of cards. B is hidden: it answers
/// only on the pair's addresses and pulls only the pair's mailbox. The copy
/// parked for it goes to the node filed under the mailbox, on a Link that
/// does not name A, and B takes it from the mailbox when it is back.
///
/// Pre-registered (seed 1, measured before the cure, `explore`): the copy
/// went `OnNode` at 100 s on a Link whose upgrade proved A's address to the
/// node (100.03 s), the node stored 1 envelope, and B never got it: it was
/// filed under B's permanent address, which hidden B does not pull. After:
/// no upgrade at the node proves A after the send, and B gets the message
/// after it is back.
///
/// TASK-818: and gets it within `SYNC_RETRY_BASE` of being back. Measured
/// before the cure, seeds 1, 2 and 3 alike: 703.5 s, the pause its failed
/// syncs had grown to while it was away; the neighbours that came back at
/// +0 ms did not start the owed sync.
#[test]
fn a_hidden_member_pulls_the_parked_copy_from_its_mailbox() {
    let scene = block_on_paused(async { Scene::spawn_with(true, false).play().await });
    let statuses = scene.copy_statuses();
    let got_at = scene.member_got_at();
    let named = node_named_owner(&scene);
    let seen =
        format!("owner told {statuses:?}; B got it at {got_at:?}; node named A at {named:?}");
    assert!(
        statuses.contains(&GroupCopy::OnNode),
        "control: the copy was not parked on the node: {seen}"
    );
    assert!(
        named.is_empty(),
        "the parking upload proved A to the node: {seen}"
    );
    assert!(
        got_at.is_some_and(|at| at >= BACK_AT_MS),
        "hidden B back at {BACK_AT_MS} ms did not get the parked copy: {seen}"
    );
    assert!(
        got_at.is_some_and(|at| at < BACK_AT_MS + SYNC_RETRY_BASE.as_millis() as u64),
        "hidden B back at {BACK_AT_MS} ms waited out its pause for the copy: {seen}"
    );
}

/// TASK-818 AC#1 probe (`SEEDS=1,2,3`): when hidden B gets the copy after it is back, and what B
/// heard after it was back (neighbours, the node's announces, its syncs). `BLIP=before_ms,online_ms`:
/// B is also back for a moment that long before its return (the price of the rework: a neighbour
/// moves an attempt up once per `NEIGHBOUR_HASTEN_EVERY`).
#[test]
#[ignore = "measurement, run by hand"]
#[allow(clippy::print_stdout)]
fn explore_return_delay() {
    let seeds: Vec<u64> = std::env::var("SEEDS")
        .unwrap_or_else(|_| "1,2,3".into())
        .split(',')
        .map(|s| s.parse().expect("seed"))
        .collect();
    let blip: Option<(u64, u64)> = std::env::var("BLIP").ok().map(|v| {
        let (before, online) = v.split_once(',').expect("BLIP=before_ms,online_ms");
        (
            before.parse().expect("before_ms"),
            online.parse().expect("online_ms"),
        )
    });
    let handles: Vec<_> = seeds
        .into_iter()
        .map(|seed| {
            std::thread::spawn(move || {
                let scene = block_on_paused(async {
                    Scene::spawn_seeded(true, false, seed, blip).play().await
                });
                let node = scene.dest(NODE);
                let mut lines = Vec::new();
                for (who, at, ev) in &scene.log {
                    // From one pause at the ceiling before B was first back.
                    let back = blip.map_or(BACK_AT_MS, |(before, _)| BACK_AT_MS - before);
                    if *who != MEMBER || *at + (SYNC_RETRY_MAX.as_millis() as u64) < back {
                        continue;
                    }
                    let what = match ev {
                        NodeEvent::PeerConnected { addr } => format!("PeerConnected {addr:?}"),
                        NodeEvent::PeerDisconnected { addr } => {
                            format!("PeerDisconnected {addr:?}")
                        }
                        NodeEvent::AnnounceReceived {
                            destination_hash, ..
                        } if *destination_hash == node && *at >= BACK_AT_MS => {
                            "node announce".to_string()
                        }
                        NodeEvent::PropagationSyncState { status } => format!("sync {status:?}"),
                        _ => continue,
                    };
                    let rel = *at as i64 - BACK_AT_MS as i64;
                    lines.push(format!("  B @ {rel:+} ms: {what}"));
                }
                let got = scene
                    .member_got_at()
                    .map(|at| at as i64 - BACK_AT_MS as i64);
                (seed, got, lines)
            })
        })
        .collect();
    for h in handles {
        let (seed, got, lines) = h.join().expect("scene thread");
        println!("SEED {seed}: B got the copy {got:?} ms after it was back");
        for l in lines {
            println!("{l}");
        }
    }
}
