//! `OUTSTANDING-RETRY-TICK-NEVER-EXECUTED`: the group fan-out retry arm of
//! `node_loop` (`tick_outstanding` → re-send) driven end to end, per consumer.
//!
//! **Why here and not in `min-node/tests`.** `OUTSTANDING_RETRY_MIN_MS` is a
//! minute on the node's clock; the loopback-TCP scenes run on real clocks and
//! never reach it. The simulator already runs real `node_loop`s under
//! `Clock::virtual_paused`, so a minute costs nothing here.
//!
//! **Scene.** Full mesh on a lossless link with a one-second hop
//! (`LINK_LATENCY_MS`), peers pre-acquainted (`known_peers`) so that the first
//! contact does not pull PQ bundles. That keeps the group handshake a strict
//! three-hop ladder — `kp_req` at `t`, `kp_resp` at `t+L`, add-burst at `t+2L`.
//! `SimNet::drop_first_pkt_with_ctx(Lxmf)` loses exactly the first frame of the
//! fan-out under test: armed half a hop before the burst leaves (Welcome), or
//! right before the command on a quiet network (Commit, RoleChange). Every
//! scene asserts `lost == 1`, so a hook that fired on something else is visible.
//!
//! **Pre-registered reading, every scene.**
//! * Checkpoint at `first_send + OUTSTANDING_RETRY_MIN_MS - 1`: the recipient
//!   has NOT got the change. If it has, the drop missed or some other path
//!   recovered it — the scene then proves nothing about the retry.
//! * Deadline one retry-tick period later: the recipient HAS got it, and not
//!   earlier than `first_send + OUTSTANDING_RETRY_MIN_MS`. If not — the retry
//!   did not deliver.
//!
//! **Measured 2026-09-13** with a temporary probe in `node.rs` (reverted).
//! Before this file the re-send branch ran in 2 of 2296 workspace tests, both
//! in `group_scene.rs`, only through the add-burst branch, and no assertion
//! there depends on it; the RoleChange re-send ran in none. Arms over the five
//! scenes below, each run once:
//!
//! | arm (temporary patch)                        | green | re-sends |
//! |----------------------------------------------|-------|----------|
//! | none                                         | 4 / 5 | 7        |
//! | retries dropped after `tick_outstanding`     | 0 / 5 | 0        |
//! | RoleChange retry signed with a fresh ts      | 3 / 5 | 7        |
//! | retry never pairs into the add-burst         | 5 / 5 | 7        |
//!
//! Red in the first row: the ignored scene at the bottom. The fresh-ts row adds
//! exactly one red, `role_change_retry_keeps_its_original_ts`.

use min_node::config::Config;
use min_node::group_session::OUTSTANDING_RETRY_MIN_MS;
use min_node::{NodeCommand, NodeEvent};
use min_sim::{load_scenario_str, spawn_scenario, NodeId, PktCtx, SimRun, SpawnArgs};
use std::time::Duration;

/// One hop of the scene's link. A whole second, so that "after `kp_resp`
/// left, before the burst leaves" is a window rather than an instant.
const LINK_LATENCY_MS: u64 = 1_000;
/// Period of `group_pending_tick` in `node_loop` (`node.rs`, a literal there).
/// A retry that became eligible fires at most one period later.
const RETRY_TICK_PERIOD_MS: u64 = 60_000;
/// Group formation starts once announces have run a few rounds.
const FORM_AT_MS: u64 = 20_000;
/// A member speaks once so the owner acks the formation fan-out
/// (`ack_outstanding_for_group`); otherwise formation Welcomes would retry
/// alongside the frame under test.
const ACK_AT_MS: u64 = 30_000;
/// The action whose fan-out is dropped. The network is quiet by then.
const ACT_AT_MS: u64 = 50_000;
/// Slack for one delivery after the retry tick.
const DELIVERY_SLACK_MS: u64 = 5 * LINK_LATENCY_MS;
/// Role wire bytes (`Role::to_u8`).
const ROLE_ADMIN: u8 = 1;
const ROLE_MEMBER: u8 = 2;

const OWNER: u32 = 0;

fn retry_min_ms() -> u64 {
    u64::try_from(OUTSTANDING_RETRY_MIN_MS).expect("retry interval is positive")
}

fn scene_toml(nodes: u32) -> String {
    let pairs: Vec<String> = (0..nodes)
        .flat_map(|a| {
            (0..nodes)
                .filter(move |b| *b != a)
                .map(move |b| format!("[{a}, {b}]"))
        })
        .collect();
    format!(
        r#"
schema_version = 1
name = "outstanding_retry"
seed = 1
nodes = {nodes}
duration_ms = 600000

[topology]
kind = "full_mesh"

[link]
preset = "tcp_lan"
latency_ms = {LINK_LATENCY_MS}

[workload]
kind = "none"

[node_config]
known_peers = [{}]
"#,
        pairs.join(", ")
    )
}

struct Scene {
    run: SimRun,
    /// `(node, virtual ms, event)` for everything the nodes emitted.
    log: Vec<(u32, u64, NodeEvent)>,
}

impl Scene {
    fn spawn(nodes: u32) -> Self {
        let loaded = load_scenario_str(&scene_toml(nodes)).expect("scene parses");
        let config_fn = |_id: NodeId| {
            let mut c = Config::default();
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

    /// Drain events until virtual time reaches `at_ms`.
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

    fn first_at(&self, node: u32, pick: impl Fn(&NodeEvent) -> bool) -> Option<u64> {
        self.log
            .iter()
            .find(|(who, _, ev)| *who == node && pick(ev))
            .map(|(_, at, _)| *at)
    }

    fn count_since(&self, node: u32, since_ms: u64, pick: impl Fn(&NodeEvent) -> bool) -> usize {
        self.log
            .iter()
            .filter(|(who, at, ev)| *who == node && *at >= since_ms && pick(ev))
            .count()
    }

    fn joined_at(&self, node: u32) -> Option<u64> {
        self.first_at(node, |ev| matches!(ev, NodeEvent::GroupCreated { .. }))
    }

    fn lost(&self) -> u64 {
        self.run.net.report().lost
    }

    fn lxmf_tx(&self) -> u64 {
        self.run
            .net
            .report()
            .tx_by_ctx
            .get(&PktCtx::Lxmf)
            .copied()
            .unwrap_or(0)
    }

    /// Owner creates the group with `members`, one member speaks so the owner
    /// acks the formation fan-out. Returns the group id.
    async fn form_group_and_ack(&mut self, members: &[u32]) -> Vec<u8> {
        self.pump_until(FORM_AT_MS).await;
        let initial_members = members.iter().map(|m| self.dest(*m)).collect();
        self.command(
            OWNER,
            NodeCommand::CreateGroup {
                name: "retry".into(),
                initial_members,
            },
        )
        .await;
        self.pump_until(ACK_AT_MS).await;
        for m in members {
            assert!(
                self.joined_at(*m).is_some(),
                "precondition: member {m} did not join on a lossless link: {:?}",
                self.log
            );
        }
        let group_id = self.group_id();
        self.command(
            members[0],
            NodeCommand::SendGroupMessage {
                send_id: "ack".into(),
                group_id: group_id.clone(),
                plaintext: b"ack".to_vec(),
            },
        )
        .await;
        self.pump_until(ACT_AT_MS).await;
        assert!(
            self.first_at(OWNER, |ev| matches!(
                ev,
                NodeEvent::GroupMessageReceived { .. }
            ))
            .is_some(),
            "precondition: owner never decrypted the ack message, formation fan-out stays queued"
        );
        group_id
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
}

fn block_on_paused<T>(scene: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime")
        .block_on(scene)
}

/// Shared two-checkpoint reading. `got_at` is when the recipient got the
/// change, `first_send_ms` when the owner put the dropped frame on the air.
fn assert_recovered_by_retry(
    what: &str,
    first_send_ms: u64,
    before_retry: Option<u64>,
    got_at: Option<u64>,
) {
    assert_eq!(
        before_retry, None,
        "{what}: recipient got it before the retry could fire (first send at \
         {first_send_ms} ms) — the drop missed or another path recovered it"
    );
    let got_at = got_at.unwrap_or_else(|| {
        panic!("{what}: recipient never got it after the retry tick (first send at {first_send_ms} ms)")
    });
    assert!(
        got_at >= first_send_ms + retry_min_ms(),
        "{what}: got at {got_at} ms, earlier than a retry is allowed"
    );
}

/// Welcome consumer, plain-Welcome branch: a group with no existing members,
/// so the retry has no Commit to pair with and goes out as `build_mls_welcome_anchored`.
#[test]
fn lost_welcome_is_delivered_by_the_retry() {
    block_on_paused(async {
        let member = 1;
        let mut scene = Scene::spawn(2);
        scene.pump_until(ACT_AT_MS).await;
        let initial_members = vec![scene.dest(member)];
        scene
            .command(
                OWNER,
                NodeCommand::CreateGroup {
                    name: "retry".into(),
                    initial_members,
                },
            )
            .await;
        // `kp_resp` left at +L, the burst leaves at +2L.
        scene.pump_until(ACT_AT_MS + LINK_LATENCY_MS * 3 / 2).await;
        scene.run.net.drop_first_pkt_with_ctx(PktCtx::Lxmf);
        scene.pump_until(ACT_AT_MS + 4 * LINK_LATENCY_MS).await;
        let burst_at = scene
            .first_at(OWNER, |ev| matches!(ev, NodeEvent::GroupMemberAdded { .. }))
            .expect("owner processed kp_resp and sent the Welcome");
        assert_eq!(scene.lost(), 1, "the hook dropped exactly one frame");

        scene.pump_until(burst_at + retry_min_ms() - 1).await;
        let before_retry = scene.joined_at(member);
        scene
            .pump_until(burst_at + retry_min_ms() + RETRY_TICK_PERIOD_MS + DELIVERY_SLACK_MS)
            .await;
        assert_recovered_by_retry("Welcome", burst_at, before_retry, scene.joined_at(member));
    });
}

/// Commit consumer, plain-Commit branch: removal commits the remaining member
/// with no Welcome in the same queue.
#[test]
fn lost_commit_is_applied_after_the_retry() {
    block_on_paused(async {
        let (remaining, removed) = (1, 2);
        let mut scene = Scene::spawn(3);
        let group_id = scene.form_group_and_ack(&[remaining, removed]).await;
        let lost_before = scene.lost();

        // Owner's broadcast reaches peers in connect order (1, then 2), so the
        // first Lxmf delivery after arming is the commit's first fragment to 1.
        scene.run.net.drop_first_pkt_with_ctx(PktCtx::Lxmf);
        let member_dest_hash = scene.dest(removed);
        scene
            .command(
                OWNER,
                NodeCommand::RemoveGroupMember {
                    group_id,
                    member_dest_hash,
                },
            )
            .await;
        scene.pump_until(ACT_AT_MS + 4 * LINK_LATENCY_MS).await;
        let (sent_at, epoch) = scene
            .log
            .iter()
            .find_map(|(who, at, ev)| match ev {
                NodeEvent::GroupMemberRemoved { new_epoch, .. } if *who == OWNER => {
                    Some((*at, *new_epoch))
                }
                _ => None,
            })
            .expect("owner removed the member and fanned out the commit");
        assert_eq!(
            scene.lost() - lost_before,
            1,
            "the hook dropped exactly one frame"
        );
        let applied = |ev: &NodeEvent| matches!(ev, NodeEvent::GroupCommitApplied { new_epoch, .. } if *new_epoch == epoch);

        scene.pump_until(sent_at + retry_min_ms() - 1).await;
        let before_retry = scene.first_at(remaining, applied);
        scene
            .pump_until(sent_at + retry_min_ms() + RETRY_TICK_PERIOD_MS + DELIVERY_SLACK_MS)
            .await;
        assert_recovered_by_retry(
            "Commit",
            sent_at,
            before_retry,
            scene.first_at(remaining, applied),
        );
    });
}

/// RoleChange consumer, delivery half: the lost `min:role_change` arrives on
/// the retry. Also the live control for the original-ts scene below — the same
/// instrument (`GroupRoleChanged{Admin}` on the target) firing.
#[test]
fn lost_role_change_is_applied_after_the_retry() {
    block_on_paused(async {
        let target = 1;
        let mut scene = Scene::spawn(2);
        let group_id = scene.form_group_and_ack(&[target]).await;
        let lost_before = scene.lost();

        scene.run.net.drop_first_pkt_with_ctx(PktCtx::Lxmf);
        let target_dest_hash = scene.dest(target);
        scene
            .command(
                OWNER,
                NodeCommand::ChangeGroupRole {
                    group_id,
                    target_dest_hash,
                    new_role: ROLE_ADMIN,
                },
            )
            .await;
        scene.pump_until(ACT_AT_MS + 4 * LINK_LATENCY_MS).await;
        assert_eq!(
            scene.lost() - lost_before,
            1,
            "the hook dropped exactly one frame"
        );
        let to_admin = |ev: &NodeEvent| matches!(ev, NodeEvent::GroupRoleChanged { new_role, .. } if *new_role == ROLE_ADMIN);

        scene.pump_until(ACT_AT_MS + retry_min_ms() - 1).await;
        let before_retry = scene.first_at(target, to_admin);
        scene
            .pump_until(ACT_AT_MS + retry_min_ms() + RETRY_TICK_PERIOD_MS + DELIVERY_SLACK_MS)
            .await;
        assert_recovered_by_retry(
            "RoleChange",
            ACT_AT_MS,
            before_retry,
            scene.first_at(target, to_admin),
        );
    });
}

/// RoleChange consumer, the unproven link: the retry carries the ORIGINAL
/// signed ts. `apply_role_change` is a LWW register over that ts, so the ts is
/// observable through a newer decision that must survive the retry.
///
/// Admin at `t1` is lost; Member at `t2 > t1` is delivered (target keeps
/// Member, register ts bumps to `t2`, no event). Then only the Admin entry
/// becomes eligible for the retry tick. Original ts `t1 < t2` ⇒ no-op, the
/// target never turns Admin. A fresh ts at the tick `> t2` ⇒ the stale Admin
/// overwrites the newer Member and the target emits `GroupRoleChanged{Admin}`.
#[test]
fn role_change_retry_keeps_its_original_ts() {
    block_on_paused(async {
        let target = 1;
        let mut scene = Scene::spawn(2);
        let group_id = scene.form_group_and_ack(&[target]).await;
        let lost_before = scene.lost();
        let target_dest_hash = scene.dest(target);

        scene.run.net.drop_first_pkt_with_ctx(PktCtx::Lxmf);
        scene
            .command(
                OWNER,
                NodeCommand::ChangeGroupRole {
                    group_id: group_id.clone(),
                    target_dest_hash,
                    new_role: ROLE_ADMIN,
                },
            )
            .await;
        // `t2` past the first tick after `t1`, so the Member entry is not
        // eligible on the tick that retries Admin.
        let t2 = ACT_AT_MS + 12 * LINK_LATENCY_MS;
        scene.pump_until(t2).await;
        assert_eq!(
            scene.lost() - lost_before,
            1,
            "the hook dropped exactly one frame"
        );
        scene
            .command(
                OWNER,
                NodeCommand::ChangeGroupRole {
                    group_id,
                    target_dest_hash,
                    new_role: ROLE_MEMBER,
                },
            )
            .await;
        let to_admin = |ev: &NodeEvent| matches!(ev, NodeEvent::GroupRoleChanged { new_role, .. } if *new_role == ROLE_ADMIN);

        scene.pump_until(ACT_AT_MS + retry_min_ms() - 1).await;
        let lxmf_before_retry = scene.lxmf_tx();
        // Deadline stays before `t2 + RETRY`: only the Admin entry retries.
        let deadline = ACT_AT_MS + retry_min_ms() + RETRY_TICK_PERIOD_MS + DELIVERY_SLACK_MS;
        assert!(deadline < t2 + retry_min_ms() + RETRY_TICK_PERIOD_MS);
        scene.pump_until(deadline).await;
        let retried_frames = scene.lxmf_tx() - lxmf_before_retry;
        assert!(
            retried_frames >= 1,
            "proof of execution: no Lxmf frame left after the Admin entry became eligible"
        );
        assert_eq!(
            scene.count_since(target, ACT_AT_MS, to_admin),
            0,
            "the retried Admin overwrote the newer Member on the target — the retry \
             was signed with a fresh ts, not the original one ({retried_frames} frames retried)"
        );
    });
}

/// Welcome consumer, add-burst branch: two newcomers in one group, the first
/// newcomer's burst is lost. The retry re-sends Welcome(1), Welcome(2) and
/// Commit(to 1) of the same group in one tick.
///
/// **Red, measured 2026-09-13.** `retry_burst` in `node_loop` is a map keyed
/// by `group_id`, so of several Welcome retries in one group only the last
/// one's `(welcome, commit, newcomer)` survives, and every burst-riding retry
/// of that group is sent with it. Probe on the re-send: to newcomer 1 went
/// newcomer 2's Welcome with `target = 2`, on each of 5 retry ticks
/// (120..360 s, 15 re-sends), and newcomer 1 never joined. Counterfactual arm
/// with the retry kept out of the burst: newcomer 1 joins on the first retry
/// tick (121 s) and applies epoch 2 in the same second.
#[test]
#[ignore = "OUTSTANDING-RETRY-BURST-KEYED-BY-GROUP: retry sends newcomer 1 \
            the other newcomer's Welcome; newcomer 1 never joins"]
fn lost_first_welcome_among_two_newcomers_is_delivered_by_the_retry() {
    block_on_paused(async {
        let (lost_newcomer, other_newcomer) = (1, 2);
        let mut scene = Scene::spawn(3);
        scene.pump_until(ACT_AT_MS).await;
        let initial_members = vec![scene.dest(lost_newcomer), scene.dest(other_newcomer)];
        scene
            .command(
                OWNER,
                NodeCommand::CreateGroup {
                    name: "retry".into(),
                    initial_members,
                },
            )
            .await;
        scene.pump_until(ACT_AT_MS + LINK_LATENCY_MS * 3 / 2).await;
        scene.run.net.drop_first_pkt_with_ctx(PktCtx::Lxmf);
        scene.pump_until(ACT_AT_MS + 4 * LINK_LATENCY_MS).await;
        let burst_at = scene
            .first_at(OWNER, |ev| matches!(ev, NodeEvent::GroupMemberAdded { .. }))
            .expect("owner sent the add-bursts");
        assert_eq!(scene.lost(), 1, "the hook dropped exactly one frame");
        assert!(
            scene.joined_at(other_newcomer).is_some(),
            "precondition: the other newcomer's burst was not the dropped one"
        );

        scene.pump_until(burst_at + retry_min_ms() - 1).await;
        let before_retry = scene.joined_at(lost_newcomer);
        scene
            .pump_until(burst_at + retry_min_ms() + RETRY_TICK_PERIOD_MS + DELIVERY_SLACK_MS)
            .await;
        assert_recovered_by_retry(
            "Welcome (add-burst)",
            burst_at,
            before_retry,
            scene.joined_at(lost_newcomer),
        );
    });
}
