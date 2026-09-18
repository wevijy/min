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
//! Red in the first row: the two-newcomer Welcome scene, then ignored, since
//! fixed by `OUTSTANDING-RETRY-BURST-KEYED-BY-GROUP`. The fresh-ts row adds
//! exactly one red, `role_change_retry_keeps_its_original_ts`. The table was
//! measured before M2, on the promotion scenes the two RoleChange tests used
//! then; the arms have not been re-run against the demotion scenes below.
//!
//! **M2 certificates.** A promotion to Admin now also puts the admin's role
//! certificate on the air (`min:role_cert`), and that certificate raises the
//! target's role by itself — a second path to the same observable, which is
//! what the two-checkpoint reading forbids. Both RoleChange scenes therefore
//! drop a DEMOTION, which issues no certificate; each promotes the target
//! losslessly first, to have an admin to demote.
//!
//! **Re-verified 2026-09-14** (`GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` S4
//! follow-up (b)): the dodge above was written ahead of M2 landing and never
//! actually run against real M2 code until now. `cargo test -p min-sim
//! --test outstanding_retry_sim role_change` on M2-landed `b1d95496`:
//! `lost_role_change_is_applied_after_the_retry` and
//! `role_change_retry_keeps_its_original_ts` both green, 2 of 2. The
//! demotion-only design holds: certificate issuance only fires on
//! promotion, so a demotion scene still has the retry as its one path to
//! the observable.

use min_node::config::Config;
use min_node::group_session::OUTSTANDING_RETRY_MIN_MS;
use min_node::{NodeCommand, NodeEvent};
use min_sim::{load_scenario_str, spawn_scenario, LinkModel, NodeId, PktCtx, SimRun, SpawnArgs};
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
/// Gap between successive invitations of one group. `CreateGroup` with several
/// newcomers lands their `kp_resp`s on the owner in the same virtual
/// millisecond, and that order is not fixed: measured 2026-09-13 on
/// `8bbae797`, 2 of 109 runs gave epoch 1 to the second newcomer, so the drop
/// hit a frame addressed to someone else. A quarter hop apart, epoch order is
/// invitation order, and every `kp_resp` still leaves before the half-hop mark
/// where the Welcome scenes arm the drop.
const INVITE_STAGGER_MS: u64 = LINK_LATENCY_MS / 4;
/// Role wire bytes (`Role::to_u8`).
const ROLE_ADMIN: u8 = 1;
const ROLE_MEMBER: u8 = 2;

const OWNER: u32 = 0;

fn retry_min_ms() -> u64 {
    u64::try_from(OUTSTANDING_RETRY_MIN_MS).expect("retry interval is positive")
}

/// Сколько частей одной нарезки стереть, чтобы сообщение действительно
/// ПОТЕРЯЛОСЬ. С 2026-09-18 групповая мета несёт паритет, и одну стёртую часть
/// приёмник восстанавливает сам — сцене про повтор тогда нечего доказывать
/// (так три сцены этого файла и покраснели: «another path recovered it»).
/// Две части паритет не закрывает. Сцены, чья мета помещается в один пакет,
/// паритета не несут и по-прежнему теряют сообщение одним кадром.
const LOST_FRAGMENTS: usize = 2;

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

    /// Owner creates the group with `newcomers[0]` now, then invites each next
    /// newcomer `INVITE_STAGGER_MS` after the previous one. Epoch `i + 1` goes
    /// to `newcomers[i]`. Returns the group id.
    async fn create_with_staggered_invites(&mut self, newcomers: &[u32]) -> Vec<u8> {
        let start = self.run.net.now_ms();
        self.command(
            OWNER,
            NodeCommand::CreateGroup {
                name: "retry".into(),
                initial_members: vec![self.dest(newcomers[0])],
            },
        )
        .await;
        for (i, newcomer) in (1u64..).zip(&newcomers[1..]) {
            self.pump_until(start + i * INVITE_STAGGER_MS).await;
            let group_id = self.group_id();
            let member_dest_hash = self.dest(*newcomer);
            self.command(
                OWNER,
                NodeCommand::AddGroupMember {
                    group_id,
                    member_dest_hash,
                },
            )
            .await;
        }
        self.group_id()
    }

    /// Virtual ms when the owner put the add-burst of `epoch` for `newcomer`
    /// on the air. `None` also when that epoch went to someone else.
    fn added_at(&self, newcomer: u32, epoch: u64) -> Option<u64> {
        let dest = self.dest(newcomer);
        self.log.iter().find_map(|(who, at, ev)| match ev {
            NodeEvent::GroupMemberAdded {
                member_dest_hash,
                new_epoch,
                ..
            } if *who == OWNER && *member_dest_hash == dest && *new_epoch == epoch => Some(*at),
            _ => None,
        })
    }

    fn applied_at(&self, node: u32, epoch: u64) -> Option<u64> {
        self.first_at(node, |ev| {
            matches!(ev, NodeEvent::GroupCommitApplied { new_epoch, .. } if *new_epoch == epoch)
        })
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
/// so the retry has no Commit to pair with and goes out as `build_mls_welcome`.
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
        scene
            .run
            .net
            .drop_pkts_to_with_ctx(NodeId(member), PktCtx::Lxmf, LOST_FRAGMENTS);
        scene.pump_until(ACT_AT_MS + 4 * LINK_LATENCY_MS).await;
        let burst_at = scene
            .first_at(OWNER, |ev| matches!(ev, NodeEvent::GroupMemberAdded { .. }))
            .expect("owner processed kp_resp and sent the Welcome");
        assert_eq!(
            scene.lost(),
            LOST_FRAGMENTS as u64,
            "the hook erased exactly the fragments parity cannot repair"
        );

        scene.pump_until(burst_at + retry_min_ms() - 1).await;
        let before_retry = scene.joined_at(member);
        scene
            .pump_until(burst_at + retry_min_ms() + RETRY_TICK_PERIOD_MS + DELIVERY_SLACK_MS)
            .await;
        assert_recovered_by_retry("Welcome", burst_at, before_retry, scene.joined_at(member));
    });
}

/// Parity, 2026-09-18: ONE erased fragment of a segmented Welcome is rebuilt
/// from the parity fragment, so the newcomer joins on the first send and the
/// retry never has to fire. Both halves are asserted, because either alone
/// proves nothing: `lost == 1` says a fragment really was erased, and joining
/// before the retry could fire says the message arrived anyway — together only
/// parity explains them. Before parity this exact scene joined at
/// `first send + OUTSTANDING_RETRY_MIN_MS`, on the retry.
#[test]
fn one_lost_fragment_is_repaired_by_parity_without_a_retry() {
    block_on_paused(async {
        let member = 1;
        let mut scene = Scene::spawn(2);
        scene.pump_until(ACT_AT_MS).await;
        let initial_members = vec![scene.dest(member)];
        scene
            .command(
                OWNER,
                NodeCommand::CreateGroup {
                    name: "parity".into(),
                    initial_members,
                },
            )
            .await;
        scene.pump_until(ACT_AT_MS + LINK_LATENCY_MS * 3 / 2).await;
        scene
            .run
            .net
            .drop_pkts_to_with_ctx(NodeId(member), PktCtx::Lxmf, 1);
        scene.pump_until(ACT_AT_MS + 4 * LINK_LATENCY_MS).await;
        let burst_at = scene
            .first_at(OWNER, |ev| matches!(ev, NodeEvent::GroupMemberAdded { .. }))
            .expect("owner processed kp_resp and sent the Welcome");
        assert_eq!(scene.lost(), 1, "the hook erased exactly one fragment");

        scene.pump_until(burst_at + retry_min_ms() - 1).await;
        let joined = scene.joined_at(member);
        assert!(
            joined.is_some_and(|at| at < burst_at + retry_min_ms()),
            "one erased fragment must be repaired by parity on the first send \
             (burst at {burst_at} ms), not wait for the retry; joined at {joined:?}"
        );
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

        // Scoped to the remaining member: the owner's fragments are broadcast,
        // so an unscoped count would spend itself on one fragment to both peers.
        scene
            .run
            .net
            .drop_pkts_to_with_ctx(NodeId(remaining), PktCtx::Lxmf, LOST_FRAGMENTS);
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
            LOST_FRAGMENTS as u64,
            "the hook erased exactly the fragments parity cannot repair"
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
/// instrument (`GroupRoleChanged{Member}` on the target) firing.
///
/// The frame under test is a DEMOTION: see the M2 note in the module header.
/// The promotion that gives the scene an admin to demote runs losslessly
/// first, so its certificate is delivered long before the drop is armed.
#[test]
fn lost_role_change_is_applied_after_the_retry() {
    block_on_paused(async {
        let target = 1;
        let mut scene = Scene::spawn(2);
        let group_id = scene.form_group_and_ack(&[target]).await;
        let target_dest_hash = scene.dest(target);
        let to_admin = |ev: &NodeEvent| matches!(ev, NodeEvent::GroupRoleChanged { new_role, .. } if *new_role == ROLE_ADMIN);
        let to_member = |ev: &NodeEvent| matches!(ev, NodeEvent::GroupRoleChanged { new_role, .. } if *new_role == ROLE_MEMBER);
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
        scene.pump_until(ACT_AT_MS + 4 * LINK_LATENCY_MS).await;
        assert!(
            scene.first_at(target, to_admin).is_some(),
            "precondition: the target became admin on a lossless link"
        );
        let demote_at = scene.run.net.now_ms();
        let lost_before = scene.lost();

        scene.run.net.drop_first_pkt_with_ctx(PktCtx::Lxmf);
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
        scene.pump_until(demote_at + 4 * LINK_LATENCY_MS).await;
        assert_eq!(
            scene.lost() - lost_before,
            1,
            "the hook dropped exactly one frame"
        );

        scene.pump_until(demote_at + retry_min_ms() - 1).await;
        let before_retry = scene.first_at(target, to_member);
        scene
            .pump_until(demote_at + retry_min_ms() + RETRY_TICK_PERIOD_MS + DELIVERY_SLACK_MS)
            .await;
        assert_recovered_by_retry(
            "RoleChange",
            demote_at,
            before_retry,
            scene.first_at(target, to_member),
        );
    });
}

/// RoleChange consumer, the unproven link: the retry carries the ORIGINAL
/// signed ts. `apply_role_change` is a LWW register over that ts, so the ts is
/// observable through a newer decision that must survive the retry.
///
/// The target is made admin first, losslessly. Member at `t1` is lost; Admin
/// at `t2 > t1` is delivered (the target is admin already, so the register
/// only bumps its ts and no event fires). Then only the Member entry becomes
/// eligible for the retry tick. Original ts `t1 < t2` ⇒ no-op, the target
/// never turns Member. A fresh ts at the tick `> t2` ⇒ the stale Member
/// overwrites the newer Admin and the target emits `GroupRoleChanged{Member}`.
/// The demotion is the lost frame for the reason in the module header: a
/// promotion is carried by its certificate as well, and the scene needs the
/// retry to be the only path.
#[test]
fn role_change_retry_keeps_its_original_ts() {
    block_on_paused(async {
        let target = 1;
        let mut scene = Scene::spawn(2);
        let group_id = scene.form_group_and_ack(&[target]).await;
        let target_dest_hash = scene.dest(target);
        let to_admin = |ev: &NodeEvent| matches!(ev, NodeEvent::GroupRoleChanged { new_role, .. } if *new_role == ROLE_ADMIN);
        let to_member = |ev: &NodeEvent| matches!(ev, NodeEvent::GroupRoleChanged { new_role, .. } if *new_role == ROLE_MEMBER);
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
        scene.pump_until(ACT_AT_MS + 4 * LINK_LATENCY_MS).await;
        assert!(
            scene.first_at(target, to_admin).is_some(),
            "precondition: the target became admin on a lossless link"
        );
        let t1 = scene.run.net.now_ms();
        let lost_before = scene.lost();

        scene.run.net.drop_first_pkt_with_ctx(PktCtx::Lxmf);
        scene
            .command(
                OWNER,
                NodeCommand::ChangeGroupRole {
                    group_id: group_id.clone(),
                    target_dest_hash,
                    new_role: ROLE_MEMBER,
                },
            )
            .await;
        // `t2` past the first tick after `t1`, so the Admin entry is not
        // eligible on the tick that retries Member.
        let t2 = t1 + 12 * LINK_LATENCY_MS;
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
                    new_role: ROLE_ADMIN,
                },
            )
            .await;

        scene.pump_until(t1 + retry_min_ms() - 1).await;
        let lxmf_before_retry = scene.lxmf_tx();
        // Deadline stays before `t2 + RETRY`: only the Member entry retries.
        let deadline = t1 + retry_min_ms() + RETRY_TICK_PERIOD_MS + DELIVERY_SLACK_MS;
        assert!(deadline < t2 + retry_min_ms() + RETRY_TICK_PERIOD_MS);
        scene.pump_until(deadline).await;
        let retried_frames = scene.lxmf_tx() - lxmf_before_retry;
        assert!(
            retried_frames >= 1,
            "proof of execution: no Lxmf frame left after the Member entry became eligible"
        );
        assert_eq!(
            scene.count_since(target, t1, to_member),
            0,
            "the retried Member overwrote the newer Admin on the target — the retry \
             was signed with a fresh ts, not the original one ({retried_frames} frames retried)"
        );
    });
}

/// Welcome consumer, add-burst branch: two newcomers in one group, the first
/// newcomer's burst is lost. The retry re-sends Welcome(1), Welcome(2) and
/// Commit(to 1) of the same group in one tick.
///
/// **`OUTSTANDING-RETRY-BURST-KEYED-BY-GROUP`.** `retry_burst` in `node_loop`
/// was a map keyed by `group_id`, so of several Welcome retries in one group
/// only the last one's `(welcome, commit, newcomer)` survived, and every
/// burst-riding retry of that group was sent with it. Probe on the re-send
/// (2026-09-13, `8bbae797`): every retry to newcomer 1 carried newcomer 2's
/// Welcome with `target = 2` (64 of 64 over 32 runs, one tick each), and
/// newcomer 1 never joined: 32 of 32 red. Keyed by `(group_id, target_epoch)`,
/// the Welcome of epoch 1 has no Commit of its own epoch and goes out plain,
/// while Commit(2) to newcomer 1 rides epoch 2's burst.
#[test]
fn lost_first_welcome_among_two_newcomers_is_delivered_by_the_retry() {
    block_on_paused(async {
        let (lost_newcomer, other_newcomer) = (1, 2);
        let mut scene = Scene::spawn(3);
        scene.pump_until(ACT_AT_MS).await;
        scene
            .create_with_staggered_invites(&[lost_newcomer, other_newcomer])
            .await;
        // Both `kp_resp`s left by +L+stagger; epoch 1's burst leaves at +2L.
        // The drop is scoped to the first newcomer, so the other one's burst
        // cannot absorb it.
        scene.pump_until(ACT_AT_MS + LINK_LATENCY_MS * 3 / 2).await;
        scene
            .run
            .net
            .drop_pkts_to_with_ctx(NodeId(lost_newcomer), PktCtx::Lxmf, LOST_FRAGMENTS);
        scene.pump_until(ACT_AT_MS + 4 * LINK_LATENCY_MS).await;
        let burst_at = scene
            .added_at(lost_newcomer, 1)
            .expect("precondition: owner sent epoch 1's add-burst to the first newcomer");
        assert_eq!(
            scene.lost(),
            LOST_FRAGMENTS as u64,
            "the hook erased exactly the fragments parity cannot repair"
        );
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

/// Commit consumer, add-burst branch, late epoch: three newcomers join one by
/// one (epochs 1, 2, 3), nobody speaks, so every entry of the three invitations
/// is still queued on the first retry tick. The earliest member misses epoch
/// 3's burst — its edge to the owner is down for the instant that burst leaves
/// — and has to get Commit(3) from the retry.
///
/// Pre-registered reading (written before the first run, 2026-09-13):
/// * red, "never got it", with Lxmf frames re-sent on the tick ⇒ the retry of
///   Commit(3) left carrying another epoch's Commit: the second instance of
///   `OUTSTANDING-RETRY-BURST-KEYED-BY-GROUP` (the burst pairs a Welcome with
///   the group's first queued Commit, epoch 2 here);
/// * green, with frames re-sent and Commit(3) applied no earlier than the
///   retry ⇒ a late-epoch Commit retry is not glued to an earlier epoch;
/// * red on a precondition or on the pre-retry checkpoint ⇒ the scene proves
///   nothing either way.
///
/// **Measured 2026-09-13 on `8bbae797`: the first reading.** Red, "never got
/// it", 222 Lxmf frames on the tick. Probe on the re-send: all 6 retries of the
/// tick left as one burst of epoch 3's Welcome with epoch 2's Commit, so the
/// early member got Commit(2) again instead of Commit(3). Keyed by
/// `(group_id, target_epoch)`: green, Commit(3) applied at 121 s, 179 frames,
/// every one of them at 120..130 s (126 the owner's) — the retry's own
/// fragments, not background traffic.
#[test]
fn lost_late_epoch_commit_is_applied_after_the_retry() {
    block_on_paused(async {
        let (early, middle, late) = (1, 2, 3);
        let mut scene = Scene::spawn(4);
        scene.pump_until(ACT_AT_MS).await;
        scene
            .create_with_staggered_invites(&[early, middle, late])
            .await;
        // Epoch 2's burst leaves at +2L+stagger, epoch 3's at +2L+2·stagger.
        // The edge is down only around the second instant; frames already in
        // flight on it still land.
        let epoch3_leaves = ACT_AT_MS + 2 * LINK_LATENCY_MS + 2 * INVITE_STAGGER_MS;
        scene
            .pump_until(epoch3_leaves - INVITE_STAGGER_MS / 2)
            .await;
        scene.run.net.disconnect(NodeId(OWNER), NodeId(early));
        scene
            .pump_until(epoch3_leaves + INVITE_STAGGER_MS / 2)
            .await;
        let mut link = LinkModel::preset_tcp_lan();
        link.latency_ms = LINK_LATENCY_MS;
        scene.run.net.connect(NodeId(OWNER), NodeId(early), link);
        scene.pump_until(ACT_AT_MS + 5 * LINK_LATENCY_MS).await;

        let sent_at = scene
            .added_at(late, 3)
            .expect("precondition: owner sent epoch 3's add-burst to the late newcomer");
        for (newcomer, epoch) in [(early, 1), (middle, 2)] {
            assert!(
                scene.added_at(newcomer, epoch).is_some(),
                "precondition: epoch {epoch} did not go to node {newcomer}"
            );
        }
        for m in [early, middle, late] {
            assert!(
                scene.joined_at(m).is_some(),
                "precondition: node {m} did not join"
            );
        }
        assert!(
            scene.applied_at(early, 2).is_some(),
            "precondition: the early member did not apply epoch 2"
        );
        assert!(
            scene.applied_at(middle, 3).is_some(),
            "precondition: the middle member missed epoch 3, the cut hit more than one burst"
        );

        scene.pump_until(sent_at + retry_min_ms() - 1).await;
        let before_retry = scene.applied_at(early, 3);
        let lxmf_before_retry = scene.lxmf_tx();
        scene
            .pump_until(sent_at + retry_min_ms() + RETRY_TICK_PERIOD_MS + DELIVERY_SLACK_MS)
            .await;
        let retried_frames = scene.lxmf_tx() - lxmf_before_retry;
        assert!(
            retried_frames >= 1,
            "proof of execution: no Lxmf frame left on the retry tick"
        );
        assert_recovered_by_retry(
            &format!("Commit of epoch 3 (add-burst, {retried_frames} frames retried)"),
            sent_at,
            before_retry,
            scene.applied_at(early, 3),
        );
    });
}
