// SPDX-License-Identifier: Apache-2.0
//! TASK-375: the Link PQ upgrade survives a tunnel on a long BLE line.
//!
//! The upgrade's deadline used to run from its start: 60 s for every stage
//! and both Resource transfers together. A 30 s cut in the middle of the
//! line, landing mid-upgrade, left too little of it, and the attempt died
//! though both ends were still stepping forward. The deadline is now a
//! silence window (`LINK_PQ_UPGRADE_DEADLINE`) restarted by every
//! authenticated step, under a hard cap from the start
//! (`LINK_PQ_UPGRADE_HARD_CAP`).
//!
//! The scene: a line of BLE nodes over a shared medium, every node a relay.
//! Node 0 sends to the last node at 20 s; the send opens a chat Link and
//! starts its upgrade. Some time into the upgrade the middle edge goes down
//! for a while, then comes back.
//!
//! Measurement of [`a_tunnel_mid_upgrade_does_not_time_it_out`] (seeds
//! 1..=30, 27 start the upgrade; first attempts timed out, three runs each):
//! old code 21, 20, 20; the silence window 7, 4, 6. The scene is not
//! deterministic from run to run, hence a threshold and not a list.
//!
//! TASK-378: the rest was the sender of an upgrade message giving up in the
//! cut. The receiver's first request was lost there, the sender repeated its
//! advertisement the four times of `Resource.py`, a few seconds, and was gone
//! when the receiver asked again after the cut. Its sender now repeats
//! `UPGRADE_ADV_RETRY_CAP` times with back-off and outlives the silence
//! window. First attempts that did not upgrade (runs of this test plus one of
//! the traced copy of the scene): with four repeats 6, 5, 7 (five of the
//! seven as `ResourceTx` at once); with this cap 0, 0, 0.
//!
//! The duplicates and steady-progress arms are unit tests
//! (`resource_session::tests`, `link::pq::tests`): the simulator does not
//! inject duplicates.

use min_node::link::pq::LinkPqFailure;
use min_node::NodeEvent;
use min_sim::{load_scenario_str, plain_send_lxmf, LinkModel, NodeId, SimRun, SpawnArgs};
use std::sync::atomic::Ordering;
use std::time::Duration;

const NODES: u32 = 6;
/// The far end, the one node 0 writes to.
const LAST: u32 = NODES - 1;
const SEND_AT_MS: u64 = 20_000;
/// How long the upgrade has to start after the send.
const START_BUDGET_MS: u64 = 300_000;
/// How long the first attempt has to end after its start: past the hard cap.
const END_BUDGET_MS: u64 = 300_000;

fn scene(seed: u64) -> String {
    format!(
        r#"
schema_version = 1
name = "pq_upgrade_cut"
seed = {seed}
nodes = {NODES}
duration_ms = 900000

[topology]
kind = "line"

[link]
preset = "ble"

[medium]
preset = "ble"

[workload]
kind = "none"

[node_config]
# TASK-592: the two ends know each other through a card.
known_peers = [[0, {LAST}], [{LAST}, 0]]
relay_all = true
"#
    )
}

/// How the first upgrade attempt of node 0 ended.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Attempt {
    /// The upgrade never started.
    NotStarted,
    Upgraded,
    Failed(LinkPqFailure),
    /// No outcome within [`END_BUDGET_MS`].
    Open,
}

struct Ended {
    attempt: Attempt,
    /// Sim time of the start, and of the end (the outcome's own stamp).
    started_ms: u64,
    ended_ms: u64,
}

struct Scene {
    run: SimRun,
    log: Vec<(u32, u64, NodeEvent)>,
}

impl Scene {
    fn spawn(seed: u64) -> Self {
        let loaded = load_scenario_str(&scene(seed)).expect("scene parses");
        let config_fn = |id: NodeId| min_sim::runner::node_config(&loaded, id);
        let run = min_sim::spawn_scenario(SpawnArgs {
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

    fn started(&self) -> bool {
        self.run.nodes[0]
            .metrics
            .link_pq_upgrade_started
            .load(Ordering::Relaxed)
            > 0
    }

    fn first_outcome(&self) -> Option<(u64, Attempt)> {
        self.log.iter().find_map(|(who, at, ev)| match ev {
            NodeEvent::LinkPqUpgraded { .. } if *who == 0 => Some((*at, Attempt::Upgraded)),
            NodeEvent::LinkPqUpgradeFailed { reason, .. } if *who == 0 => {
                Some((*at, Attempt::Failed(*reason)))
            }
            _ => None,
        })
    }
}

/// Runs the scene with the middle edge down for `cut_ms`, `cut_after_ms`
/// into the upgrade, and reports the first attempt.
fn cut_mid_upgrade(seed: u64, cut_after_ms: u64, cut_ms: u64) -> Ended {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime")
        .block_on(async {
            let mut s = Scene::spawn(seed);
            s.pump_until(SEND_AT_MS).await;
            let to = s.run.nodes[NODES as usize - 1].dest_hash;
            s.run.nodes[0]
                .cmd_tx
                .send(plain_send_lxmf("m", to, b"hello".to_vec()))
                .await
                .expect("send");
            let mut t = SEND_AT_MS;
            while !s.started() && t < SEND_AT_MS + START_BUDGET_MS {
                t += 100;
                s.pump_until(t).await;
            }
            let started_ms = t;
            let not_started = Ended {
                attempt: Attempt::NotStarted,
                started_ms,
                ended_ms: started_ms,
            };
            if !s.started() {
                let _ = s.run.shutdown().await;
                return not_started;
            }
            s.pump_until(started_ms + cut_after_ms).await;
            let (a, b) = (NodeId(NODES / 2 - 1), NodeId(NODES / 2));
            if s.first_outcome().is_none() {
                s.run.net.disconnect(a, b);
                s.pump_until(started_ms + cut_after_ms + cut_ms).await;
                s.run
                    .net
                    .connect(a, b, LinkModel::preset_by_name("ble").expect("preset"));
            }
            while s.first_outcome().is_none() && t < started_ms + END_BUDGET_MS {
                t = t.max(s.run.net.now_ms()) + 1_000;
                s.pump_until(t).await;
            }
            let ended = s.first_outcome();
            let _ = s.run.shutdown().await;
            match ended {
                Some((ended_ms, attempt)) => Ended {
                    attempt,
                    started_ms,
                    ended_ms,
                },
                None => Ended {
                    attempt: Attempt::Open,
                    ..not_started
                },
            }
        })
}

/// A 30 s tunnel 10 s into the upgrade on five BLE hops: the attempt rides
/// it out. Any attempt that did not upgrade counts, not only `Timeout`:
/// since TASK-378 a sender that gave up fails the upgrade at once as
/// `ResourceTx`. The threshold — at most two of the started attempts fail — sits between the four-repeat
/// sender (5–7 of 27) and this one (0 of 27).
#[test]
fn a_tunnel_mid_upgrade_does_not_time_it_out() {
    let ends: Vec<(u64, Attempt)> = (1..=30u64)
        .map(|seed| (seed, cut_mid_upgrade(seed, 10_000, 30_000).attempt))
        .collect();
    let started = ends
        .iter()
        .filter(|(_, a)| *a != Attempt::NotStarted)
        .count();
    let failed = ends
        .iter()
        .filter(|(_, a)| !matches!(a, Attempt::Upgraded | Attempt::NotStarted))
        .count();
    assert!(
        started >= 24,
        "the scene did not start the upgrade: {ends:?}"
    );
    assert!(
        failed <= 2,
        "the tunnel still fails the upgrade: {failed} of {started}: {ends:?}"
    );
}

/// Live control: a peer silent for longer than the window still times the
/// attempt out, one window after the last step — before the cut ended.
#[test]
fn a_peer_silent_past_the_window_still_times_out() {
    let window = min_ratchet::link_upgrade::LINK_PQ_UPGRADE_DEADLINE.as_millis() as u64;
    let (cut_after, cut) = (5_000, 120_000);
    let mut timed_out = 0;
    for seed in 1..=3u64 {
        let end = cut_mid_upgrade(seed, cut_after, cut);
        if end.attempt != Attempt::Failed(LinkPqFailure::Timeout) {
            continue;
        }
        timed_out += 1;
        let since_cut = end.ended_ms - (end.started_ms + cut_after);
        assert!(
            since_cut <= window + 5_000,
            "seed {seed}: timed out {since_cut} ms after the cut, past one window"
        );
    }
    assert!(timed_out >= 2, "the silent peer did not time out");
}
