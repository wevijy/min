// SPDX-License-Identifier: Apache-2.0
//! PKT-F9b: **offline-leg propagation scene** and its counterfactuals.
//!
//! What came before it: `harness.rs` set `my_propagation_dest = None` on every node,
//! and no scenario set `propagation.node_dest_hex`. So the whole branch
//! of the offline fallback (upload to the node, storage, delivery, delete-on-proof)
//! never ran in the simulator, so its failures were measured by nothing.
//!
//! Scene (`scenarios/propagation_offline.toml`): A(0) → C(1, propagation node)
//! → B(2, recipient, C's client: TASK-802, the mail lies under the pair's
//! mailbox and B pulls it). There is NO transport path A↔B, ever (C is not a relay); the recipient
//! is absent at the moment of sending and returns after 55 s. Exactly one send:
//! one. On a dense scene a neighbouring message brings the session up by itself, and
//! the offline leg would not be needed.
//!
//! Measurement (5 seeds, `run_campaign`, 2026-07-30):
//!
//! | arm                                    | delivery              | p50    |
//! |----------------------------------------|-----------------------|--------|
//! | node configured (main)                 | **1.000** [1.0..1.0]  | 57.0 s |
//! | `propagation.enabled = false`          | **0.000** [0.0..0.0]  | —      |
//!
//! The run logs show exactly the path the finding is about: `P3-C.2: secure
//! timeout → PQ offline envelope → propagation upload` → `P2-A: propagation
//! envelope via Resource ingested (opaque)` → `propagation delivery: recipient
//! online` → `P3-D: PQ offline envelope (ver=3) opened → LXMF` → `delivery
//! proven → propagation entry deleted`.
//!
//! Below, besides the main arm and the main counterfactual, there are two more: they separate
//! "node is in the scene" from "client knows about it", and show that the prior
//! acquaintance of the parties is not scene decoration but a precondition of the mechanism.

use min_sim::{
    load_scenario_str, run_once, LoadedScenario, NodeId, RunOnceArgs, TraceLevel, WorkloadReport,
};

const SCENARIO: &str = include_str!("../scenarios/propagation_offline.toml");

/// Run the scene with a point edit of an already loaded scenario (counterfactuals
/// touch arrays — `--set` only handles scalars).
fn run_scene(mutate: impl FnOnce(&mut LoadedScenario)) -> WorkloadReport {
    let mut loaded = load_scenario_str(SCENARIO).expect("scenario parses");
    mutate(&mut loaded);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    let out = runtime
        .block_on(run_once(RunOnceArgs {
            loaded: &loaded,
            trace: TraceLevel::Off,
        }))
        .expect("run");
    out.summary.e2e.expect("workload set ⇒ e2e report present")
}

/// Main arm: the recipient is absent at the moment of sending, there is no direct path to it
/// at all — and the message still arrives, because it waited on the node.
#[test]
fn offline_recipient_is_served_by_propagation_node() {
    let e2e = run_scene(|_| {});
    assert_eq!(e2e.sent, 1, "the scene is built for exactly one send");
    assert_eq!(
        e2e.delivery_ratio, 1.0,
        "offline leg did not work: delivered {}/{}. Look at the chain in logs \
         (RUST_LOG=min_node=info): upload to node (P3-C.2/P2-A) → the addressee's \
         mailbox pull on its return (PKT-F10d G1) → opening ver=3 (P3-D)",
        e2e.delivered, e2e.sent
    );
}

/// TASK-594: the scene with nobody's personal announce on the air. The
/// recipient (the node's client, as in the scene) leaves at 4 s, after its
/// start-of-session sync, so the path to the node is known when it returns
/// and no announce of the node "opens" it again.
fn run_without_personal_announce() -> WorkloadReport {
    run_scene(|loaded| {
        loaded.personal_announce = Some(false);
        let leaves = loaded
            .scenario
            .schedule
            .iter_mut()
            .find(|event| matches!(event.action, min_sim::ScheduledAction::NodeOffline { .. }))
            .expect("the recipient leaves");
        leaves.at_ms = 4_000;
    })
}

/// TASK-594: a recipient that never announces itself takes its mail from
/// the node when it comes back: the node cannot push to an address it has
/// no path to, so the returning neighbour is the recipient's cue to pull.
#[test]
fn a_silent_recipient_pulls_its_mail_when_it_returns() {
    let e2e = run_without_personal_announce();
    assert_eq!(e2e.sent, 1, "the scene is built for exactly one send");
    assert_eq!(
        e2e.delivery_ratio, 1.0,
        "the mail stayed on the node: delivered {}/{}",
        e2e.delivered, e2e.sent
    );
}

/// TASK-761: the scene of [`run_without_personal_announce`] with the
/// recipient online throughout. It synced at the start of its session, the
/// mail reaches the node a few seconds later, and nothing new happens after:
/// no path to the node appears (it is known), no neighbour comes, nobody
/// announces. Long enough for one online pull and its delivery.
fn run_recipient_online(duration_ms: u64) -> WorkloadReport {
    run_scene(|loaded| {
        loaded.personal_announce = Some(false);
        loaded.scenario.schedule.retain(|event| {
            !matches!(
                event.action,
                min_sim::ScheduledAction::NodeOffline { .. }
                    | min_sim::ScheduledAction::NodeOnline { .. }
            )
        });
        loaded.scenario.duration_ms = duration_ms;
        // Still exactly one send in the longer window.
        if let min_sim::Workload::Uniform { period_ms, .. } = &mut loaded.scenario.workload {
            *period_ms = duration_ms + 1;
        }
    })
}

/// TASK-761: mail that reaches the storage node after an online recipient's
/// last sync is delivered within [`ONLINE_PULL_EVERY`] of that sync, with no
/// new path or neighbour to start a pull.
///
/// Registered before the cure: delivered 0 of 1 in the window (the pull
/// ran only at start, on a new path and on a new neighbour); after, 1 of 1,
/// within the period plus a minute for the sync and the delivery.
#[test]
fn mail_reaching_the_node_after_the_last_sync_is_pulled_while_online() {
    use min_node::sync_debt::ONLINE_PULL_EVERY;
    let period_ms = ONLINE_PULL_EVERY.as_millis() as u64;
    let e2e = run_recipient_online(period_ms + 60_000);
    assert_eq!(e2e.sent, 1, "the scene is built for exactly one send");
    assert_eq!(
        e2e.delivery_ratio, 1.0,
        "the mail stayed on the node: delivered {}/{}",
        e2e.delivered, e2e.sent
    );
    let latency = e2e.latency.expect("one delivery");
    assert!(
        latency.max_ms <= period_ms + 60_000,
        "delivered {} ms after the send",
        latency.max_ms
    );
}

/// Main counterfactual: the same scene, the same seed, the same acquaintances — only the
/// propagation role is missing. Without it the scene would measure nothing: the first version
/// of any
/// such scene passes even without the edit.
#[test]
fn same_scene_without_propagation_node_delivers_nothing() {
    let e2e = run_scene(|loaded| loaded.scenario.propagation = None);
    assert_eq!(e2e.sent, 1);
    assert_eq!(
        e2e.delivery_ratio, 0.0,
        "counterfactual delivered {}/{}: so the scene measures not propagation but some \
         other path (e.g. transport relay through the middle node)",
        e2e.delivered, e2e.sent
    );
}

/// The node is in the scene, but the sender does not know about it (`clients` is empty) —
/// nowhere to upload. Separates the node's presence from a configured client:
/// `propagation.node_dest_hex` is half of the mechanism, and its failure is visible on its own.
#[test]
fn propagation_node_without_configured_client_delivers_nothing() {
    let e2e = run_scene(|loaded| {
        loaded
            .scenario
            .propagation
            .as_mut()
            .expect("scene with a node")
            .nodes[0]
            .clients
            .clear();
    });
    assert_eq!(e2e.sent, 1);
    assert_eq!(
        e2e.delivery_ratio, 0.0,
        "without `propagation.node_dest_hex` on the sender delivery is impossible, \
         but got {}/{}",
        e2e.delivered, e2e.sent
    );
}

/// Acquaintance of the parties is a precondition, not decoration. After ANNOUNCE-A5 the static
/// ML-KEM prekey does not travel in the business card: its source is the PQ bundle, which is
/// fetched
/// over the Link from a PRESENT peer. So the absent recipient's prekey cannot be taken
/// from anywhere, and the offline envelope (ver=3) cannot be built.
#[test]
fn without_prior_acquaintance_offline_envelope_cannot_be_sealed() {
    let e2e = run_scene(|loaded| loaded.scenario.known_peers.clear());
    assert_eq!(e2e.sent, 1);
    assert_eq!(
        e2e.delivery_ratio, 0.0,
        "without a prior contact there is no addressee pre-key ⇒ the envelope cannot be built; \
         delivery {}/{} means the scene gets the key from somewhere else",
        e2e.delivered, e2e.sent
    );
}

/// Scene roles reach the nodes: the propagation dest exists on the node alone.
/// A gate against a silent wiring regression — without it `my_propagation_dest = None`
/// would come back unnoticed, and the scene would silently measure emptiness.
#[test]
fn propagation_dest_is_wired_only_into_the_node() {
    let loaded = load_scenario_str(SCENARIO).expect("scenario parses");
    let roles = loaded
        .scenario
        .propagation
        .clone()
        .expect("scene with a node");
    assert_eq!(roles.nodes.len(), 1);
    assert_eq!(roles.nodes[0].node, NodeId(1));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    runtime.block_on(async move {
        let config_fn = |id: NodeId| min_sim::runner::node_config(&loaded, id);
        let run = min_sim::spawn_scenario(min_sim::SpawnArgs {
            scenario: &loaded.scenario,
            config_fn: &config_fn,
        })
        .expect("scene spawn");
        for handle in &run.nodes {
            assert_eq!(
                handle.propagation_dest_hash.is_some(),
                handle.id == roles.nodes[0].node,
                "propagation-dest of node {:?} does not match its role",
                handle.id
            );
        }
        run.shutdown().await;
    });
}

/// `SYNC-IDENTIFY-RETRY`, superseded by `LINK-PQ-ALL-LEGS`: the sync leg no
/// longer names itself with `LINKIDENTIFY`. The node knows the mailbox from
/// M3 of the upgrade, so there is no identify to lose and no resend to prove;
/// what this arm now holds is that the leg reaches its end without one.
///
/// The scene is the one the resend arm used: the hook that drops the first
/// `LINKIDENTIFY` stays armed, and the run stops at the first terminal
/// `PropagationSyncState` of client A, so exactly one sync attempt is
/// observed (the auto-trigger fires once per path appearance). Execution is
/// proved by that attempt ending in `Offered { available: 0, wanted: 0 }` —
/// A is the node's client, not the addressee, so its page is empty. A zero
/// `LINKIDENTIFY` count without that terminal state would mean nothing ran.
#[test]
fn pq_sync_leg_completes_without_link_identify() {
    const SEEDS: [u64; 5] = [1, 2, 3, 4, 5];
    for seed in SEEDS {
        let mut loaded = load_scenario_str(SCENARIO).expect("scenario parses");
        loaded.scenario.seed = seed;
        let config_fn = |id: NodeId| min_sim::runner::node_config(&loaded, id);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .expect("paused runtime");
        let (status, identify_tx) = runtime.block_on(async {
            let mut run = min_sim::spawn_scenario(min_sim::SpawnArgs {
                scenario: &loaded.scenario,
                config_fn: &config_fn,
            })
            .expect("scene spawn");
            run.net
                .drop_first_pkt_with_ctx(min_sim::PktCtx::LinkIdentify);
            // Event-driven: we wait for the FIRST terminal outcome of node A's (id=0) sync —
            // `Linking`/`Requested` are skipped as intermediate phases of one and
            // the same (only) attempt.
            let status = loop {
                match run
                    .next_event()
                    .await
                    .expect("node A closed events before the sync outcome")
                {
                    (NodeId(0), _t, min_node::NodeEvent::PropagationSyncState { status }) => {
                        match status {
                            min_node::PropagationSyncStatus::Linking
                            | min_node::PropagationSyncStatus::Requested => continue,
                            terminal => break terminal,
                        }
                    }
                    _ => continue,
                }
            };
            let report = run.shutdown().await;
            let identify_tx = report
                .transport
                .tx_by_ctx
                .get(&min_sim::PktCtx::LinkIdentify)
                .copied()
                .unwrap_or(0);
            (status, identify_tx)
        });
        match &status {
            min_node::PropagationSyncStatus::Offered { available, wanted } => {
                assert_eq!(
                    (*available, *wanted),
                    (0, 0),
                    "seed {seed}: A is not a mail client on this node — the page must not \
                     have entries, got available={available} wanted={wanted}"
                );
            }
            other => panic!("seed {seed}: sync not healed — terminal outcome {other:?}"),
        }
        assert_eq!(
            identify_tx, 0,
            "seed {seed}: the PQ sync leg names itself by M3, not by LINKIDENTIFY \
             — sent {identify_tx}"
        );
    }
}

/// What client A (node 0) did about its mailbox during one observation window.
#[derive(Debug, Default)]
struct SyncTally {
    /// `PropagationSyncState::Linking` events — one per sync start.
    linking: usize,
    /// Virtual time of each `Linking`, in ms.
    linking_at_ms: Vec<u64>,
    /// Virtual time of each `Failed`, in ms.
    failed_at_ms: Vec<u64>,
    /// `Offered { wanted: 0 }` events — syncs that ran to their end.
    completed: usize,
    /// `Failed` events.
    failed: usize,
    /// `NoNode` reasons, in arrival order.
    no_node: Vec<String>,
    /// Announces of C's propagation destination accepted by A: proof that the
    /// trigger event kept arriving through the window.
    node_announces: usize,
    /// LINKIDENTIFY transmissions over the whole run (second instrument).
    identify_tx: u64,
    /// PathRequest transmissions over the whole run. In this scene only A
    /// sends one: C is not a relay, and no other node has a propagation node
    /// configured, so this counts A's start-of-session path requests.
    path_request_tx: u64,
}

/// `PROP-AUTOSYNC-FIRES-ON-EVERY-ANNOUNCE`: run the propagation scene for
/// `window_ms` of virtual time and tally client A's mailbox syncs.
///
/// No workload is driven (`run.run()` is not called), so the only link A raises
/// is its own sync to C. `probe_at_ms` sends one manual `SyncPropagation` to A
/// at that moment: with no path to the node it answers `NoNode`, which is how
/// a test observes that the path was really gone instead of assuming it.
fn tally_client_syncs(
    loaded: &LoadedScenario,
    tweak_config: impl Fn(NodeId, &mut min_node::config::Config),
    window_ms: u64,
    probe_at_ms: Option<u64>,
) -> SyncTally {
    use min_node::{NodeEvent, PropagationSyncStatus as Sync};
    use std::time::Duration;

    // TASK-802: B is the node's client in the scene, to collect its mail;
    // here A is the only client, so the run's path requests are A's alone.
    let mut loaded = loaded.clone();
    loaded
        .scenario
        .propagation
        .as_mut()
        .expect("scene with a node")
        .nodes[0]
        .clients
        .retain(|id| *id == NodeId(0));
    let loaded = &loaded;
    let config_fn = |id: NodeId| {
        let mut config = min_sim::runner::node_config(loaded, id);
        tweak_config(id, &mut config);
        config
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    runtime.block_on(async {
        let mut run = min_sim::spawn_scenario(min_sim::SpawnArgs {
            scenario: &loaded.scenario,
            config_fn: &config_fn,
        })
        .expect("scene spawn");
        let node_dest = run.nodes[1]
            .propagation_dest_hash
            .expect("C (node 1) is the propagation node");
        let client_cmd = run.nodes[0].cmd_tx.clone();
        let mut tally = SyncTally::default();
        let window = tokio::time::sleep(Duration::from_millis(window_ms));
        tokio::pin!(window);
        let probe = tokio::time::sleep(Duration::from_millis(probe_at_ms.unwrap_or(window_ms)));
        tokio::pin!(probe);
        let mut probe_pending = probe_at_ms.is_some();
        loop {
            tokio::select! {
                _ = &mut window => break,
                _ = &mut probe, if probe_pending => {
                    probe_pending = false;
                    client_cmd
                        .send(min_node::NodeCommand::SyncPropagation)
                        .await
                        .expect("A command channel");
                }
                ev = run.next_event() => {
                    let Some((node, at_ms, event)) = ev else { break };
                    if node != NodeId(0) {
                        continue;
                    }
                    match event {
                        NodeEvent::PropagationSyncState { status } => match status {
                            Sync::Linking => {
                                tally.linking += 1;
                                tally.linking_at_ms.push(at_ms);
                            }
                            Sync::Offered { wanted: 0, .. } => tally.completed += 1,
                            Sync::Failed { .. } => {
                                tally.failed += 1;
                                tally.failed_at_ms.push(at_ms);
                            }
                            Sync::NoNode { reason } => tally.no_node.push(reason),
                            Sync::Requested | Sync::Offered { .. } => {}
                        },
                        NodeEvent::AnnounceReceived { destination_hash, .. }
                            if destination_hash == node_dest =>
                        {
                            tally.node_announces += 1
                        }
                        _ => {}
                    }
                }
            }
        }
        assert!(!probe_pending, "probe was scheduled inside the window");
        let report = run.shutdown().await;
        tally.identify_tx = report
            .transport
            .tx_by_ctx
            .get(&min_sim::PktCtx::LinkIdentify)
            .copied()
            .unwrap_or(0);
        tally.path_request_tx = report
            .transport
            .tx_by_ctx
            .get(&min_sim::PktCtx::PathRequest)
            .copied()
            .unwrap_or(0);
        tally
    })
}

/// `PROP-AUTOSYNC-FIRES-ON-EVERY-ANNOUNCE`: a live announce stream from the
/// node is not a sync schedule. Policy (`PKT-F10d-G1-AUTOSYNC`, decided
/// 2026-09-03): sync at start and when a path to the node appears, no
/// periodic sync — a steady tick hands the node a readable presence schedule.
///
/// Pre-registered outcomes (seed 1, 120 s window, C announces every 2 s):
/// - before the fix: one sync per accepted announce of C's propagation
///   destination (`linking == node_announces`);
/// - after: exactly one sync, completed, while A keeps hearing C's announces.
#[test]
fn autosync_runs_once_while_the_node_keeps_announcing() {
    let loaded = load_scenario_str(SCENARIO).expect("scenario parses");
    let tally = tally_client_syncs(&loaded, |_, _| {}, loaded.scenario.duration_ms, None);
    assert!(
        tally.node_announces >= 10,
        "the trigger event must keep arriving for the count to mean anything: {tally:?}"
    );
    assert_eq!(
        (tally.linking, tally.completed, tally.failed),
        (1, 1, 0),
        "a sync per node announce is a periodic sync: {tally:?}"
    );
}

/// `PROP-AUTOSYNC-FIRES-ON-EVERY-ANNOUNCE`, second leg of the policy: the path
/// to the node is lost (C goes offline, A's path-table GC evicts the entry)
/// and later reappears with C's announce ⇒ exactly one more sync.
///
/// A's path TTL is shortened to `PATH_TTL_SECS` so the eviction happens on the
/// first GC tick (`PATH_GC_INTERVAL_SECS`); the manual probe right after that
/// tick must answer `NoNode`, which proves the path was actually gone.
///
/// Pre-registered outcomes (seed 1, 120 s):
/// - before the fix: many syncs, one per announce on both sides of the outage;
/// - after: exactly two syncs (start + path reappearance), both completed, and
///   exactly one `NoNode` from the probe.
///
/// `PKT-F10d-G1-AUTOSYNC`: C's return connects A to it a second time, and that
/// reconnect must not repeat A's start-of-session path request to the node.
#[test]
fn autosync_runs_again_only_after_the_path_to_the_node_was_lost() {
    use min_node::config::PATH_GC_INTERVAL_SECS;
    use min_sim::{ScheduledAction, ScheduledEvent};

    const PATH_TTL_SECS: u64 = 20;
    const NODE_OFFLINE_MS: u64 = 10_000;
    let gc_tick_ms = PATH_GC_INTERVAL_SECS * 1000;
    assert!(
        NODE_OFFLINE_MS + PATH_TTL_SECS * 1000 < gc_tick_ms,
        "the path must already be stale on the first GC tick"
    );
    let probe_ms = gc_tick_ms + 5_000;
    let node_online_ms = gc_tick_ms + 10_000;

    let mut loaded = load_scenario_str(SCENARIO).expect("scenario parses");
    loaded.scenario.schedule.push(ScheduledEvent {
        at_ms: NODE_OFFLINE_MS,
        action: ScheduledAction::NodeOffline { id: NodeId(1) },
    });
    loaded.scenario.schedule.push(ScheduledEvent {
        at_ms: node_online_ms,
        action: ScheduledAction::NodeOnline { id: NodeId(1) },
    });
    let tally = tally_client_syncs(
        &loaded,
        |id, config| {
            if id == NodeId(0) {
                config.path.ttl_secs = PATH_TTL_SECS;
            }
        },
        loaded.scenario.duration_ms,
        Some(probe_ms),
    );
    assert_eq!(
        tally.no_node.len(),
        1,
        "the probe must find no path to the node: {tally:?}"
    );
    assert!(
        tally.no_node[0].contains("path"),
        "NoNode for a reason other than a missing path: {tally:?}"
    );
    assert_eq!(
        (tally.linking, tally.completed, tally.failed),
        (2, 2, 0),
        "expected one sync at start and one when the path reappeared: {tally:?}"
    );
    assert_eq!(
        tally.path_request_tx, 1,
        "one path request to the node per start, not one per reconnect: {tally:?}"
    );
}

/// `BOOT-SYNC-FAILURE-NEVER-RETRIED`: the start-of-session sync fails while
/// the path to the node stays known, and the client retries it on its own.
///
/// C goes offline 6 ms into the run, right after A's first sync raised its
/// Link (1 ms, measured 2026-10-05; 2 ms since the first self-announce is
/// drawn from a start window, TASK-369; 4 ms since an edge without a medium
/// serialises its packets, TASK-738, measured 2026-12-14), and returns at
/// 15 s. A keeps C's path
/// (default TTL), so C's later announces do not "open" it, and no trigger
/// existed for a second sync.
///
/// Pre-registered outcomes (seed 1, 120 s window, measured before the fix):
/// - before: one sync, failed at 11 s, nothing after it (`linking = 1`); a
///   manual probe at 100 s did complete, so the path was alive;
/// - after: the failed sync is retried [`SYNC_RETRY_BASE`] after its end (one
///   debt tick of slack) and completes; no third sync — success owes nothing.
///
/// TASK-817 (the first failed sync in a row is retried at once): the retry
/// at once comes while C is still offline and fails too, at 22 s; the one
/// after it waits [`SYNC_RETRY_BASE`] and completes. Three syncs, two
/// failures, one completion.
///
/// TASK-818: C's return at 15 s is a new neighbour for A while the retry at
/// once is running, so the third sync goes at the neighbour's pull, held
/// [`SYNC_RETRY_BASE`] after the retry started (41.5 s), not a pause after
/// its failure (52 s, measured before TASK-818).
#[test]
fn a_failed_start_of_session_sync_is_retried_while_the_path_lives() {
    use min_node::sync_debt::{NEIGHBOUR_PULL_DELAY, SYNC_RETRY_BASE};
    use min_sim::{ScheduledAction, ScheduledEvent};

    const NODE_OFFLINE_MS: u64 = 6;
    const NODE_ONLINE_MS: u64 = 15_000;
    let mut loaded = load_scenario_str(SCENARIO).expect("scenario parses");
    loaded.scenario.schedule.push(ScheduledEvent {
        at_ms: NODE_OFFLINE_MS,
        action: ScheduledAction::NodeOffline { id: NodeId(1) },
    });
    loaded.scenario.schedule.push(ScheduledEvent {
        at_ms: NODE_ONLINE_MS,
        action: ScheduledAction::NodeOnline { id: NodeId(1) },
    });
    let tally = tally_client_syncs(&loaded, |_, _| {}, loaded.scenario.duration_ms, None);

    assert_eq!(
        tally.failed_at_ms.len(),
        2,
        "the scene must fail the first sync and its retry at once: {tally:?}"
    );
    assert!(
        tally.linking_at_ms[0] < NODE_OFFLINE_MS,
        "the first sync must start before C leaves: {tally:?}"
    );
    assert!(
        tally.node_announces > 0,
        "A must keep hearing C after its return: {tally:?}"
    );
    assert_eq!(
        (tally.linking, tally.completed),
        (3, 1),
        "the failed sync must be retried at once, then after a pause, and complete: {tally:?}"
    );
    let (first_failed, at_once) = (tally.failed_at_ms[0], tally.linking_at_ms[1]);
    assert!(
        at_once >= first_failed && at_once <= first_failed + 1_000,
        "retry at {at_once} ms, failure at {first_failed} ms: expected at once: {tally:?}"
    );
    let retry = tally.linking_at_ms[2];
    let base = SYNC_RETRY_BASE.as_millis() as u64;
    let pull = (NODE_ONLINE_MS + NEIGHBOUR_PULL_DELAY.as_millis() as u64).max(at_once + base);
    assert!(
        retry >= pull && retry <= pull + 1_000,
        "retry at {retry} ms, retry at once at {at_once} ms, C back at {NODE_ONLINE_MS} ms: \
         expected the neighbour's pull at {pull} ms: {tally:?}"
    );
}

/// TASK-349 and TASK-617 point 1: A's sync is named here (A answers on its
/// permanent address), and its upload pays with a stamp, so the upload is
/// raised under a throwaway identity and does not ride the sync's Link: a
/// Link it rode would name it. The price is a Link and an upgrade of its own
/// (≈17 KB on this scene). A named upload still rides an idle Link
/// (`client_link_reused`, `file_pull_sim`).
#[test]
fn a_stamped_upload_does_not_ride_the_named_sync_link() {
    let loaded = load_scenario_str(SCENARIO).expect("scenario parses");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    let out = runtime
        .block_on(run_once(RunOnceArgs {
            loaded: &loaded,
            trace: TraceLevel::Off,
        }))
        .expect("run");
    let e2e = out.summary.e2e.expect("workload set ⇒ e2e report present");
    assert_eq!(e2e.delivery_ratio, 1.0, "the offline message arrives");
    let a = &out.summary.node_metrics[0];
    assert_eq!(
        a.link_pq_upgrade_started, 2,
        "A upgrades a Link for the sync and another for the upload"
    );
    assert_eq!(a.client_link_reused, 0, "the upload rode the sync's Link");
}

/// TASK-818: what one mailbox sync attempt of client A costs on the air, by
/// arm: the node gone (`unreachable`), the node admitting nobody
/// (`refuses`, `PropagationAdmission::AllowList` with an empty list), and a
/// node that answers with an empty mailbox (`nothing to fetch`). Bytes are
/// every transmission of the scene, both directions, once per transmission,
/// without announces and path requests; split at A's `Linking` events.
#[test]
#[ignore = "measurement, run by hand"]
#[allow(clippy::print_stdout)]
fn explore_sync_attempt_bytes() {
    use min_node::{NodeEvent, PropagationSyncStatus as Sync};
    use min_sim::{PktCtx, ScheduledAction, ScheduledEvent};
    use std::collections::BTreeMap;
    use std::time::Duration;

    const WINDOW_MS: u64 = 300_000;
    for arm in ["unreachable", "refuses", "nothing to fetch"] {
        let mut loaded = load_scenario_str(SCENARIO).expect("scenario parses");
        loaded.scenario.schedule.clear();
        loaded.scenario.duration_ms = WINDOW_MS;
        loaded
            .scenario
            .propagation
            .as_mut()
            .expect("scene with a node")
            .nodes[0]
            .clients
            .retain(|id| *id == NodeId(0));
        if arm == "unreachable" {
            loaded.scenario.schedule.push(ScheduledEvent {
                at_ms: 6,
                action: ScheduledAction::NodeOffline { id: NodeId(1) },
            });
        }
        let loaded = &loaded;
        let config_fn = |id: NodeId| {
            let mut config = min_sim::runner::node_config(loaded, id);
            if arm == "refuses" && id == NodeId(1) {
                config.propagation.admission = min_node::config::PropagationAdmission::AllowList;
                config.propagation.allowed_uploaders.clear();
            }
            config
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .expect("paused runtime");
        runtime.block_on(async {
            let mut run = min_sim::spawn_scenario(min_sim::SpawnArgs {
                scenario: &loaded.scenario,
                config_fn: &config_fn,
            })
            .expect("scene spawn");
            run.net.tap_wire();
            let mut cuts: Vec<(u64, usize)> = Vec::new();
            let mut outcomes: Vec<String> = Vec::new();
            let window = tokio::time::sleep(Duration::from_millis(WINDOW_MS));
            tokio::pin!(window);
            loop {
                tokio::select! {
                    _ = &mut window => break,
                    ev = run.next_event() => {
                        let Some((node, at_ms, event)) = ev else { break };
                        if node != NodeId(0) {
                            continue;
                        }
                        if let NodeEvent::PropagationSyncState { status } = event {
                            match status {
                                Sync::Linking => {
                                    cuts.push((at_ms, run.net.tapped_wire().len()));
                                }
                                Sync::Requested => {}
                                other => outcomes.push(format!("{at_ms} ms {other:?}")),
                            }
                        }
                    }
                }
            }
            let wire = run.net.tapped_wire();
            let _ = run.shutdown().await;
            let counted = |ctx: &PktCtx| {
                !matches!(
                    ctx,
                    PktCtx::Announce | PktCtx::PathRequest | PktCtx::PathResponse
                )
            };
            println!("ARM {arm}: {} attempts in {WINDOW_MS} ms", cuts.len());
            for o in &outcomes {
                println!("  outcome {o}");
            }
            for (i, (at, from)) in cuts.iter().enumerate() {
                let to = cuts.get(i + 1).map_or(wire.len(), |c| c.1);
                let mut by_ctx: BTreeMap<String, (u64, u64)> = BTreeMap::new();
                for (ctx, bytes) in wire[*from..to].iter().filter(|(c, _)| counted(c)) {
                    let e = by_ctx.entry(format!("{ctx:?}")).or_default();
                    e.0 += 1;
                    e.1 += bytes.len() as u64;
                }
                let total: u64 = by_ctx.values().map(|v| v.1).sum();
                println!("  attempt {i} at {at} ms: {total} B {by_ctx:?}");
            }
        });
    }
}

/// TASK-825: one sync attempt of client 0 with node 1 as the air carried
/// it: bytes by direction and message type, and the Resources each side
/// sent (an advertisement opens one, the sender's parts after it belong to
/// it). Announces and path traffic are left out.
#[derive(Default)]
struct SyncAttempt {
    at_ms: u64,
    by: std::collections::BTreeMap<(&'static str, String), (u64, u64)>,
    resources: std::collections::BTreeMap<&'static str, Vec<(u64, u64)>>,
}

impl SyncAttempt {
    fn total(&self) -> u64 {
        self.by.values().map(|v| v.1).sum()
    }

    fn bytes(&self, dir: &str, ctx: &str) -> u64 {
        self.by
            .iter()
            .filter(|((d, c), _)| *d == dir && c == ctx)
            .map(|(_, v)| v.1)
            .sum()
    }
}

const CLIENT_TO_NODE: &str = "client->node";
const NODE_TO_CLIENT: &str = "node->client";

/// TASK-825: run the scene with client 0 alone on node 1 for `window_ms`,
/// `schedule` added, node 1 refusing every sync when `refuses`; return the
/// client's sync outcomes and its attempts, split at its `Linking` events.
fn measure_sync_attempts(
    window_ms: u64,
    refuses: bool,
    schedule: Vec<min_sim::ScheduledEvent>,
) -> (Vec<String>, Vec<SyncAttempt>) {
    use min_node::{NodeEvent, PropagationSyncStatus as Sync};
    use min_sim::PktCtx;
    use std::time::Duration;

    let mut loaded = load_scenario_str(SCENARIO).expect("scenario parses");
    loaded.scenario.schedule = schedule;
    loaded.scenario.duration_ms = window_ms;
    loaded
        .scenario
        .propagation
        .as_mut()
        .expect("scene with a node")
        .nodes[0]
        .clients
        .retain(|id| *id == NodeId(0));
    let loaded = &loaded;
    let config_fn = |id: NodeId| {
        let mut config = min_sim::runner::node_config(loaded, id);
        if refuses && id == NodeId(1) {
            config.propagation.admission = min_node::config::PropagationAdmission::AllowList;
            config.propagation.allowed_uploaders.clear();
        }
        config
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    runtime.block_on(async {
        let mut run = min_sim::spawn_scenario(min_sim::SpawnArgs {
            scenario: &loaded.scenario,
            config_fn: &config_fn,
        })
        .expect("scene spawn");
        run.net.tap_wire();
        let mut cuts: Vec<(u64, usize)> = Vec::new();
        let mut outcomes: Vec<String> = Vec::new();
        let window = tokio::time::sleep(Duration::from_millis(window_ms));
        tokio::pin!(window);
        loop {
            tokio::select! {
                _ = &mut window => break,
                ev = run.next_event() => {
                    let Some((node, at_ms, event)) = ev else { break };
                    if node != NodeId(0) {
                        continue;
                    }
                    if let NodeEvent::PropagationSyncState { status } = event {
                        match status {
                            Sync::Linking => cuts.push((at_ms, run.net.tapped_wire_from().len())),
                            Sync::Requested => {}
                            other => outcomes.push(format!("{at_ms} ms {other:?}")),
                        }
                    }
                }
            }
        }
        let wire = run.net.tapped_wire_from();
        let _ = run.shutdown().await;
        // `Linking` is emitted after the attempt's `LinkRequest` left: the
        // cut moves back to it, so each attempt owns its request.
        let mut floor = 0;
        for cut in cuts.iter_mut() {
            let emitted_at = cut.1;
            if let Some(lr) = (floor..emitted_at)
                .rev()
                .find(|&i| wire[i].0 == NodeId(0) && wire[i].1 == PktCtx::LinkRequest)
            {
                cut.1 = lr;
            }
            floor = emitted_at;
        }
        let counted = |ctx: &PktCtx| {
            !matches!(
                ctx,
                PktCtx::Announce | PktCtx::PathRequest | PktCtx::PathResponse
            )
        };
        let side = |from: NodeId| match from {
            NodeId(0) => CLIENT_TO_NODE,
            NodeId(1) => NODE_TO_CLIENT,
            _ => "other",
        };
        let mut attempts = Vec::new();
        for (i, (at_ms, from)) in cuts.iter().enumerate() {
            let to = cuts.get(i + 1).map_or(wire.len(), |c| c.1);
            let mut attempt = SyncAttempt {
                at_ms: *at_ms,
                ..SyncAttempt::default()
            };
            for (node, ctx, bytes) in wire[*from..to].iter().filter(|(_, c, _)| counted(c)) {
                let dir = side(*node);
                let len = bytes.len() as u64;
                let e = attempt.by.entry((dir, format!("{ctx:?}"))).or_default();
                e.0 += 1;
                e.1 += len;
                let list = attempt.resources.entry(dir).or_default();
                match ctx {
                    PktCtx::ResourceAdv => list.push((1, len)),
                    PktCtx::ResourcePart => {
                        if let Some(last) = list.last_mut() {
                            last.0 += 1;
                            last.1 += len;
                        }
                    }
                    _ => {}
                }
            }
            attempts.push(attempt);
        }
        (outcomes, attempts)
    })
}

/// TASK-825: what a sync attempt's bytes are. Five cases: the node
/// unreachable; the node refusing, on a fresh Link and on the live one; the
/// node refusing again on a fresh Link after the first one was lost; a sync
/// that succeeds with nothing to fetch; and the same after the client
/// restarts (does a restart fetch the node's part A, or push the client's
/// own bundle again?).
#[test]
#[ignore = "measurement, run by hand"]
#[allow(clippy::print_stdout)]
fn explore_sync_attempt_breakdown() {
    use min_sim::{ScheduledAction, ScheduledEvent};

    // Past the Link's stale time, so the attempt after the gap opens a new one.
    const GAP_MS: u64 = 1_800_000;
    let restart = ScheduledAction::NodeRestart {
        id: NodeId(0),
        forget_pairs: false,
        forget_prekeys: false,
        backup_prekeys: false,
        restore_prekeys: false,
    };
    let at = |at_ms: u64, action: ScheduledAction| ScheduledEvent { at_ms, action };
    let arms: Vec<(&str, u64, bool, Vec<ScheduledEvent>)> = vec![
        (
            "unreachable",
            300_000,
            false,
            vec![at(6, ScheduledAction::NodeOffline { id: NodeId(1) })],
        ),
        ("refuses", 300_000, true, vec![]),
        (
            "refuses, Link lost between",
            GAP_MS + 300_000,
            true,
            vec![
                at(2_000, ScheduledAction::NodeOffline { id: NodeId(1) }),
                at(GAP_MS, ScheduledAction::NodeOnline { id: NodeId(1) }),
            ],
        ),
        ("succeeds, nothing to fetch", 300_000, false, vec![]),
        (
            "succeeds, client restarted between",
            300_000,
            false,
            vec![at(60_000, restart)],
        ),
    ];
    for (arm, window_ms, refuses, schedule) in arms {
        let (outcomes, attempts) = measure_sync_attempts(window_ms, refuses, schedule);
        println!("ARM {arm}: {} attempts in {window_ms} ms", attempts.len());
        for o in &outcomes {
            println!("  outcome {o}");
        }
        for (i, attempt) in attempts.iter().enumerate() {
            println!(
                "  attempt {i} at {} ms: {} B",
                attempt.at_ms,
                attempt.total()
            );
            for ((dir, ctx), (n, b)) in &attempt.by {
                println!("    {dir:13} {ctx:14} {n:3} pkts {b:6} B");
            }
            for (dir, list) in &attempt.resources {
                let sizes: Vec<String> = list
                    .iter()
                    .map(|(n, b)| format!("{b} B in {n} pkts"))
                    .collect();
                println!("    resources {dir}: [{}]", sizes.join(", "));
            }
        }
    }
    println!(
        "SIZES M1 {} (+claim {}), M2 {} (with part A {}), M3 {}, part A {}",
        min_ratchet::link_upgrade::M1_LEN,
        min_ratchet::link_upgrade::M1_WITH_CLAIM_LEN,
        min_ratchet::link_upgrade::M2_V1_LEN,
        min_ratchet::link_upgrade::M2_V1_WITH_PART_A_LEN,
        min_ratchet::link_upgrade::M3_V1_LEN,
        min_ratchet::pq_bundle::PQ_BUNDLE_PART_A_WIRE_LEN,
    );
}

/// TASK-825: the node's part A (its ML-DSA-65 key, 1964 B) rides M2 of the
/// first upgrade only. The client keeps the identity it proved, on disk, so
/// the upgrade after a restart, with nothing left in memory, asks for none:
/// the node's Resources to the client are smaller by part A at least.
#[test]
fn the_node_bundle_is_not_fetched_twice() {
    use min_sim::{ScheduledAction, ScheduledEvent};

    let restart = ScheduledEvent {
        at_ms: 60_000,
        action: ScheduledAction::NodeRestart {
            id: NodeId(0),
            forget_pairs: false,
            forget_prekeys: false,
            backup_prekeys: false,
            restore_prekeys: false,
        },
    };
    let (outcomes, attempts) = measure_sync_attempts(120_000, false, vec![restart]);
    assert_eq!(
        attempts.len(),
        2,
        "one sync before the restart and one after it: {outcomes:?}"
    );
    let parts = |a: &SyncAttempt| a.bytes(NODE_TO_CLIENT, "ResourcePart");
    let (first, second) = (parts(&attempts[0]), parts(&attempts[1]));
    let part_a = min_ratchet::pq_bundle::PQ_BUNDLE_PART_A_WIRE_LEN as u64;
    assert!(
        first >= part_a,
        "the first upgrade carries the node's part A: {first} B"
    );
    assert!(
        second + part_a <= first,
        "the node's part A came again after the restart: {second} B of Resource parts \
         from the node, {first} B the first time"
    );
}

/// TASK-824: the paces the link between client 0 and node 1 flaps at in
/// the refusing node's hour, `(period, down)` in ms: steady; down for
/// seconds, the sync Link surviving; and down for ten minutes in fifteen,
/// past the Link's keepalive, so each return needs a new Link.
const FLAPS: [Option<(u64, u64)>; 5] = [
    None,
    Some((60_000, 10_000)),
    Some((300_000, 10_000)),
    Some((924_000, 10_000)),
    Some((900_000, 600_000)),
];

/// TASK-824: the link between client 0 and node 1 drops every `period_ms`
/// for `down_ms` (`flap`), through `window_ms`; `None` keeps it up.
fn flapping(flap: Option<(u64, u64)>, window_ms: u64) -> Vec<min_sim::ScheduledEvent> {
    use min_sim::{LinkModel, ScheduledAction, ScheduledEvent};

    let Some((period_ms, down_ms)) = flap else {
        return Vec::new();
    };
    (1..)
        .map(|k| k * period_ms)
        .take_while(|at| at + down_ms < window_ms)
        .flat_map(|at| {
            [
                ScheduledEvent {
                    at_ms: at,
                    action: ScheduledAction::LinkDown {
                        a: NodeId(0),
                        b: NodeId(1),
                    },
                },
                ScheduledEvent {
                    at_ms: at + down_ms,
                    action: ScheduledAction::LinkUp {
                        a: NodeId(0),
                        b: NodeId(1),
                        link: LinkModel::preset_tcp_lan(),
                    },
                },
            ]
        })
        .collect()
}

/// TASK-824 (AC#4), the scene of TASK-818's storm: a node that refuses
/// every sync, for two hours, with the link to it steady or flapping at
/// several paces. Prints the attempts and the bytes between client and
/// node, the first hour (the first contact in it) and the second apart.
/// `NO_COMEBACK=1` plays a node from before TASK-824.
#[test]
#[ignore = "measurement, run by hand"]
#[allow(clippy::print_stdout)]
fn explore_refusing_node_hour_bytes() {
    const HOUR_MS: u64 = 3_600_000;
    if std::env::var("NO_COMEBACK").is_ok_and(|v| v == "1") {
        min_node::propagation::sync::set_refusals_name_no_comeback_measurement(true);
    }
    for flap in FLAPS {
        let (outcomes, attempts) =
            measure_sync_attempts(2 * HOUR_MS, true, flapping(flap, 2 * HOUR_MS));
        let hour = |h: u64| {
            let of: Vec<&SyncAttempt> =
                attempts.iter().filter(|a| a.at_ms / HOUR_MS == h).collect();
            (of.len(), of.iter().map(|a| a.total()).sum::<u64>())
        };
        let (first, second) = (hour(0), hour(1));
        println!(
            "FLAP {flap:?}: hour 1 {} attempts {} B; hour 2 {} attempts {} B; {} outcomes",
            first.0,
            first.1,
            second.0,
            second.1,
            outcomes.len()
        );
        for a in &attempts {
            println!("  attempt at {} ms: {} B", a.at_ms, a.total());
        }
    }
}

/// TASK-824 (AC#3): a node from before TASK-824 refuses with no word on
/// when to come back, and its client retries as it did: the attempts of
/// the steady hour fall where they fell before (measured on `fb8903cbf`,
/// `explore_refusing_node_hour_bytes`).
#[test]
fn a_refusal_without_a_reason_keeps_the_ladder() {
    const HOUR_MS: u64 = 3_600_000;
    min_node::propagation::sync::set_refusals_name_no_comeback_measurement(true);
    let (outcomes, attempts) = measure_sync_attempts(HOUR_MS, true, Vec::new());
    let at: Vec<u64> = attempts.iter().map(|a| a.at_ms).collect();
    assert_eq!(
        at,
        vec![4, 500, 31_000, 91_500, 212_000, 452_500, 933_000, 1_833_500, 2_734_000],
        "outcomes {outcomes:?}"
    );
}

/// TASK-824 (AC#1): a node that refuses this client for good is not asked
/// again within the hour, however the link to it flaps: one attempt, the
/// one that was refused.
#[test]
fn a_permanent_refusal_stops_the_retries() {
    const HOUR_MS: u64 = 3_600_000;
    for flap in FLAPS {
        let (outcomes, attempts) = measure_sync_attempts(HOUR_MS, true, flapping(flap, HOUR_MS));
        let at: Vec<u64> = attempts.iter().map(|a| a.at_ms).collect();
        assert_eq!(
            attempts.len(),
            1,
            "link flapping (period, down) {flap:?} ms: attempts at {at:?} ms, outcomes {outcomes:?}"
        );
    }
}

/// TASK-824, decision of 2026-12-18 (variant 1): an operator who adds a
/// client to a private node's access list and restarts the node changes the
/// node's card, so the client that was refused for good comes back by
/// itself and gets the mail the node holds for it — no restart of the
/// client, no new path, no command.
///
/// Node 1 starts admitting nobody; recipient 2 syncs at its start and is
/// refused for good. Node 1 restarts with 0 and 2 on its list; 2 goes out
/// of reach, 0 writes to it, the letter waits on the node; 2 returns.
#[test]
fn a_client_added_to_the_access_list_comes_back_by_itself() {
    use min_node::NodeEvent;
    use min_sim::{ScheduledAction, ScheduledEvent};
    use std::time::Duration;

    const RESTART_MS: u64 = 20_000;
    const AWAY_MS: u64 = 30_000;
    const SEND_MS: u64 = 40_000;
    const BACK_MS: u64 = 60_000;
    const WINDOW_MS: u64 = 1_800_000;

    let mut loaded = load_scenario_str(SCENARIO).expect("scenario parses");
    loaded.scenario.workload = min_sim::Workload::None;
    loaded.scenario.duration_ms = WINDOW_MS;
    loaded.scenario.schedule = vec![
        ScheduledEvent {
            at_ms: RESTART_MS,
            action: ScheduledAction::NodeRestart {
                id: NodeId(1),
                forget_pairs: false,
                forget_prekeys: false,
                backup_prekeys: false,
                restore_prekeys: false,
            },
        },
        ScheduledEvent {
            at_ms: AWAY_MS,
            action: ScheduledAction::NodeOffline { id: NodeId(2) },
        },
        ScheduledEvent {
            at_ms: SEND_MS,
            action: ScheduledAction::Send {
                who: NodeId(0),
                to: NodeId(2),
                payload_bytes: 64,
            },
        },
        ScheduledEvent {
            at_ms: BACK_MS,
            action: ScheduledAction::NodeOnline { id: NodeId(2) },
        },
    ];
    let loaded = &loaded;
    let private = |id: NodeId| {
        let mut config = min_sim::runner::node_config(loaded, id);
        if id == NodeId(1) {
            config.propagation.admission = min_node::config::PropagationAdmission::AllowList;
            config.propagation.allowed_uploaders.clear();
        }
        // A private node admits by name: the writer uploads under its own.
        if id == NodeId(0) {
            config.propagation.upload_auth = min_node::config::UploadAuth::Identify;
        }
        config
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime");
    runtime.block_on(async {
        let mut run = min_sim::spawn_scenario(min_sim::SpawnArgs {
            scenario: &loaded.scenario,
            config_fn: &private,
        })
        .expect("scene spawn");
        let core_hex = |id: NodeId| {
            let core = run.nodes[id.0 as usize].identity().public_bytes();
            hex::encode(
                min_identity::PublicIdentity::from_bytes(&core)
                    .expect("core keys")
                    .hash(),
            )
        };
        let listed = vec![core_hex(NodeId(0)), core_hex(NodeId(2))];
        let unstamped = vec![core_hex(NodeId(0))];
        run.nodes[1].edit_config_on_restart(move |config| {
            config.propagation.allowed_uploaders = listed;
            config.propagation.allow_unstamped_from = unstamped;
        });

        let mut refused_before_restart = false;
        let mut got_at: Option<u64> = None;
        let window = tokio::time::sleep(Duration::from_millis(WINDOW_MS));
        tokio::pin!(window);
        loop {
            tokio::select! {
                _ = &mut window => break,
                ev = run.next_event() => {
                    let Some((node, at_ms, event)) = ev else { break };
                    match event {
                        NodeEvent::PropagationSyncState {
                            status: min_node::PropagationSyncStatus::Failed { .. },
                        } if node == NodeId(2) && at_ms < RESTART_MS => {
                            refused_before_restart = true;
                        }
                        NodeEvent::LxmfReceived { .. } if node == NodeId(2) => {
                            got_at.get_or_insert(at_ms);
                        }
                        _ => {}
                    }
                }
            }
        }
        let _ = run.shutdown().await;
        assert!(
            refused_before_restart,
            "scene precondition: the private node refused 2 before it was listed"
        );
        let got_at = got_at.expect(
            "2 was added to the node's list and the node restarted, yet 2 never came back \
             for the letter the node holds for it",
        );
        assert!(
            got_at >= BACK_MS,
            "the letter came while 2 was away: {got_at} ms"
        );
    });
}
