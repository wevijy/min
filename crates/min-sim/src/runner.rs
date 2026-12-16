// SPDX-License-Identifier: Apache-2.0
//! SIM-2 P2 S1: run one scenario end-to-end, from [`LoadedScenario`] to
//! [`SummaryJson`].
//!
//! Moved out of `examples/run_scenario.rs` because there are now two kinds of run
//! kinds: a single run (artifacts to disk) and a multi-seed campaign
//! ([`crate::campaign`]). Forking this logic would mean that the campaign
//! measures slightly not the same thing as a single run, and the divergence would surface
//! in the before/after comparison.
//!
//! **The runtime stays with the caller:** [`run_once`] is async, and a fresh
//! `current_thread` + `start_paused` runtime per run is built by the runner
//! (the virtual clock must start from zero). This is done on purpose:
//! `start_paused` lives behind the tokio `test-util` feature, which examples and
//! tests have but the library itself does not; if the library built its own runtime, `cargo
//! build -p min-sim` would stop compiling.

use crate::harness::{spawn_scenario_by_bare_address, spawn_scenario_staggered, SpawnArgs};
use crate::net::NodeId;
use crate::scenario_file::LoadedScenario;
#[cfg(test)]
use crate::trace::PktCtx;
use crate::trace::{
    EdgeMeta, NodeMeta, SummaryJson, TraceEvent, TraceRecord, TransportSummary, SCHEMA_VERSION,
};
use min_node::config::{Config, TransportMode};

/// /// Trace level of the run: `Off` — only `summary.json`; `Events` —
/// /// app events; `Packets` — plus every transport transmission.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum TraceLevel {
    /// No trace records; only `summary.json`.
    Off,
    /// Every trace record except per-packet `Pkt` ones.
    #[default]
    Events,
    /// Every trace record, `Pkt` transmissions included.
    Packets,
}

impl TraceLevel {
    /// /// Parse the value of the `--trace` flag.
    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s {
            "off" => Some(Self::Off),
            "events" => Some(Self::Events),
            "packets" => Some(Self::Packets),
            _ => None,
        }
    }
}

/// /// Arguments of [`run_once`] (RORO).
pub struct RunOnceArgs<'a> {
    /// The parsed scenario file to run.
    pub loaded: &'a LoadedScenario,
    /// Which trace records to keep.
    pub trace: TraceLevel,
}

/// /// Result of the run: the `summary.json` artifact + the collected trace records
/// /// (empty at [`TraceLevel::Off`]).
pub struct RunOnce {
    /// The `summary.json` artifact of the run.
    pub summary: SummaryJson,
    /// Trace records kept at the run's [`TraceLevel`], in receipt order.
    pub trace: Vec<TraceRecord>,
}

/// TASK-592: switch `config` to the world before cards: the node sends its
/// personal announce and answers on its permanent address. The library
/// default is the app's (both off). A scene on this is a debt, moved to
/// cards (`known_peers`) unless its subject is the announce or the permanent
/// address itself; a scene file says the same with `personal_announce = true`
/// and `answers_permanent = true` in `[node_config]`.
pub fn met_by_announce(config: &mut Config) {
    config.announce.personal = true;
    config.announce.answers_permanent = true;
}

/// /// Node config from the scenario hints: relay mode and the self-announce interval.
/// /// Public, because this is the interpretation of the `[node_config]` section —
/// /// the hand-written harness tests must use the same one as the runner.
pub fn node_config(loaded: &LoadedScenario, id: NodeId) -> Config {
    let mut config = Config::default();
    if let Some(secs) = loaded.announce_interval_secs {
        config.announce.self_interval_secs = secs;
    }
    if loaded.relays.contains(&id.0) {
        config.transport.mode = TransportMode::On;
    }
    // // PKT-F1: counterfactual arm — `--set node_config.resource_proof_knocks=0`
    // // disables the fix of the one-shot `RESOURCE_PRF` with the same binary.
    if let Some(knocks) = loaded.resource_proof_knocks {
        config.resource.proof_knocks = knocks;
    }
    // // `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: counterfactual arm —
    // // `--set node_config.offline_handoff_after_attempts=1000` raises the threshold
    // // above any attempt count reachable in the scene, i.e. disables
    // // the handoff of a silent line to the propagation node, with the same binary.
    if let Some(after) = loaded.offline_handoff_after_attempts {
        config.outbox.offline_handoff_after_attempts = after;
    }
    // // `PROP-DELIVERY-FANOUT-UNCAPPED`: counterfactual arm —
    // // `--set node_config.prop_max_concurrent_deliveries=0` lifts the cap,
    // // restoring the push "a Link per envelope at once", with the same binary.
    if let Some(cap) = loaded.prop_max_concurrent_deliveries {
        config.propagation.max_concurrent_deliveries = cap;
    }
    // // `DELIVERY-REDRIVE-POLICY`: three arms of one policy —
    // `--set node_config.redrive_on_announce=all|retried|off`.
    if let Some(policy) = loaded.redrive_on_announce {
        config.outbox.redrive_on_announce = policy;
    }
    // `UNLINK-1`: `--set node_config.personal_announce=false` is the arm
    // "found by path request alone", with the same binary.
    if let Some(personal) = loaded.personal_announce {
        config.announce.personal = personal;
    }
    // TASK-592: `--set node_config.answers_permanent=false` is the arm "the
    // permanent address is not answered for".
    if let Some(answers) = loaded.answers_permanent {
        config.announce.answers_permanent = answers;
    }
    // TASK-617: acquaintances by a bare address share no meeting secret. Such
    // a scene stands for the clients that file mail under the addressee's
    // permanent address, the mail the node's push on announce serves.
    if loaded.meeting_secrets == Some(false) {
        config.propagation.file_without_mailbox = true;
    }
    // // `COLD-START-STALL-UNDER-LOSS`: counterfactual arm —
    // // `--set node_config.handshake_fail_fast=false` restores the previous
    // // behaviour (the stage gave up after 7 s, the record lives up to 30 s).
    if let Some(fail_fast) = loaded.handshake_fail_fast {
        config.ratchet.handshake_fail_fast = fail_fast;
    }
    // // Dummy arm: `--set node_config.handshake_stage_grace_secs=18` removes
    // // the record at about the same time its TTL would have, — the same extra removal and
    // // restart, but with no gain in unblocking the queue. It separates the mechanism from
    // // a plain re-draw of the loss lottery.
    if let Some(grace) = loaded.handshake_stage_grace_secs {
        config.ratchet.handshake_stage_grace_secs = grace;
    }
    // // TASK-170 (e): the serve limits a scene shrinks to its scale.
    if let Some(limits) = loaded.bundle_serve {
        config.bundle_serve = limits;
    }
    config
}

/// /// Run a scenario: spawn nodes → workload → report.
///
/// /// Requires the caller's `current_thread` + `start_paused` runtime (see
/// /// the module docs and the crate-level virtual-time invariant).
pub async fn run_once(args: RunOnceArgs<'_>) -> anyhow::Result<RunOnce> {
    let RunOnceArgs { loaded, trace } = args;

    let config_fn = |id: NodeId| node_config(loaded, id);

    // TASK-592: `--set node_config.meeting_secrets=false` is the arm
    // "acquainted by a bare address".
    let spawn = if loaded.meeting_secrets == Some(false) {
        spawn_scenario_by_bare_address
    } else {
        spawn_scenario_staggered
    };
    let mut run = spawn(
        SpawnArgs {
            scenario: &loaded.scenario,
            config_fn: &config_fn,
        },
        loaded.start_jitter_ms,
    )?;

    let mut trace_rx = None;
    if trace != TraceLevel::Off {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
        run.set_trace(tx);
        trace_rx = Some(rx);
    }

    let node_meta: Vec<NodeMeta> = run
        .nodes
        .iter()
        .map(|n| NodeMeta {
            id: n.id.0,
            dest_hash: hex::encode(n.dest_hash),
            pos: loaded
                .positions
                .as_ref()
                .map(|ps| [ps[n.id.0 as usize].x_m, ps[n.id.0 as usize].y_m]),
        })
        .collect();

    run.run().await?;
    let report = run.shutdown().await;

    // // We collect the trace after the run: the unbounded channel already holds all records,
    // // the senders are dropped by the shutdown.
    let mut records = Vec::new();
    if let Some(mut rx) = trace_rx {
        while let Ok(record) = rx.try_recv() {
            if trace == TraceLevel::Events && matches!(record.event, TraceEvent::Pkt { .. }) {
                continue;
            }
            records.push(record);
        }
    }

    let edges: Vec<EdgeMeta> = loaded
        .scenario
        .resolved_edges()
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .into_iter()
        .map(|(a, b, link)| EdgeMeta {
            a: a.0,
            b: b.0,
            link,
        })
        .collect();

    let summary = SummaryJson {
        schema_version: SCHEMA_VERSION,
        name: loaded.name.clone(),
        seed: loaded.scenario.seed,
        nodes: loaded.scenario.nodes,
        duration_ms: loaded.scenario.duration_ms,
        delivery_is_metric: loaded.scenario.delivery_is_metric,
        node_meta,
        edges,
        transport: TransportSummary::from_report(&report.transport),
        e2e: report.e2e.clone(),
        node_metrics: report.node_metrics.clone(),
        medium: report.medium.clone(),
        group: report.group.clone(),
    };

    Ok(RunOnce {
        summary,
        trace: records,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scenario_file::load_scenario_str;

    const TWO_NODE: &str = r#"
schema_version = 1
name = "runner_smoke"
seed = 3
nodes = 2
duration_ms = 4000

[topology]
kind = "direct"

[link]
preset = "tcp_lan"

[workload]
kind = "uniform"
warmup_ms = 3000
period_ms = 1000
payload_bytes = 32
pairs = "fixed"
fixed = [[0, 1]]

[node_config]
self_announce_interval_secs = 1
"#;

    #[test]
    fn trace_level_parses_known_values_only() {
        assert_eq!(TraceLevel::from_str_opt("off"), Some(TraceLevel::Off));
        assert_eq!(
            TraceLevel::from_str_opt("packets"),
            Some(TraceLevel::Packets)
        );
        assert_eq!(TraceLevel::from_str_opt("verbose"), None);
    }

    #[test]
    fn node_config_applies_relay_and_announce_hints() {
        let mut loaded = load_scenario_str(TWO_NODE).unwrap();
        loaded.relays = vec![1];
        assert_eq!(node_config(&loaded, NodeId(0)).transport.mode, {
            let d = Config::default();
            d.transport.mode
        });
        assert_eq!(
            node_config(&loaded, NodeId(1)).transport.mode,
            TransportMode::On
        );
        assert_eq!(
            node_config(&loaded, NodeId(0)).announce.self_interval_secs,
            1
        );
    }

    /// `UNLINK-1` (TASK-589): four nodes in a line, nobody sends a personal
    /// announce. The ends are not acquainted in advance: a sender that
    /// already holds the peer's identity skips the path request and floods
    /// the `LinkRequest`, and the relays, never having seen the responder's
    /// key, drop its `LinkProof` (`relay::relay_link_proof`,
    /// `UnknownResponder`) — measured 0 of 12 delivered, see TASK-589.
    const LINE_NO_PERSONAL_ANNOUNCE: &str = r#"
schema_version = 1
name = "runner_no_personal_announce"
seed = 7
nodes = 4
duration_ms = 60000

[topology]
kind = "line"

[link]
preset = "tcp_lan"
latency_ms = 10

[workload]
kind = "uniform"
warmup_ms = 5000
period_ms = 5000
payload_bytes = 64
pairs = "fixed"
fixed = [[0, 3]]

[node_config]
relay = [1, 2]
personal_announce = false
answers_permanent = true
"#;

    /// `UNLINK-1` (TASK-589): with the personal announce switched off no
    /// node puts its delivery address on the air unasked, and messages
    /// still arrive, the path being found by a path request alone.
    #[tokio::test(start_paused = true)]
    async fn delivers_by_path_request_without_personal_announce() {
        let loaded = load_scenario_str(LINE_NO_PERSONAL_ANNOUNCE).unwrap();
        assert!(!node_config(&loaded, NodeId(0)).announce.personal);
        let out = run_once(RunOnceArgs {
            loaded: &loaded,
            trace: TraceLevel::Events,
        })
        .await
        .unwrap();
        let tx = &out.summary.transport.tx_by_ctx;
        let count = |ctx: PktCtx| tx.get(&ctx).copied().unwrap_or(0);
        let e2e = out.summary.e2e.expect("workload set");
        assert!(e2e.sent > 0, "workload must send");
        assert_eq!(count(PktCtx::Announce), 0, "unasked announce on the air");
        assert!(
            count(PktCtx::PathRequest) > 0,
            "nobody asked for a path: {e2e:?} {tx:?}"
        );
        assert!(
            count(PktCtx::PathResponse) > 0,
            "nobody answered: {e2e:?} {tx:?}"
        );
        assert_eq!(e2e.delivered, e2e.sent, "tx_by_ctx: {tx:?}");
    }

    /// TASK-592: the same line, and the nodes do not answer a path request
    /// for their permanent address either. The sender asks, nobody answers,
    /// nothing is delivered: the permanent address is not a way to learn
    /// that its owner is in reach. The arm above is the control.
    #[tokio::test(start_paused = true)]
    async fn a_node_that_does_not_answer_for_its_permanent_address_is_not_found_by_it() {
        let scene = LINE_NO_PERSONAL_ANNOUNCE
            .replace("answers_permanent = true", "answers_permanent = false");
        let loaded = load_scenario_str(&scene).unwrap();
        assert!(!node_config(&loaded, NodeId(0)).announce.answers_permanent);
        let out = run_once(RunOnceArgs {
            loaded: &loaded,
            trace: TraceLevel::Events,
        })
        .await
        .unwrap();
        let tx = &out.summary.transport.tx_by_ctx;
        let count = |ctx: PktCtx| tx.get(&ctx).copied().unwrap_or(0);
        let e2e = out.summary.e2e.expect("workload set");
        assert!(e2e.sent > 0, "workload must send");
        assert!(count(PktCtx::PathRequest) > 0, "nobody asked: {tx:?}");
        assert_eq!(count(PktCtx::PathResponse), 0, "somebody answered: {tx:?}");
        assert_eq!(e2e.delivered, 0, "tx_by_ctx: {tx:?}");
    }

    /// TASK-592: two neighbours, and the sender already holds the other's
    /// identity but no meeting secret, so it asks for no path: it sends a
    /// `LinkRequest` or a single packet straight to the permanent address.
    const KNOWN_NEIGHBOUR: &str = r#"
schema_version = 1
name = "runner_known_neighbour"
seed = 11
nodes = 2
duration_ms = 30000

[topology]
kind = "direct"

[link]
preset = "tcp_lan"

[workload]
kind = "uniform"
warmup_ms = 3000
period_ms = 5000
payload_bytes = 32
pairs = "fixed"
fixed = [[0, 1]]

[node_config]
known_peers = [[0, 1]]
meeting_secrets = false
personal_announce = false
answers_permanent = true
"#;

    /// What a holder of the address and the key gets back from the node:
    /// proofs of a Link and of a packet, and deliveries.
    async fn answers_to_a_known_neighbour(scene: &str) -> (u64, u64, u64) {
        let loaded = load_scenario_str(scene).unwrap();
        let out = run_once(RunOnceArgs {
            loaded: &loaded,
            trace: TraceLevel::Events,
        })
        .await
        .unwrap();
        let tx = &out.summary.transport.tx_by_ctx;
        let count = |ctx: PktCtx| tx.get(&ctx).copied().unwrap_or(0);
        let e2e = out.summary.e2e.expect("workload set");
        assert!(e2e.sent > 0, "workload must send");
        assert!(
            count(PktCtx::LinkRequest) + count(PktCtx::Lxmf) > 0,
            "the sender did not knock: {tx:?}"
        );
        (
            count(PktCtx::LinkProof),
            count(PktCtx::ProofPacket) + count(PktCtx::ProofLxmf),
            e2e.delivered,
        )
    }

    /// TASK-592: a node that does not answer on its permanent address proves
    /// neither a Link nor a packet sent there, so the holder of its card
    /// does not learn that it is in reach. The first arm is the control: the
    /// same knock is answered while the knob is on.
    #[tokio::test(start_paused = true)]
    async fn a_knock_on_the_permanent_address_gets_no_proof() {
        let (link_proofs, _, delivered) = answers_to_a_known_neighbour(KNOWN_NEIGHBOUR).await;
        assert!(link_proofs > 0 && delivered > 0, "control arm is dead");
        let silent =
            KNOWN_NEIGHBOUR.replace("answers_permanent = true", "answers_permanent = false");
        assert_eq!(answers_to_a_known_neighbour(&silent).await, (0, 0, 0));
    }

    /// TASK-592: a scene that does not name the knobs runs as the app does —
    /// no personal announce, no answer on the permanent address; naming them
    /// brings the world before cards back.
    #[test]
    fn personal_announce_is_off_unless_the_scene_switches_it_on() {
        let loaded = load_scenario_str(TWO_NODE).unwrap();
        let config = node_config(&loaded, NodeId(0));
        assert!(!config.announce.personal);
        assert!(!config.announce.answers_permanent);
        let on = TWO_NODE.replace(
            "[node_config]",
            "[node_config]\npersonal_announce = true\nanswers_permanent = true",
        );
        let loaded = load_scenario_str(&on).unwrap();
        let config = node_config(&loaded, NodeId(0));
        assert!(config.announce.personal);
        assert!(config.announce.answers_permanent);
    }

    /// /// A run must return a filled summary without writing to disk —
    /// /// the campaign relies on exactly this.
    #[tokio::test(start_paused = true)]
    async fn run_once_produces_summary_without_disk() {
        let loaded = load_scenario_str(TWO_NODE).unwrap();
        let out = run_once(RunOnceArgs {
            loaded: &loaded,
            trace: TraceLevel::Events,
        })
        .await
        .unwrap();
        assert_eq!(out.summary.nodes, 2);
        assert_eq!(out.summary.schema_version, SCHEMA_VERSION);
        assert_eq!(out.summary.edges.len(), 1);
        let e2e = out.summary.e2e.expect("workload set");
        assert!(e2e.sent > 0, "workload must send");
        assert!(
            out.trace.iter().any(|r| matches!(
                r.event,
                TraceEvent::LxmfSent { .. } | TraceEvent::NodeUp { .. }
            )),
            "trace events must be collected into memory"
        );
        // // Pkt events are filtered at the Events level.
        assert!(!out
            .trace
            .iter()
            .any(|r| matches!(r.event, TraceEvent::Pkt { .. })));
    }
}
