// SPDX-License-Identifier: Apache-2.0
//! SIM-2 P2 S1: **multi-seed campaign** — a sweep of a scenario over seeds and
//! (optionally) over one parameter, with the median and the spread.
//!
//! ## Why
//!
//! A run has no full determinism and never will: the node's crypto layer pulls
//! `OsRng` (red-line, see the crate docs, `SIM-DET-RNG`), so repeating THE SAME
//! seed gives a delivery spread of units of percent. The practical consequence
//! was worse than "the numbers are noisy": **any before/after comparison proved
//! nothing** — the effect of an edit drowned in the noise of one run. A campaign gives
//! a curve point a sample and a spread, and only after that does a delta become
//! an assertion.
//!
//! ## Contract
//!
//! `campaign.json` is versioned by [`CAMPAIGN_SCHEMA_VERSION`] — separately from
//! [`crate::trace::SCHEMA_VERSION`] (single run) and
//! [`crate::scenario_file::SCENARIO_SCHEMA_VERSION`] (input). The three contracts
//! change independently; binding them to one constant would once already have cost
//! an edit of all scenarios (lesson P0.1).
//!
//! Percentiles are nearest-rank, as in [`crate::LatencyStats`]: without
//! interpolation, so that every printed number is a really observed
//! run, not an average of two.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::trace::SummaryJson;

/// Version of the `campaign.json` schema.
///
/// - `1` — S1: sweep points × seeds, metrics as flat keys.
pub const CAMPAIGN_SCHEMA_VERSION: u32 = 1;

/// Summary of one metric within a sweep point.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Aggregate {
    /// Number of runs in the sample.
    pub n: u64,
    /// Nearest-rank: for an even sample — the lower of the two central ones
    /// (no interpolation, the number was really observed in a run).
    pub median: f64,
    /// Lower quartile — together with `p75` gives the interquartile spread.
    pub p25: f64,
    /// Upper quartile, nearest-rank like `median`.
    pub p75: f64,
    /// Smallest value in the sample.
    pub min: f64,
    /// Largest value in the sample.
    pub max: f64,
}

impl Aggregate {
    /// Aggregate of the sample; `None` — empty sample.
    pub fn from_samples(samples: &[f64]) -> Option<Self> {
        if samples.is_empty() {
            return None;
        }
        let mut sorted = samples.to_vec();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let nearest_rank = |p: u64| -> f64 {
            let n = sorted.len() as u64;
            let rank = (p * n).div_ceil(100).max(1);
            sorted[(rank - 1) as usize]
        };
        Some(Self {
            n: sorted.len() as u64,
            median: nearest_rank(50),
            p25: nearest_rank(25),
            p75: nearest_rank(75),
            min: sorted[0],
            max: sorted[sorted.len() - 1],
        })
    }

    /// Spread relative to the median, %. Answers the main question of the campaign:
    /// "is the delta I see bigger than the run's own noise?".
    pub fn spread_pct(&self) -> f64 {
        if self.median.abs() < f64::EPSILON {
            return 0.0;
        }
        (self.max - self.min) / self.median.abs() * 100.0
    }
}

/// Metrics of one run as flat keys (a stable contract of
/// `campaign.json`). A flat map, not a typed structure, because the
/// set of metrics grows more often than the shape of the file changes.
pub fn metrics_of(summary: &SummaryJson) -> BTreeMap<String, f64> {
    let mut m = BTreeMap::new();
    let mut put = |k: &str, v: f64| {
        m.insert(k.to_string(), v);
    };

    if let Some(e2e) = &summary.e2e {
        put("e2e.sent", e2e.sent as f64);
        put("e2e.delivered", e2e.delivered as f64);
        put("e2e.failed", e2e.failed as f64);
        // Silent losses: neither delivery nor a failure recognised by the node
        // (P0.3). Computed here, not taken from the report, because this is a
        // derived quantity — but exactly it is what the user cares about.
        put(
            "e2e.silent",
            e2e.sent
                .saturating_sub(e2e.delivered)
                .saturating_sub(e2e.failed) as f64,
        );
        // SIM-PROBE-NOT-A-RELIABILITY-SCENE: probes have delivery 0.000 by
        // construction, and in the summary it stood in one column with the real one —
        // it was read as a network failure. We do not emit numbers at all: an empty cell is
        // more honest than a zero that has nothing to mean. Instead — an explicit
        // discriminator, so that "no number" is not confused with "the run gave no data".
        if summary.delivery_is_metric {
            put("e2e.delivery_ratio", e2e.delivery_ratio);
        } else {
            put("e2e.delivery_not_a_metric", 1.0);
        }
        if let Some(l) = e2e.latency {
            put("e2e.p50_ms", l.p50_ms as f64);
            put("e2e.p95_ms", l.p95_ms as f64);
            put("e2e.max_ms", l.max_ms as f64);
        }
    }

    // TASK-363: the schedule's group posts, one (post, member) pair each.
    if let Some(group) = &summary.group {
        put("group.expected", group.expected as f64);
        put("group.delivered", group.delivered as f64);
        put("group.skipped", group.skipped as f64);
        put("group.delivery_ratio", group.delivery_ratio);
        if let Some(l) = group.latency {
            put("group.p50_ms", l.p50_ms as f64);
            put("group.p95_ms", l.p95_ms as f64);
            put("group.max_ms", l.max_ms as f64);
        }
    }
    // TASK-363: what a delivered message cost on the air — every transmitted
    // byte of the run, announces included, over pair and group deliveries.
    // No deliveries — no key: there is no price of nothing.
    let delivered = summary.e2e.as_ref().map_or(0, |e| e.delivered)
        + summary.group.as_ref().map_or(0, |g| g.delivered);
    if delivered > 0 {
        put(
            "cost.bytes_per_delivered",
            summary.transport.tx_bytes as f64 / delivered as f64,
        );
    }

    put("transport.delivered", summary.transport.delivered as f64);
    put("transport.lost", summary.transport.lost as f64);
    put(
        "transport.bytes_on_wire",
        summary.transport.bytes_on_wire as f64,
    );

    // `SIM-COVERAGE-MATRIX` gave a transmission classifier by mechanism
    // (plaintext `context` byte), but it was not fed into the campaign — the median over
    // "how many ADV/RCL/ICL went out" could not be taken, and the analysis of `PKT-F20` rested
    // on single runs. Keys are dynamic: we print only the mechanisms that
    // the scene really executes — an empty cell stays the absence of a key, not a zero
    // (a zero would read as "the mechanism did not occur").
    //
    // The key name is taken from the serde representation of `PktCtx`, not from its own
    // table: the mechanism names already have a single source (the same one that the
    // ndjson-form test pins), and a second table would silently diverge from it.
    for (ctx, n) in &summary.transport.tx_by_ctx {
        if let Ok(serde_json::Value::String(name)) = serde_json::to_value(ctx) {
            put(&format!("ctx.{name}"), *n as f64);
        }
    }

    if let Some(md) = &summary.medium {
        put("medium.busy_mean", md.busy_fraction_mean);
        put("medium.busy_max", md.busy_fraction_max);
        put("medium.collision_rate", md.collision_rate);
        put("medium.collisions", md.collisions as f64);
        put("medium.queue_drops", md.queue_drops as f64);
        put("medium.airtime_ms", md.airtime_ms as f64);
        put("medium.deferral_ms", md.deferral_ms as f64);
        put("medium.tx_frames", md.tx_frames as f64);
        put(
            "medium.announce_share_pct",
            md.airtime_share_pct
                .get(&crate::trace::PktClass::Announce)
                .copied()
                .unwrap_or(0.0),
        );
        // `SIM-FIND-13-S4`: breakdown of the air by class and mechanism — as a median over
        // seeds, not by parsing a single `--trace packets` run. The argument "two
        // thirds of the radio air in a dense scene are 6.9-KB key bundles" rested exactly
        // on such a single parse: the figure exists, there is no discriminator in the campaign,
        // and "it got better" had nothing to check it against.
        //
        // Keys are dynamic for the same reason as `ctx.*`: the absence of a
        // key = the mechanism did not go on the air, zero = it did and did not reach
        // a percent. Hence also the different semantics of neighbouring keys, which are
        // easy to confuse — they are NOT synonyms:
        //   `medium.announce_share_pct` — class Announce, ALWAYS present (0.0
        //       when no announce occurred). It is read by the gate and `run_campaign`;
        //   `air.announce_pct`          — the same class, but the key is absent if
        //       no announce went on the air;
        //   `airctx.announce_pct`       — only the PERIODIC announce; the reply to a
        //       path-request lies separately, in `airctx.path_response_pct`.
        for (class, pct) in &md.airtime_share_pct {
            if let Ok(serde_json::Value::String(name)) = serde_json::to_value(class) {
                put(&format!("air.{name}_pct"), *pct);
            }
        }
        for (ctx, pct) in &md.airtime_share_by_ctx_pct {
            if let Ok(serde_json::Value::String(name)) = serde_json::to_value(ctx) {
                put(&format!("airctx.{name}_pct"), *pct);
            }
        }
    }

    let sum = |f: fn(&min_node::MetricsSnapshot) -> u64| -> f64 {
        summary.node_metrics.iter().map(f).sum::<u64>() as f64
    };
    // `LINK-BUDGET-PRODUCT`: for the peak sensor the aggregate over nodes is the MAXIMUM,
    // not the sum. The sum of the peaks of different nodes is no one's peak and grows
    // simply with the number of nodes in the scene, so it would answer another question.
    let peak = |f: fn(&min_node::MetricsSnapshot) -> u64| -> f64 {
        summary.node_metrics.iter().map(f).max().unwrap_or(0) as f64
    };
    // `SIM-GATE-LOAD-SENSITIVITY`: the discriminator between "the network failed" and "the
    // instrument failed". `e2e.delivered` is counted by the harness, matching the marker;
    // `node.lxmf_rx` is counted by the node ITSELF in `emit()` before `try_send`. A divergence
    // of the pair means that the delivery event did not reach the harness — the bounded events lane
    // (`EVENT_CHANNEL_CAP`) overflowed and `try_send` dropped it
    // (`node.events_dropped`). Without this pair a sagging delivery reads as
    // "the network could not", although the network could, and we failed to count it.
    put("node.lxmf_rx", sum(|s| s.rx));
    put("node.events_dropped", sum(|s| s.dropped));
    put("node.announce_rx", sum(|s| s.announce_rx));
    put(
        "node.announce_rx_rate_limited",
        sum(|s| s.announce_rx_rate_limited),
    );
    put("node.announce_tx_capped", sum(|s| s.announce_tx_capped));
    put(
        "node.announce_relay_fanout",
        sum(|s| s.announce_relay_fanout),
    );
    put("node.path_evictions", sum(|s| s.path_evictions));
    // `LINK-PQ-DELIVERY-LEGS`: what the upgrade on every leg costs a scene,
    // split by outcome. A slower first contact is either the upgrade's bytes
    // or its failures and their retries, and only this split tells which.
    put("pq.started", sum(|s| s.link_pq_upgrade_started));
    put("pq.ok", sum(|s| s.link_pq_upgrade_ok));
    put("pq.announce_resent", sum(|s| s.link_pq_announce_resent));
    put(
        "pq.announce_not_admitted",
        sum(|s| s.link_pq_announce_not_admitted),
    );
    put(
        "pq.failed_announce_unacked",
        sum(|s| s.link_pq_failed_announce_unacked),
    );
    put("pq.failed_timeout", sum(|s| s.link_pq_failed_timeout));
    put(
        "pq.failed_link_closed",
        sum(|s| s.link_pq_failed_link_closed),
    );
    put(
        "pq.failed_resource_rx",
        sum(|s| s.link_pq_failed_resource_rx),
    );
    put(
        "pq.failed_resource_tx",
        sum(|s| s.link_pq_failed_resource_tx),
    );
    put(
        "pq.failed_budget_anon",
        sum(|s| s.link_pq_failed_budget_anon),
    );
    put(
        "pq.failed_budget_peer",
        sum(|s| s.link_pq_failed_budget_peer),
    );
    put(
        "pq.failed_budget_known",
        sum(|s| s.link_pq_failed_budget_known),
    );
    put(
        "pq.failed_budget_anon_global",
        sum(|s| s.link_pq_failed_budget_anon_global),
    );
    put(
        "pq.failed_budget_known_global",
        sum(|s| s.link_pq_failed_budget_known_global),
    );
    put("pq.ticket_unknown", sum(|s| s.link_pq_ticket_unknown));
    put("pq.ticket_known", sum(|s| s.link_pq_ticket_known));
    put(
        "pq.classic_ratchet_drop",
        sum(|s| s.link_pq_classic_ratchet_drop),
    );
    put("pq.classic_lxmf_drop", sum(|s| s.link_pq_classic_lxmf_drop));
    // PKT-F7: packets generated by the Resource watchdog (the receiver's re-REQ +
    // the sender's ADV repeat). The counter in `MetricsSnapshot` existed since S1b, but was not
    // output to the campaign — yet it is exactly what answers "did the mechanism fire",
    // separately from "did that help delivery".
    put("node.resource_retransmits", sum(|s| s.resource_retransmits));
    // PKT-F1: whether the repair mechanism for a one-shot proof fired, and how many times
    // a knock found a live TIME_WAIT trace. Knocks without an echo = knocking into the void.
    put(
        "node.resource_proof_knocks",
        sum(|s| s.resource_proof_knocks),
    );
    put(
        "node.resource_proof_echoes",
        sum(|s| s.resource_proof_echoes),
    );
    // PKT-F20: breakdown of `RESOURCE_REQ` by reason. On the wire both are context
    // 0x03, and `PktCtx::ResourceReq` folds them together; the split distinguishes "expensive
    // because of retransmits" from "expensive because of idling in whole windows".
    put(
        "node.res_req_timeout",
        sum(|s| s.resource_rx_timeout_requests),
    );
    put(
        "node.res_req_window",
        sum(|s| s.resource_rx_window_requests),
    );
    // PKT-F20: receive failures and our transfers killed by them. There is no resume, so
    // each failure = the body travels again from scratch. A divergence of the pair = an RCL was
    // lost
    // (it was "fire and forget").
    put("node.res_rx_gave_up", sum(|s| s.resource_rx_gave_up));
    put("node.res_tx_rejected", sum(|s| s.resource_tx_rejected));
    // PKT-F20: breakdown of `ctx.resource_adv` without remainder — "started a transfer"
    // versus "repeated the announcement". ADV = 10 for one message reads
    // ambiguously, and these two cases are distinguished by different defects.
    put("node.res_tx_started", sum(|s| s.resource_tx_started));
    put(
        "node.res_tx_readvertised",
        sum(|s| s.resource_tx_readvertised),
    );
    // SIM-FIND-13-S3: outcomes of the PQ-bundle pull. Separately by the death phase —
    // "the Link did not come up" and "the bundle did not arrive" are cured by different
    // mechanisms, and
    // their sum would hide which of the two works in the scene.
    put("node.pq_pull_started", sum(|s| s.pq_bundle_pull_started));
    put(
        "node.pq_pull_requested",
        sum(|s| s.pq_bundle_pull_requested),
    );
    put("node.pq_req_rx", sum(|s| s.pq_bundle_request_rx));
    put("node.pq_req_served", sum(|s| s.pq_bundle_request_served));
    put("node.pq_pull_bound", sum(|s| s.pq_bundle_pull_bound));
    put(
        "node.pq_pull_timeout_handshake",
        sum(|s| s.pq_bundle_pull_timeout_handshake),
    );
    put(
        "node.pq_pull_timeout_transfer",
        sum(|s| s.pq_bundle_pull_timeout_transfer),
    );
    put(
        "node.pq_parts_discarded",
        sum(|s| s.pq_bundle_parts_discarded),
    );
    put(
        "node.pq_parts_expected",
        sum(|s| s.pq_bundle_parts_expected),
    );
    // `BUNDLE-B-LAZY-PULL`: the price of the slice in machine form. An offline envelope was not
    // assembled precisely because of the absence of the recipient's pre-key — separately from "the
    // node
    // is absent" and "there is no path to the node". Without the breakdown a zero here would read
    // as
    // "this does not happen", not as "nothing to distinguish by".
    put(
        "node.offline_seal_no_prekey",
        sum(|s| s.offline_seal_no_prekey),
    );
    // `SIM-OFFLINE-DECLINE-ONLY-COUNTS-PREKEY` (2026-08-24): the other four
    // reasons for the offline arm's refusal. Until this commit the counter was exactly one, and
    // its zero read as "the arm did not refuse", although it could refuse
    // in four other ways.
    //
    // ⚠️ The breakdown is EXCLUSIVE: `offline_target` is a linear `?` chain: it
    // counts the FIRST blocking reason, not all the missing prerequisites. Consequence for reading
    // the report: up to `no_prekey` the scene gets through only when all the early
    // prerequisites are in place — the node is configured, audible, stores mail, the recipient
    // is known. A zero in a LATE cell with a non-zero early one means "they did not get that far",
    // not "this never happens". This is the work of the breakdown, not its failure.
    //
    // The sum of the five is NOT required to match `offline_wait_surfaced`: outward,
    // `WaitingForPeer` is emitted only by the delivery tick, while a refusal at the expiry of
    // the establish-TTL is counted here and is silent there.
    //
    // ⚠️ MEASURED at introduction (2026-08-24, 2 seeds per scene): on
    // `propagation_offline` and `meet_then_offline` — the only two scenes
    // with the offline arm — ALL five cells are ZERO. So in the campaign this is a
    // **tripwire, not coverage**, and it must not be passed off as coverage;
    // the proof that the breakdown works is six arms in
    // `min-node/tests/offline_wait_user_surface.rs`, not these zeros.
    //
    // But the zeros here are TRUTHFUL, and the discriminator for this is right in the report:
    // in both scenes `e2e.delivery_ratio = 1.000` and `offline_wait_surfaced = 0`,
    // that is, the arm assembled and there was nothing to refuse. If delivery ever sags
    // while all five stay zero — then this is a
    // broken instrument, not an absence of refusals.
    put("node.offline_seal_no_node", sum(|s| s.offline_seal_no_node));
    put(
        "node.offline_seal_node_unreachable",
        sum(|s| s.offline_seal_node_unreachable),
    );
    put(
        "node.offline_seal_node_declines",
        sum(|s| s.offline_seal_node_declines),
    );
    put(
        "node.offline_seal_recipient_unknown",
        sum(|s| s.offline_seal_recipient_unknown),
    );
    // `PREKEY-NO-USER-SURFACE`: how many times outward went "a letter awaits the
    // recipient". Broader than the line above: that one counts ONE of the five
    // arm's refusal reasons, while a scene without a propagation node has another (`NoNode`) — and
    // until
    // this figure the campaign did not see it at all.
    put(
        "node.offline_wait_surfaced",
        sum(|s| s.offline_wait_surfaced),
    );
    // PKT-F16: LinkProof wait windows that expired in vain. It separates "a distant
    // handshake dropped out at the deadline" from "the packet was lost" — from outside both
    // look the same, but they are cured differently.
    put("node.lp_timeout", sum(|s| s.link_proof_timeout));
    // `QUEUE-1`: opportunistic sends that were LOST (not held back).
    // The two reasons are kept apart on purpose: overflow of the queue towards a live peer and
    // destruction of the queue on path loss are cured differently, and their sum
    // makes them indistinguishable. These streams (kp_req, Welcome, the first app message of a
    // group) have no retry at all, so a zero here is an assertion, and it
    // must be measured, not an absence of an instrument.
    put(
        "node.opp_dropped_overflow",
        sum(|s| s.opportunistic_dropped_overflow),
    );
    put(
        "node.opp_dropped_no_path",
        sum(|s| s.opportunistic_dropped_no_path),
    );
    // `DELIVERY-REDRIVE-POLICY`: re-drive of the queue on a peer's announce,
    // broken down by whether the row's ACK window was still open. Only the second half
    // distinguishes the policy arms: the narrow arm does not pull it. A zero in
    // `ack_window` = the arms are indistinguishable in this scene, and "no delta"
    // then means "there was nothing to compare", not "the wide capture is harmless".
    put("node.redrive_backoff", sum(|s| s.delivery_redrive_backoff));
    put(
        "node.redrive_ack_window",
        sum(|s| s.delivery_redrive_ack_window),
    );
    // `QUEUE-2`: frames dropped by the transports themselves on overflowing
    // queues. It answers "the link choked" separately from "no neighbours" —
    // without this number `sent == 0` in the logs meant both.
    put(
        "node.transport_dropped_frames",
        sum(|s| s.transport_dropped_frames),
    );
    // `QUEUE-3`: messages evicted from the fast RAM queue 1-1 by the cap.
    // The counter lived in `Metrics`/`MetricsSnapshot` since the slice, but was not
    // output to the campaign — that is, the price of the cap (a delay from milliseconds up to the
    // period
    // of `outbox_tick`) never appeared in the reports at all. The BLE drops were hidden
    // in exactly the same way until `QUEUE-2`: a default zero is indistinguishable from a measured
    // zero.
    put(
        "node.pending_secure_send_evicted",
        sum(|s| s.pending_secure_send_evicted),
    );
    // `LINK-COUNT-UNCAPPED`: unsolicited Link sessions evicted by the cap.
    // It answers "the scene hit the ceiling of unsolicited sessions" separately from
    // "the Link dropped out from silence": outwardly both look like a torn Link,
    // but they are cured differently — the first by the cap, the second by timeouts.
    put(
        "node.responder_links_evicted",
        sum(|s| s.responder_links_evicted),
    );
    // `RES-INCOMING-UNCAPPED`: three refusals of an incoming Resource, broken down by
    // reason. The breakdown is mandatory, not decoration: three ceilings cover
    // DIFFERENT attacks (declared size / number of sessions / byte budget), and
    // folded into one number they answer none of the questions — exactly the
    // trap 18. Broken down, they answer which of the three fired.
    //
    // Why in the campaign: the scene `prop_fanout_concurrency.toml` is the only one
    // where the session-count ceiling can fire on HONEST load, not on a planted one.
    // Without these three, "delivery sagged" is indistinguishable from "our own cap cut it",
    // and the analysis goes to the network instead of the ceiling.
    put(
        "node.resource_rx_refused_oversize",
        sum(|s| s.resource_rx_refused_oversize),
    );
    put(
        "node.resource_rx_refused_sessions",
        sum(|s| s.resource_rx_refused_sessions),
    );
    put(
        "node.resource_rx_refused_bytes",
        sum(|s| s.resource_rx_refused_bytes),
    );
    // `LINK-BUDGET-PRODUCT`: the receive-side pair to the three refusals above and two "thick"
    // numbers. Zero refusals by itself does not distinguish "the ceiling did not fire" from
    // "nobody reached the ceiling", and having only the bytes of bodies, the reader would measure
    // the budget by bodies and not notice that the markup is eaten two orders of magnitude
    // earlier (measured: 154.9 MiB of markup against 2 GiB of bodies on 256 Links).
    put("node.resource_rx_accepted", sum(|s| s.resource_rx_accepted));
    put(
        "node.resource_rx_markup_bytes_max",
        peak(|s| s.resource_rx_markup_bytes_max),
    );
    put(
        "node.resource_rx_declared_bytes_max",
        peak(|s| s.resource_rx_declared_bytes_max),
    );
    // `LINK-BUDGET-PRODUCT`: refusals of the global budget and the honesty guard of the
    // field. `drift` is aggregated as the MAXIMUM (peak): any node with a non-zero
    // drift is a bug signal, and a sum would dilute it among its neighbours' zeros.
    put(
        "node.resource_rx_refused_global",
        sum(|s| s.resource_rx_refused_global),
    );
    put(
        "node.resource_rx_budget_drift",
        peak(|s| s.resource_rx_budget_drift),
    );
    // `COLD-START-STALL-UNDER-LOSS`: handshakes dropped on exhaustion of the stage's
    // retransmits, not on the 30-second TTL. This is exactly the discriminator of the
    // two arms: with `handshake_fail_fast=false` the counter must stay zero, and
    // without it "the session did not come up" looks the same in both arms.
    put("node.ratchet_hs_exhausted", sum(|s| s.ratchet_hs_exhausted));
    // `PROP-PEER-SYNC-INSTRUMENT`: outcomes of receiving an envelope on the scene's nodes.
    // The sum over nodes reads unambiguously, while the scene is built so that each
    // receipt is made by a known role: in `prop_peer_*` A receives from S, B — from A.
    // Refusals by stamp and admission (decision F2) at B are the peer's bodies: B has no other
    // loader in these scenes. For the analysis of one run —
    // `node_metrics[i]` in `summary.json`.
    put("node.prop_ingest_stored", sum(|s| s.prop_ingest_stored));
    put(
        "node.prop_ingest_duplicate",
        sum(|s| s.prop_ingest_duplicate),
    );
    put(
        "node.prop_ingest_refused_stamp",
        sum(|s| s.prop_ingest_refused_stamp),
    );
    put(
        "node.prop_ingest_refused_admission",
        sum(|s| s.prop_ingest_refused_admission),
    );
    // `PROP-PEER-SYNC-DRIVER`: decisions of the sync driver on side A. In the scenes
    // `prop_peer_*` only A pushes (B and C have an empty queue until the first body),
    // so the sum over nodes reads as "how much A did" — for as long as
    // the scene is like this. Analysis of one run — `node_metrics[i]`.
    put(
        "node.prop_peer_sync_started",
        sum(|s| s.prop_peer_sync_started),
    );
    put("node.prop_peer_no_path", sum(|s| s.prop_peer_no_path));
    put(
        "node.prop_peer_link_failed",
        sum(|s| s.prop_peer_link_failed),
    );
    put(
        "node.prop_peer_bodies_sent",
        sum(|s| s.prop_peer_bodies_sent),
    );
    put(
        "node.prop_peer_bodies_accepted",
        sum(|s| s.prop_peer_bodies_accepted),
    );
    put(
        "node.prop_peer_bodies_refused",
        sum(|s| s.prop_peer_bodies_refused),
    );
    put("node.prop_peer_throttled", sum(|s| s.prop_peer_throttled));
    // `PROP-OFFER-WIRE`: the price of the offer phase and its gain. `offers_sent` —
    // packets that the phase added; `offer_ids` minus `offer_wanted` — bodies
    // that it did not carry; `offer_empty` — rounds paid for in vain.
    // `refused` and `timeout` on the `prop_peer_*` scenes must stay zero:
    // there all nodes say `/offer` and all pairs are mutual — a non-zero value means
    // a code defect, not a property of the network.
    put(
        "node.prop_peer_offers_sent",
        sum(|s| s.prop_peer_offers_sent),
    );
    put("node.prop_peer_offer_ids", sum(|s| s.prop_peer_offer_ids));
    put(
        "node.prop_peer_offer_wanted",
        sum(|s| s.prop_peer_offer_wanted),
    );
    put(
        "node.prop_peer_offer_empty",
        sum(|s| s.prop_peer_offer_empty),
    );
    put(
        "node.prop_peer_offer_refused",
        sum(|s| s.prop_peer_offer_refused),
    );
    put(
        "node.prop_peer_offer_timeout",
        sum(|s| s.prop_peer_offer_timeout),
    );
    put(
        "node.prop_peer_offers_served",
        sum(|s| s.prop_peer_offers_served),
    );
    put(
        "node.prop_peer_offers_denied",
        sum(|s| s.prop_peer_offers_denied),
    );

    // Average node degree: for geometric scenarios this is the crowd's
    // density — without it the sweep points by area are unreadable.
    if summary.nodes > 0 {
        put(
            "topology.mean_degree",
            2.0 * summary.edges.len() as f64 / summary.nodes as f64,
        );
    }
    m
}

/// One run inside a sweep point.
#[derive(Debug, Clone, Serialize)]
pub struct SeedRun {
    /// Simulator seed of the run.
    pub seed: u64,
    /// The run's metrics as flat keys ([`metrics_of`]).
    pub metrics: BTreeMap<String, f64>,
}

/// Sweep point: the value of the sweep parameter + all its runs and aggregates.
#[derive(Debug, Clone, Serialize)]
pub struct CampaignPoint {
    /// Value of the sweep parameter as a string (`"20"`, `"0.05"`). `None` —
    /// a campaign without a sweep, only over seeds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Every run of the point, one per seed.
    pub runs: Vec<SeedRun>,
    /// Aggregate per metric key, over the runs that report it.
    pub stats: BTreeMap<String, Aggregate>,
}

impl CampaignPoint {
    /// Build a point from runs: each metric seen
    /// in at least one run is aggregated.
    pub fn from_runs(value: Option<String>, runs: Vec<SeedRun>) -> Self {
        let mut keys: Vec<String> = runs
            .iter()
            .flat_map(|r| r.metrics.keys().cloned())
            .collect();
        keys.sort();
        keys.dedup();
        let mut stats = BTreeMap::new();
        for key in keys {
            let samples: Vec<f64> = runs
                .iter()
                .filter_map(|r| r.metrics.get(&key))
                .copied()
                .collect();
            if let Some(agg) = Aggregate::from_samples(&samples) {
                stats.insert(key, agg);
            }
        }
        Self { value, runs, stats }
    }
}

/// The `campaign.json` artifact.
#[derive(Debug, Clone, Serialize)]
pub struct CampaignJson {
    /// [`CAMPAIGN_SCHEMA_VERSION`] the file was written with.
    pub schema_version: u32,
    /// Name of the scenario from the TOML.
    pub scenario: String,
    /// The swept parameter (`nodes`, `medium.cw_min`, …); `None` — without a
    /// sweep.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sweep_key: Option<String>,
    /// Seeds shared by all points — the points are compared on one sample.
    pub seeds: Vec<u64>,
    /// Constant `--set` overrides of the campaign (for reproducibility).
    pub sets: Vec<(String, String)>,
    /// One entry per sweep value (a single one without a sweep).
    pub points: Vec<CampaignPoint>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_of_empty_is_none() {
        assert!(Aggregate::from_samples(&[]).is_none());
    }

    #[test]
    fn aggregate_nearest_rank_matches_latency_convention() {
        let samples: Vec<f64> = (1..=100).map(|i| i as f64).collect();
        let a = Aggregate::from_samples(&samples).unwrap();
        assert_eq!(a.n, 100);
        assert_eq!(a.median, 50.0);
        assert_eq!(a.p25, 25.0);
        assert_eq!(a.p75, 75.0);
        assert_eq!(a.min, 1.0);
        assert_eq!(a.max, 100.0);
    }

    #[test]
    fn aggregate_handles_unsorted_and_single() {
        let a = Aggregate::from_samples(&[0.9, 0.3, 0.6]).unwrap();
        assert_eq!(a.median, 0.6);
        assert_eq!(a.min, 0.3);
        assert_eq!(a.max, 0.9);
        let one = Aggregate::from_samples(&[0.42]).unwrap();
        assert_eq!(one.median, 0.42);
        assert_eq!(one.p25, 0.42);
        assert_eq!(one.spread_pct(), 0.0);
    }

    /// This number is why the campaign was set up: the "run noise" must be
    /// printed next to the median, otherwise the delta has nothing to be compared with.
    #[test]
    fn spread_pct_reports_noise_band() {
        let a = Aggregate::from_samples(&[0.90, 1.00, 0.95]).unwrap();
        assert!((a.spread_pct() - 10.526).abs() < 0.01, "{}", a.spread_pct());
        // A zero median must not divide by zero.
        let zeros = Aggregate::from_samples(&[0.0, 0.0]).unwrap();
        assert_eq!(zeros.spread_pct(), 0.0);
    }

    #[test]
    fn point_aggregates_every_metric_seen() {
        let runs = vec![
            SeedRun {
                seed: 1,
                metrics: [("a".to_string(), 1.0), ("b".to_string(), 10.0)]
                    .into_iter()
                    .collect(),
            },
            SeedRun {
                seed: 2,
                // `b` is absent — the metric is still aggregated over what
                // is there (a run without [medium] must not break the campaign).
                metrics: [("a".to_string(), 3.0)].into_iter().collect(),
            },
        ];
        let point = CampaignPoint::from_runs(Some("20".into()), runs);
        assert_eq!(point.stats["a"].n, 2);
        // Even sample: nearest-rank gives the LOWER of the two central ones —
        // the printed number was always observed in some run.
        assert_eq!(point.stats["a"].median, 1.0);
        assert_eq!(point.stats["a"].max, 3.0);
        assert_eq!(point.stats["b"].n, 1);
    }

    #[test]
    fn metrics_of_extracts_e2e_and_silent_losses() {
        let summary = SummaryJson {
            schema_version: crate::trace::SCHEMA_VERSION,
            name: "t".into(),
            seed: 1,
            nodes: 4,
            duration_ms: 1000,
            delivery_is_metric: true,
            node_meta: vec![],
            edges: vec![],
            transport: crate::trace::TransportSummary {
                delivered: 10,
                lost: 2,
                bytes_on_wire: 100,
                latency: None,
                tx_by_ctx: Default::default(),
                tx_relayed_by_ctx: Default::default(),
                tx_bytes: 0,
            },
            e2e: Some(crate::WorkloadReport {
                sent: 100,
                delivered: 90,
                delivery_ratio: 0.9,
                latency: crate::LatencyStats::from_samples(&[10, 20, 30]),
                failed: 4,
            }),
            node_metrics: vec![],
            medium: None,
            group: None,
        };
        let m = metrics_of(&summary);
        assert_eq!(m["e2e.delivery_ratio"], 0.9);
        assert_eq!(m["e2e.silent"], 6.0, "100 - 90 - 4 = 6 silent");
        assert_eq!(m["e2e.p95_ms"], 30.0);
        assert!(!m.contains_key("medium.busy_mean"), "no medium — no key");
        assert_eq!(m["topology.mean_degree"], 0.0);
    }

    /// `SIM-PROBE-NOT-A-RELIABILITY-SCENE`: a probe's summary has no delivery
    /// at all, and in its place an explicit discriminator.
    ///
    /// Without the discriminator "no key" is indistinguishable from "the run gave no e2e data",
    /// and the next reader would decide that the scene is broken. An empty cell is more honest
    /// than a
    /// zero only together with an explanation of why it is empty.
    #[test]
    fn probe_scene_reports_no_delivery_ratio_but_says_why() {
        let mut summary = probe_summary();
        summary.delivery_is_metric = false;
        let m = metrics_of(&summary);
        assert!(
            !m.contains_key("e2e.delivery_ratio"),
            "the probe's delivery is 0.000 by construction — there must be no number"
        );
        assert_eq!(m["e2e.delivery_not_a_metric"], 1.0);
        // The other metrics of the probe are meaningful and must stay: the scene
        // exists for their sake.
        assert_eq!(m["e2e.silent"], 6.0);
        assert_eq!(m["e2e.p95_ms"], 30.0);
    }

    /// Counterfactual to the previous one: the same summary with the flag raised gives
    /// delivery as usual. Without this arm the test above would pass also in the case
    /// that `delivery_ratio` stopped reaching the metrics at all.
    #[test]
    fn normal_scene_still_reports_delivery_ratio() {
        let m = metrics_of(&probe_summary());
        assert_eq!(m["e2e.delivery_ratio"], 0.9);
        assert!(!m.contains_key("e2e.delivery_not_a_metric"));
    }

    /// TASK-363: the group's delivery and the price of a delivered message
    /// reach the campaign; a group post to a member is one delivery, as a
    /// pair message is.
    #[test]
    fn metrics_of_extracts_group_and_cost_per_delivery() {
        let mut summary = probe_summary();
        summary.transport.tx_bytes = 19_000;
        summary.group = Some(crate::GroupReport {
            posts: 2,
            skipped: 1,
            expected: 14,
            delivered: 5,
            delivery_ratio: 5.0 / 14.0,
            latency: crate::LatencyStats::from_samples(&[100, 200, 900]),
        });
        let m = metrics_of(&summary);
        assert_eq!(m["group.delivered"], 5.0);
        assert_eq!(m["group.expected"], 14.0);
        assert_eq!(m["group.skipped"], 1.0);
        assert_eq!(m["group.delivery_ratio"], 5.0 / 14.0);
        assert_eq!(m["group.p95_ms"], 900.0);
        assert_eq!(m["cost.bytes_per_delivered"], 200.0, "19 000 B / (90 + 5)");
    }

    /// Nothing delivered — no price: a division by zero must not print as a
    /// number, and no group posts — no group keys.
    #[test]
    fn no_delivery_no_cost_and_no_group_keys() {
        let mut summary = probe_summary();
        summary.e2e = None;
        summary.transport.tx_bytes = 500;
        let m = metrics_of(&summary);
        assert!(!m.contains_key("cost.bytes_per_delivered"));
        assert!(!m.contains_key("group.delivery_ratio"));
    }

    fn probe_summary() -> SummaryJson {
        SummaryJson {
            schema_version: crate::trace::SCHEMA_VERSION,
            name: "probe".into(),
            seed: 1,
            nodes: 4,
            duration_ms: 1000,
            delivery_is_metric: true,
            node_meta: vec![],
            edges: vec![],
            transport: crate::trace::TransportSummary {
                delivered: 10,
                lost: 2,
                bytes_on_wire: 100,
                latency: None,
                tx_by_ctx: Default::default(),
                tx_relayed_by_ctx: Default::default(),
                tx_bytes: 0,
            },
            e2e: Some(crate::WorkloadReport {
                sent: 100,
                delivered: 90,
                delivery_ratio: 0.9,
                latency: crate::LatencyStats::from_samples(&[10, 20, 30]),
                failed: 4,
            }),
            node_metrics: vec![],
            medium: None,
            group: None,
        }
    }
}
