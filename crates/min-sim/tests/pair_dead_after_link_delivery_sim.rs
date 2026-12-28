// SPDX-License-Identifier: Apache-2.0
//! TASK-475: a pair judged dead right after a delivery over a Link.
//!
//! Field round 2026-10-26: the phone could not hear the PC for a while (a
//! VPN dropped Wi-Fi neighbours), then heard it, raised a Link, delivered a
//! message and got its ACK, and 30 s after first hearing the PC judged
//! its pair with the PC dead (`resend=0 lost=3`). Two readings:
//!
//! - (a) packets went under the pair while the phone could not reach the
//!   PC and nothing proved them. The verdict then follows its rule: B shows
//!   life, and a message sent before stays unproven for `PAIR_PROOF_WAIT`.
//! - (b) a message delivered over the Link, or its ACK, counts as unproven
//!   under the pair, so a working pair is declared dead.
//!
//! The scene: P (the phone, node 0) and C (the PC, node 1) on one edge. P's
//! first typing indicator carries a pair, C acks it, a second goes as a
//! single packet under it. A silent block then lifts at [`UNBLOCK_AT_MS`];
//! during it P sends a 1-1 text, which waits for a Link. Once C is heard,
//! the Link comes up, the text is delivered and acked, and P types twice
//! more under the pair, as in the field.
//!
//! The arms differ in what goes under the pair during the block:
//! - `Control`: no block at all.
//! - `LinkOnly`: the block, but only the 1-1 text during it. This is the
//!   probe for (b). A dead pair here would be (b).
//! - `Silent`: both directions blocked, with three typing indicators during
//!   the block, as the field's `lost=3` suggests.
//! - `InboundOnly`: only C → P blocked. C gets the three indicators and
//!   proves them, and the proofs are lost.
//!
//! The instrument: P's `pair_dead` and `pair_resent`; the time from P's first
//! announce of C after the block to the verdict; and from the trace, the
//! typing frames P lost toward C and the proofs C lost toward P. With
//! `RUST_LOG=min_node::node::proof_wait=debug`, the "TASK-475" lines name
//! each packet under the pair by its hash: at send, at proof, and at the
//! verdict.
//!
//! # Since TASK-478 (2026-12-28)
//!
//! C is a direct neighbour, so its wait is `pair_proof_wait(1)` = 10 s, not
//! 30 s: the verdict comes 10.2–10.5 s after the first announce, before the
//! indicator at 110 s. That one goes outside the dropped pair, so C opens one
//! envelope fewer in the two dead arms: 3 and 6. The rest of the table holds.
//!
//! # Measured 2026-10-26, seeds 1–3, with the flat 30 s wait
//!
//! Identical across seeds except for the verdict time (seed 1 and 3:
//! 30 522 / 30 520 ms, seed 2: 30 172 ms).
//!
//! | arm | text delivered | Links up after the unblock | opened at C | `pair_dead` | resent | verdict after the first announce | typing lost P→C | proofs lost C→P |
//! |---|---|---|---|---|---|---|---|---|
//! | Control | yes | 0 (up before) | 4 | 0 | 0 | — | 0 | 0 |
//! | LinkOnly | yes | 1 | 4 | 0 | 0 | — | 0 | 0 |
//! | Silent | yes | 1 | 4 | 1 | 0 | 30.2–30.5 s | 3 | 0 |
//! | InboundOnly | yes | 1 | 7 | 1 | 0 | 30.2–30.5 s | 0 | 3 |
//!
//! The debug lines show what each verdict took. In all six dead arms it is
//! exactly the three indicators sent during the block, 18 entries in all,
//! every one `judged=true`: the verdict time minus `sent_ago_ms` gives
//! 35 / 40 / 45 s plus the send's few ms. Every indicator outside the block
//! is proved (`proved=true`, 48 lines, 16 a seed). That includes the two
//! sent at 110 and 117 s, under the same pair and while the Link is up,
//! which are proved before the verdict drops that pair.
//!
//! Reading: (a). A Link delivery and its ACK leave the pair alive
//! (`LinkOnly`). The verdict comes only when something went under the pair
//! during the block, it takes exactly those entries whichever direction was
//! lost, and it lands one `PAIR_PROOF_WAIT` after the first announce of C
//! (the field: 30.1 s). The verdict follows its rule, but a pair that has
//! just proved later packets is dropped for packets the network lost.

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_node::config::Config;
use min_node::{NodeCommand, NodeEvent, SendStatus};
use min_sim::{
    plain_send_lxmf, spawn_scenario, KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, PktCtx,
    PktOutcome, Scenario, SimRun, SpawnArgs, Topology, TraceEvent, TraceRecord, Workload,
};

const P: NodeId = NodeId(0);
const C: NodeId = NodeId(1);
/// P's first typing indicator: it carries the pair.
const FIRST_TYPING_AT_MS: u64 = 15_000;
/// A typing indicator under the confirmed pair, before the block.
const SECOND_TYPING_AT_MS: u64 = 25_000;
const BLOCK_AT_MS: u64 = 30_000;
/// Typing indicators during the block (arms `Silent`, `InboundOnly`).
const BLOCKED_TYPING_AT_MS: [u64; 3] = [35_000, 40_000, 45_000];
/// The 1-1 text, during the block: it waits for a Link.
const TEXT_AT_MS: u64 = 50_000;
const UNBLOCK_AT_MS: u64 = 90_000;
/// Typing after C is heard again, while the Link is up (the field's two
/// `content_len=0` single packets at the PC).
const LATE_TYPING_AT_MS: [u64; 2] = [110_000, 117_000];
const END_MS: u64 = 220_000;
const ANNOUNCE_SECS: u64 = 10;
const TEXT_ID: &str = "task475-text";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arm {
    Control,
    LinkOnly,
    Silent,
    InboundOnly,
}

fn wire() -> LinkModel {
    LinkModel {
        latency_ms: 10,
        bandwidth_bps: 1_000_000,
        loss: LossModel::Uniform { p: 0.0 },
        dup_p: 0.0,
        reorder_p: 0.0,
        mtu: 65_536,
        mtu_policy: MtuPolicy::Drop,
    }
}

fn config() -> Config {
    let mut c = Config::default();
    // TASK-592: the reading is timed from the first announce of C (field
    // round 2026-10-26), so the scene runs in the world before cards.
    min_sim::met_by_announce(&mut c);
    c.announce.self_interval_secs = ANNOUNCE_SECS;
    c.outbox.tick_interval_secs = 1;
    c
}

fn scenario(seed: u64) -> Scenario {
    Scenario {
        seed,
        nodes: 2,
        topology: Topology::Line,
        default_link: wire(),
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        medium: None,
        propagation: None,
        known_peers: vec![KnownPeer { who: P, peer: C }, KnownPeer { who: C, peer: P }],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    }
}

/// What one run showed.
#[derive(Debug, Default)]
struct Outcome {
    text_delivered: bool,
    /// Single packets C opened under the pair: the typing indicators that
    /// reached it.
    opened_at_c: u64,
    pair_dead: u64,
    pair_resent: u64,
    /// P's first `AnnounceReceived` of C after the unblock.
    first_announce_after_ms: Option<u64>,
    /// When P's `pair_dead` first moved.
    verdict_at_ms: Option<u64>,
    /// LXMF frames P sent toward C that the block lost.
    lxmf_lost_to_c: u32,
    /// Delivery proofs C sent toward P that the block lost.
    proofs_lost_to_p: u32,
    /// Link proofs from C that reached P after the unblock: the Links the
    /// text could ride.
    links_up_after: u32,
}

impl Outcome {
    fn verdict_after_announce_ms(&self) -> Option<u64> {
        Some(
            self.verdict_at_ms?
                .saturating_sub(self.first_announce_after_ms?),
        )
    }
}

/// Drain events until `until_ms`, noting what the outcome needs, and the
/// moment P's `pair_dead` first moves.
async fn drain_until(run: &mut SimRun, until_ms: u64, out: &mut Outcome) {
    let c_dest = run.nodes[C.0 as usize].dest_hash;
    loop {
        let now = run.net.now_ms();
        if now >= until_ms {
            return;
        }
        let step = (until_ms - now).min(100);
        if let Ok(Some((node, at_ms, ev))) =
            tokio::time::timeout(Duration::from_millis(step), run.next_event()).await
        {
            match ev {
                NodeEvent::AnnounceReceived {
                    destination_hash, ..
                } if node == P
                    && destination_hash == c_dest
                    && at_ms >= UNBLOCK_AT_MS
                    && out.first_announce_after_ms.is_none() =>
                {
                    out.first_announce_after_ms = Some(at_ms);
                }
                NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Delivered { .. },
                } if node == P && send_id == TEXT_ID => out.text_delivered = true,
                _ => {}
            }
        }
        if out.verdict_at_ms.is_none() {
            let dead = run.nodes[P.0 as usize].metrics.snapshot().pair_dead;
            if dead > 0 {
                out.verdict_at_ms = Some(run.net.now_ms());
            }
        }
    }
}

async fn typing(run: &SimRun) {
    let c_dest = run.nodes[C.0 as usize].dest_hash;
    run.nodes[P.0 as usize]
        .cmd_tx
        .send(NodeCommand::SendTyping { peer_hash: c_dest })
        .await
        .expect("P alive");
}

async fn run_arm(seed: u64, arm: Arm) -> Outcome {
    let scenario = scenario(seed);
    let config_fn = |_: NodeId| config();
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    let (trace_tx, mut trace_rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
    run.set_trace(trace_tx);
    let mut out = Outcome::default();

    drain_until(&mut run, FIRST_TYPING_AT_MS, &mut out).await;
    typing(&run).await;
    drain_until(&mut run, SECOND_TYPING_AT_MS, &mut out).await;
    typing(&run).await;
    drain_until(&mut run, BLOCK_AT_MS, &mut out).await;
    match arm {
        Arm::Control => {}
        Arm::LinkOnly | Arm::Silent => {
            run.net.block_direction(P, C);
            run.net.block_direction(C, P);
        }
        Arm::InboundOnly => run.net.block_direction(C, P),
    }
    if matches!(arm, Arm::Silent | Arm::InboundOnly) {
        for at in BLOCKED_TYPING_AT_MS {
            drain_until(&mut run, at, &mut out).await;
            typing(&run).await;
        }
    }
    drain_until(&mut run, TEXT_AT_MS, &mut out).await;
    let c_dest = run.nodes[C.0 as usize].dest_hash;
    run.nodes[P.0 as usize]
        .cmd_tx
        .send(plain_send_lxmf(TEXT_ID, c_dest, b"hello".to_vec()))
        .await
        .expect("P alive");
    drain_until(&mut run, UNBLOCK_AT_MS, &mut out).await;
    run.net.unblock_direction(P, C);
    run.net.unblock_direction(C, P);
    for at in LATE_TYPING_AT_MS {
        drain_until(&mut run, at, &mut out).await;
        typing(&run).await;
    }
    drain_until(&mut run, END_MS, &mut out).await;
    let report = run.shutdown().await;
    let p = &report.node_metrics[P.0 as usize];
    out.pair_dead = p.pair_dead;
    out.pair_resent = p.pair_resent;
    out.opened_at_c = report.node_metrics[C.0 as usize].pair_envelope_opened;
    while let Ok(rec) = trace_rx.try_recv() {
        let TraceEvent::Pkt {
            from,
            to,
            outcome,
            ctx,
            ..
        } = rec.event
        else {
            continue;
        };
        let lost = outcome == PktOutcome::Loss;
        match ctx {
            Some(PktCtx::Lxmf) if lost && from == P.0 && to == C.0 => out.lxmf_lost_to_c += 1,
            Some(PktCtx::ProofLxmf) if lost && from == C.0 && to == P.0 => {
                out.proofs_lost_to_p += 1
            }
            Some(PktCtx::LinkProof)
                if !lost && from == C.0 && to == P.0 && rec.t >= UNBLOCK_AT_MS =>
            {
                out.links_up_after += 1
            }
            _ => {}
        }
    }
    out
}

#[tokio::test(start_paused = true)]
async fn a_link_delivery_does_not_kill_the_pair_and_a_blocked_send_does() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let mut wrong = Vec::new();
    for seed in 1..=3 {
        for arm in [Arm::Control, Arm::LinkOnly, Arm::Silent, Arm::InboundOnly] {
            let out = run_arm(seed, arm).await;
            println!(
                "TASK-475 seed={seed} arm={arm:?} opened_at_c={} delivered={} pair_dead={} \
                 resent={} first_announce_after={:?} verdict_at={:?} verdict_after_announce_ms={:?} \
                 lxmf_lost_to_c={} proofs_lost_to_p={} links_up_after={}",
                out.opened_at_c,
                out.text_delivered,
                out.pair_dead,
                out.pair_resent,
                out.first_announce_after_ms,
                out.verdict_at_ms,
                out.verdict_after_announce_ms(),
                out.lxmf_lost_to_c,
                out.proofs_lost_to_p,
                out.links_up_after,
            );
            let expected_dead = u64::from(matches!(arm, Arm::Silent | Arm::InboundOnly));
            // Two typing indicators before the block and two after it
            // reach C under a pair; the three during it only when C → P
            // alone is blocked. After a verdict the first of the late two
            // goes outside the dropped pair (TASK-478).
            let (opened, lost_to_c, proofs_lost) = match arm {
                Arm::Control | Arm::LinkOnly => (4, 0, 0),
                Arm::Silent => (3, 3, 0),
                Arm::InboundOnly => (6, 0, 3),
            };
            let verdict_on_time = out
                .verdict_after_announce_ms()
                .map_or(expected_dead == 0, |ms| (10_000..11_000).contains(&ms));
            if out.opened_at_c != opened
                || !out.text_delivered
                || (arm != Arm::Control && out.links_up_after == 0)
                || out.pair_dead != expected_dead
                || out.pair_resent != 0
                || out.lxmf_lost_to_c != lost_to_c
                || out.proofs_lost_to_p != proofs_lost
                || !verdict_on_time
            {
                wrong.push((seed, arm, out));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "arms off the measured reading: {wrong:#?}"
    );
}
