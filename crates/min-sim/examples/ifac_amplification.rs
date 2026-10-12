// SPDX-License-Identifier: Apache-2.0
//! `IFAC-NO-SEGMENT-RELAYS-FOREIGN-FRAMES` — MEASUREMENT №3 (multiplication coefficient
//! multiplication across the mesh). **There is no fix here and there should not be one.**
//!
//! # Question
//!
//! Measurement №2 (`min-node/tests/ifac_foreign_frames_downstream.rs`, commits
//! `453ddd6`/`7d05f23`) showed: a node WITHOUT an IFAC segment parses ~7% of frames
//! of a neighbour WITH a segment, and with `transport.mode = on` relays them further into
//! its own network **already without the wrapper**. Exactly one thing remains unmeasured: how many
//! transmissions the mesh generates for ONE such frame. Whether it is a defect or dust
//! depends on this number.
//!
//! # Instrument
//!
//! A `min-sim` scene of `N` nodes, ALL with `transport.mode = On`. Frames are built
//! the same way as in measurement №2 (`IfacContext::new(Some("alpha"), Some("pw"),
//! 16)` → `apply_outbound` → `apply_inbound(None, …)` → `try_parse_packet`) and
//! are injected from a SEPARATE injector node: a `SimNet` node without a `node_loop`,
//! connected only to node 0. This is exactly the "neighbour with a foreign segment".
//!
//! Three arms at each point and each seed:
//! * `ctrl` — the same scene without a single injection (the background of the start-up business
//!   cards);
//! * `on`   — injection with `transport.mode = On`;
//! * `off`  — the same injection with `transport.mode = Off`. This is the **counterfactual**:
//!   it switches off the suspected mechanism, and without it "transmissions grew" is not
//!   attributed to the relay.
//!
//! Coefficient = `(tx_on − tx_ctrl − K) / K`, where `K` is the number of injected
//! frames, and subtracting `K` removes the injector's own transmissions. `tx` is the number of
//! TRANSMISSIONS (`SimReport::tx_by_ctx`; counted once per broadcast, not
//! per addressee).
//!
//! # Trap, named before the run
//!
//! Dedup is per node and relay-invariant, so "there is dedup in the code"
//! proves nothing. What distinguishes "dedup works" from "there is no storm"
//! is **the hop histogram**: for a decaying flood it breaks off at the scene's diameter,
//! while for loop amplification it is a flat plateau over all levels up to
//! `MAX_HOPS = 128` (this is how `SIM-FIND-13` was found: 394 originals of LR gave
//! 530 163 relays).
//!
//! ⚠️ **On the natural pool the histogram is unreadable by construction**: the `hops` byte of a
//! foreign
//! frame is masked, i.e. uniformly random 0..255, and
//! the spread of levels belongs to the INPUT, not to the consequence of relaying. Therefore there
//! is a second
//! pool — `anchored`: the same frames whose hop counter is rewritten to 0.
//! Then each histogram level is the depth of the cascade, and the plateau is readable.
//!
//! # What was measured (2026-08-25, worktree at `8820459`, release)
//!
//! **The coefficient grows linearly with the number of transport nodes and runs into not the
//! mesh but the hop counter.** Five campaigns, **354 runs**, 17 500
//! built frames of the neighbour, 47 338 injections (each pair "point × seed"
//! has four injecting runs: `on`/`off` × two pools). The sweep axis in each campaign
//! is exactly one (`nodes`), the rest is fixed and printed in the run header.
//!
//! The `anchored` column is a frame with a full hop budget (upper estimate);
//! `natural` is a frame exactly as the neighbour sends it (the `hops` byte
//! is masked ⇒ half die at `relay.rs:602`, and those that pass have a budget of
//! on average 64 hops).
//!
//! | scene | N | natural | anchored |
//! |---|---|---|---|
//! | ring, loss 0, seeds 1-3, K=286 | 3 / 5 / 8 / 12 / 20 / 30 | 0.73 / 1.22 / 1.94 / 2.90 / 4.71 / 6.84 | **3 / 5 / 8 / 12 / 20 / 30** |
//! | mesh, loss 0, seeds 1-3, K=298 | 3 / 5 / 8 / 12 / 20 | 0.67 / 1.11 / 1.78 / 2.66 / 4.44 | **3 / 5 / 8 / 12 / 20** |
//! | line, loss 0, seeds 1-3, K=287 | 3 / 5 / 8 / 12 / 20 / 30 | 0.49 / 0.98 / 1.67 / 2.56 / 4.32 / 6.38 | **2 / 4 / 7 / 11 / 19 / 29** |
//! | ring, loss 0, seed 1, K=108 | 50 / 100 / 300 | 6.67 / 12.02 / 18.02 | **50 / 100 / 255** |
//! | ring, **loss 0.1**, seeds 1-5, K=263 | 20 | 2.49 [2.38..2.66] | **12.98 [12.27..13.09]** |
//!
//! Shape: `anchored = N` exactly (in `line`: `N − 1`: the leaf's relay calls
//! `broadcast_except` with the single source neighbour, zero addressees, and
//! no transmission occurs). Saturation found: at `N = 300` in a ring
//! the diameter 150 is above the budget, and the coefficient settles at **255 = 2·MAX_HOPS − 1**
//! — that is, the limit is set by the hop counter, not by the size of the mesh.
//!
//! The seed axis on a lossless channel is **dead by construction** (the single
//! randomness stream of `SimNet` — loss/duplicates/reorder): three seeds give three
//! identical ones to the hundredth of a run. It revives at `--loss 0.1`, and there the spread
//! ±3% with the coefficient falling 20.00 → 12.98.
//!
//! ## Dedup holds — and this is an observation, not code reading
//!
//! The `anchored` histogram breaks off **at the scene's diameter**, not at 128:
//! `line` gives exactly `N` levels with a constant count of 417 on each, `ring
//! N=20` — levels 0..11, `ring N=30` — 0..16, `mesh` — 0..2 for any `N`.
//! The plateau over all 128 levels appears in exactly one place — `ring N=300`
//! (levels 0..128), where the diameter itself exceeds the budget. A second, independent
//! observation of the same thing: the sum of transmissions equals `N` **exactly**, not "about" —
//! a node that relayed a copy twice would give more.
//!
//! ## Proof of execution
//!
//! * the counterfactual `transport.mode = Off` gave `relay = 0` in **all 118** readings
//!   (59 triples "point × seed" × 2 pools): the growth of transmissions is attributed to the relay,
//!   not to
//!   the injection as such;
//! * `tx_ctrl` on the non-announce slice is **0** in all runs: the whole
//!   non-announce air of the `on` arm is generated by the injection, nothing to subtract;
//! * each injection asserts that it arrived: `assert_eq!(n, 1)` on the return of
//!   `broadcast` and `assert_eq!(injected, K)` on the exit of the arm;
//! * the parse share is reproduced independently of measurement №2: **7.15% / 7.45% /
//!   7.17% / 6.58% / 7.20%** against the earlier 6.93% / 7.15% / 7.55%;
//! * the share of the neighbour's frames that the node RELAYS (`relayable / built`):
//!   70/4000 = 1.75%, 68/4000 = 1.70%, 71/4000 = 1.78% — against 1.54%,
//!   measured by measurement №2 on a real socket.
//!
//! ## What the numbers do NOT say
//!
//! This is a count of TRANSMISSIONS, not of air time: the scene runs without
//! [`min_sim::MediumModel`], i.e. without a shared medium, transmitter queue and
//! collisions. The question "what does this cost on the air" is not asked here and is not answered
//! by these
//! numbers.
//!
//! # Run
//!
//! ```text
//! cargo run -p min-sim --release --example ifac_amplification -- \
//!     --topology ring --nodes 3,5,8,12,20 --seeds 1,2,3 --built 4000
//! ```
//!
//! The sweep axis is exactly one (`--nodes`); the topology, seed set and frame pool
//! are fixed and printed in the run header.

// Printing to stdout is the PURPOSE of the file (measurement bench), not a debug trace.
// The rule "only tracing in a library" (workspace lint `print_stdout`) does not
// apply to it, so it is lifted per-file rather than globally, by the same device as in
// `min-node/src/stamp.rs:186`.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::collections::BTreeMap;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::{Config, TransportMode};
use min_packet::{AnnouncePacket, DataTarget};
use min_sim::trace::{PktClass, PktCtx, TraceEvent, TraceRecord};
use min_sim::{spawn_scenario, LinkModel, NodeId, Scenario, SpawnArgs, Topology, Workload};
use min_transport::ifac::{apply_inbound, apply_outbound, IfacContext};
use min_transport::tcp_client::try_parse_packet;
use min_transport::{IncomingPacket, Transport};

/// Parameters of the foreign IFAC segment: the same as measurement №2, so the parse share
/// is comparable with the already recorded 6.93% / 7.15% / 7.55%.
const IFAC_NETWORK: &str = "alpha";
const IFAC_PASSPHRASE: &str = "pw";
const IFAC_SIZE_BYTES: usize = 16;

/// `relay.rs:37`: the gate on which half of the foreign frames die (the `hops` byte
/// is masked ⇒ uniform 0..255).
const MAX_HOPS: u8 = 128;

/// Virtual time before the injection: the nodes have time to come up and exchange
/// start-up business cards, so the injection is not mixed with the scene's load.
const SETTLE_MS: u64 = 5_000;

/// Virtual window after the injection. The flood finishes in units of seconds; the window
/// is taken with a margin, so that "the coefficient is small" does not mean "the run ended
/// before the mesh did".
const DRAIN_MS: u64 = 120_000;

// ------------------------------------------------------------------- pool

/// A neighbour's frame WITH a segment, already passed through `apply_outbound`.
fn wrapped_announce(tx_ifac: &IfacContext) -> Vec<u8> {
    let id = PrivateIdentity::generate();
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"])
        .expect("lxmf destination is built");
    let raw = AnnouncePacket::build(&id, &dest, [3u8; 10], b"auto-ifac").to_bytes();
    apply_outbound(Some(tx_ifac), &raw)
        .expect("frame fits IFAC")
        .into_owned()
}

/// Pool of raw bytes of those frames that a node WITHOUT a segment will parse as a packet.
/// Built ONCE per run and reused by all points and all
/// arms: the measurement scene must be one.
fn parsable_foreign_frames(built: usize) -> Vec<Vec<u8>> {
    let theirs = IfacContext::new(Some(IFAC_NETWORK), Some(IFAC_PASSPHRASE), IFAC_SIZE_BYTES);
    let mut out = Vec::new();
    for _ in 0..built {
        let framed = wrapped_announce(&theirs);
        let raw = apply_inbound(None, framed)
            .expect("without an own segment the bytes pass through as is");
        if try_parse_packet(&raw).is_some() {
            out.push(raw);
        }
    }
    out
}

/// Pool "with a pinned hop": those frames of the natural pool that parsed as
/// `Data` addressed to a destination, with the hop counter rewritten to 0.
///
/// Why: in a natural frame `hops` is uniformly random, so the histogram levels
/// belong to the INPUT, not the cascade. With the zero pinned, each
/// level is the relay depth, and "the plateau up to 128" becomes readable.
/// At the same time this is an upper estimate of the coefficient: the hop budget is full.
fn anchored_frames(raws: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for raw in raws {
        if let Some(IncomingPacket::Data(mut d)) = try_parse_packet(raw) {
            if matches!(d.target, DataTarget::Link(_)) {
                continue;
            }
            d.hops = 0;
            out.push(d.to_bytes());
        }
    }
    out
}

/// Pool composition: a count of what was considered, without which the coefficient does not
/// decompose. The second value: how many frames have any chance of going out
/// by broadcast: `Data target=Single` / `PathRequest` / `LinkRequest` with
/// `hops < MAX_HOPS` (announce dies at `verify`, `Data target=Link` without a
/// laid path is dropped, `Proof`/`LinkProof` go back the reverse way).
fn classify_pool(raws: &[Vec<u8>]) -> (BTreeMap<&'static str, usize>, usize) {
    let mut m: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut relayable = 0usize;
    for raw in raws {
        let pkt = try_parse_packet(raw).expect("the bytes were already parsed");
        let key = match pkt {
            IncomingPacket::Announce(_) => "Announce",
            IncomingPacket::PathRequest(p) => {
                if p.hops < MAX_HOPS {
                    relayable += 1;
                    "PathRequest        hops<MAX"
                } else {
                    "PathRequest        hops>=MAX"
                }
            }
            IncomingPacket::LinkRequest(p) => {
                if p.hops < MAX_HOPS {
                    relayable += 1;
                    "LinkRequest        hops<MAX"
                } else {
                    "LinkRequest        hops>=MAX"
                }
            }
            IncomingPacket::LinkProof(_) => "LinkProof",
            IncomingPacket::Proof(_) => "Proof",
            IncomingPacket::PreauthFragment(_) => "PreauthFragment",
            IncomingPacket::Data(d) => {
                let link = matches!(d.target, DataTarget::Link(_));
                let ok = d.hops < MAX_HOPS;
                if ok && !link {
                    relayable += 1;
                }
                match (link, ok) {
                    (true, true) => "Data target=Link   hops<MAX",
                    (true, false) => "Data target=Link   hops>=MAX",
                    (false, true) => "Data target=Single hops<MAX",
                    (false, false) => "Data target=Single hops>=MAX",
                }
            }
        };
        *m.entry(key).or_insert(0) += 1;
    }
    (m, relayable)
}

// -------------------------------------------------------------------- arm

struct ArmOutcome {
    /// All transmissions of the run (`SimReport::tx_by_ctx`, sum).
    tx_total: u64,
    /// Of these, NON-announce: an injected announce is never relayed (it dies at
    /// `verify`), so this slice separates the multiplication from the business-card background.
    tx_non_announce: u64,
    /// Histogram `hops → receptions` over NON-announce classes.
    hops_hist: BTreeMap<u8, u64>,
    /// How many frames were injected by this arm (0 for the control).
    injected: usize,
    /// Of these, NON-announce: subtracted from `tx_non_announce` together with the background.
    injected_non_announce: usize,
}

fn is_announce_ctx(ctx: PktCtx) -> bool {
    matches!(ctx, PktCtx::Announce | PktCtx::PathResponse)
}

async fn run_arm(
    nodes: u32,
    topology: &Topology,
    seed: u64,
    frames: &[Vec<u8>],
    mode: TransportMode,
    inject: bool,
    loss_p: f64,
) -> anyhow::Result<ArmOutcome> {
    let link = LinkModel {
        // A non-zero delay: at zero the whole cascade collapses into one
        // virtual instant, and the gap `SAME_HOPS_RELAY_GAP` (500 ms) stops
        // distinguishing hop levels — the instrument would lose exactly the axis it was written
        // for.
        latency_ms: 5,
        // `--loss 0`: the seed axis barely moves: the seeded stream
        // of `SimNet` is spent on loss/duplicates/reorder, and at zero loss
        // the first two draws decide nothing.
        // ⚠️ **`SIM-LOSS-FREE-RUNS-ARE-NOT-IDENTICAL`: "three byte-identical
        // runs" — withdrawn, it was false.** Measurement 2026-08-31 on a
        // loss-free scene gave two different `transport.bytes_on_wire` out of nine
        // runs (spread 0.99%): the residual non-determinism lives in
        // the `OsRng` crypto path and the `HashMap` iteration order (`SIM-DET-RNG`), and
        // not in the `SimNet` RNG. The conclusion of THIS measurement nevertheless held: the
        // ifac effects
        // (counterfactual `off` 3/5/8/12/20 against `on` 0.73/1.22/1.94) are two
        // orders of magnitude larger than the 1% jitter: the declared support was false, not the
        // result.
        // ⚠️ **`SIM-SHARES-ONE-RNG-STREAM-ACROSS-MECHANISMS`: "the single
        // randomness stream" is incomplete** — the same `StdRng` also feeds the CSMA backoff
        // of the medium model (`net.rs`, `carrier_sense`), when the scene enables it.
        loss: min_sim::LossModel::Uniform { p: loss_p },
        ..LinkModel::ideal()
    };
    let scenario = Scenario {
        seed,
        nodes,
        topology: topology.clone(),
        default_link: link,
        duration_ms: DRAIN_MS,
        workload: Workload::None,
        ..Default::default()
    };
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &|_id| {
            let mut config = Config::default();
            config.transport.mode = mode;
            // A periodic business card must not fall into the measurement window: its background
            // otherwise mixes with the injection. The node sends the start-up card anyway,
            // and it is present in ALL arms.
            config.announce.self_interval_secs = 86_400;
            config
        },
    })?;

    let (trace_tx, mut trace_rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
    run.set_trace(trace_tx);

    // Let the scene come up BEFORE the injection.
    tokio::time::sleep(Duration::from_millis(SETTLE_MS)).await;

    let mut injected = 0usize;
    let mut injected_non_announce = 0usize;
    if inject {
        // The neighbour with a foreign segment: a SimNet node without `node_loop`, connected
        // only to node 0. It accepts nothing (node 0 relays
        // `broadcast_except(from)`), it only sends.
        let (injector, iface) = run.net.add_node();
        run.net.connect(injector, NodeId(0), link);
        for raw in frames {
            let n = iface.broadcast(raw.clone()).await;
            assert_eq!(n, 1, "the injector is connected to exactly node 0");
            injected += 1;
            if !matches!(try_parse_packet(raw), Some(IncomingPacket::Announce(_))) {
                injected_non_announce += 1;
            }
        }
    }

    run.run().await?;
    let report = run.shutdown().await;

    let mut hops_hist: BTreeMap<u8, u64> = BTreeMap::new();
    while let Ok(rec) = trace_rx.try_recv() {
        if let TraceEvent::Pkt {
            class,
            hops: Some(h),
            ..
        } = rec.event
        {
            if class != PktClass::Announce {
                *hops_hist.entry(h).or_insert(0) += 1;
            }
        }
    }

    let tx_total: u64 = report.transport.tx_by_ctx.values().sum();
    let tx_non_announce: u64 = report
        .transport
        .tx_by_ctx
        .iter()
        .filter(|(ctx, _)| !is_announce_ctx(**ctx))
        .map(|(_, v)| *v)
        .sum();

    Ok(ArmOutcome {
        tx_total,
        tx_non_announce,
        hops_hist,
        injected,
        injected_non_announce,
    })
}

// -------------------------------------------------------------------- output

fn topology_of(name: &str) -> Topology {
    match name {
        "ring" => Topology::Ring,
        "mesh" | "full_mesh" => Topology::FullMesh,
        "line" => Topology::Line,
        "star" => Topology::Star { hub: NodeId(0) },
        other => panic!("unknown topology {other}: ring|mesh|line|star"),
    }
}

fn list_arg(args: &BTreeMap<String, String>, key: &str, default: &str) -> Vec<u64> {
    args.get(key)
        .map(String::as_str)
        .unwrap_or(default)
        .split(',')
        .map(|s| s.trim().parse::<u64>().expect("number"))
        .collect()
}

fn median(mut xs: Vec<f64>) -> (f64, f64, f64) {
    xs.sort_by(|a, b| a.partial_cmp(b).expect("not NaN"));
    (xs[xs.len() / 2], xs[0], xs[xs.len() - 1])
}

struct Point {
    per_frame: Vec<f64>,
    hist: BTreeMap<u8, u64>,
    off_relay: Vec<i64>,
}

#[allow(clippy::too_many_lines)]
fn campaign(
    runtime: &tokio::runtime::Runtime,
    label: &str,
    topology: &Topology,
    node_axis: &[u64],
    seeds: &[u64],
    frames: &[Vec<u8>],
    loss_p: f64,
) -> anyhow::Result<()> {
    println!(
        "\n######## pool: {label} · frames K = {} · loss_p = {loss_p} ########",
        frames.len()
    );
    println!(
        "{:>6} {:>6} {:>9} {:>9} {:>9} {:>10} {:>10} {:>9} {:>10}",
        "nodes",
        "seed",
        "tx_ctrl",
        "tx_on",
        "tx_off",
        "relay_on",
        "relay_off",
        "per frame",
        "tx_all_on"
    );
    let mut points: BTreeMap<u64, Point> = BTreeMap::new();
    for &n in node_axis {
        for &seed in seeds {
            let ctrl = runtime.block_on(run_arm(
                n as u32,
                topology,
                seed,
                frames,
                TransportMode::On,
                false,
                loss_p,
            ))?;
            let on = runtime.block_on(run_arm(
                n as u32,
                topology,
                seed,
                frames,
                TransportMode::On,
                true,
                loss_p,
            ))?;
            let off = runtime.block_on(run_arm(
                n as u32,
                topology,
                seed,
                frames,
                TransportMode::Off,
                true,
                loss_p,
            ))?;

            // We count on the NON-announce slice: the start-up business-card background and
            // the injected announces (which the relay does not take in any case) are removed
            // from the numerator entirely, not "roughly".
            let relay_on = on.tx_non_announce as i64
                - ctrl.tx_non_announce as i64
                - on.injected_non_announce as i64;
            let relay_off = off.tx_non_announce as i64
                - ctrl.tx_non_announce as i64
                - off.injected_non_announce as i64;
            let per_frame = relay_on as f64 / frames.len() as f64;
            println!(
                "{n:>6} {seed:>6} {:>9} {:>9} {:>9} {relay_on:>10} {relay_off:>10} \
                 {per_frame:>9.2} {:>10}",
                ctrl.tx_non_announce, on.tx_non_announce, off.tx_non_announce, on.tx_total
            );
            assert_eq!(
                on.injected,
                frames.len(),
                "arm on did not inject the whole pool"
            );
            assert_eq!(
                off.injected,
                frames.len(),
                "arm off did not inject the whole pool"
            );

            let p = points.entry(n).or_insert_with(|| Point {
                per_frame: Vec::new(),
                hist: BTreeMap::new(),
                off_relay: Vec::new(),
            });
            p.per_frame.push(per_frame);
            p.off_relay.push(relay_off);
            for (h, c) in &on.hops_hist {
                *p.hist.entry(*h).or_insert(0) += c;
            }
        }
    }

    println!("\n== summary {label}: amplification per one injected frame ==");
    println!(
        "{:>6} {:>10} {:>16} {:>14}",
        "nodes", "median", "spread over seeds", "off counterfactual"
    );
    for (n, p) in &points {
        let (med, lo, hi) = median(p.per_frame.clone());
        let off_max = p.off_relay.iter().copied().max().unwrap_or(0);
        println!(
            "{n:>6} {med:>10.2} {:>16} {:>14}",
            format!("{lo:.2}..{hi:.2}"),
            format!("max {off_max}")
        );
    }

    println!("\n== {label}: hop histogram (non-announce receptions, arm on) ==");
    for (n, p) in &points {
        let levels = p.hist.len();
        let min_h = p.hist.keys().min().copied().unwrap_or(0);
        let max_h = p.hist.keys().max().copied().unwrap_or(0);
        let total: u64 = p.hist.values().sum();
        println!("nodes={n}: levels {levels}, hops {min_h}..{max_h}, receptions {total}");
        for (h, c) in p.hist.iter().take(16) {
            println!("    hops={h:>3} : {c}");
        }
        if levels > 16 {
            println!("    … {} more levels", levels - 16);
        }
    }
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let mut args: BTreeMap<String, String> = BTreeMap::new();
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < raw.len() {
        let key = raw[i].trim_start_matches("--").to_string();
        let value = raw.get(i + 1).cloned().unwrap_or_default();
        args.insert(key, value);
        i += 2;
    }

    let topo_name = args
        .get("topology")
        .cloned()
        .unwrap_or_else(|| "ring".to_string());
    let topology = topology_of(&topo_name);
    let node_axis = list_arg(&args, "nodes", "3,5,8,12,20");
    let seeds = list_arg(&args, "seeds", "1,2,3");
    let built = list_arg(&args, "built", "4000")[0] as usize;
    let loss_p: f64 = args
        .get("loss")
        .map(String::as_str)
        .unwrap_or("0")
        .parse()
        .expect("--loss is a fraction 0..1");

    let natural = parsable_foreign_frames(built);
    let (composition, relayable) = classify_pool(&natural);
    let anchored = anchored_frames(&natural);

    println!("== measurement scene ==");
    println!("topology              : {topo_name}");
    println!("sweep axis            : nodes = {node_axis:?} (the rest fixed)");
    println!("seeds                 : {seeds:?}");
    println!("channel loss (loss_p) : {loss_p}");
    println!(
        "runs                    : {} (points {} × seeds {} × arms 3 × pools 2)",
        node_axis.len() * seeds.len() * 3 * 2,
        node_axis.len(),
        seeds.len()
    );
    println!("neighbour frames built: {built}");
    println!(
        "of which decoded (K)   : {} ({:.2}%)",
        natural.len(),
        100.0 * natural.len() as f64 / built as f64
    );
    println!("of which relayable      : {relayable}");
    println!("anchored pool (hops:=0) : {}", anchored.len());
    assert!(
        !natural.is_empty(),
        "zero decodes over {built} frames — instrument did not run"
    );
    assert!(
        !anchored.is_empty(),
        "anchored pool is empty — the histogram will not be readable"
    );
    println!("-- natural pool composition --");
    for (k, v) in &composition {
        println!("{v:>6}  {k}");
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()?;

    campaign(
        &runtime,
        "natural (hops as neighbour)",
        &topology,
        &node_axis,
        &seeds,
        &natural,
        loss_p,
    )?;
    campaign(
        &runtime,
        "anchored (hops := 0)",
        &topology,
        &node_axis,
        &seeds,
        &anchored,
        loss_p,
    )?;

    println!("\nMARKER_AMP_DONE=1");
    Ok(())
}
