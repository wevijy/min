// SPDX-License-Identifier: Apache-2.0
//! S4 scenario runner: TOML scenario → run in virtual time →
//! `summary.json` + `trace.ndjson` (the contract of `min_sim::trace`).
//!
//! ```text
//! cargo run -p min-sim --release --example run_scenario -- \
//!     crates/min-sim/scenarios/line_convergence.toml \
//!     --out target/sim-out [--trace off|events|packets] [--set link.loss_p=0.2]...
//! ```
//!
//! `--set key.path=value` overrides any TOML field (sweeps without
//! copying files). A run is deterministic by seed within the
//! limits of S1b (see the crate docs of min-sim).
//!
//! One run = one point and one seed. For conclusions of the form "got better"
//! needs `run_campaign` (median + spread across seeds): the model's own noise
//! is of the same order as a typical delta of an edit.

// // Printing to stdout/stderr here is the PURPOSE of this file (binary/example/test), not a
// // debug trace. The rule "only tracing in the library" (workspace lint
// // print_stdout) does not apply to it, so it is lifted by address, not globally.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::fs;
use std::io::{BufWriter, Write as _};
use std::path::PathBuf;

use min_sim::{
    load_scenario_value, run_once, set_toml_path, RunOnceArgs, TraceLevel, VIRTUAL_CLOCK_TICK_US,
};

struct Args {
    scenario_path: PathBuf,
    out_dir: PathBuf,
    trace: TraceLevel,
    sets: Vec<(String, String)>,
}

fn parse_args() -> anyhow::Result<Args> {
    let mut args = std::env::args().skip(1);
    let scenario_path = PathBuf::from(args.next().ok_or_else(|| {
        anyhow::anyhow!(
            "usage: run_scenario <scenario.toml> [--out DIR] \
             [--trace off|events|packets] [--set k=v]..."
        )
    })?);
    let mut out_dir = PathBuf::from("target/sim-out");
    let mut trace = TraceLevel::Events;
    let mut sets = Vec::new();
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--out" => {
                out_dir = PathBuf::from(
                    args.next()
                        .ok_or_else(|| anyhow::anyhow!("--out requires a directory"))?,
                )
            }
            "--trace" => {
                let level = args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--trace requires a level"))?;
                trace = TraceLevel::from_str_opt(&level)
                    .ok_or_else(|| anyhow::anyhow!("unknown --trace {level}"))?;
            }
            "--set" => {
                let kv = args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--set requires key=value"))?;
                let (k, v) = kv
                    .split_once('=')
                    .ok_or_else(|| anyhow::anyhow!("--set: expected key=value, got {kv}"))?;
                sets.push((k.to_string(), v.to_string()));
            }
            other => anyhow::bail!("unknown flag {other}"),
        }
    }
    Ok(Args {
        scenario_path,
        out_dir,
        trace,
        sets,
    })
}

fn main() -> anyhow::Result<()> {
    // // Diagnostics of the node layers: `RUST_LOG=min_node=debug cargo run ...`.
    // // Without the variable it is silent (the previous behaviour), so it does not affect
    // measurements.
    // // Needed when the summary shows "delivered less than sent", and it is not
    // // visible from the aggregates which layers lose it.
    if std::env::var_os("RUST_LOG").is_some() {
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_writer(std::io::stderr)
            .init();
    }
    let args = parse_args()?;

    let toml_text = fs::read_to_string(&args.scenario_path)?;
    let mut value: toml::Value = toml::from_str(&toml_text)?;
    for (k, v) in &args.sets {
        set_toml_path(&mut value, k, v)?;
    }
    let loaded = load_scenario_value(value)?;

    fs::create_dir_all(&args.out_dir)?;

    // // The same paused current-thread runtime as in the tests: virtual
    // // time — an hour-long scenario runs in seconds of CPU.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()?;
    let out = runtime.block_on(run_once(RunOnceArgs {
        loaded: &loaded,
        trace: args.trace,
    }))?;

    if args.trace != TraceLevel::Off {
        let file = fs::File::create(args.out_dir.join("trace.ndjson"))?;
        let mut w = BufWriter::new(file);
        for record in &out.trace {
            serde_json::to_writer(&mut w, record)?;
            w.write_all(b"\n")?;
        }
        w.flush()?;
        println!("trace.ndjson: {} records", out.trace.len());
    }

    let summary = out.summary;
    let summary_path = args.out_dir.join("summary.json");
    fs::write(&summary_path, serde_json::to_string_pretty(&summary)?)?;

    println!("summary: {}", summary_path.display());
    println!(
        "transport: delivered={} lost={} bytes_on_wire={}",
        summary.transport.delivered, summary.transport.lost, summary.transport.bytes_on_wire
    );
    if let Some(e2e) = &summary.e2e {
        // // P0: `silent` = neither delivery nor a failure acknowledged by the node. This is the
        // // category the user never learns about (SIM-FIND-8).
        let silent = e2e
            .sent
            .saturating_sub(e2e.delivered)
            .saturating_sub(e2e.failed);
        println!(
            "e2e: sent={} delivered={} failed={} silent={} ratio={:.3} p50={:?} p95={:?}",
            e2e.sent,
            e2e.delivered,
            e2e.failed,
            silent,
            e2e.delivery_ratio,
            e2e.latency.map(|l| l.p50_ms),
            e2e.latency.map(|l| l.p95_ms),
        );
    }
    let ann_rx: u64 = summary.node_metrics.iter().map(|m| m.announce_rx).sum();
    let ann_sup: u64 = summary
        .node_metrics
        .iter()
        .map(|m| m.announce_rx_rate_limited)
        .sum();
    let ann_fanout: u64 = summary
        .node_metrics
        .iter()
        .map(|m| m.announce_relay_fanout)
        .sum();
    let evictions: u64 = summary.node_metrics.iter().map(|m| m.path_evictions).sum();
    println!(
        "announce: rx={ann_rx} suppressed={ann_sup} relay_fanout={ann_fanout} path_evictions={evictions}"
    );
    match &summary.medium {
        Some(m) => {
            println!(
                "medium: busy mean={:.1}% max={:.1}% · collisions={} ({:.1}%) · \
                 queue: dropped={} p95={:?} · airtime={}ms wait={}ms · frames={}/{}",
                m.busy_fraction_mean * 100.0,
                m.busy_fraction_max * 100.0,
                m.collisions,
                m.collision_rate * 100.0,
                m.queue_drops,
                m.queue_depth.map(|q| q.p95_ms),
                m.airtime_ms,
                m.deferral_ms,
                m.tx_frames,
                m.offered_frames,
            );
            if m.contention_below_clock_tick {
                // // `SIM-COLLISIONS-ARE-A-CLOCK-TICK-ARTIFACT`: we print ON
                // // stdout, next to the number itself. The same lesson as in
                // // `SIM-RADIO-WITHOUT-MEDIUM`, where the warning went to
                // // stderr and was never read during the track. The primary
                // // carrier of unreliability here is not the print but the field
                // // `contention_below_clock_tick` in `summary.json`.
                println!(
                    "WARNING: model contention window ({} us) is smaller than the tick \
                     virtual clock ({VIRTUAL_CLOCK_TICK_US} us) — \
                     stations do not spread across slots, and collisions above \
                     («{}», {:.1}%) reflect clock granularity, not CSMA. \
                     They cannot be quoted as a measurement.",
                    m.model.max_initial_backoff_us(),
                    m.collisions,
                    m.collision_rate * 100.0,
                );
            }
            let shares: Vec<String> = m
                .airtime_share_pct
                .iter()
                .map(|(class, pct)| format!("{class:?}={pct:.1}%"))
                .collect();
            println!("airtime by class: {}", shares.join(" · "));
            // // Breakdown of the `Data` bag by mechanism: on the CONSOLE, not only in the
            // // artifact: a single run is exactly the tool with which the scene is
            // // analysed, and sending it for the same figure to
            // // `--trace packets` means not having the tool at hand.
            let by_ctx: Vec<String> = m
                .airtime_share_by_ctx_pct
                .iter()
                .filter(|(_, pct)| **pct >= 0.05)
                .map(|(ctx, pct)| format!("{ctx:?}={pct:.1}%"))
                .collect();
            println!("airtime by mechanism (≥0.05%): {}", by_ctx.join(" · "));
        }
        None => {
            // // Silent unreliability is the worst outcome: the figures look the
            // // same as honest ones. We warn exactly where it matters:
            // // on a radio preset without a medium model.
            if loaded.is_radio_scene() {
                eprintln!(
                    "WARNING: radio preset without a [medium] section — airtime in the model \
                     is infinite (no airtime/CSMA/collisions/queue). Delays and \
                     delivery do not reflect the load; capacity figures are unreliable."
                );
            }
        }
    }
    Ok(())
}
