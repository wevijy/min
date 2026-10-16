// SPDX-License-Identifier: Apache-2.0
//! SIM-2 P2 S1: multi-seed campaign: the same scenario on K seeds and,
//! optionally, with a sweep of one parameter.
//!
//! ```text
//! cargo run -p min-sim --release --example run_campaign -- \
//!     crates/min-sim/scenarios/ble_crowd.toml \
//!     --seeds 5 --sweep nodes=5,10,20,40 --out target/sim-out/crowd-curve
//! ```
//!
//! Why not `run_scenario` in a loop: a single run does not separate the effect
//! of an edit from the model's own noise (`OsRng` in the crypto layer: red line,
//! `SIM-DET-RNG`). The campaign prints the median AND the spread, so the claim
//! "got better" becomes checkable.
//!
//! Runs are independent (own runtime, own store, own nodes), so they run
//! in parallel: `--jobs`.

// // Printing to stdout/stderr here is the PURPOSE of this file (binary/example/test), not a
// // debug trace. The rule "only tracing in the library" (workspace lint
// // print_stdout) does not apply to it, so it is lifted by address, not globally.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use min_sim::campaign::{
    metrics_of, CampaignJson, CampaignPoint, SeedRun, CAMPAIGN_SCHEMA_VERSION,
};
use min_sim::{load_scenario_value, run_once, set_toml_path, RunOnceArgs, TraceLevel};

/// /// Header metrics of the table: what we print to the console (the full set is in
/// `campaign.json`).
const HEADLINE: &[(&str, &str)] = &[
    ("delivery", "e2e.delivery_ratio"),
    ("p50 ms", "e2e.p50_ms"),
    ("p95 ms", "e2e.p95_ms"),
    ("group delivery", "group.delivery_ratio"),
    ("group p50 ms", "group.p50_ms"),
    ("B per delivered", "cost.bytes_per_delivered"),
    ("busy", "medium.busy_mean"),
    ("collisions", "medium.collision_rate"),
    ("announce airtime %", "medium.announce_share_pct"),
];

struct Args {
    scenario_path: PathBuf,
    out_dir: Option<PathBuf>,
    seeds: Vec<u64>,
    sweep: Option<(String, Vec<String>)>,
    sets: Vec<(String, String)>,
    jobs: usize,
}

fn parse_args() -> anyhow::Result<Args> {
    let mut args = std::env::args().skip(1);
    let scenario_path = PathBuf::from(args.next().ok_or_else(|| {
        anyhow::anyhow!(
            "usage: run_campaign <scenario.toml> [--out DIR] [--seeds N] \
             [--seed-list a,b,c] [--sweep key=v1,v2,...] [--set k=v]... [--jobs N]"
        )
    })?);
    let mut out_dir = None;
    let mut seeds: Vec<u64> = (1..=5).collect();
    let mut sweep = None;
    let mut sets = Vec::new();
    let mut jobs = std::thread::available_parallelism()
        .map(|n| n.get().min(8))
        .unwrap_or(4);
    while let Some(flag) = args.next() {
        let mut next = |what: &str| -> anyhow::Result<String> {
            args.next()
                .ok_or_else(|| anyhow::anyhow!("{flag} requires {what}"))
        };
        match flag.as_str() {
            "--out" => out_dir = Some(PathBuf::from(next("directory")?)),
            "--seeds" => {
                let n: u64 = next("number of runs")?.parse()?;
                if n == 0 {
                    anyhow::bail!("--seeds 0: campaign without runs");
                }
                seeds = (1..=n).collect();
            }
            "--seed-list" => {
                seeds = next("seed list")?
                    .split(',')
                    .map(|s| s.trim().parse::<u64>())
                    .collect::<Result<_, _>>()?;
                if seeds.is_empty() {
                    anyhow::bail!("--seed-list: empty list");
                }
            }
            "--sweep" => {
                let kv = next("key=v1,v2,...")?;
                let (k, v) = kv
                    .split_once('=')
                    .ok_or_else(|| anyhow::anyhow!("--sweep: expected key=v1,v2,..."))?;
                let values: Vec<String> = v.split(',').map(|s| s.trim().to_string()).collect();
                if values.iter().any(|s| s.is_empty()) {
                    anyhow::bail!("--sweep: empty value in the list");
                }
                sweep = Some((k.to_string(), values));
            }
            "--set" => {
                let kv = next("key=value")?;
                let (k, v) = kv
                    .split_once('=')
                    .ok_or_else(|| anyhow::anyhow!("--set: expected key=value, got {kv}"))?;
                sets.push((k.to_string(), v.to_string()));
            }
            "--jobs" => {
                jobs = next("number of threads")?.parse::<usize>()?.max(1);
            }
            other => anyhow::bail!("unknown flag {other}"),
        }
    }
    Ok(Args {
        scenario_path,
        out_dir,
        seeds,
        sweep,
        sets,
        jobs,
    })
}

/// /// One campaign run: sweep point × seed.
struct Job {
    point: usize,
    seed: u64,
}

fn main() -> anyhow::Result<()> {
    let args = parse_args()?;
    let toml_text = fs::read_to_string(&args.scenario_path)?;

    let sweep_values: Vec<Option<String>> = match &args.sweep {
        Some((_, values)) => values.iter().map(|v| Some(v.clone())).collect(),
        None => vec![None],
    };
    let sweep_key = args.sweep.as_ref().map(|(k, _)| k.clone());

    let jobs: Vec<Job> = sweep_values
        .iter()
        .enumerate()
        .flat_map(|(point, _)| {
            args.seeds
                .iter()
                .map(move |seed| Job { point, seed: *seed })
        })
        .collect();
    let total = jobs.len();
    eprintln!(
        "campaign: {} run(s) = {} point(s) × {} seed(s), threads {}",
        total,
        sweep_values.len(),
        args.seeds.len(),
        args.jobs
    );

    // // Results are indexed by job: the output order does not depend on who
    // // finished first.
    let results: Vec<Mutex<Option<SeedRun>>> = (0..total).map(|_| Mutex::new(None)).collect();
    let cursor = AtomicUsize::new(0);
    let done = AtomicUsize::new(0);
    let failure: Mutex<Option<String>> = Mutex::new(None);

    std::thread::scope(|scope| {
        for _ in 0..args.jobs.min(total.max(1)) {
            scope.spawn(|| loop {
                let idx = cursor.fetch_add(1, Ordering::Relaxed);
                if idx >= total {
                    return;
                }
                let job = &jobs[idx];
                match run_job(
                    &toml_text,
                    &args.sets,
                    sweep_key.as_deref(),
                    sweep_values[job.point].as_deref(),
                    job.seed,
                ) {
                    Ok(metrics) => {
                        *results[idx].lock().expect("mutex") = Some(SeedRun {
                            seed: job.seed,
                            metrics,
                        });
                    }
                    Err(e) => {
                        let mut slot = failure.lock().expect("mutex");
                        if slot.is_none() {
                            *slot = Some(format!("{e:#}"));
                        }
                        return;
                    }
                }
                let n = done.fetch_add(1, Ordering::Relaxed) + 1;
                eprint!("\r  done {n}/{total}");
            });
        }
    });
    eprintln!();

    if let Some(err) = failure.into_inner().expect("mutex") {
        anyhow::bail!("campaign run failed: {err}");
    }

    let mut runs_by_point: Vec<Vec<SeedRun>> = vec![Vec::new(); sweep_values.len()];
    for (idx, slot) in results.into_iter().enumerate() {
        let run = slot
            .into_inner()
            .expect("mutex")
            .ok_or_else(|| anyhow::anyhow!("run {idx} produced no result"))?;
        runs_by_point[jobs[idx].point].push(run);
    }

    let scenario_name = {
        let value: toml::Value = toml::from_str(&toml_text)?;
        value
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("<unnamed>")
            .to_string()
    };

    let points: Vec<CampaignPoint> = runs_by_point
        .into_iter()
        .zip(sweep_values.iter())
        .map(|(runs, value)| CampaignPoint::from_runs(value.clone(), runs))
        .collect();

    print_table(sweep_key.as_deref(), &points);

    let campaign = CampaignJson {
        schema_version: CAMPAIGN_SCHEMA_VERSION,
        scenario: scenario_name,
        sweep_key,
        seeds: args.seeds.clone(),
        sets: args.sets.clone(),
        points,
    };
    if let Some(dir) = &args.out_dir {
        fs::create_dir_all(dir)?;
        let path = dir.join("campaign.json");
        fs::write(&path, serde_json::to_string_pretty(&campaign)?)?;
        println!("campaign: {}", path.display());
    }
    Ok(())
}

/// /// Build the scenario for a specific point and seed and run it.
fn run_job(
    toml_text: &str,
    sets: &[(String, String)],
    sweep_key: Option<&str>,
    sweep_value: Option<&str>,
    seed: u64,
) -> anyhow::Result<std::collections::BTreeMap<String, f64>> {
    let mut value: toml::Value = toml::from_str(toml_text)?;
    for (k, v) in sets {
        set_toml_path(&mut value, k, v)?;
    }
    if let (Some(k), Some(v)) = (sweep_key, sweep_value) {
        set_toml_path(&mut value, k, v)?;
    }
    set_toml_path(&mut value, "seed", &seed.to_string())?;
    let loaded = load_scenario_value(value)?;

    // // A fresh paused runtime per run: the virtual clock must
    // // start from zero, otherwise the campaign points measure different times.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()?;
    let out = runtime.block_on(run_once(RunOnceArgs {
        loaded: &loaded,
        trace: TraceLevel::Off,
    }))?;
    Ok(metrics_of(&out.summary))
}

/// /// Table "median [min..max]" by sweep points. The spread is always printed:
/// /// without it the median looks more precise than it is.
fn print_table(sweep_key: Option<&str>, points: &[CampaignPoint]) {
    let label = sweep_key.unwrap_or("run");
    println!();
    print!("{label:>14} ");
    for (title, _) in HEADLINE {
        print!("{title:>28} ");
    }
    println!();

    for point in points {
        let name = point.value.clone().unwrap_or_else(|| "base".to_string());
        print!("{name:>14} ");
        for (_, key) in HEADLINE {
            match point.stats.get(*key) {
                Some(agg) => {
                    let cell = if key.ends_with("_ms") {
                        format!("{:.0} [{:.0}..{:.0}]", agg.median, agg.min, agg.max)
                    } else if key.ends_with("_rate") || key.starts_with("medium.busy") {
                        format!(
                            "{:.1}% [{:.1}..{:.1}]",
                            agg.median * 100.0,
                            agg.min * 100.0,
                            agg.max * 100.0
                        )
                    } else if key.starts_with("cost.") {
                        format!("{:.0} [{:.0}..{:.0}]", agg.median, agg.min, agg.max)
                    } else if key.ends_with("_pct") {
                        format!("{:.1} [{:.1}..{:.1}]", agg.median, agg.min, agg.max)
                    } else {
                        format!("{:.3} [{:.3}..{:.3}]", agg.median, agg.min, agg.max)
                    };
                    print!("{cell:>28} ");
                }
                None => print!("{:>28} ", "—"),
            }
        }
        println!();
    }
    println!();
    println!(
        "cell format: median [min..max] over seeds. Delta between points \
         significant only if it exceeds the point's own spread."
    );
}
