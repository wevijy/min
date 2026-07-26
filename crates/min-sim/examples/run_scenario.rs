//! S4 scenario-runner: TOML-сценарий → прогон в виртуальном времени →
//! `summary.json` + `trace.ndjson` (контракт `min_sim::trace`).
//!
//! ```text
//! cargo run -p min-sim --release --example run_scenario -- \
//!     crates/min-sim/scenarios/line_convergence.toml \
//!     --out target/sim-out [--trace off|events|packets] [--set link.loss_p=0.2]...
//! ```
//!
//! `--set key.path=value` переопределяет любое TOML-поле (sweep'ы без
//! копирования файлов). Прогон детерминирован по seed в пределах
//! ограничений S1b (см. crate-docs min-sim).

use std::fs;
use std::io::{BufWriter, Write as _};
use std::path::PathBuf;

use min_node::config::{Config, TransportMode};
use min_sim::{
    load_scenario_value, set_toml_path, spawn_scenario, NodeId, SpawnArgs, SummaryJson, TraceEvent,
    TraceRecord, TransportSummary, SCHEMA_VERSION,
};

/// Уровень трейса: off — только summary; events — app-события;
/// packets — + каждый транспортный пакет.
#[derive(Clone, Copy, PartialEq)]
enum TraceLevel {
    Off,
    Events,
    Packets,
}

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
                        .ok_or_else(|| anyhow::anyhow!("--out требует директорию"))?,
                )
            }
            "--trace" => {
                trace = match args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--trace требует уровень"))?
                    .as_str()
                {
                    "off" => TraceLevel::Off,
                    "events" => TraceLevel::Events,
                    "packets" => TraceLevel::Packets,
                    other => anyhow::bail!("неизвестный --trace {other}"),
                }
            }
            "--set" => {
                let kv = args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--set требует key=value"))?;
                let (k, v) = kv
                    .split_once('=')
                    .ok_or_else(|| anyhow::anyhow!("--set: ожидается key=value, got {kv}"))?;
                sets.push((k.to_string(), v.to_string()));
            }
            other => anyhow::bail!("неизвестный флаг {other}"),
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
    // Диагностика узловых слоёв: `RUST_LOG=min_node=debug cargo run ...`.
    // Без переменной — тишина (прежнее поведение), поэтому на замеры не влияет.
    // Нужно, когда summary показывает «доставлено меньше отправленного», а по
    // каким слоям теряется — из агрегатов не видно.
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

    // Тот же paused current-thread runtime, что и в тестах: виртуальное
    // время — часовой сценарий прогоняется за секунды CPU.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()?;

    let relays = loaded.relays.clone();
    let announce_secs = loaded.announce_interval_secs;
    let config_fn = move |id: NodeId| {
        let mut c = Config::default();
        if let Some(secs) = announce_secs {
            c.announce.self_interval_secs = secs;
        }
        if relays.contains(&id.0) {
            c.transport.mode = TransportMode::On;
        }
        c
    };

    let (report, node_meta, trace_rx_drain) = runtime.block_on(async {
        let mut run = spawn_scenario(SpawnArgs {
            scenario: &loaded.scenario,
            config_fn: &config_fn,
        })?;

        let mut trace_rx = None;
        if args.trace != TraceLevel::Off {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
            run.set_trace(tx);
            trace_rx = Some(rx);
        }

        let node_meta: Vec<min_sim::trace::NodeMeta> = run
            .nodes
            .iter()
            .map(|n| min_sim::trace::NodeMeta {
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
        anyhow::Ok((report, node_meta, trace_rx))
    })?;

    // Трейс пишем после прогона: канал unbounded уже содержит все записи,
    // отправители сброшены shutdown'ом.
    if let Some(mut rx) = trace_rx_drain {
        let file = fs::File::create(args.out_dir.join("trace.ndjson"))?;
        let mut w = BufWriter::new(file);
        let mut lines = 0u64;
        while let Ok(record) = rx.try_recv() {
            if args.trace == TraceLevel::Events && matches!(record.event, TraceEvent::Pkt { .. }) {
                continue;
            }
            serde_json::to_writer(&mut w, &record)?;
            w.write_all(b"\n")?;
            lines += 1;
        }
        w.flush()?;
        println!("trace.ndjson: {lines} записей");
    }

    let edges = loaded
        .scenario
        .resolved_edges()
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .into_iter()
        .map(|(a, b, link)| min_sim::trace::EdgeMeta {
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
        node_meta,
        edges,
        transport: TransportSummary::from_report(&report.transport),
        e2e: report.e2e.clone(),
        node_metrics: report.node_metrics.clone(),
        medium: report.medium.clone(),
    };
    let summary_path = args.out_dir.join("summary.json");
    fs::write(&summary_path, serde_json::to_string_pretty(&summary)?)?;

    println!("summary: {}", summary_path.display());
    println!(
        "transport: delivered={} lost={} bytes_on_wire={}",
        report.transport.delivered, report.transport.lost, report.transport.bytes_on_wire
    );
    if let Some(e2e) = &report.e2e {
        // P0: `silent` = ни доставки, ни признанного узлом отказа. Это та
        // категория, о которой пользователь не узнаёт (SIM-FIND-8).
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
    let ann_rx: u64 = report.node_metrics.iter().map(|m| m.announce_rx).sum();
    let ann_sup: u64 = report
        .node_metrics
        .iter()
        .map(|m| m.announce_suppressed)
        .sum();
    let ann_fanout: u64 = report
        .node_metrics
        .iter()
        .map(|m| m.announce_relay_fanout)
        .sum();
    let evictions: u64 = report.node_metrics.iter().map(|m| m.path_evictions).sum();
    println!(
        "announce: rx={ann_rx} suppressed={ann_sup} relay_fanout={ann_fanout} path_evictions={evictions}"
    );
    match &report.medium {
        Some(m) => {
            println!(
                "среда: занятость сред={:.1}% макс={:.1}% · коллизии={} ({:.1}%) · \
                 очередь: отброшено={} p95={:?} · эфир={}мс ожидание={}мс · кадров={}/{}",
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
            let shares: Vec<String> = m
                .airtime_share_pct
                .iter()
                .map(|(class, pct)| format!("{class:?}={pct:.1}%"))
                .collect();
            println!("эфир по классам: {}", shares.join(" · "));
        }
        None => {
            // Молчаливая недостоверность — худший исход: цифры выглядят так
            // же, как честные. Предупреждаем ровно там, где это важно —
            // на радио-пресете без модели среды.
            let radio = loaded
                .scenario
                .default_link
                .mtu_policy
                .eq(&min_sim::MtuPolicy::Fragment)
                || loaded.scenario.default_link.bandwidth_bps <= 1_000_000;
            if radio {
                eprintln!(
                    "ВНИМАНИЕ: радио-пресет без секции [medium] — эфир в модели \
                     бесконечен (нет airtime/CSMA/коллизий/очереди). Задержки и \
                     доставка не отражают нагрузку; цифры ёмкости недостоверны."
                );
            }
        }
    }
    Ok(())
}
