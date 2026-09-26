// SPDX-License-Identifier: Apache-2.0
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
//!
//! Один прогон = одна точка и один seed. Для выводов вида «стало лучше»
//! нужен `run_campaign` (медиана + разброс по seed'ам): собственный шум
//! модели того же порядка, что и типичная дельта правки.

// Печать в stdout/stderr здесь — НАЗНАЧЕНИЕ файла (бинарь/пример/тест), а не
// отладочный след. Правило «в библиотеке только tracing» (workspace-линт
// print_stdout) к нему не относится, поэтому снято адресно, а не глобально.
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
                        .ok_or_else(|| anyhow::anyhow!("--out требует директорию"))?,
                )
            }
            "--trace" => {
                let level = args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--trace требует уровень"))?;
                trace = TraceLevel::from_str_opt(&level)
                    .ok_or_else(|| anyhow::anyhow!("неизвестный --trace {level}"))?;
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
        println!("trace.ndjson: {} записей", out.trace.len());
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
            if m.contention_below_clock_tick {
                // `SIM-COLLISIONS-ARE-A-CLOCK-TICK-ARTIFACT`: печатаем НА
                // stdout, рядом с самим числом. Тот же урок, что и у
                // `SIM-RADIO-WITHOUT-MEDIUM`, где предупреждение уходило в
                // stderr и не было прочитано ни разу за трек. Основной
                // носитель недостоверности при этом не печать, а поле
                // `contention_below_clock_tick` в `summary.json`.
                println!(
                    "ВНИМАНИЕ: окно конкуренции модели ({} мкс) меньше тика \
                     виртуальных часов ({VIRTUAL_CLOCK_TICK_US} мкс) — \
                     станции не разъезжаются по слотам, и коллизии выше \
                     («{}», {:.1}%) отражают гранулярность часов, а не CSMA. \
                     Цитировать их как замер нельзя.",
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
            println!("эфир по классам: {}", shares.join(" · "));
            // Разбор мешка `Data` по механизму — на КОНСОЛИ, а не только в
            // артефакте: одиночный прогон и есть тот инструмент, которым
            // разбирают сцену, и отправлять его за той же цифрой в
            // `--trace packets` значит не завести инструмент.
            let by_ctx: Vec<String> = m
                .airtime_share_by_ctx_pct
                .iter()
                .filter(|(_, pct)| **pct >= 0.05)
                .map(|(ctx, pct)| format!("{ctx:?}={pct:.1}%"))
                .collect();
            println!("эфир по механизмам (≥0.05%): {}", by_ctx.join(" · "));
        }
        None => {
            // Молчаливая недостоверность — худший исход: цифры выглядят так
            // же, как честные. Предупреждаем ровно там, где это важно —
            // на радио-пресете без модели среды.
            if loaded.is_radio_scene() {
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
