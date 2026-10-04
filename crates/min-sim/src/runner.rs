// SPDX-License-Identifier: Apache-2.0
//! SIM-2 P2 S1: прогон одного сценария «под ключ» — от [`LoadedScenario`] до
//! [`SummaryJson`].
//!
//! Вынесено из `examples/run_scenario.rs` потому, что прогонов теперь два
//! вида: одиночный (артефакты на диск) и многосидовая кампания
//! ([`crate::campaign`]). Раздвоение этой логики означало бы, что кампания
//! меряет чуть-чуть не то же, что одиночный прогон, и расхождение всплыло бы
//! на сравнении «до/после».
//!
//! **Рантайм остаётся за вызывающим:** [`run_once`] асинхронна, а свежий
//! `current_thread` + `start_paused` рантайм на каждый прогон строит раннер
//! (виртуальные часы обязаны стартовать с нуля). Так сделано намеренно —
//! `start_paused` живёт за фичей tokio `test-util`, которая есть у примеров и
//! тестов, но не у самой библиотеки; строй библиотека рантайм сама, `cargo
//! build -p min-sim` перестал бы собираться.

use crate::harness::{spawn_scenario, SpawnArgs};
use crate::net::NodeId;
use crate::scenario_file::LoadedScenario;
use crate::trace::{
    EdgeMeta, NodeMeta, SummaryJson, TraceEvent, TraceRecord, TransportSummary, SCHEMA_VERSION,
};
use min_node::config::{Config, TransportMode};

/// Уровень трейса прогона: `Off` — только `summary.json`; `Events` —
/// app-события; `Packets` — плюс каждая транспортная передача.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum TraceLevel {
    Off,
    #[default]
    Events,
    Packets,
}

impl TraceLevel {
    /// Разбор значения флага `--trace`.
    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s {
            "off" => Some(Self::Off),
            "events" => Some(Self::Events),
            "packets" => Some(Self::Packets),
            _ => None,
        }
    }
}

/// Аргументы [`run_once`] (RORO).
pub struct RunOnceArgs<'a> {
    pub loaded: &'a LoadedScenario,
    pub trace: TraceLevel,
}

/// Результат прогона: артефакт `summary.json` + собранные trace-записи
/// (пустые при [`TraceLevel::Off`]).
pub struct RunOnce {
    pub summary: SummaryJson,
    pub trace: Vec<TraceRecord>,
}

/// Конфиг узла по подсказкам сценария: relay-режим и интервал self-announce.
/// Публичный, потому что это и есть трактовка секции `[node_config]` —
/// у ручных харнес-тестов она должна быть той же, что у раннера.
pub fn node_config(loaded: &LoadedScenario, id: NodeId) -> Config {
    let mut config = Config::default();
    if let Some(secs) = loaded.announce_interval_secs {
        config.announce.self_interval_secs = secs;
    }
    if loaded.relays.contains(&id.0) {
        config.transport.mode = TransportMode::On;
    }
    // PKT-F1: контрфакт-рука — `--set node_config.resource_proof_knocks=0`
    // выключает починку одноразового `RESOURCE_PRF` тем же бинарём.
    if let Some(knocks) = loaded.resource_proof_knocks {
        config.resource.proof_knocks = knocks;
    }
    // `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: контрфакт-рука —
    // `--set node_config.offline_handoff_after_attempts=1000` поднимает порог
    // выше любого достижимого в сцене числа попыток, то есть выключает
    // передачу молчащей строки на propagation-ноду тем же бинарём.
    if let Some(after) = loaded.offline_handoff_after_attempts {
        config.outbox.offline_handoff_after_attempts = after;
    }
    // `PROP-DELIVERY-FANOUT-UNCAPPED`: контрфактная рука —
    // `--set node_config.prop_max_concurrent_deliveries=0` снимает потолок,
    // возвращая пуш «Link на каждый конверт разом», тем же бинарём.
    if let Some(cap) = loaded.prop_max_concurrent_deliveries {
        config.propagation.max_concurrent_deliveries = cap;
    }
    // `DELIVERY-REDRIVE-POLICY`: три руки одной политики —
    // `--set node_config.redrive_on_announce=all|retried|off`.
    if let Some(policy) = loaded.redrive_on_announce {
        config.outbox.redrive_on_announce = policy;
    }
    // `COLD-START-STALL-UNDER-LOSS`: контрфактная рука —
    // `--set node_config.handshake_fail_fast=false` возвращает прежнее
    // поведение (стадия сдалась за 7 с, запись живёт до 30 с).
    if let Some(fail_fast) = loaded.handshake_fail_fast {
        config.ratchet.handshake_fail_fast = fail_fast;
    }
    // Фиктивная рука: `--set node_config.handshake_stage_grace_secs=18` сносит
    // запись примерно тогда же, когда её снял бы TTL, — тот же лишний снос и
    // рестарт, но без выигрыша по разблокировке очереди. Отделяет механизм от
    // простой пересдачи жребия потерь.
    if let Some(grace) = loaded.handshake_stage_grace_secs {
        config.ratchet.handshake_stage_grace_secs = grace;
    }
    // TASK-170 (е): the serve limits a scene shrinks to its scale.
    if let Some(limits) = loaded.bundle_serve {
        config.bundle_serve = limits;
    }
    config
}

/// Прогнать сценарий: спавн узлов → workload → отчёт.
///
/// Требует `current_thread` + `start_paused` рантайм вызывающего (см.
/// модульные доки и crate-level инвариант виртуального времени).
pub async fn run_once(args: RunOnceArgs<'_>) -> anyhow::Result<RunOnce> {
    let RunOnceArgs { loaded, trace } = args;

    let config_fn = |id: NodeId| node_config(loaded, id);

    let mut run = spawn_scenario(SpawnArgs {
        scenario: &loaded.scenario,
        config_fn: &config_fn,
    })?;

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

    // Трейс собираем после прогона: канал unbounded уже содержит все записи,
    // отправители сброшены shutdown'ом.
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

    /// Прогон обязан отдавать заполненный summary без записи на диск —
    /// именно на этом стоит кампания.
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
        let e2e = out.summary.e2e.expect("workload задан");
        assert!(e2e.sent > 0, "workload обязан отправлять");
        assert!(
            out.trace.iter().any(|r| matches!(
                r.event,
                TraceEvent::LxmfSent { .. } | TraceEvent::NodeUp { .. }
            )),
            "события трейса обязаны собираться в память"
        );
        // Pkt-события отфильтрованы на уровне Events.
        assert!(!out
            .trace
            .iter()
            .any(|r| matches!(r.event, TraceEvent::Pkt { .. })));
    }
}
