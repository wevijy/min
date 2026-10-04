// SPDX-License-Identifier: Apache-2.0
//! Отчёты о прогоне симулятора: транспортные метрики, перцентили, e2e-workload.

/// Метрики одного прогона `SimNet` (снимок через [`crate::SimNet::report`]).
#[derive(Debug, Clone, Default)]
pub struct SimReport {
    /// Число пакетов, успешно доставленных в inbox адресата.
    pub delivered: u64,
    /// Число пакетов, потерянных (`loss_p`-roll, либо `len > mtu`).
    pub lost: u64,
    /// Задержка доставки каждого доставленного пакета, мс — сырые сэмплы.
    /// Агрегация — [`SimReport::latency_stats`].
    pub latency_ms: Vec<u64>,
    /// Суммарный объём байт, реально попавших на wire (доставленные пакеты).
    pub bytes_on_wire: u64,
    /// Число протокольных ретрансмитов. **Всегда `0` до S2-телеметрии в
    /// min-node** — `SimNet` видит только сырые пакеты на транспортном
    /// уровне и не может отличить resend от нового пакета. Источник данных —
    /// `NodeEvent::TelemetrySnapshot` (node.rs-слайс, после мержа PQ-BODY-1).
    pub retransmits: u64,
    /// `SIM-COVERAGE-MATRIX`: число ПЕРЕДАЧ по механизмам
    /// ([`crate::trace::PktCtx`]). Считается один раз на передачу, а не на
    /// адресата — широковещание на `k` соседей это 1, а не `k` (та же
    /// семантика, что у `airtime_by_class`).
    pub tx_by_ctx: std::collections::BTreeMap<crate::trace::PktCtx, u64>,
    /// Из них ретрансляций (`hops > 0`): клетка «релеится» таблицы §1
    /// `docs/packet-reliability-matrix.md`.
    pub tx_relayed_by_ctx: std::collections::BTreeMap<crate::trace::PktCtx, u64>,
}

impl SimReport {
    /// Перцентили link-level задержек доставки. `None` — не было доставок.
    pub fn latency_stats(&self) -> Option<LatencyStats> {
        LatencyStats::from_samples(&self.latency_ms)
    }
}

/// Перцентили задержек (nearest-rank по отсортированной выборке).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct LatencyStats {
    pub count: u64,
    pub p50_ms: u64,
    pub p95_ms: u64,
    pub p99_ms: u64,
    pub max_ms: u64,
}

impl LatencyStats {
    /// Nearest-rank перцентили: `value[ceil(p/100 * n) - 1]` по
    /// отсортированной копии. `None` при пустой выборке.
    pub fn from_samples(samples: &[u64]) -> Option<Self> {
        if samples.is_empty() {
            return None;
        }
        let mut sorted = samples.to_vec();
        sorted.sort_unstable();
        let nearest_rank = |p: u64| -> u64 {
            let n = sorted.len() as u64;
            // ceil(p * n / 100), 1-based rank → 0-based индекс.
            let rank = (p * n).div_ceil(100).max(1);
            sorted[(rank - 1) as usize]
        };
        Some(Self {
            count: sorted.len() as u64,
            p50_ms: nearest_rank(50),
            p95_ms: nearest_rank(95),
            p99_ms: nearest_rank(99),
            max_ms: *sorted.last().expect("non-empty"),
        })
    }
}

/// Итог e2e-workload'а ([`crate::Workload`]): sent/delivered считаются по
/// `send_id`-маркерам в payload'ах, задержки — в виртуальных мс от команды
/// отправки до `NodeEvent::LxmfReceived` у адресата.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct WorkloadReport {
    pub sent: u64,
    pub delivered: u64,
    /// `delivered / sent`; `0.0` при `sent == 0`.
    pub delivery_ratio: f64,
    pub latency: Option<LatencyStats>,
    /// P0: отправки, завершившиеся явным `SendStatus::Failed`.
    /// `sent - delivered - failed` = **молчаливые** потери, то есть те, о
    /// которых пользователь не узнаёт. Разделение введено потому, что до
    /// P0 обе категории сливались в `sent - delivered`.
    pub failed: u64,
}

/// Полный отчёт прогона: транспортный слой + e2e-workload.
#[derive(Debug, Clone, Default)]
pub struct RunReport {
    pub transport: SimReport,
    pub transport_latency: Option<LatencyStats>,
    /// `None` — сценарий шёл с [`crate::Workload::None`].
    pub e2e: Option<WorkloadReport>,
    /// S1b: per-node телеметрия узлов (индекс = `NodeId`): rx/tx/dropped/
    /// spooled/resource_retransmits. Дополняет wire-метрики `transport`
    /// внутренними счётчиками узла, невидимыми на trace-уровне.
    pub node_metrics: Vec<min_node::MetricsSnapshot>,
    /// P1: сводка общей среды. `None` — сценарий без `[medium]`, то есть
    /// модель с бесконечной ёмкостью канала: занятость, коллизии и отбросы
    /// очереди в таком прогоне не измеряются, а цифры ёмкости недостоверны.
    pub medium: Option<crate::medium::MediumReport>,
    /// TASK-170 (р): `group_inbox` rows of each durable node over the groups
    /// this run created, read after the stop (index = `NodeId`); `None` for
    /// a node whose store lived in memory.
    pub group_rows: Vec<Option<usize>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_stats_empty_is_none() {
        assert_eq!(LatencyStats::from_samples(&[]), None);
    }

    #[test]
    fn latency_stats_nearest_rank_1_to_100() {
        let samples: Vec<u64> = (1..=100).collect();
        let stats = LatencyStats::from_samples(&samples).expect("non-empty");
        assert_eq!(stats.count, 100);
        assert_eq!(stats.p50_ms, 50);
        assert_eq!(stats.p95_ms, 95);
        assert_eq!(stats.p99_ms, 99);
        assert_eq!(stats.max_ms, 100);
    }

    #[test]
    fn latency_stats_single_sample() {
        let stats = LatencyStats::from_samples(&[42]).expect("non-empty");
        assert_eq!(stats.p50_ms, 42);
        assert_eq!(stats.p99_ms, 42);
        assert_eq!(stats.max_ms, 42);
    }

    #[test]
    fn latency_stats_unsorted_input() {
        let stats = LatencyStats::from_samples(&[30, 10, 20]).expect("non-empty");
        assert_eq!(stats.p50_ms, 20);
        assert_eq!(stats.max_ms, 30);
    }
}
