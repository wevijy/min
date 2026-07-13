//! S4: стабильный выходной контракт прогона для внешних инструментов
//! (веб-визуализация, sweep-аналитика). Два артефакта:
//!
//! - **`trace.ndjson`** — поток [`TraceRecord`] (по JSON-объекту на строку,
//!   поле `t` = виртуальные мс от старта сети, `ev` = тип события);
//! - **`summary.json`** — один [`SummaryJson`] с метаданными топологии и
//!   агрегатами.
//!
//! Контракт версионируется `SCHEMA_VERSION`; менять форму — только с
//! инкрементом версии (веб-слой читает эти файлы без правок Rust).

use serde::Serialize;

use crate::link::LinkModel;
use crate::report::{LatencyStats, SimReport, WorkloadReport};

/// Версия схемы обоих артефактов (`summary.json` + `trace.ndjson`).
pub const SCHEMA_VERSION: u32 = 1;

/// Канал доставки trace-событий (unbounded: писатель — файл/буфер, поток
/// событий не должен упираться в backpressure симуляции).
pub type TraceSink = tokio::sync::mpsc::UnboundedSender<TraceRecord>;

/// Одна строка `trace.ndjson`.
#[derive(Debug, Clone, Serialize)]
pub struct TraceRecord {
    /// Виртуальное время события, мс от `SimNet::new`.
    pub t: u64,
    #[serde(flatten)]
    pub event: TraceEvent,
}

/// Исход пакета на транспортном уровне ([`TraceEvent::Pkt`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PktOutcome {
    /// Доставлен (первая копия).
    Ok,
    /// Потерян RNG-roll'ом ([`crate::LossModel`]).
    Loss,
    /// Превысил MTU при [`crate::MtuPolicy::Drop`].
    MtuDrop,
    /// Доставлен как дубликат (вторая копия при `dup_p`).
    Dup,
    /// Не распарсился в `IncomingPacket` на доставке.
    ParseDrop,
}

/// Типизированные события трейса. `serde`-теги стабильны (контракт!).
///
/// NB: рёбра НАЧАЛЬНОЙ топологии поднимаются до подключения trace-sink'а
/// (`Scenario::build`) — `link_up` в трейсе появляется только для
/// schedule-изменений; исходный граф читайте из `summary.json.edges`.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "ev", rename_all = "snake_case")]
pub enum TraceEvent {
    /// Узел заспавнен.
    NodeUp { node: u32 },
    /// Ребро поднято (`SimNet::connect`, включая schedule).
    LinkUp { a: u32, b: u32 },
    /// Ребро разорвано (`SimNet::disconnect`, включая schedule).
    LinkDown { a: u32, b: u32 },
    /// Транспортный пакет (эмитится при `--trace packets`).
    Pkt {
        from: u32,
        to: u32,
        bytes: u64,
        outcome: PktOutcome,
        delay_ms: u64,
    },
    /// Workload отправил сообщение.
    LxmfSent {
        node: u32,
        send_id: String,
        to: u32,
        bytes: u64,
    },
    /// Workload-сообщение доставлено адресату.
    LxmfDelivered {
        node: u32,
        send_id: String,
        latency_ms: u64,
    },
    /// Узел принял announce (hex dest-hash источника).
    AnnounceRx { node: u32, dest: String },
}

/// `summary.json` — метаданные + агрегаты одного прогона.
#[derive(Debug, Clone, Serialize)]
pub struct SummaryJson {
    pub schema_version: u32,
    pub name: String,
    pub seed: u64,
    pub nodes: u32,
    pub duration_ms: u64,
    pub node_meta: Vec<NodeMeta>,
    pub edges: Vec<EdgeMeta>,
    pub transport: TransportSummary,
    /// `None` при `Workload::None`.
    pub e2e: Option<WorkloadReport>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeMeta {
    pub id: u32,
    /// Hex LXMF delivery dest-hash.
    pub dest_hash: String,
    /// Позиция (м), если сценарий геометрический.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pos: Option<[f64; 2]>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EdgeMeta {
    pub a: u32,
    pub b: u32,
    pub link: LinkModel,
}

#[derive(Debug, Clone, Serialize)]
pub struct TransportSummary {
    pub delivered: u64,
    pub lost: u64,
    pub bytes_on_wire: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency: Option<LatencyStats>,
}

impl TransportSummary {
    pub fn from_report(report: &SimReport) -> Self {
        Self {
            delivered: report.delivered,
            lost: report.lost,
            bytes_on_wire: report.bytes_on_wire,
            latency: report.latency_stats(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_record_ndjson_shape_is_stable() {
        let record = TraceRecord {
            t: 1500,
            event: TraceEvent::Pkt {
                from: 0,
                to: 1,
                bytes: 42,
                outcome: PktOutcome::Loss,
                delay_ms: 0,
            },
        };
        let line = serde_json::to_string(&record).unwrap();
        assert_eq!(
            line,
            r#"{"t":1500,"ev":"pkt","from":0,"to":1,"bytes":42,"outcome":"loss","delay_ms":0}"#
        );
    }

    #[test]
    fn summary_serializes_without_e2e() {
        let summary = SummaryJson {
            schema_version: SCHEMA_VERSION,
            name: "t".into(),
            seed: 1,
            nodes: 2,
            duration_ms: 1000,
            node_meta: vec![NodeMeta {
                id: 0,
                dest_hash: "aa".into(),
                pos: None,
            }],
            edges: vec![],
            transport: TransportSummary {
                delivered: 0,
                lost: 0,
                bytes_on_wire: 0,
                latency: None,
            },
            e2e: None,
        };
        let json = serde_json::to_string(&summary).unwrap();
        assert!(json.contains(r#""schema_version":1"#));
        assert!(!json.contains("pos"), "pos скрыт когда None");
    }
}
