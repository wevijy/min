// SPDX-License-Identifier: Apache-2.0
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
//!
//! NB: версия ВЫХОДНОГО контракта независима от версии входного TOML
//! ([`crate::scenario_file::SCENARIO_SCHEMA_VERSION`]). До P0 это была одна
//! константа, из-за чего расширение артефакта потребовало бы правки всех
//! файлов сценариев.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::link::LinkModel;
use crate::report::{LatencyStats, SimReport, WorkloadReport};

/// Версия схемы выходных артефактов (`summary.json` + `trace.ndjson`).
///
/// - `1` — SIM-1 S4 (исходный контракт).
/// - `2` — P0: `summary.node_metrics` (per-node телеметрия узла).
/// - `3` — P1: `summary.medium` (общая среда) + исходы `collision`/`queue_drop`.
/// - `4` — SIM-FIND-10: `pkt.class` `link` РАЗДЕЛЁН на `link_request` и
///   `link_proof`. Форма не расширилась, но значение переименовано — а это
///   ровно то, из-за чего внешний потребитель молча перестаёт узнавать класс.
/// - `5` — `SIM-COVERAGE-MATRIX`: у `pkt` появилось поле `ctx` ([`PktCtx`]),
///   а у `transport` — счётчики `tx_by_ctx`/`tx_relayed_by_ctx`. Расширение
///   аддитивное (старые поля целы), но без него весь внутрилинковый трафик
///   лежал в одном классе `data` и «механизм сценой не исполняется» было
///   неотличимо от «инструмента нет».
/// - `6` — `SIM-FIND-13-S4`: у `medium` появилась `airtime_share_by_ctx_pct`
///   — доля ЭФИРА по механизму. `tx_by_ctx` из схемы 5 считает передачи, а
///   вопрос «сколько ёмкости съедают связки ключей» стоит в эфирном времени:
///   одна 1964-байтная часть бандла и один 128-байтный keepalive — это одна
///   передача каждая и в пятнадцать раз разный эфир.
pub const SCHEMA_VERSION: u32 = 6;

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
    /// P1 (schema 3): приём испорчен наложившейся передачей — коллизия в
    /// общей среде либо собственная передача получателя (half-duplex).
    Collision,
    /// P1 (schema 3): не попал даже в эфир — очередь передатчика полна
    /// (drop-tail). Признак того, что предложенная нагрузка выше ёмкости.
    QueueDrop,
}

/// P0: класс передачи ([`TraceEvent::Pkt`]). Без него служебный трафик
/// (announce/path-request) неотличим от полезного, а дубли флуда — от
/// новых сообщений; доля служебного в эфире была неизмерима.
///
/// Определяется ОДИН раз на передачу (в `SimNet::broadcast`/`send_to`), а
/// не на каждого адресата — иначе разбор стоил бы O(degree) на широковещание.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PktClass {
    Announce,
    Data,
    PathRequest,
    /// SIM-FIND-10: `LinkRequest` и `LinkProof` РАЗДЕЛЕНЫ. Слитый класс
    /// `Link` скрывал ровно ту разницу, которая нужна для атрибуции шторма:
    /// у LR relay-dedup есть (`TagCache`), у LP не было. Пока класс был
    /// один, «Link = 77% эфира» не указывал на виновника.
    LinkRequest,
    LinkProof,
    Proof,
    /// Фрагмент pre-Link PQ-handshake'а.
    Preauth,
    /// Не разобрался известным парсером.
    Unparsed,
}

/// `SIM-COVERAGE-MATRIX`: назначение пакета внутри своего класса.
///
/// Класс [`PktClass`] отвечает на «какого типа пакет», `PktCtx` — «какой
/// механизм его послал». Разница существенна ровно для `Data`: в этом классе
/// лежит ВЕСЬ внутрилинковый трафик (Resource-ARQ, MLS-handshake, keepalive,
/// LRRTT, LINKIDENTIFY, запрос PQ-бандла, Channel), и без разделения строки
/// `docs/packet-reliability-matrix.md` §2 неотличимы друг от друга на трейсе.
///
/// Источник — **открытый байт `context` в заголовке пакета**
/// ([`min_packet::DataPacket::context`]); расшифровка не нужна, wire не
/// меняется. Для announce тот же байт различает периодический анонс и ответ
/// на path-request, для PROOF — подтверждение пакета и подтверждение LXMF.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PktCtx {
    /// Announce: периодический / вынужденный анонс (`context = 0x00`).
    Announce,
    /// Announce: ответ на path-request (`context = 0x0B`).
    PathResponse,
    /// PROOF пакета (`context = 0xFF`).
    ProofPacket,
    /// PROOF доставки LXMF (`context = 0x00`).
    ProofLxmf,
    /// Data `0x00`: LXMF — opportunistic к destination либо тело по Link'у.
    Lxmf,
    /// Data `0x01`: часть Resource'а.
    ResourcePart,
    /// Data `0x02`: advertisement Resource'а.
    ResourceAdv,
    /// Data `0x03`: запрос частей (ARQ).
    ResourceReq,
    /// Data `0x04`: hashmap update.
    ResourceHmu,
    /// Data `0x05`: proof собранного Resource'а.
    ResourceProof,
    /// Data `0x06`: отмена приёмником.
    ResourceIcl,
    /// Data `0x07`: отмена отправителем.
    ResourceRcl,
    /// Data `0x0E`: Channel (сегодня не подключён — см. `PKT-F13`).
    Channel,
    /// Data `0x10`: PQXDH→MLS handshake либо app-сообщение в MLS.
    Ratchet,
    /// Data `0x11`: запрос PQ-бандла пира.
    PqBundleReq,
    /// Data `0xFA`: keepalive Link'а.
    Keepalive,
    /// Data `0xFB`: LINKIDENTIFY.
    LinkIdentify,
    /// Data `0xFC`: LINKCLOSE.
    LinkClose,
    /// Data `0xFE`: LRRTT (замер RTT линка).
    Lrrtt,
    /// Data с контекстом вне перечисленных — сюда попадает всё, чего в
    /// матрице ещё нет. Клетка «неизвестный механизм в эфире» намеренно
    /// видима: молчаливое отнесение к `Lxmf` скрыло бы новый тип пакета.
    DataOther,
    /// PathRequest (собственного контекста у класса нет).
    PathRequest,
    /// LinkRequest.
    LinkRequest,
    /// LinkProof.
    LinkProof,
    /// Фрагмент pre-Link PQ-handshake'а.
    Preauth,
    /// Не разобрался известным парсером.
    Unparsed,
}

impl PktCtx {
    /// Контекст data-пакета по открытому байту заголовка.
    pub fn from_data_context(context: u8) -> Self {
        use min_packet::{
            CHANNEL_CONTEXT, CONTEXT_KEEPALIVE, CONTEXT_LINKCLOSE, CONTEXT_NONE,
            CONTEXT_PQ_BUNDLE_REQ, CONTEXT_RATCHET, LINKIDENTIFY_CONTEXT, LRRTT_CONTEXT,
            RESOURCE_ADV_CONTEXT, RESOURCE_CONTEXT, RESOURCE_HMU_CONTEXT, RESOURCE_ICL_CONTEXT,
            RESOURCE_PRF_CONTEXT, RESOURCE_RCL_CONTEXT, RESOURCE_REQ_CONTEXT,
        };
        match context {
            CONTEXT_NONE => Self::Lxmf,
            RESOURCE_CONTEXT => Self::ResourcePart,
            RESOURCE_ADV_CONTEXT => Self::ResourceAdv,
            RESOURCE_REQ_CONTEXT => Self::ResourceReq,
            RESOURCE_HMU_CONTEXT => Self::ResourceHmu,
            RESOURCE_PRF_CONTEXT => Self::ResourceProof,
            RESOURCE_ICL_CONTEXT => Self::ResourceIcl,
            RESOURCE_RCL_CONTEXT => Self::ResourceRcl,
            CHANNEL_CONTEXT => Self::Channel,
            CONTEXT_RATCHET => Self::Ratchet,
            CONTEXT_PQ_BUNDLE_REQ => Self::PqBundleReq,
            CONTEXT_KEEPALIVE => Self::Keepalive,
            LINKIDENTIFY_CONTEXT => Self::LinkIdentify,
            CONTEXT_LINKCLOSE => Self::LinkClose,
            LRRTT_CONTEXT => Self::Lrrtt,
            _ => Self::DataOther,
        }
    }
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
        /// P0 (schema 2): класс передачи — доля служебного трафика в эфире.
        class: PktClass,
        /// schema 5: механизм внутри класса (см. [`PktCtx`]). `None` —
        /// пакет, который не удалось отнести ни к чему (не должен встречаться:
        /// у всех классов сегодня есть свой `PktCtx`).
        #[serde(skip_serializing_if = "Option::is_none")]
        ctx: Option<PktCtx>,
        /// P0 (schema 2): счётчик хопов из заголовка. Растёт при релее ⇒
        /// отличает исходную передачу от ретрансляции флуда.
        #[serde(skip_serializing_if = "Option::is_none")]
        hops: Option<u8>,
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
    /// P0: байты ушли в transport (`SendStatus::Sending`). Разделяет «не
    /// ушло с узла» и «ушло и потерялось» — без этого обе ситуации
    /// выглядели одинаково (`sent` без `delivered`).
    LxmfSending { node: u32, send_id: String },
    /// P0: отправка завершилась терминальной ошибкой
    /// (`SendStatus::Failed`). Явный отказ ≠ молчаливая потеря.
    LxmfFailed {
        node: u32,
        send_id: String,
        reason: String,
    },
    /// P0: установление secure-сессии провалилось. Основная причина
    /// недоставки на secure-пути (дефолт с P1b).
    SecureFailed {
        node: u32,
        dest: String,
        reason: String,
    },
}

/// `summary.json` — метаданные + агрегаты одного прогона.
#[derive(Debug, Clone, Serialize)]
pub struct SummaryJson {
    pub schema_version: u32,
    pub name: String,
    pub seed: u64,
    pub nodes: u32,
    pub duration_ms: u64,
    /// `SIM-PROBE-NOT-A-RELIABILITY-SCENE`: осмысленна ли доставка как
    /// метрика этой сцены (см. [`crate::Scenario::delivery_is_metric`]).
    /// Едет в сводку, чтобы потребитель не читал ноль зонда как провал сети.
    /// Структура только сериализуется, поэтому дефолта не нужно: значение
    /// всегда приходит из сценария.
    pub delivery_is_metric: bool,
    pub node_meta: Vec<NodeMeta>,
    pub edges: Vec<EdgeMeta>,
    pub transport: TransportSummary,
    /// `None` при `Workload::None`.
    pub e2e: Option<WorkloadReport>,
    /// P0 (schema 2): per-node внутренняя телеметрия узла, индекс = `NodeId`.
    /// Собиралась в `RunReport` с SIM-1 S1b, но не доезжала до артефакта —
    /// из-за чего стоимость прогона (rx/tx/dropped/spooled) была невидима
    /// внешним инструментам.
    pub node_metrics: Vec<min_node::MetricsSnapshot>,
    /// P1 (schema 3): сводка общей среды — занятость канала, коллизии,
    /// отбросы очереди. `None` = сценарий без `[medium]`, то есть модель с
    /// бесконечной ёмкостью; цифры ёмкости из такого прогона недостоверны.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub medium: Option<crate::medium::MediumReport>,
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
    /// schema 5: сколько ПЕРЕДАЧ каждого механизма ушло в эфир. Считается
    /// один раз на передачу (не на адресата), поэтому широковещание = 1.
    pub tx_by_ctx: BTreeMap<PktCtx, u64>,
    /// schema 5: из них ретрансляций (`hops > 0`). Отделяет «сцена исполняет
    /// механизм» от «сцена исполняет его РЕЛЕЙ» — это разные клетки матрицы
    /// (§1 против §2 в `docs/packet-reliability-matrix.md`).
    pub tx_relayed_by_ctx: BTreeMap<PktCtx, u64>,
}

impl TransportSummary {
    pub fn from_report(report: &SimReport) -> Self {
        Self {
            delivered: report.delivered,
            lost: report.lost,
            bytes_on_wire: report.bytes_on_wire,
            latency: report.latency_stats(),
            tx_by_ctx: report.tx_by_ctx.clone(),
            tx_relayed_by_ctx: report.tx_relayed_by_ctx.clone(),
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
                class: PktClass::Announce,
                hops: Some(3),
                ctx: Some(PktCtx::Announce),
            },
        };
        let line = serde_json::to_string(&record).unwrap();
        assert_eq!(
            line,
            r#"{"t":1500,"ev":"pkt","from":0,"to":1,"bytes":42,"outcome":"loss","delay_ms":0,"class":"announce","ctx":"announce","hops":3}"#
        );
    }

    /// `hops` скрывается когда неизвестен — старые потребители трейса не
    /// должны видеть `null`.
    #[test]
    fn pkt_without_hops_omits_field() {
        let record = TraceRecord {
            t: 1,
            event: TraceEvent::Pkt {
                from: 0,
                to: 1,
                bytes: 8,
                outcome: PktOutcome::Ok,
                delay_ms: 0,
                class: PktClass::Unparsed,
                hops: None,
                ctx: Some(PktCtx::Unparsed),
            },
        };
        let line = serde_json::to_string(&record).unwrap();
        assert!(!line.contains(r#""hops""#), "{line}");
        assert!(line.contains(r#""class":"unparsed""#), "{line}");
    }

    /// Не-круговая сверка: байты записаны литералами, а не через те же
    /// константы, которыми пользуется сам маппинг. Иначе тест подтверждал бы
    /// только «функция равна самой себе», и переименование контекста в
    /// `min-packet` уехало бы в трейс молча.
    #[test]
    fn data_context_bytes_map_to_mechanisms() {
        let cases: &[(u8, PktCtx)] = &[
            (0x00, PktCtx::Lxmf),
            (0x01, PktCtx::ResourcePart),
            (0x02, PktCtx::ResourceAdv),
            (0x03, PktCtx::ResourceReq),
            (0x04, PktCtx::ResourceHmu),
            (0x05, PktCtx::ResourceProof),
            (0x06, PktCtx::ResourceIcl),
            (0x07, PktCtx::ResourceRcl),
            (0x0E, PktCtx::Channel),
            (0x10, PktCtx::Ratchet),
            (0x11, PktCtx::PqBundleReq),
            (0xFA, PktCtx::Keepalive),
            (0xFB, PktCtx::LinkIdentify),
            (0xFC, PktCtx::LinkClose),
            (0xFE, PktCtx::Lrrtt),
        ];
        for (byte, expected) in cases {
            assert_eq!(
                PktCtx::from_data_context(*byte),
                *expected,
                "context 0x{byte:02x}"
            );
        }
        // Неизвестный контекст обязан быть ВИДИМ отдельной клеткой, а не
        // молча слиться с LXMF: иначе новый тип пакета не появится в
        // таблице покрытия вовсе.
        assert_eq!(PktCtx::from_data_context(0x42), PktCtx::DataOther);
    }

    #[test]
    fn summary_serializes_without_e2e() {
        let summary = SummaryJson {
            schema_version: SCHEMA_VERSION,
            name: "t".into(),
            seed: 1,
            nodes: 2,
            duration_ms: 1000,
            delivery_is_metric: true,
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
                tx_by_ctx: Default::default(),
                tx_relayed_by_ctx: Default::default(),
            },
            e2e: None,
            node_metrics: vec![],
            medium: None,
        };
        let json = serde_json::to_string(&summary).unwrap();
        assert!(json.contains(r#""schema_version":6"#));
        assert!(!json.contains("pos"), "pos скрыт когда None");
        assert!(
            !json.contains("medium"),
            "без [medium] поле скрыто — прогон со старой моделью канала"
        );
    }

    /// P0: телеметрия узла обязана доезжать до артефакта — раньше она
    /// собиралась в `RunReport` и молча терялась в `run_scenario`.
    #[test]
    fn summary_carries_node_metrics() {
        let summary = SummaryJson {
            schema_version: SCHEMA_VERSION,
            name: "t".into(),
            seed: 1,
            nodes: 1,
            duration_ms: 1000,
            delivery_is_metric: true,
            node_meta: vec![],
            edges: vec![],
            transport: TransportSummary {
                delivered: 0,
                lost: 0,
                bytes_on_wire: 0,
                latency: None,
                tx_by_ctx: Default::default(),
                tx_relayed_by_ctx: Default::default(),
            },
            e2e: None,
            node_metrics: vec![min_node::MetricsSnapshot {
                rx: 7,
                tx: 3,
                ..Default::default()
            }],
            medium: None,
        };
        let json = serde_json::to_string(&summary).unwrap();
        assert!(json.contains(r#""node_metrics":[{"rx":7,"tx":3"#), "{json}");
    }

    /// P1: сводка среды обязана доезжать до артефакта вместе с параметрами —
    /// без них занятость канала не с чем сопоставить.
    #[test]
    fn summary_carries_medium_when_enabled() {
        let summary = SummaryJson {
            schema_version: SCHEMA_VERSION,
            name: "t".into(),
            seed: 1,
            nodes: 1,
            duration_ms: 1000,
            delivery_is_metric: true,
            node_meta: vec![],
            edges: vec![],
            transport: TransportSummary {
                delivered: 0,
                lost: 0,
                bytes_on_wire: 0,
                latency: None,
                tx_by_ctx: Default::default(),
                tx_relayed_by_ctx: Default::default(),
            },
            e2e: None,
            node_metrics: vec![],
            medium: Some(crate::medium::MediumReport {
                model: crate::MediumModel::preset_ble(),
                tx_frames: 4,
                offered_frames: 5,
                queue_drops: 1,
                collisions: 2,
                collision_rate: 0.5,
                contention_below_clock_tick: false,
                airtime_ms: 250,
                busy_fraction_mean: 0.25,
                busy_fraction_max: 0.4,
                deferral_ms: 12,
                airtime_share_pct: [(PktClass::Announce, 61.5)].into_iter().collect(),
                airtime_share_by_ctx_pct: [(PktCtx::ResourcePart, 61.5)].into_iter().collect(),
                queue_depth: None,
            }),
        };
        let json = serde_json::to_string(&summary).unwrap();
        assert!(
            json.contains(r#""medium":{"model":{"bitrate_bps":700000"#),
            "{json}"
        );
        assert!(json.contains(r#""collisions":2"#), "{json}");
        assert!(json.contains(r#""queue_drops":1"#), "{json}");
        assert!(
            json.contains(r#""airtime_share_pct":{"announce":61.5}"#),
            "доля эфира по классам обязана доезжать до артефакта: {json}"
        );
        // Схема 6: разбор эфира по МЕХАНИЗМУ. Пин литералом, как у соседа
        // выше, — переименование варианта `PktCtx` меняет `summary.json` для
        // внешнего потребителя, и это обязано быть видно тесту, а не веб-слою.
        assert!(
            json.contains(r#""airtime_share_by_ctx_pct":{"resource_part":61.5}"#),
            "доля эфира по механизмам обязана доезжать до артефакта: {json}"
        );
    }
}
