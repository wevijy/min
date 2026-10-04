// SPDX-License-Identifier: Apache-2.0
//! S4: TOML-описание сценария → [`Scenario`]. Схема версионируется
//! (`schema_version = 1`), незнакомые поля — ошибка (`deny_unknown_fields`).
//!
//! Пример:
//! ```toml
//! schema_version = 1
//! name = "line_convergence"
//! seed = 42
//! nodes = 3
//! duration_ms = 30000
//!
//! [topology]
//! kind = "line"            # direct|line|ring|full_mesh|star|graph|positions
//!
//! [link]
//! preset = "wifi_adhoc"    # база; поля ниже — точечный override
//! loss_p = 0.05
//!
//! [medium]                 # P1, опционально: общая среда (эфир, CSMA,
//! preset = "ble"           # коллизии, очередь). Без секции ёмкость канала
//! queue_depth = 32         # бесконечна и цифры нагрузки недостоверны.
//!
//! [workload]
//! kind = "uniform"         # none|uniform
//! warmup_ms = 15000
//! period_ms = 2000
//! payload_bytes = 64
//! pairs = "random"         # random|fixed|all_to_one
//! rate = "per_network"     # per_network (дефолт) | per_node — с per_node
//!                          # период относится к КАЖДОМУ участнику, то есть
//!                          # нагрузка растёт вместе с толпой
//!
//! [radio]                  # только для topology.kind = "positions"
//! max_range_m = 30.0       # дальность слышимости
//! layout = "uniform_disc"  # S3-генератор: uniform_disc | grid
//! radius_m = 60.0          # радиус толпы (для uniform_disc)
//! # positions = [[0,0],…]  # альтернатива layout: явные координаты
//!
//! [node_config]
//! relay = [1]              # NodeId с TransportMode::On
//! relay_all = false        # все узлы — relay (mesh: иначе многохоповая
//!                          # доставка в разрежённой толпе невозможна)
//! self_announce_interval_secs = 1
//! known_peers = [[0, 2]]   # PKT-F9b: «0 уже знаком с 2» — адресная книга
//!                          # (hybrid-identity + ML-KEM пре-ключ) засеивается
//!                          # ДО старта узла
//!
//! [propagation]            # PKT-F9b, опционально: роль propagation-ноды
//! enabled = true           # false = контрфакт «ноды в сцене нет»
//! node = 1                 # NodeId ноды (my_propagation_dest + enabled)
//! clients = [0]            # кому прописать propagation.node_dest_hex
//! ```
//!
//! Несколько нод с пирами (`PROP-PEER-SYNC-INSTRUMENT`) — вместо `node` /
//! `clients` список ролей; одна нода без пиров остаётся сахаром выше:
//! ```toml
//! [propagation]
//! peering = "mutual"       # mutual (дефолт) | one_sided | off — рычаг рук
//! [[propagation.nodes]]
//! node = 1
//! clients = [0]
//! peers = [2]              # в config.propagation.peers — адрес lxmf.propagation узла 2
//! [[propagation.nodes]]
//! node = 2
//! clients = [3]
//! peers = [1]
//! ```

use serde::Deserialize;

use crate::geo::{layout_positions, topology_from_positions, Layout, Position, RadioProfile};
use crate::link::{LinkModel, LossModel, MtuPolicy};
use crate::medium::MediumModel;
use crate::net::NodeId;
use crate::scenario::{
    KnownPeer, LinkOverride, PairSelection, PropagationNodeRole, PropagationRoles, RateScaling,
    Scenario, ScenarioError, ScheduledAction, ScheduledEvent, Topology, Workload,
    DEFAULT_CLOCK_STEP_MS, DEFAULT_DELIVERY_IS_METRIC,
};
/// Версия схемы ВХОДНОГО файла сценария (`schema_version` в TOML).
///
/// Намеренно отдельна от [`crate::trace::SCHEMA_VERSION`] (версия выходных
/// артефактов): расширение `summary.json` не должно требовать правки каждого
/// файла в `scenarios/`.
pub const SCENARIO_SCHEMA_VERSION: u32 = 1;

/// Ошибки загрузки TOML-сценария.
#[derive(Debug, thiserror::Error)]
pub enum ScenarioFileError {
    #[error("TOML parse: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("schema_version {found} не поддерживается (ожидается {SCENARIO_SCHEMA_VERSION})")]
    UnsupportedVersion { found: u32 },
    #[error("неизвестный preset канала: {0}")]
    UnknownPreset(String),
    #[error("неизвестный kind: {0}")]
    UnknownKind(String),
    #[error("невалидный сценарий-файл: {0}")]
    Invalid(String),
    #[error(transparent)]
    Scenario(#[from] ScenarioError),
}

/// Результат загрузки: сценарий + node-конфиг-подсказки для runner'а.
#[derive(Debug, Clone)]
pub struct LoadedScenario {
    pub name: String,
    pub scenario: Scenario,
    /// Узлы с `TransportMode::On` (relay).
    pub relays: Vec<u32>,
    /// Интервал self-announce для всех узлов (сек), если задан.
    pub announce_interval_secs: Option<u64>,
    /// PKT-F1: потолок стуков по молчащему `RESOURCE_PRF`, если задан
    /// (`0` = механизма в сцене нет).
    pub resource_proof_knocks: Option<u32>,
    /// `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: `[outbox]
    /// offline_handoff_after_attempts` узла. Контрфакт-рука «офлайн-плечо для
    /// уже знакомого пира выключено» = порог заведомо недостижимый в сцене.
    pub offline_handoff_after_attempts: Option<u32>,
    /// `DELIVERY-REDRIVE-POLICY`: `[outbox] redrive_on_announce` узла. Три
    /// руки одной политики, включая контрфакт `off`.
    pub redrive_on_announce: Option<min_node::config::RedriveOnAnnounce>,
    /// `PROP-DELIVERY-FANOUT-UNCAPPED`: `[propagation]
    /// max_concurrent_deliveries` ноды. `0` = контрфактная рука «потолка нет»,
    /// то есть поведение до строки: N конвертов = N одновременных `LinkRequest`.
    pub prop_max_concurrent_deliveries: Option<usize>,
    /// `COLD-START-STALL-UNDER-LOSS`: `[ratchet] handshake_fail_fast` узла.
    /// `false` = контрфактная рука: handshake досиживает 30-секундный TTL.
    pub handshake_fail_fast: Option<bool>,
    /// `COLD-START-STALL-UNDER-LOSS`: `[ratchet] handshake_stage_grace_secs`.
    /// Фиктивная рука замера и запас для медленных каналов.
    pub handshake_stage_grace_secs: Option<u64>,
    /// TASK-170 (е): `[bundle_serve]` of every node, so a scene shrinks the
    /// window and the budgets instead of growing to their real scale.
    pub bundle_serve: Option<min_node::config::BundleServeConfig>,
    /// Позиции узлов (для `summary.json`), если сценарий геометрический.
    pub positions: Option<Vec<Position>>,
    /// `SIM-SCENARIOS-GATE-BLIND-TO-MISSING-RADIO-LINK`: сцена объявила
    /// секцию `[radio]`. Хранится отдельно от [`LinkModel::is_radio`], потому
    /// что при `topology.kind = "positions"` `default_link` перезаписывается
    /// на `radio.link`, а та — `#[serde(default)]`: без `[radio.link]` она
    /// разрешается в [`LinkModel::ideal`] (`bandwidth_bps = u64::MAX`,
    /// `mtu_policy = Drop`), и предикат «радио» на ней ложен.
    pub declares_radio: bool,
}

impl LoadedScenario {
    /// `SIM-SCENARIOS-GATE-BLIND-TO-MISSING-RADIO-LINK`: сцена меряет радио —
    /// значит её цифры ёмкости без [`crate::MediumModel`] недостоверны.
    ///
    /// Единственный владелец предиката: им пользуются и гейт набора
    /// (`tests/scenarios_gate.rs`), и предупреждение раннера
    /// (`examples/run_scenario.rs`). Две копии разошлись бы, и та, что
    /// слабее, молча освободила бы сцену от `[medium]`.
    ///
    /// Половина «объявила `[radio]`» латентна: на 2026-09-01 ни одна из
    /// лежащих в `scenarios/` сцен через неё не проходит — все геометрические
    /// сцены дерева задают `[radio.link] preset`. Поэтому её сторожит
    /// синтетическая сцена в тесте гейта, а не набор.
    pub fn is_radio_scene(&self) -> bool {
        self.declares_radio || self.scenario.default_link.is_radio()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScenarioFileRepr {
    schema_version: u32,
    name: String,
    seed: u64,
    nodes: u32,
    duration_ms: u64,
    /// `SIM-GATE-LOAD-SENSITIVITY`: шаг метронома виртуальных часов, мс
    /// (см. [`Scenario::clock_step_ms`]). Не задан — [`DEFAULT_CLOCK_STEP_MS`].
    /// Контрфакт-рука «прибор до слайса» = `--set clock_step_ms=0`.
    #[serde(default)]
    clock_step_ms: Option<u64>,
    /// `SIM-PROBE-NOT-A-RELIABILITY-SCENE`: `false` у зондов, где ноль
    /// доставки заложен постановкой (см. [`Scenario::delivery_is_metric`]).
    #[serde(default)]
    delivery_is_metric: Option<bool>,
    topology: TopologyRepr,
    #[serde(default)]
    link: LinkRepr,
    #[serde(default)]
    link_override: Vec<LinkOverrideRepr>,
    #[serde(default)]
    workload: Option<WorkloadRepr>,
    #[serde(default)]
    schedule: Vec<ScheduleRepr>,
    #[serde(default)]
    radio: Option<RadioRepr>,
    #[serde(default)]
    medium: Option<MediumRepr>,
    #[serde(default)]
    node_config: NodeConfigRepr,
    #[serde(default)]
    propagation: Option<PropagationRepr>,
}

/// PKT-F9b: секция `[propagation]` — роль LXMF-propagation в сцене.
///
/// `enabled = false` — **контрфакт-рука**: сцена та же, ноды нет (ни
/// `my_propagation_dest`, ни `node_dest_hex` у клиентов). Отдельный булев флаг,
/// а не «убрать секцию», ровно чтобы рычаг переключался `--set
/// propagation.enabled=false` и обе руки читались из одного файла.
///
/// `PROP-PEER-SYNC-INSTRUMENT`: нод может быть несколько (`[[propagation.nodes]]`),
/// а `node` / `clients` остаются сахаром одной ноды без пиров — старые сцены
/// загружаются в тот же [`PropagationRoles`], что и до правки. Формы
/// взаимоисключающие.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PropagationRepr {
    #[serde(default = "default_true")]
    enabled: bool,
    node: Option<u32>,
    #[serde(default)]
    clients: Vec<u32>,
    #[serde(default)]
    nodes: Vec<PropagationNodeRepr>,
    /// Рычаг рук сцены пиров (см. [`Peering`]). Строка, а не правка списков:
    /// `--set` умеет только скаляры.
    peering: Option<String>,
}

/// Одна нода в `[[propagation.nodes]]`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PropagationNodeRepr {
    node: u32,
    #[serde(default)]
    clients: Vec<u32>,
    #[serde(default)]
    peers: Vec<u32>,
}

/// `PROP-PEER-SYNC-INSTRUMENT`: какие списки пиров из файла получат узлы.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Peering {
    /// Как записано в файле; каждая пара обязана быть взаимной — иначе имя
    /// руки врало бы о том, что она исполняет.
    Mutual,
    /// Пиры остаются только у ПЕРВОЙ ноды файла: A знает B, B не знает A.
    OneSided,
    /// Ни у одной ноды пиров нет — контрфакт «слоя 3 в сцене нет».
    Off,
}

impl Peering {
    fn parse(raw: Option<&str>) -> Result<Self, ScenarioFileError> {
        match raw.unwrap_or("mutual") {
            "mutual" => Ok(Self::Mutual),
            "one_sided" => Ok(Self::OneSided),
            "off" => Ok(Self::Off),
            other => Err(ScenarioFileError::UnknownKind(format!(
                "propagation.peering: {other} (mutual|one_sided|off)"
            ))),
        }
    }
}

impl PropagationRepr {
    /// Роли сцены с применённым рычагом `peering`. `None` — рука
    /// `enabled = false`: нод в сцене нет вовсе.
    fn resolve(&self) -> Result<Option<PropagationRoles>, ScenarioFileError> {
        // Рычаг разбирается и на выключенной роли: опечатка в `--set` не
        // должна становиться тихой рукой.
        let peering = Peering::parse(self.peering.as_deref())?;
        if !self.enabled {
            return Ok(None);
        }
        let ids = |list: &[u32]| list.iter().map(|n| NodeId(*n)).collect::<Vec<_>>();
        let mut roles = match (self.node, self.nodes.is_empty()) {
            (Some(node), true) => PropagationRoles::single(NodeId(node), ids(&self.clients)),
            (None, false) if self.clients.is_empty() => PropagationRoles {
                nodes: self
                    .nodes
                    .iter()
                    .map(|r| PropagationNodeRole {
                        node: NodeId(r.node),
                        clients: ids(&r.clients),
                        peers: ids(&r.peers),
                    })
                    .collect(),
            },
            (None, false) => {
                return Err(ScenarioFileError::Invalid(
                    "[propagation] clients рядом с [[propagation.nodes]]: клиенты \
                     задаются внутри роли своей ноды"
                        .into(),
                ))
            }
            (Some(_), false) => {
                return Err(ScenarioFileError::Invalid(
                    "[propagation]: node и [[propagation.nodes]] взаимоисключающие".into(),
                ))
            }
            (None, true) => {
                return Err(ScenarioFileError::Invalid(
                    "[propagation] требует node либо [[propagation.nodes]]".into(),
                ))
            }
        };
        match peering {
            Peering::Mutual => {
                for role in &roles.nodes {
                    for p in &role.peers {
                        // Пир-не-нода — ошибка валидации сценария, а не формы
                        // руки; её назовёт `Scenario::validate`.
                        let Some(back) = roles.role_of(*p) else {
                            continue;
                        };
                        if !back.peers.contains(&role.node) {
                            return Err(ScenarioFileError::Invalid(format!(
                                "peering = \"mutual\", но нода {} не держит {} в peers — \
                                 это рука one_sided, назовите её явно",
                                p.0, role.node.0
                            )));
                        }
                    }
                }
            }
            Peering::OneSided => {
                let (first, rest) = roles
                    .nodes
                    .split_first_mut()
                    .expect("форма выше даёт хотя бы одну ноду");
                if first.peers.is_empty() {
                    return Err(ScenarioFileError::Invalid(
                        "peering = \"one_sided\" при пустых peers у первой ноды: рука \
                         совпала бы с off"
                            .into(),
                    ));
                }
                for role in rest {
                    role.peers.clear();
                }
            }
            Peering::Off => {
                for role in &mut roles.nodes {
                    role.peers.clear();
                }
            }
        }
        Ok(Some(roles))
    }
}

fn default_true() -> bool {
    true
}

/// P1: секция `[medium]` — общая среда. Отсутствие секции = модель до P1
/// (бесконечная ёмкость канала). Оставлено явным опт-ином, чтобы старые
/// сценарии на проводных пресетах давали прежние числа, а включение среды
/// было видимым решением автора сценария, а не побочным эффектом.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MediumRepr {
    preset: Option<String>,
    bitrate_bps: Option<u64>,
    overhead_us: Option<u64>,
    slot_us: Option<u64>,
    cw_min: Option<u32>,
    cw_max: Option<u32>,
    max_backoff: Option<u32>,
    queue_depth: Option<usize>,
}

impl MediumRepr {
    fn resolve(&self) -> Result<MediumModel, ScenarioFileError> {
        let mut medium = match &self.preset {
            Some(name) => MediumModel::preset_by_name(name)
                .ok_or_else(|| ScenarioFileError::UnknownPreset(format!("medium: {name}")))?,
            None => {
                return Err(ScenarioFileError::Invalid(
                    "[medium] требует preset (ble|wifi_adhoc|lora): у среды нет \
                     осмысленного значения по умолчанию — битрейт и слот задают радио"
                        .into(),
                ))
            }
        };
        if let Some(v) = self.bitrate_bps {
            medium.bitrate_bps = v;
        }
        if let Some(v) = self.overhead_us {
            medium.overhead_us = v;
        }
        if let Some(v) = self.slot_us {
            medium.slot_us = v;
        }
        if let Some(v) = self.cw_min {
            medium.cw_min = v;
        }
        if let Some(v) = self.cw_max {
            medium.cw_max = v;
        }
        if let Some(v) = self.max_backoff {
            medium.max_backoff = v;
        }
        if let Some(v) = self.queue_depth {
            medium.queue_depth = v;
        }
        if medium.queue_depth == 0 {
            return Err(ScenarioFileError::Invalid(
                "[medium] queue_depth = 0: передатчик не смог бы отправить ни одного кадра".into(),
            ));
        }
        if medium.cw_max < medium.cw_min {
            return Err(ScenarioFileError::Invalid(format!(
                "[medium] cw_max ({}) < cw_min ({})",
                medium.cw_max, medium.cw_min
            )));
        }
        Ok(medium)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TopologyRepr {
    kind: String,
    hub: Option<u32>,
    edges: Option<Vec<[u32; 2]>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkRepr {
    preset: Option<String>,
    latency_ms: Option<u64>,
    bandwidth_bps: Option<u64>,
    loss_p: Option<f64>,
    frag_payload: Option<usize>,
    p_frag: Option<f64>,
    dup_p: Option<f64>,
    reorder_p: Option<f64>,
    mtu: Option<usize>,
    mtu_policy: Option<String>,
}

/// `NAN-IN-GEO-KEEPS-THE-EDGE`: ни одно вещественное поле сценария не имеет
/// права приехать нечислом.
///
/// TOML 1.0 знает литералы `nan` и `inf`, `serde` их принимает, а дальше
/// нечисло идёт молча: `NaN` проваливает ОБЕ ветки сравнения (`d > max` и
/// `max <= 0.0` в [`crate::geo::derive_link`]) и потому **сохраняет** ребро,
/// `NaN.clamp(0.0, 1.0)` возвращает `NaN` (замерено, не выведено), и уже
/// розыгрыш `rand::Rng::gen_bool(NaN)` паникует `InvalidProbability` —
/// то есть отказ приезжает за тысячу строк от опечатки в сценарии.
///
/// Дверь одна на все такие поля намеренно: список полей ниже растёт вместе
/// со схемой, а второй такой проверки в коде нет.
fn finite(value: f64, field: &str) -> Result<f64, ScenarioFileError> {
    if value.is_finite() {
        return Ok(value);
    }
    Err(ScenarioFileError::Invalid(format!(
        "{field} = {value}: не конечное число. TOML знает `nan`/`inf`, \
         а модель — нет: такое значение не отвергается ни одним сравнением \
         и всплывает паникой розыгрыша далеко от места опечатки"
    )))
}

impl LinkRepr {
    fn resolve(&self) -> Result<LinkModel, ScenarioFileError> {
        for (value, field) in [
            (self.loss_p, "link.loss_p"),
            (self.p_frag, "link.p_frag"),
            (self.dup_p, "link.dup_p"),
            (self.reorder_p, "link.reorder_p"),
        ] {
            if let Some(v) = value {
                finite(v, field)?;
            }
        }
        let mut link = match &self.preset {
            Some(name) => LinkModel::preset_by_name(name)
                .ok_or_else(|| ScenarioFileError::UnknownPreset(name.clone()))?,
            None => LinkModel::ideal(),
        };
        if let Some(v) = self.latency_ms {
            link.latency_ms = v;
        }
        if let Some(v) = self.bandwidth_bps {
            link.bandwidth_bps = v;
        }
        match (self.loss_p, self.p_frag) {
            (Some(_), Some(_)) => {
                return Err(ScenarioFileError::Invalid(
                    "loss_p и p_frag взаимоисключающие".into(),
                ))
            }
            (Some(p), None) => link.loss = LossModel::Uniform { p },
            (None, Some(p_frag)) => {
                let frag_payload = self.frag_payload.ok_or_else(|| {
                    ScenarioFileError::Invalid("p_frag требует frag_payload".into())
                })?;
                link.loss = LossModel::PerFragment {
                    frag_payload,
                    p_frag,
                };
            }
            (None, None) => {
                if let Some(frag_payload) = self.frag_payload {
                    if let LossModel::PerFragment { p_frag, .. } = link.loss {
                        link.loss = LossModel::PerFragment {
                            frag_payload,
                            p_frag,
                        };
                    } else {
                        return Err(ScenarioFileError::Invalid(
                            "frag_payload без p_frag поверх плоской базы".into(),
                        ));
                    }
                }
            }
        }
        if let Some(v) = self.dup_p {
            link.dup_p = v;
        }
        if let Some(v) = self.reorder_p {
            link.reorder_p = v;
        }
        if let Some(v) = self.mtu {
            link.mtu = v;
        }
        if let Some(policy) = &self.mtu_policy {
            link.mtu_policy = match policy.as_str() {
                "drop" => MtuPolicy::Drop,
                "fragment" => MtuPolicy::Fragment,
                other => {
                    return Err(ScenarioFileError::UnknownKind(format!(
                        "mtu_policy: {other}"
                    )))
                }
            };
        }
        // `LINK-MTU-INERT-ON-FRAGMENT-PRESETS`: под `Fragment` поле `mtu` не
        // читает НИКТО — обе точки чтения в модели стоят под
        // `mtu_policy == Drop` (`net.rs`, ветки `PktOutcome::MtuDrop`), а
        // цена фрагментации берётся из `frag_payload`. Пресеты `ble` и
        // `wifi_adhoc` — как раз `Fragment`, поэтому `--set link.mtu=…` на
        // них был тихим no-op: развёртка шла, числа не двигались, и это
        // читалось как «MTU ни на что не влияет».
        //
        // Отсюда отказ, а не молчаливое доведение `frag_payload` до `mtu`:
        // связь между ними у пресетов РАЗНАЯ (`wifi_adhoc` — равенство,
        // `ble` — минус заголовок фрагментации), и подставить её за автора
        // сценария значит выдумать число.
        if self.mtu.is_some() && link.mtu_policy == MtuPolicy::Fragment {
            return Err(ScenarioFileError::Invalid(
                "link.mtu задан при mtu_policy = fragment, где его не читает \
                 ни одна точка модели. Рычаг фрагментной сцены — \
                 link.frag_payload (+ link.p_frag); чтобы MTU стал живым, \
                 задайте вместе с ним mtu_policy = \"drop\""
                    .into(),
            ));
        }
        Ok(link)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkOverrideRepr {
    a: u32,
    b: u32,
    link: LinkRepr,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkloadRepr {
    kind: String,
    #[serde(default)]
    warmup_ms: u64,
    period_ms: Option<u64>,
    payload_bytes: Option<usize>,
    pairs: Option<String>,
    fixed: Option<Vec<[u32; 2]>>,
    sink: Option<u32>,
    /// S2: `per_network` (дефолт, поведение SIM-1) | `per_node`.
    rate: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScheduleRepr {
    at_ms: u64,
    action: String,
    a: Option<u32>,
    b: Option<u32>,
    node: Option<u32>,
    /// `SIM-MEET-OVER-AIR`: второй участник знакомства (`meet_over_air`).
    peer: Option<u32>,
    /// `SIM-GROUP-SCENE`: кого зовут в группу (`group_create`).
    members: Option<Vec<u32>>,
    /// `SIM-GROUP-SCENE`: имя группы (`group_create`); имя видно в LXMF-мете,
    /// поэтому оно часть сцены, а не косметика.
    name: Option<String>,
    /// `SIM-GROUP-SCENE`: размер тела группового сообщения (`group_send`).
    payload_bytes: Option<usize>,
    /// TASK-170 (р): the role `group_role` gives (`Role::to_u8`).
    role: Option<u8>,
    /// TASK-170: `node_restart` also deletes the pair sidecar.
    forget_pairs: Option<bool>,
    /// TASK-170 (м): `node_restart` also deletes the own prekey sidecar.
    forget_prekeys: Option<bool>,
    /// TASK-170 (м′): `node_restart` copies the own prekey sidecar aside.
    backup_prekeys: Option<bool>,
    /// TASK-170 (м′): `node_restart` puts the copy back.
    restore_prekeys: Option<bool>,
    /// TASK-170 (м″): how far `clock_shift` sets the node's wall clock off
    /// the scene's, ms; negative is behind.
    wall_shift_ms: Option<i64>,
    link: Option<LinkRepr>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RadioRepr {
    #[serde(default)]
    link: LinkRepr,
    max_range_m: f64,
    #[serde(default = "default_loss_floor")]
    loss_floor: f64,
    #[serde(default = "default_loss_ceil")]
    loss_ceil: f64,
    #[serde(default = "default_loss_exp")]
    loss_exp: f64,
    /// Явный список координат. Взаимоисключим с `layout`.
    positions: Option<Vec<[f64; 2]>>,
    /// S3: генератор раскладки — `uniform_disc` | `grid`.
    layout: Option<String>,
    /// Радиус толпы для `uniform_disc`, м.
    radius_m: Option<f64>,
    /// Шаг решётки для `grid`, м.
    spacing_m: Option<f64>,
}

impl RadioRepr {
    /// Позиции узлов: явный список либо генератор. `seed` — из сценария,
    /// поэтому многосидовая кампания перебирает и геометрию.
    fn resolve_positions(&self, nodes: u32, seed: u64) -> Result<Vec<Position>, ScenarioFileError> {
        match (&self.positions, &self.layout) {
            (Some(_), Some(_)) => Err(ScenarioFileError::Invalid(
                "[radio]: positions и layout взаимоисключительны".into(),
            )),
            (None, None) => Err(ScenarioFileError::Invalid(
                "[radio] требует positions или layout (uniform_disc|grid)".into(),
            )),
            (Some(list), None) => {
                if list.len() != nodes as usize {
                    return Err(ScenarioFileError::Invalid(format!(
                        "radio.positions: {} позиций для nodes={nodes}",
                        list.len()
                    )));
                }
                list.iter()
                    .enumerate()
                    .map(|(i, [x, y])| {
                        Ok(Position {
                            x_m: finite(*x, &format!("radio.positions[{i}].x"))?,
                            y_m: finite(*y, &format!("radio.positions[{i}].y"))?,
                        })
                    })
                    .collect()
            }
            (None, Some(kind)) => {
                let need = |v: Option<f64>, field: &str| {
                    v.ok_or_else(|| {
                        ScenarioFileError::Invalid(format!("layout={kind} требует {field}"))
                    })
                };
                let layout = match kind.as_str() {
                    "uniform_disc" => Layout::UniformDisc {
                        radius_m: finite(need(self.radius_m, "radius_m")?, "radio.radius_m")?,
                    },
                    "grid" => Layout::Grid {
                        spacing_m: finite(need(self.spacing_m, "spacing_m")?, "radio.spacing_m")?,
                    },
                    other => {
                        return Err(ScenarioFileError::UnknownKind(format!("layout: {other}")))
                    }
                };
                layout_positions(layout, nodes, seed)
                    .map_err(|e| ScenarioFileError::Invalid(e.to_string()))
            }
        }
    }
}

fn default_loss_floor() -> f64 {
    0.01
}
fn default_loss_ceil() -> f64 {
    0.5
}
fn default_loss_exp() -> f64 {
    2.0
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeConfigRepr {
    #[serde(default)]
    relay: Vec<u32>,
    /// S3: все узлы — relay. Для разрежённой толпы иначе не бывает
    /// многохоповой доставки: перечислять сотню id руками бессмысленно.
    #[serde(default)]
    relay_all: bool,
    self_announce_interval_secs: Option<u64>,
    /// PKT-F9b: направленные пары `[who, peer]` — «who уже знаком с peer».
    /// Засеивается адресная книга (hybrid-identity + ML-KEM пре-ключ), см.
    /// [`KnownPeer`].
    #[serde(default)]
    known_peers: Vec<[u32; 2]>,
    /// PKT-F1: `[resource] proof_knocks` узла. `0` — контрфакт-рука
    /// «механизма починки одноразового proof'а в сцене нет».
    resource_proof_knocks: Option<u32>,
    /// `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: после скольких безответных
    /// повторов сообщение дополнительно уезжает на propagation-ноду.
    offline_handoff_after_attempts: Option<u32>,
    /// `DELIVERY-REDRIVE-POLICY`: `all` (широкая рука, дефолт узла) | `retried`
    /// (ACK-окно неприкосновенно) | `off` (контрфакт: announce очередь не
    /// трогает).
    redrive_on_announce: Option<min_node::config::RedriveOnAnnounce>,
    /// `PROP-DELIVERY-FANOUT-UNCAPPED`: сколько конвертов доставки нода ведёт
    /// одновременно. `0` = контрфакт «потолка нет».
    prop_max_concurrent_deliveries: Option<usize>,
    /// `COLD-START-STALL-UNDER-LOSS`: снимать handshake по исчерпанию
    /// ретрансмитов стадии (дефолт `true`) либо досиживать TTL (`false` —
    /// контрфактная рука замера).
    handshake_fail_fast: Option<bool>,
    /// `COLD-START-STALL-UNDER-LOSS`: отсрочка сноса после исчерпания стадии.
    handshake_stage_grace_secs: Option<u64>,
    /// TASK-170 (е): `[node_config.bundle_serve]`, keys as in the node's
    /// `[bundle_serve]`.
    bundle_serve: Option<min_node::config::BundleServeConfig>,
}

impl NodeConfigRepr {
    fn relays(&self, nodes: u32) -> Result<Vec<u32>, ScenarioFileError> {
        match (self.relay_all, self.relay.is_empty()) {
            (true, false) => Err(ScenarioFileError::Invalid(
                "[node_config]: relay_all и relay заданы одновременно — \
                 неоднозначно, оставьте одно"
                    .into(),
            )),
            (true, true) => Ok((0..nodes).collect()),
            (false, _) => Ok(self.relay.clone()),
        }
    }
}

fn edge(a: u32, b: u32) -> (NodeId, NodeId) {
    (NodeId(a), NodeId(b))
}

/// Загрузить сценарий из TOML-строки.
pub fn load_scenario_str(toml_str: &str) -> Result<LoadedScenario, ScenarioFileError> {
    let repr: ScenarioFileRepr = toml::from_str(toml_str)?;
    load_from_repr(repr)
}

/// Загрузить из уже распарсенного `toml::Value` (runner применяет `--set`
/// поверх Value до десериализации).
pub fn load_scenario_value(value: toml::Value) -> Result<LoadedScenario, ScenarioFileError> {
    let repr: ScenarioFileRepr = value.try_into().map_err(ScenarioFileError::Toml)?;
    load_from_repr(repr)
}

/// Применить `--set key.path=value` к TOML-дереву (для sweep'ов). Значение
/// парсится как TOML-скаляр (int → float → bool → string).
pub fn set_toml_path(
    root: &mut toml::Value,
    dotted: &str,
    raw: &str,
) -> Result<(), ScenarioFileError> {
    let scalar: toml::Value = if let Ok(v) = raw.parse::<i64>() {
        toml::Value::Integer(v)
    } else if let Ok(v) = raw.parse::<f64>() {
        toml::Value::Float(v)
    } else if let Ok(v) = raw.parse::<bool>() {
        toml::Value::Boolean(v)
    } else {
        toml::Value::String(raw.to_string())
    };
    let mut cursor = root;
    let parts: Vec<&str> = dotted.split('.').collect();
    let (last, path) = parts
        .split_last()
        .ok_or_else(|| ScenarioFileError::Invalid("--set: пустой путь".into()))?;
    for part in path {
        cursor = cursor
            .as_table_mut()
            .and_then(|t| t.get_mut(*part))
            .ok_or_else(|| ScenarioFileError::Invalid(format!("--set: нет пути {dotted}")))?;
    }
    cursor
        .as_table_mut()
        .ok_or_else(|| ScenarioFileError::Invalid(format!("--set: {dotted} не таблица")))?
        .insert((*last).to_string(), scalar);
    Ok(())
}

fn load_from_repr(repr: ScenarioFileRepr) -> Result<LoadedScenario, ScenarioFileError> {
    if repr.schema_version != SCENARIO_SCHEMA_VERSION {
        return Err(ScenarioFileError::UnsupportedVersion {
            found: repr.schema_version,
        });
    }

    let mut default_link = repr.link.resolve()?;
    let mut link_overrides: Vec<LinkOverride> = repr
        .link_override
        .iter()
        .map(|ov| {
            Ok(LinkOverride {
                a: NodeId(ov.a),
                b: NodeId(ov.b),
                link: ov.link.resolve()?,
            })
        })
        .collect::<Result<_, ScenarioFileError>>()?;

    let mut positions_out: Option<Vec<Position>> = None;
    let topology = match repr.topology.kind.as_str() {
        "direct" => Topology::Direct,
        "line" => Topology::Line,
        "ring" => Topology::Ring,
        "full_mesh" => Topology::FullMesh,
        "star" => Topology::Star {
            hub: NodeId(repr.topology.hub.ok_or_else(|| {
                ScenarioFileError::Invalid("topology.kind=star требует hub".into())
            })?),
        },
        "graph" => Topology::Graph {
            edges: repr
                .topology
                .edges
                .as_ref()
                .ok_or_else(|| {
                    ScenarioFileError::Invalid("topology.kind=graph требует edges".into())
                })?
                .iter()
                .map(|[a, b]| edge(*a, *b))
                .collect(),
        },
        "positions" => {
            let radio = repr.radio.as_ref().ok_or_else(|| {
                ScenarioFileError::Invalid("topology.kind=positions требует [radio]".into())
            })?;
            let positions = radio.resolve_positions(repr.nodes, repr.seed)?;
            let profile = RadioProfile {
                base: radio.link.resolve()?,
                max_range_m: finite(radio.max_range_m, "radio.max_range_m")?,
                loss_floor: finite(radio.loss_floor, "radio.loss_floor")?,
                loss_ceil: finite(radio.loss_ceil, "radio.loss_ceil")?,
                loss_exp: finite(radio.loss_exp, "radio.loss_exp")?,
            };
            let derived = topology_from_positions(&positions, &profile);
            if !link_overrides.is_empty() {
                return Err(ScenarioFileError::Invalid(
                    "positions-топология несовместима с [[link_override]]".into(),
                ));
            }
            let edges: Vec<(NodeId, NodeId)> = derived.iter().map(|(a, b, _)| (*a, *b)).collect();
            link_overrides = derived
                .into_iter()
                .map(|(a, b, link)| LinkOverride { a, b, link })
                .collect();
            default_link = profile.base;
            positions_out = Some(positions);
            Topology::Graph { edges }
        }
        other => return Err(ScenarioFileError::UnknownKind(format!("topology: {other}"))),
    };

    let workload = match &repr.workload {
        None => Workload::None,
        Some(w) => match w.kind.as_str() {
            "none" => Workload::None,
            "uniform" => {
                let pairs = match w.pairs.as_deref().unwrap_or("random") {
                    "random" => PairSelection::RandomPairs,
                    "fixed" => PairSelection::Fixed(
                        w.fixed
                            .as_ref()
                            .ok_or_else(|| {
                                ScenarioFileError::Invalid("pairs=fixed требует fixed".into())
                            })?
                            .iter()
                            .map(|[a, b]| edge(*a, *b))
                            .collect(),
                    ),
                    "all_to_one" => PairSelection::AllToOne {
                        sink: NodeId(w.sink.ok_or_else(|| {
                            ScenarioFileError::Invalid("pairs=all_to_one требует sink".into())
                        })?),
                    },
                    other => return Err(ScenarioFileError::UnknownKind(format!("pairs: {other}"))),
                };
                let rate = match w.rate.as_deref().unwrap_or("per_network") {
                    "per_network" => RateScaling::PerNetwork,
                    "per_node" => RateScaling::PerNode,
                    other => return Err(ScenarioFileError::UnknownKind(format!("rate: {other}"))),
                };
                Workload::Uniform {
                    warmup_ms: w.warmup_ms,
                    period_ms: w.period_ms.ok_or_else(|| {
                        ScenarioFileError::Invalid("workload.uniform требует period_ms".into())
                    })?,
                    payload_bytes: w.payload_bytes.ok_or_else(|| {
                        ScenarioFileError::Invalid("workload.uniform требует payload_bytes".into())
                    })?,
                    pairs,
                    rate,
                }
            }
            other => return Err(ScenarioFileError::UnknownKind(format!("workload: {other}"))),
        },
    };

    let schedule = repr
        .schedule
        .iter()
        .map(|s| {
            let need = |v: Option<u32>, field: &str| {
                v.ok_or_else(|| {
                    ScenarioFileError::Invalid(format!("schedule.{}: требует {field}", s.action))
                })
            };
            let action = match s.action.as_str() {
                "link_up" => ScheduledAction::LinkUp {
                    a: NodeId(need(s.a, "a")?),
                    b: NodeId(need(s.b, "b")?),
                    link: match &s.link {
                        Some(l) => l.resolve()?,
                        None => default_link,
                    },
                },
                "link_down" => ScheduledAction::LinkDown {
                    a: NodeId(need(s.a, "a")?),
                    b: NodeId(need(s.b, "b")?),
                },
                "node_offline" => ScheduledAction::NodeOffline {
                    id: NodeId(need(s.node, "node")?),
                },
                "node_online" => ScheduledAction::NodeOnline {
                    id: NodeId(need(s.node, "node")?),
                },
                // `SIM-MEET-OVER-AIR`: `node` знакомится с `peer` по эфиру.
                // Поля переиспользованы намеренно — `node` уже значит «узел,
                // над которым действие», а `peer` заводится ровно под это.
                "meet_over_air" => ScheduledAction::MeetOverAir {
                    who: NodeId(need(s.node, "node")?),
                    peer: NodeId(need(s.peer, "peer")?),
                },
                // `SIM-GROUP-SCENE`: `node` создаёт группу и зовёт `members`.
                "group_create" => ScheduledAction::GroupCreate {
                    owner: NodeId(need(s.node, "node")?),
                    members: s
                        .members
                        .as_ref()
                        .ok_or_else(|| {
                            ScenarioFileError::Invalid(
                                "schedule group_create: нужен members".into(),
                            )
                        })?
                        .iter()
                        .map(|m| NodeId(*m))
                        .collect(),
                    name: s.name.clone().unwrap_or_else(|| "sim-group".to_string()),
                },
                // `SIM-GROUP-SCENE`: `node` шлёт в свою группу.
                "group_send" => ScheduledAction::GroupSend {
                    who: NodeId(need(s.node, "node")?),
                    payload_bytes: s.payload_bytes.unwrap_or(64),
                },
                // TASK-170 (р): `node` gives `peer` the role `role`.
                "group_role" => ScheduledAction::GroupRole {
                    who: NodeId(need(s.node, "node")?),
                    target: NodeId(need(s.peer, "peer")?),
                    role: s.role.ok_or_else(|| {
                        ScenarioFileError::Invalid(format!("schedule.{}: требует role", s.action))
                    })?,
                },
                // `SIM-OPPORTUNISTIC-SCENE`: `node` шлёт 1-1 узлу `peer`.
                "send" => ScheduledAction::Send {
                    who: NodeId(need(s.node, "node")?),
                    to: NodeId(need(s.peer, "peer")?),
                    payload_bytes: s.payload_bytes.unwrap_or(64),
                },
                "node_lock" => ScheduledAction::NodeLock {
                    id: NodeId(need(s.node, "node")?),
                },
                "node_unlock" => ScheduledAction::NodeUnlock {
                    id: NodeId(need(s.node, "node")?),
                },
                "node_restart" => {
                    let forget_prekeys = s.forget_prekeys.unwrap_or(false);
                    let restore_prekeys = s.restore_prekeys.unwrap_or(false);
                    if forget_prekeys && restore_prekeys {
                        return Err(ScenarioFileError::Invalid(format!(
                            "schedule.{}: forget_prekeys и restore_prekeys вместе",
                            s.action
                        )));
                    }
                    ScheduledAction::NodeRestart {
                        id: NodeId(need(s.node, "node")?),
                        forget_pairs: s.forget_pairs.unwrap_or(false),
                        forget_prekeys,
                        backup_prekeys: s.backup_prekeys.unwrap_or(false),
                        restore_prekeys,
                    }
                }
                "clock_shift" => ScheduledAction::ClockShift {
                    id: NodeId(need(s.node, "node")?),
                    wall_shift_ms: s.wall_shift_ms.ok_or_else(|| {
                        ScenarioFileError::Invalid(format!(
                            "schedule.{}: требует wall_shift_ms",
                            s.action
                        ))
                    })?,
                },
                other => return Err(ScenarioFileError::UnknownKind(format!("schedule: {other}"))),
            };
            Ok(ScheduledEvent {
                at_ms: s.at_ms,
                action,
            })
        })
        .collect::<Result<Vec<_>, ScenarioFileError>>()?;

    let propagation = match &repr.propagation {
        Some(p) => p.resolve()?,
        None => None,
    };
    let known_peers: Vec<KnownPeer> = repr
        .node_config
        .known_peers
        .iter()
        .map(|[who, peer]| KnownPeer {
            who: NodeId(*who),
            peer: NodeId(*peer),
        })
        .collect();

    let scenario = Scenario {
        seed: repr.seed,
        nodes: repr.nodes,
        topology,
        default_link,
        link_overrides,
        duration_ms: repr.duration_ms,
        workload,
        schedule,
        medium: repr.medium.as_ref().map(|m| m.resolve()).transpose()?,
        propagation,
        known_peers,
        clock_step_ms: repr.clock_step_ms.unwrap_or(DEFAULT_CLOCK_STEP_MS),
        delivery_is_metric: repr
            .delivery_is_metric
            .unwrap_or(DEFAULT_DELIVERY_IS_METRIC),
    };
    scenario.validate()?;

    Ok(LoadedScenario {
        declares_radio: repr.radio.is_some(),
        name: repr.name,
        scenario,
        relays: repr.node_config.relays(repr.nodes)?,
        announce_interval_secs: repr.node_config.self_announce_interval_secs,
        resource_proof_knocks: repr.node_config.resource_proof_knocks,
        offline_handoff_after_attempts: repr.node_config.offline_handoff_after_attempts,
        prop_max_concurrent_deliveries: repr.node_config.prop_max_concurrent_deliveries,
        redrive_on_announce: repr.node_config.redrive_on_announce,
        handshake_fail_fast: repr.node_config.handshake_fail_fast,
        handshake_stage_grace_secs: repr.node_config.handshake_stage_grace_secs,
        bundle_serve: repr.node_config.bundle_serve,
        positions: positions_out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE3: &str = r#"
schema_version = 1
name = "line3"
seed = 11
nodes = 3
duration_ms = 20000

[topology]
kind = "line"

[link]
preset = "tcp_lan"
latency_ms = 10

[workload]
kind = "uniform"
warmup_ms = 15000
period_ms = 2000
payload_bytes = 64
pairs = "fixed"
fixed = [[0, 2]]

[node_config]
relay = [1]
self_announce_interval_secs = 1
"#;

    #[test]
    fn line3_roundtrip() {
        let loaded = load_scenario_str(LINE3).unwrap();
        assert_eq!(loaded.name, "line3");
        assert_eq!(loaded.relays, vec![1]);
        assert_eq!(loaded.announce_interval_secs, Some(1));
        assert!(matches!(loaded.scenario.topology, Topology::Line));
        assert_eq!(loaded.scenario.default_link.latency_ms, 10);
        assert!(matches!(
            loaded.scenario.workload,
            Workload::Uniform {
                period_ms: 2000,
                ..
            }
        ));
    }

    #[test]
    fn unknown_field_is_rejected() {
        let bad = LINE3.replace("[node_config]", "[node_config]\ntypo_field = 1");
        assert!(matches!(
            load_scenario_str(&bad),
            Err(ScenarioFileError::Toml(_))
        ));
    }

    #[test]
    fn wrong_schema_version_rejected() {
        let bad = LINE3.replace("schema_version = 1", "schema_version = 99");
        assert!(matches!(
            load_scenario_str(&bad),
            Err(ScenarioFileError::UnsupportedVersion { found: 99 })
        ));
    }

    #[test]
    fn positions_kind_builds_graph_and_overrides() {
        let toml_str = r#"
schema_version = 1
name = "geo"
seed = 1
nodes = 3
duration_ms = 10000

[topology]
kind = "positions"

[radio]
max_range_m = 100.0
positions = [[0.0, 0.0], [60.0, 0.0], [120.0, 0.0]]

[radio.link]
preset = "wifi_adhoc"
"#;
        let loaded = load_scenario_str(toml_str).unwrap();
        // AC (120м) вне радиуса 100 — только цепочка 0-1, 1-2.
        let Topology::Graph { edges } = &loaded.scenario.topology else {
            panic!("positions → Graph");
        };
        assert_eq!(edges.len(), 2);
        assert_eq!(loaded.scenario.link_overrides.len(), 2);
        assert_eq!(loaded.positions.as_ref().unwrap().len(), 3);
    }

    /// S2: без `rate` — прежняя трактовка (период на сеть), с `per_node` —
    /// период на участника. Дефолт обязан остаться прежним: иначе все
    /// сценарии репо молча поменяли бы нагрузку.
    #[test]
    fn workload_rate_defaults_to_per_network() {
        let loaded = load_scenario_str(LINE3).unwrap();
        assert!(matches!(
            loaded.scenario.workload,
            Workload::Uniform {
                rate: RateScaling::PerNetwork,
                ..
            }
        ));
        let per_node = LINE3.replace(
            "pairs = \"fixed\"",
            "rate = \"per_node\"\npairs = \"fixed\"",
        );
        let loaded = load_scenario_str(&per_node).unwrap();
        assert!(matches!(
            loaded.scenario.workload,
            Workload::Uniform {
                rate: RateScaling::PerNode,
                ..
            }
        ));
    }

    #[test]
    fn unknown_workload_rate_is_rejected() {
        let bad = LINE3.replace(
            "pairs = \"fixed\"",
            "rate = \"per_hour\"\npairs = \"fixed\"",
        );
        assert!(matches!(
            load_scenario_str(&bad),
            Err(ScenarioFileError::UnknownKind(_))
        ));
    }

    const GEO_BASE: &str = r#"
schema_version = 1
name = "geo"
seed = 4
nodes = 30
duration_ms = 10000

[topology]
kind = "positions"

[radio]
max_range_m = 30.0

[radio.link]
preset = "ble"
"#;

    /// S3: раскладка генерируется из плотности, а не выкладывается руками.
    #[test]
    fn layout_generator_builds_positions() {
        let toml_str = GEO_BASE.replace(
            "max_range_m = 30.0",
            "max_range_m = 30.0\nlayout = \"uniform_disc\"\nradius_m = 60.0",
        );
        let loaded = load_scenario_str(&toml_str).unwrap();
        assert_eq!(loaded.positions.as_ref().unwrap().len(), 30);
        // Радиус вдвое больше дальности ⇒ толпа разрежена: часть пар вне
        // слышимости, полного графа нет.
        let Topology::Graph { edges } = &loaded.scenario.topology else {
            panic!("positions → Graph");
        };
        assert!(edges.len() < 30 * 29 / 2, "рёбер {}", edges.len());
        assert!(!edges.is_empty(), "толпа не должна рассыпаться в пыль");
    }

    #[test]
    fn layout_and_positions_are_mutually_exclusive() {
        let both = GEO_BASE.replace(
            "max_range_m = 30.0",
            "max_range_m = 30.0\nlayout = \"grid\"\nspacing_m = 5.0\npositions = [[0.0, 0.0]]",
        );
        assert!(matches!(
            load_scenario_str(&both),
            Err(ScenarioFileError::Invalid(_))
        ));
        // Ни того, ни другого — тоже ошибка, а не пустая сцена.
        assert!(matches!(
            load_scenario_str(GEO_BASE),
            Err(ScenarioFileError::Invalid(_))
        ));
    }

    #[test]
    fn layout_requires_its_own_parameter() {
        let no_radius = GEO_BASE.replace(
            "max_range_m = 30.0",
            "max_range_m = 30.0\nlayout = \"uniform_disc\"",
        );
        assert!(matches!(
            load_scenario_str(&no_radius),
            Err(ScenarioFileError::Invalid(_))
        ));
        let bad_kind = GEO_BASE.replace(
            "max_range_m = 30.0",
            "max_range_m = 30.0\nlayout = \"spiral\"\nradius_m = 10.0",
        );
        assert!(matches!(
            load_scenario_str(&bad_kind),
            Err(ScenarioFileError::UnknownKind(_))
        ));
    }

    /// `NAN-IN-GEO-KEEPS-THE-EDGE`: `nan`/`inf` в сценарии отвергаются
    /// ДВЕРЬЮ, а не всплывают паникой розыгрыша.
    ///
    /// Почему это вообще проблема, а не «так никто не напишет»: TOML 1.0
    /// знает литерал `nan`, `serde` его принимает, `NaN` проваливает **обе**
    /// ветки отсечки по дальности (`d > max_range_m` и `max_range_m <= 0.0`)
    /// и потому СОХРАНЯЕТ ребро, а `NaN.clamp(0.0, 1.0)` возвращает `NaN`
    /// (замер 2026-09-01, `rand` 0.8: `gen_bool(NaN)` паникует
    /// `InvalidProbability`). До правки сценарий грузился без единого слова,
    /// и отказ приезжал за тысячу строк от опечатки.
    ///
    /// Рука перечисляет обе двери — радио-профиль и параметры канала, —
    /// потому что нечисло входит в модель через них по-разному: первое
    /// портит геометрию, второе идёт прямо в розыгрыш.
    #[test]
    fn non_finite_numbers_are_rejected_at_the_door() {
        let with_layout = GEO_BASE.replace(
            "max_range_m = 30.0",
            "max_range_m = 30.0\nlayout = \"uniform_disc\"\nradius_m = 60.0",
        );
        // Справка об исполнении: базовая сцена без нечисел грузится — иначе
        // все отказы ниже доказывали бы только то, что сцена сломана.
        assert!(load_scenario_str(&with_layout).is_ok(), "база не грузится");

        let poisons = [
            ("max_range_m = 30.0", "max_range_m = nan"),
            ("max_range_m = 30.0", "max_range_m = inf"),
            ("radius_m = 60.0", "radius_m = nan"),
            ("preset = \"ble\"", "preset = \"ble\"\nloss_p = nan"),
            ("preset = \"ble\"", "preset = \"ble\"\ndup_p = nan"),
            ("preset = \"ble\"", "preset = \"ble\"\nreorder_p = nan"),
        ];
        let mut refused = 0;
        for (from, to) in poisons {
            let bad = with_layout.replace(from, to);
            assert_ne!(bad, with_layout, "подстановка {to} не сработала");
            match load_scenario_str(&bad) {
                Err(ScenarioFileError::Invalid(msg)) => {
                    assert!(
                        msg.contains("не конечное число"),
                        "отказ по другой причине: {msg}"
                    );
                    refused += 1;
                }
                other => panic!("{to} принято загрузчиком: {other:?}"),
            }
        }
        assert_eq!(refused, poisons.len(), "рассмотрено меньше, чем подано");

        // Явные позиции — отдельная дверь: там нечисло портит дистанцию, а не
        // профиль.
        let explicit = GEO_BASE
            .replace(
                "max_range_m = 30.0",
                "max_range_m = 30.0\npositions = [[0.0, nan]]",
            )
            .replace("nodes = 30", "nodes = 1");
        assert!(matches!(
            load_scenario_str(&explicit),
            Err(ScenarioFileError::Invalid(_))
        ));
    }

    /// `LINK-MTU-INERT-ON-FRAGMENT-PRESETS`: `link.mtu` под `Fragment`
    /// отвергается, потому что там его не читает ни одна точка модели.
    ///
    /// Обе половины обязательны: без второй (тот же `mtu` под `drop`
    /// проходит) отказ был бы совместим с «`mtu` вообще больше нельзя
    /// задавать», а это другой запрет.
    #[test]
    fn mtu_on_a_fragment_preset_is_refused_as_a_dead_knob() {
        let fragment = LINE3.replace("preset = \"tcp_lan\"", "preset = \"ble\"\nmtu = 100");
        assert_ne!(fragment, LINE3, "подстановка не сработала");
        match load_scenario_str(&fragment) {
            Err(ScenarioFileError::Invalid(msg)) => assert!(
                msg.contains("frag_payload"),
                "отказ не называет живой рычаг: {msg}"
            ),
            other => panic!("мёртвый рычаг принят: {other:?}"),
        }

        let with_policy = LINE3.replace(
            "preset = \"tcp_lan\"",
            "preset = \"ble\"\nmtu = 100\nmtu_policy = \"drop\"",
        );
        let loaded = load_scenario_str(&with_policy).expect("под drop MTU живой");
        assert_eq!(loaded.scenario.default_link.mtu, 100);
        assert_eq!(loaded.scenario.default_link.mtu_policy, MtuPolicy::Drop);
    }

    /// Геометрия зависит от seed'а — иначе многосидовая кампания по
    /// плотности перебирала бы одну и ту же сцену.
    #[test]
    fn layout_scene_follows_scenario_seed() {
        let with_layout = GEO_BASE.replace(
            "max_range_m = 30.0",
            "max_range_m = 30.0\nlayout = \"uniform_disc\"\nradius_m = 60.0",
        );
        let a = load_scenario_str(&with_layout).unwrap();
        let b = load_scenario_str(&with_layout.replace("seed = 4", "seed = 5")).unwrap();
        assert_ne!(a.positions, b.positions);
    }

    #[test]
    fn relay_all_marks_every_node() {
        let all = LINE3.replace("relay = [1]", "relay_all = true");
        assert_eq!(load_scenario_str(&all).unwrap().relays, vec![0, 1, 2]);
        let both = LINE3.replace("relay = [1]", "relay = [1]\nrelay_all = true");
        assert!(matches!(
            load_scenario_str(&both),
            Err(ScenarioFileError::Invalid(_))
        ));
    }

    const PROP3: &str = r#"
schema_version = 1
name = "prop3"
seed = 1
nodes = 3
duration_ms = 1000

[topology]
kind = "line"

[propagation]
node = 1
clients = [0]

[node_config]
known_peers = [[0, 2], [2, 0]]
"#;

    /// PKT-F9b: роли и знакомства доезжают из TOML в сценарий. Без этого
    /// сцена propagation описывалась бы только Rust-литералом, то есть жила бы
    /// в тесте, а не в наборе сценариев.
    #[test]
    fn propagation_section_parses_roles_and_known_peers() {
        let loaded = load_scenario_str(PROP3).unwrap();
        let roles = loaded.scenario.propagation.expect("секция задана");
        assert_eq!(roles, PropagationRoles::single(NodeId(1), vec![NodeId(0)]));
        assert_eq!(
            loaded.scenario.known_peers,
            vec![
                KnownPeer {
                    who: NodeId(0),
                    peer: NodeId(2)
                },
                KnownPeer {
                    who: NodeId(2),
                    peer: NodeId(0)
                },
            ]
        );
    }

    /// Контрфакт-рука переключается скаляром: `--set propagation.enabled=false`
    /// обязан снимать роль целиком, оставляя остальную сцену нетронутой.
    #[test]
    fn propagation_disabled_removes_the_role_but_keeps_the_scene() {
        let mut value: toml::Value = toml::from_str(PROP3).unwrap();
        set_toml_path(&mut value, "propagation.enabled", "false").unwrap();
        let loaded = load_scenario_value(value).unwrap();
        assert!(loaded.scenario.propagation.is_none());
        assert_eq!(loaded.scenario.known_peers.len(), 2);
    }

    #[test]
    fn propagation_roles_are_range_checked() {
        let out_of_range = PROP3.replace("node = 1", "node = 7");
        assert!(matches!(
            load_scenario_str(&out_of_range),
            Err(ScenarioFileError::Scenario(
                ScenarioError::PropagationOutOfRange { .. }
            ))
        ));
        let self_client = PROP3.replace("clients = [0]", "clients = [1]");
        assert!(matches!(
            load_scenario_str(&self_client),
            Err(ScenarioFileError::Scenario(
                ScenarioError::PropagationNodeIsItsOwnClient { .. }
            ))
        ));
        let self_peer = PROP3.replace("known_peers = [[0, 2], [2, 0]]", "known_peers = [[0, 0]]");
        assert!(matches!(
            load_scenario_str(&self_peer),
            Err(ScenarioFileError::Scenario(
                ScenarioError::KnownPeerSelf { .. }
            ))
        ));
    }

    /// TASK-170 (е): `[node_config.bundle_serve]` reaches every node's
    /// config, keys left out keep their defaults, and an unknown key is an
    /// error rather than a limit silently left at its default.
    #[test]
    fn bundle_serve_limits_parse_and_reach_the_node_config() {
        let toml = LINE3.replace(
            "[workload]",
            "[node_config.bundle_serve]\nwindow_secs = 60\nclient_bytes = 70000\n\n[workload]",
        );
        let loaded = load_scenario_str(&toml).expect("bundle_serve parses");
        let config = crate::runner::node_config(&loaded, NodeId(1));
        assert_eq!(config.bundle_serve.window_secs, 60);
        assert_eq!(config.bundle_serve.client_bytes, 70_000);
        assert_eq!(
            config.bundle_serve.node_bytes,
            min_node::config::DEFAULT_BUNDLE_SERVE_NODE_BYTES
        );
        let unknown = LINE3.replace(
            "[workload]",
            "[node_config.bundle_serve]\nwindow = 60\n\n[workload]",
        );
        assert!(load_scenario_str(&unknown).is_err());
    }

    /// TASK-170 (м″): `clock_shift` parses with a signed shift, and a missing
    /// shift is an error rather than a clock put right.
    #[test]
    fn clock_shift_parses_a_signed_shift_and_requires_it() {
        let ok = LINE3.replace(
            "[workload]",
            "[[schedule]]\nat_ms = 0\naction = \"clock_shift\"\nnode = 2\nwall_shift_ms = 259200000\n\n\
             [[schedule]]\nat_ms = 60000\naction = \"clock_shift\"\nnode = 2\nwall_shift_ms = -5\n\n[workload]",
        );
        let loaded = load_scenario_str(&ok).expect("the action parses");
        assert!(matches!(
            loaded.scenario.schedule.as_slice(),
            [
                ScheduledEvent {
                    at_ms: 0,
                    action: ScheduledAction::ClockShift {
                        id: NodeId(2),
                        wall_shift_ms: 259_200_000
                    },
                },
                ScheduledEvent {
                    at_ms: 60_000,
                    action: ScheduledAction::ClockShift {
                        id: NodeId(2),
                        wall_shift_ms: -5
                    },
                },
            ]
        ));

        let no_shift = LINE3.replace(
            "[workload]",
            "[[schedule]]\nat_ms = 0\naction = \"clock_shift\"\nnode = 2\n\n[workload]",
        );
        assert!(load_scenario_str(&no_shift).is_err());
    }

    /// TASK-170: the restart and lock actions parse, `forget_pairs` and
    /// `forget_prekeys` default to keeping what they name, and the nodes
    /// they name are the durable ones.
    #[test]
    fn restart_and_lock_actions_parse_and_name_the_durable_nodes() {
        let ok = LINE3.replace(
            "[workload]",
            "[[schedule]]\nat_ms = 1000\naction = \"node_lock\"\nnode = 1\n\n\
             [[schedule]]\nat_ms = 2000\naction = \"node_restart\"\nnode = 1\n\n\
             [[schedule]]\nat_ms = 3000\naction = \"node_restart\"\nnode = 2\nforget_pairs = true\nforget_prekeys = true\n\n\
             [[schedule]]\nat_ms = 4000\naction = \"node_unlock\"\nnode = 1\n\n[workload]",
        );
        let loaded = load_scenario_str(&ok).expect("the actions parse");
        assert!(matches!(
            loaded.scenario.schedule.as_slice(),
            [
                ScheduledEvent {
                    action: ScheduledAction::NodeLock { id: NodeId(1) },
                    ..
                },
                ScheduledEvent {
                    action: ScheduledAction::NodeRestart {
                        id: NodeId(1),
                        forget_pairs: false,
                        forget_prekeys: false,
                        backup_prekeys: false,
                        restore_prekeys: false,
                    },
                    ..
                },
                ScheduledEvent {
                    action: ScheduledAction::NodeRestart {
                        id: NodeId(2),
                        forget_pairs: true,
                        forget_prekeys: true,
                        backup_prekeys: false,
                        restore_prekeys: false,
                    },
                    ..
                },
                ScheduledEvent {
                    action: ScheduledAction::NodeUnlock { id: NodeId(1) },
                    ..
                },
            ]
        ));
        let mut durable: Vec<_> = loaded.scenario.durable_nodes().into_iter().collect();
        durable.sort_by_key(|id| id.0);
        assert_eq!(durable, [NodeId(1), NodeId(2)]);

        let backup = LINE3.replace(
            "[workload]",
            "[[schedule]]\nat_ms = 1000\naction = \"node_restart\"\nnode = 2\nbackup_prekeys = true\n\n\
             [[schedule]]\nat_ms = 2000\naction = \"node_restart\"\nnode = 2\nrestore_prekeys = true\n\n[workload]",
        );
        let loaded = load_scenario_str(&backup).expect("backup and restore parse");
        assert!(matches!(
            loaded.scenario.schedule.as_slice(),
            [
                ScheduledEvent {
                    action: ScheduledAction::NodeRestart {
                        backup_prekeys: true,
                        restore_prekeys: false,
                        forget_prekeys: false,
                        ..
                    },
                    ..
                },
                ScheduledEvent {
                    action: ScheduledAction::NodeRestart {
                        backup_prekeys: false,
                        restore_prekeys: true,
                        ..
                    },
                    ..
                },
            ]
        ));
        let both = LINE3.replace(
            "[workload]",
            "[[schedule]]\nat_ms = 1000\naction = \"node_restart\"\nnode = 2\nforget_prekeys = true\nrestore_prekeys = true\n\n[workload]",
        );
        assert!(matches!(
            load_scenario_str(&both),
            Err(ScenarioFileError::Invalid(msg)) if msg.contains("restore_prekeys")
        ));

        let no_node = LINE3.replace(
            "[workload]",
            "[[schedule]]\nat_ms = 1000\naction = \"node_restart\"\n\n[workload]",
        );
        assert!(matches!(
            load_scenario_str(&no_node),
            Err(ScenarioFileError::Invalid(msg)) if msg.contains("node")
        ));
    }

    /// TASK-170 (р): `group_role` names the admin, the target and the role,
    /// and a missing target or role is a parse error rather than a default.
    #[test]
    fn group_role_parses_and_requires_its_target_and_role() {
        let ok = LINE3.replace(
            "[workload]",
            "[[schedule]]\nat_ms = 9000\naction = \"group_role\"\nnode = 0\npeer = 2\nrole = 1\n\n[workload]",
        );
        let loaded = load_scenario_str(&ok).expect("group_role parses");
        assert!(matches!(
            loaded.scenario.schedule.as_slice(),
            [ScheduledEvent {
                at_ms: 9000,
                action: ScheduledAction::GroupRole {
                    who: NodeId(0),
                    target: NodeId(2),
                    role: 1
                },
            }]
        ));
        for (missing, raw) in [
            ("peer", "node = 0\nrole = 1"),
            ("role", "node = 0\npeer = 2"),
        ] {
            let bad = LINE3.replace(
                "[workload]",
                &format!(
                    "[[schedule]]\nat_ms = 9000\naction = \"group_role\"\n{raw}\n\n[workload]"
                ),
            );
            assert!(
                matches!(load_scenario_str(&bad), Err(ScenarioFileError::Invalid(ref msg)) if msg.contains(missing)),
                "{missing} is required"
            );
        }
        let self_role = LINE3.replace(
            "[workload]",
            "[[schedule]]\nat_ms = 9000\naction = \"group_role\"\nnode = 0\npeer = 0\nrole = 1\n\n[workload]",
        );
        assert!(load_scenario_str(&self_role).is_err());
    }

    /// `SIM-MEET-OVER-AIR`: новое действие расписания разбирается, а его
    /// обязательное поле спрашивается. `peer` необязателен на уровне схемы
    /// (у остальных действий его нет), поэтому забыть его должно быть ошибкой
    /// РАЗБОРА — иначе получился бы молчаливый дефолт «узел 0», и знакомство
    /// ушло бы не с тем пиром.
    #[test]
    fn meet_over_air_parses_and_requires_its_peer() {
        let ok = LINE3.replace(
            "[workload]",
            "[[schedule]]\nat_ms = 8000\naction = \"meet_over_air\"\nnode = 0\npeer = 2\n\n[workload]",
        );
        let loaded = load_scenario_str(&ok).expect("meet_over_air разбирается");
        assert!(matches!(
            loaded.scenario.schedule.as_slice(),
            [ScheduledEvent {
                at_ms: 8000,
                action: ScheduledAction::MeetOverAir {
                    who: NodeId(0),
                    peer: NodeId(2)
                },
            }]
        ));

        let no_peer = LINE3.replace(
            "[workload]",
            "[[schedule]]\nat_ms = 8000\naction = \"meet_over_air\"\nnode = 0\n\n[workload]",
        );
        assert!(matches!(
            load_scenario_str(&no_peer),
            Err(ScenarioFileError::Invalid(msg)) if msg.contains("peer")
        ));

        let self_meet = LINE3.replace(
            "[workload]",
            "[[schedule]]\nat_ms = 8000\naction = \"meet_over_air\"\nnode = 0\npeer = 0\n\n[workload]",
        );
        assert!(matches!(
            load_scenario_str(&self_meet),
            Err(ScenarioFileError::Scenario(ScenarioError::SelfLoop { .. }))
        ));
    }

    /// `PROP-PEER-SYNC-INSTRUMENT`: две ноды-пира, у каждой свой клиент.
    const PEERS4: &str = r#"
schema_version = 1
name = "peers4"
seed = 1
nodes = 4
duration_ms = 1000

[topology]
kind = "line"

[propagation]
[[propagation.nodes]]
node = 1
clients = [0]
peers = [2]
[[propagation.nodes]]
node = 2
clients = [3]
peers = [1]
"#;

    fn role(node: u32, clients: &[u32], peers: &[u32]) -> PropagationNodeRole {
        PropagationNodeRole {
            node: NodeId(node),
            clients: clients.iter().map(|c| NodeId(*c)).collect(),
            peers: peers.iter().map(|p| NodeId(*p)).collect(),
        }
    }

    fn roles_with(peering: Option<&str>) -> Result<Option<PropagationRoles>, ScenarioFileError> {
        let mut value: toml::Value = toml::from_str(PEERS4).unwrap();
        if let Some(arm) = peering {
            set_toml_path(&mut value, "propagation.peering", arm).unwrap();
        }
        load_scenario_value(value).map(|l| l.scenario.propagation)
    }

    /// Секция с двумя нодами разбирается, и дефолт рычага — списки как в файле.
    #[test]
    fn two_propagation_nodes_parse_with_their_peers() {
        let roles = roles_with(None).unwrap().expect("секция задана");
        assert_eq!(roles.nodes, vec![role(1, &[0], &[2]), role(2, &[3], &[1])]);
        assert_eq!(roles.node_serving(NodeId(3)), Some(NodeId(2)));
        assert_eq!(roles.role_of(NodeId(0)), None, "клиент — не нода");
    }

    /// Три руки одного файла: рычаг меняет ТОЛЬКО списки пиров. Проверяется
    /// каждая рука целиком, а не одна ячейка: `one_sided`, случайно чистящий
    /// и первую ноду, совпал бы с `off`.
    #[test]
    fn peering_lever_sets_the_peers_of_each_node() {
        let arms = [
            ("mutual", vec![role(1, &[0], &[2]), role(2, &[3], &[1])]),
            ("one_sided", vec![role(1, &[0], &[2]), role(2, &[3], &[])]),
            ("off", vec![role(1, &[0], &[]), role(2, &[3], &[])]),
        ];
        for (arm, want) in arms {
            let roles = roles_with(Some(arm)).unwrap().expect("секция задана");
            assert_eq!(roles.nodes, want, "рука peering = {arm}");
        }
        // Опечатка в рычаге — ошибка, а не тихая рука по умолчанию; ловится
        // и на выключенной роли.
        assert!(matches!(
            roles_with(Some("both")),
            Err(ScenarioFileError::UnknownKind(_))
        ));
        let mut value: toml::Value = toml::from_str(PEERS4).unwrap();
        set_toml_path(&mut value, "propagation.enabled", "false").unwrap();
        set_toml_path(&mut value, "propagation.peering", "offf").unwrap();
        assert!(matches!(
            load_scenario_value(value),
            Err(ScenarioFileError::UnknownKind(_))
        ));
    }

    /// Старые сцены с одной нодой грузятся в прежнюю форму, и та же сцена,
    /// переписанная новой формой, даёт равный `Scenario::propagation`.
    #[test]
    fn single_node_scenes_load_into_the_same_roles() {
        let single = PropagationRoles::single(NodeId(1), vec![NodeId(0)]);
        for (name, text) in [
            (
                "propagation_offline",
                include_str!("../scenarios/propagation_offline.toml"),
            ),
            (
                "prop_fanout_concurrency",
                include_str!("../scenarios/prop_fanout_concurrency.toml"),
            ),
        ] {
            let loaded = load_scenario_str(text).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(
                loaded.scenario.propagation.as_ref(),
                Some(&single),
                "{name}"
            );
        }
        let rewritten = PROP3.replace(
            "[propagation]\nnode = 1\nclients = [0]",
            "[propagation]\n[[propagation.nodes]]\nnode = 1\nclients = [0]",
        );
        assert_ne!(rewritten, PROP3, "подстановка не сработала");
        let loaded = load_scenario_str(&rewritten).unwrap();
        assert_eq!(loaded.scenario.propagation, Some(single));
    }

    /// Ошибки формы и валидации ролей. Каждая подстановка сначала проверяется
    /// на то, что она сработала: иначе «ошибка» могла бы прийти от исходного
    /// файла, а не от подставленного дефекта.
    #[test]
    fn propagation_peer_roles_are_validated() {
        let bad = |from: &str, to: &str| {
            let text = PEERS4.replacen(from, to, 1);
            assert_ne!(text, PEERS4, "подстановка {to:?} не сработала");
            load_scenario_str(&text)
        };
        // Пир-клиент: узел 3 — клиент B, не нода. Обратная ссылка B→A снята,
        // иначе раньше сработала бы проверка взаимности `mutual`.
        let peer_is_client = PEERS4.replacen("peers = [2]", "peers = [3]", 1).replacen(
            "peers = [1]",
            "peers = []",
            1,
        );
        assert!(matches!(
            load_scenario_str(&peer_is_client),
            Err(ScenarioFileError::Scenario(
                ScenarioError::PropagationPeerIsNotANode { .. }
            ))
        ));
        assert!(matches!(
            bad("peers = [2]", "peers = [1, 2]"),
            Err(ScenarioFileError::Scenario(
                ScenarioError::PropagationNodeIsItsOwnPeer { .. }
            ))
        ));
        assert!(matches!(
            bad("clients = [3]", "clients = [0]"),
            Err(ScenarioFileError::Scenario(
                ScenarioError::PropagationClientOfTwoNodes { .. }
            ))
        ));
        assert!(matches!(
            bad(
                "node = 2\nclients = [3]\npeers = [1]",
                "node = 1\nclients = [3]\npeers = [2]"
            ),
            Err(ScenarioFileError::Scenario(
                ScenarioError::PropagationDuplicateNode { .. }
            ))
        ));
        // «mutual» при одностороннем списке — ложное имя руки.
        assert!(matches!(
            bad("clients = [3]\npeers = [1]", "clients = [3]"),
            Err(ScenarioFileError::Invalid(msg)) if msg.contains("one_sided")
        ));
        // Обе формы разом — неоднозначно.
        assert!(matches!(
            bad("[propagation]\n", "[propagation]\nnode = 1\n"),
            Err(ScenarioFileError::Invalid(_))
        ));
        // one_sided без пиров у первой ноды совпал бы с off.
        let mut value: toml::Value =
            toml::from_str(&PEERS4.replacen("peers = [2]", "peers = []", 1).replacen(
                "peers = [1]",
                "peers = []",
                1,
            ))
            .unwrap();
        set_toml_path(&mut value, "propagation.peering", "one_sided").unwrap();
        assert!(matches!(
            load_scenario_value(value),
            Err(ScenarioFileError::Invalid(_))
        ));
    }

    #[test]
    fn set_toml_path_overrides_scalar() {
        let mut value: toml::Value = toml::from_str(LINE3).unwrap();
        set_toml_path(&mut value, "seed", "77").unwrap();
        set_toml_path(&mut value, "link.loss_p", "0.25").unwrap();
        let loaded = load_scenario_value(value).unwrap();
        assert_eq!(loaded.scenario.seed, 77);
        assert!(matches!(
            loaded.scenario.default_link.loss,
            LossModel::Uniform { p } if (p - 0.25).abs() < 1e-9
        ));
    }
}
