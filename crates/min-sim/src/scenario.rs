//! `Scenario` — RORO-дескриптор одного прогона симулятора.

use std::collections::HashMap;

use crate::interface::SimInterface;
use crate::link::LinkModel;
use crate::net::{edge_key, NodeId, SimNet};

/// Топология сети (S2): генератор списка неориентированных рёбер.
#[derive(Debug, Clone)]
pub enum Topology {
    /// Два узла, один канал (S1-legacy; эквивалент `Line` при `nodes == 2`).
    Direct,
    /// Цепочка `0—1—…—(n-1)`. Средние узлы — кандидаты в relay
    /// (`TransportMode::On` через config).
    Line,
    /// Кольцо: `Line` + замыкающее ребро `(n-1)—0`. Требует `nodes >= 3`.
    Ring,
    /// Полный граф: каждый с каждым.
    FullMesh,
    /// Звезда: все листья соединены только с `hub`.
    Star { hub: NodeId },
    /// Произвольный граф из списка рёбер (валидируется: диапазон,
    /// self-loop, дубликаты с учётом неориентированности).
    Graph { edges: Vec<(NodeId, NodeId)> },
}

impl Topology {
    /// Список рёбер топологии для `nodes` узлов.
    pub fn edges(&self, nodes: u32) -> Result<Vec<(NodeId, NodeId)>, ScenarioError> {
        let ids = |i: u32| NodeId(i);
        match self {
            Topology::Direct => {
                if nodes != 2 {
                    return Err(ScenarioError::DirectNeedsTwoNodes { nodes });
                }
                Ok(vec![(ids(0), ids(1))])
            }
            Topology::Line => {
                if nodes < 2 {
                    return Err(ScenarioError::TooFewNodes {
                        topology: "Line",
                        min: 2,
                        nodes,
                    });
                }
                Ok((0..nodes - 1).map(|i| (ids(i), ids(i + 1))).collect())
            }
            Topology::Ring => {
                if nodes < 3 {
                    return Err(ScenarioError::TooFewNodes {
                        topology: "Ring",
                        min: 3,
                        nodes,
                    });
                }
                let mut edges: Vec<_> = (0..nodes - 1).map(|i| (ids(i), ids(i + 1))).collect();
                edges.push((ids(nodes - 1), ids(0)));
                Ok(edges)
            }
            Topology::FullMesh => {
                if nodes < 2 {
                    return Err(ScenarioError::TooFewNodes {
                        topology: "FullMesh",
                        min: 2,
                        nodes,
                    });
                }
                let mut edges = Vec::new();
                for a in 0..nodes {
                    for b in (a + 1)..nodes {
                        edges.push((ids(a), ids(b)));
                    }
                }
                Ok(edges)
            }
            Topology::Star { hub } => {
                if nodes < 2 {
                    return Err(ScenarioError::TooFewNodes {
                        topology: "Star",
                        min: 2,
                        nodes,
                    });
                }
                if hub.0 >= nodes {
                    return Err(ScenarioError::HubOutOfRange { hub: *hub, nodes });
                }
                Ok((0..nodes)
                    .filter(|i| *i != hub.0)
                    .map(|i| (*hub, ids(i)))
                    .collect())
            }
            Topology::Graph { edges } => {
                let mut seen: HashMap<(NodeId, NodeId), ()> = HashMap::new();
                for &(a, b) in edges {
                    if a.0 >= nodes || b.0 >= nodes {
                        return Err(ScenarioError::EdgeOutOfRange { a, b, nodes });
                    }
                    if a == b {
                        return Err(ScenarioError::SelfLoop { node: a });
                    }
                    if seen.insert(edge_key(a, b), ()).is_some() {
                        return Err(ScenarioError::DuplicateEdge { a, b });
                    }
                }
                Ok(edges.clone())
            }
        }
    }
}

/// Переопределение [`LinkModel`] для конкретного ребра топологии
/// (остальные рёбра получают `Scenario::default_link`).
#[derive(Debug, Clone, Copy)]
pub struct LinkOverride {
    pub a: NodeId,
    pub b: NodeId,
    pub link: LinkModel,
}

/// Выбор пар (отправитель, получатель) для [`Workload::Uniform`].
#[derive(Debug, Clone)]
pub enum PairSelection {
    /// Каждая отправка: случайный отправитель + случайный получатель
    /// (`!=` отправителю); RNG — от `Scenario::seed` (детерминированно).
    RandomPairs,
    /// Фиксированный список пар: отправки идут по нему по кругу.
    Fixed(Vec<(NodeId, NodeId)>),
    /// Все шлют одному `sink`; отправители перебираются по кругу.
    AllToOne { sink: NodeId },
}

/// Нагрузка сценария. `Uniform` исполняется харнесом
/// ([`crate::harness::SimRun::run`]): каждые `period_ms` — одна отправка
/// `NodeCommand::SendLxmf` с payload'ом из `send_id`-маркера + zero-padding
/// до `payload_bytes` (маркер — для e2e-матчинга доставки).
#[derive(Debug, Clone, Default)]
pub enum Workload {
    #[default]
    None,
    Uniform {
        /// Пауза перед первой отправкой (виртуальные мс) — окно на
        /// announce-конвергенцию топологии.
        warmup_ms: u64,
        /// Период между отправками, мс (> 0).
        period_ms: u64,
        /// Полный размер payload'а (маркер + padding); маркер длиннее —
        /// payload равен маркеру.
        payload_bytes: usize,
        pairs: PairSelection,
    },
}

/// Событие расписания сети (S3): исполняется харнесом в виртуальное время
/// `at_ms` от старта прогона. Ключ к сценариям offline/store-and-forward.
#[derive(Debug, Clone)]
pub struct ScheduledEvent {
    pub at_ms: u64,
    pub action: NetAction,
}

/// Действие над сетью в момент [`ScheduledEvent::at_ms`].
#[derive(Debug, Clone)]
pub enum NetAction {
    /// Поднять ребро с данным линком (может отсутствовать в топологии).
    LinkUp {
        a: NodeId,
        b: NodeId,
        link: LinkModel,
    },
    /// Разорвать ребро.
    LinkDown { a: NodeId, b: NodeId },
    /// Узел уходит в офлайн: рвутся ВСЕ его рёбра из топологии.
    NodeOffline { id: NodeId },
    /// Узел возвращается: топологические рёбра восстанавливаются (кроме
    /// рёбер к узлам, которые сами в офлайне).
    NodeOnline { id: NodeId },
}

/// Ошибки валидации [`Scenario`].
#[derive(Debug, thiserror::Error)]
pub enum ScenarioError {
    #[error("Topology::Direct требует ровно 2 узла, задано {nodes}")]
    DirectNeedsTwoNodes { nodes: u32 },
    #[error("топология {topology} требует минимум {min} узлов, задано {nodes}")]
    TooFewNodes {
        topology: &'static str,
        min: u32,
        nodes: u32,
    },
    #[error("hub {hub:?} вне диапазона узлов 0..{nodes}")]
    HubOutOfRange { hub: NodeId, nodes: u32 },
    #[error("ребро {a:?}—{b:?} ссылается на узел вне диапазона 0..{nodes}")]
    EdgeOutOfRange { a: NodeId, b: NodeId, nodes: u32 },
    #[error("self-loop {node:?} недопустим")]
    SelfLoop { node: NodeId },
    #[error("дубликат ребра {a:?}—{b:?}")]
    DuplicateEdge { a: NodeId, b: NodeId },
    #[error("link_override для отсутствующего в топологии ребра {a:?}—{b:?}")]
    OverrideUnknownEdge { a: NodeId, b: NodeId },
    #[error("повторный link_override ребра {a:?}—{b:?}")]
    DuplicateOverride { a: NodeId, b: NodeId },
    #[error("workload невалиден: {reason}")]
    InvalidWorkload { reason: String },
    #[error("schedule ссылается на узел {node:?} вне диапазона 0..{nodes}")]
    ScheduleOutOfRange { node: NodeId, nodes: u32 },
}

/// Дескриптор одного прогона симулятора.
#[derive(Debug, Clone)]
pub struct Scenario {
    /// Seed для `SimNet`-RNG (потери/дубли/reorder) и, с солью, для
    /// workload-RNG — фиксирует воспроизводимость прогона.
    pub seed: u64,
    /// Число узлов (`NodeId` = `0..nodes`).
    pub nodes: u32,
    pub topology: Topology,
    /// Модель канала для всех рёбер, не перекрытых `link_overrides`.
    pub default_link: LinkModel,
    pub link_overrides: Vec<LinkOverride>,
    /// Длительность прогона (виртуальные мс). Enforce'ится харнесом
    /// ([`crate::harness::SimRun::run`]); для [`Workload::Uniform`] — окно
    /// отправок ПОСЛЕ `warmup_ms` (warmup в бюджет не входит). Для ручных
    /// сценариев поверх `Scenario::build` — только ориентир для timeout'ов.
    pub duration_ms: u64,
    pub workload: Workload,
    /// Расписание событий сети (offline/online, разрывы) — исполняется
    /// харнесом в виртуальном времени.
    pub schedule: Vec<ScheduledEvent>,
    /// P1: общая среда. `None` — модель до P1: у каждой пары своя полоса,
    /// эфир бесконечен, деградации под нагрузкой не бывает. Вопросы ёмкости
    /// («сколько рядом выдержит», «как падает скорость от плотности»)
    /// осмысленны только при `Some`.
    pub medium: Option<crate::medium::MediumModel>,
}

impl Default for Scenario {
    /// Direct-2 с идеальным линком, 30s, без нагрузки — база для
    /// `Scenario { ..., ..Default::default() }` в тестах/сценариях.
    fn default() -> Self {
        Self {
            seed: 0,
            nodes: 2,
            topology: Topology::Direct,
            default_link: LinkModel::ideal(),
            link_overrides: Vec::new(),
            duration_ms: 30_000,
            workload: Workload::None,
            schedule: Vec::new(),
            medium: None,
        }
    }
}

impl Scenario {
    /// Рёбра топологии с применёнными `link_overrides` (для харнеса и
    /// summary-метаданных runner'а).
    pub fn resolved_edges(&self) -> Result<Vec<(NodeId, NodeId, LinkModel)>, ScenarioError> {
        let edges = self.topology.edges(self.nodes)?;
        let mut models: HashMap<(NodeId, NodeId), LinkModel> = edges
            .iter()
            .map(|&(a, b)| (edge_key(a, b), self.default_link))
            .collect();
        let mut overridden: HashMap<(NodeId, NodeId), ()> = HashMap::new();
        for ov in &self.link_overrides {
            let key = edge_key(ov.a, ov.b);
            if !models.contains_key(&key) {
                return Err(ScenarioError::OverrideUnknownEdge { a: ov.a, b: ov.b });
            }
            if overridden.insert(key, ()).is_some() {
                return Err(ScenarioError::DuplicateOverride { a: ov.a, b: ov.b });
            }
            models.insert(key, ov.link);
        }
        Ok(edges
            .into_iter()
            .map(|(a, b)| (a, b, models[&edge_key(a, b)]))
            .collect())
    }

    /// Полная валидация без построения сети (топология + overrides +
    /// schedule + workload).
    pub fn validate(&self) -> Result<(), ScenarioError> {
        self.resolved_edges()?;
        for ev in &self.schedule {
            let check = |n: NodeId| -> Result<(), ScenarioError> {
                if n.0 >= self.nodes {
                    return Err(ScenarioError::ScheduleOutOfRange {
                        node: n,
                        nodes: self.nodes,
                    });
                }
                Ok(())
            };
            match &ev.action {
                NetAction::LinkUp { a, b, .. } | NetAction::LinkDown { a, b } => {
                    check(*a)?;
                    check(*b)?;
                    if a == b {
                        return Err(ScenarioError::SelfLoop { node: *a });
                    }
                }
                NetAction::NodeOffline { id } | NetAction::NodeOnline { id } => check(*id)?,
            }
        }
        match &self.workload {
            Workload::None => Ok(()),
            Workload::Uniform {
                period_ms, pairs, ..
            } => {
                if *period_ms == 0 {
                    return Err(ScenarioError::InvalidWorkload {
                        reason: "period_ms == 0".to_string(),
                    });
                }
                match pairs {
                    PairSelection::RandomPairs => {
                        if self.nodes < 2 {
                            return Err(ScenarioError::InvalidWorkload {
                                reason: "RandomPairs требует >= 2 узлов".to_string(),
                            });
                        }
                    }
                    PairSelection::Fixed(list) => {
                        if list.is_empty() {
                            return Err(ScenarioError::InvalidWorkload {
                                reason: "Fixed: пустой список пар".to_string(),
                            });
                        }
                        for &(a, b) in list {
                            if a.0 >= self.nodes || b.0 >= self.nodes {
                                return Err(ScenarioError::InvalidWorkload {
                                    reason: format!("Fixed: пара {a:?}→{b:?} вне диапазона"),
                                });
                            }
                            if a == b {
                                return Err(ScenarioError::InvalidWorkload {
                                    reason: format!("Fixed: отправка себе {a:?}"),
                                });
                            }
                        }
                    }
                    PairSelection::AllToOne { sink } => {
                        if sink.0 >= self.nodes {
                            return Err(ScenarioError::InvalidWorkload {
                                reason: format!("AllToOne: sink {sink:?} вне диапазона"),
                            });
                        }
                        if self.nodes < 2 {
                            return Err(ScenarioError::InvalidWorkload {
                                reason: "AllToOne требует >= 2 узлов".to_string(),
                            });
                        }
                    }
                }
                Ok(())
            }
        }
    }

    /// Построить [`SimNet`] + подключённые [`SimInterface`] по описанию.
    /// Интерфейсы возвращаются в порядке `NodeId` (`0..nodes`).
    pub fn build(&self) -> Result<(SimNet, Vec<SimInterface>), ScenarioError> {
        self.validate()?;
        let edges = self.resolved_edges()?;
        let net = SimNet::new(self.seed);
        if let Some(medium) = self.medium {
            net.set_medium(medium);
        }
        let ifaces: Vec<SimInterface> = (0..self.nodes).map(|_| net.add_node().1).collect();
        for (a, b, link) in edges {
            net.connect(a, b, link);
        }
        Ok((net, ifaces))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(i: u32) -> NodeId {
        NodeId(i)
    }

    #[test]
    fn line_edges_are_consecutive() {
        let edges = Topology::Line.edges(4).unwrap();
        assert_eq!(edges, vec![(n(0), n(1)), (n(1), n(2)), (n(2), n(3))]);
    }

    #[test]
    fn ring_closes_the_loop() {
        let edges = Topology::Ring.edges(3).unwrap();
        assert_eq!(edges, vec![(n(0), n(1)), (n(1), n(2)), (n(2), n(0))]);
        assert!(matches!(
            Topology::Ring.edges(2),
            Err(ScenarioError::TooFewNodes { .. })
        ));
    }

    #[test]
    fn full_mesh_has_n_choose_2_edges() {
        let edges = Topology::FullMesh.edges(5).unwrap();
        assert_eq!(edges.len(), 10);
    }

    #[test]
    fn star_connects_all_leaves_to_hub() {
        let edges = Topology::Star { hub: n(1) }.edges(4).unwrap();
        assert_eq!(edges, vec![(n(1), n(0)), (n(1), n(2)), (n(1), n(3))]);
        assert!(matches!(
            Topology::Star { hub: n(4) }.edges(4),
            Err(ScenarioError::HubOutOfRange { .. })
        ));
    }

    #[test]
    fn graph_rejects_self_loop_dup_and_out_of_range() {
        assert!(matches!(
            Topology::Graph {
                edges: vec![(n(0), n(0))]
            }
            .edges(2),
            Err(ScenarioError::SelfLoop { .. })
        ));
        // Дубликат с учётом неориентированности: (0,1) == (1,0).
        assert!(matches!(
            Topology::Graph {
                edges: vec![(n(0), n(1)), (n(1), n(0))]
            }
            .edges(2),
            Err(ScenarioError::DuplicateEdge { .. })
        ));
        assert!(matches!(
            Topology::Graph {
                edges: vec![(n(0), n(5))]
            }
            .edges(2),
            Err(ScenarioError::EdgeOutOfRange { .. })
        ));
    }

    fn base_scenario() -> Scenario {
        Scenario {
            seed: 1,
            nodes: 3,
            topology: Topology::Line,
            default_link: LinkModel::ideal(),
            link_overrides: Vec::new(),
            duration_ms: 1_000,
            workload: Workload::None,
            schedule: Vec::new(),
            medium: None,
        }
    }

    #[test]
    fn build_wires_medium_into_net() {
        let mut s = base_scenario();
        assert!(s.build().unwrap().0.medium_report().is_none());
        s.medium = Some(crate::medium::MediumModel::preset_ble());
        let (net, _ifaces) = s.build().unwrap();
        assert!(
            net.medium_report().is_some(),
            "среда из сценария обязана доехать до SimNet — иначе прогон молча \
             идёт по модели с бесконечной ёмкостью"
        );
    }

    #[test]
    fn override_must_reference_existing_edge() {
        let mut s = base_scenario();
        // (0,2) отсутствует в Line-3.
        s.link_overrides.push(LinkOverride {
            a: n(0),
            b: n(2),
            link: LinkModel::ideal(),
        });
        assert!(matches!(
            s.validate(),
            Err(ScenarioError::OverrideUnknownEdge { .. })
        ));
    }

    #[test]
    fn duplicate_override_rejected_even_reversed() {
        let mut s = base_scenario();
        s.link_overrides.push(LinkOverride {
            a: n(0),
            b: n(1),
            link: LinkModel::ideal(),
        });
        s.link_overrides.push(LinkOverride {
            a: n(1),
            b: n(0),
            link: LinkModel::ideal(),
        });
        assert!(matches!(
            s.validate(),
            Err(ScenarioError::DuplicateOverride { .. })
        ));
    }

    #[test]
    fn workload_validation_catches_bad_pairs() {
        let mut s = base_scenario();
        s.workload = Workload::Uniform {
            warmup_ms: 0,
            period_ms: 100,
            payload_bytes: 32,
            pairs: PairSelection::Fixed(vec![(n(0), n(0))]),
        };
        assert!(matches!(
            s.validate(),
            Err(ScenarioError::InvalidWorkload { .. })
        ));
        s.workload = Workload::Uniform {
            warmup_ms: 0,
            period_ms: 0,
            payload_bytes: 32,
            pairs: PairSelection::RandomPairs,
        };
        assert!(matches!(
            s.validate(),
            Err(ScenarioError::InvalidWorkload { .. })
        ));
    }
}
