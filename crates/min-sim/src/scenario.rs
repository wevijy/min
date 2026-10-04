// SPDX-License-Identifier: Apache-2.0
//! `Scenario` — RORO-дескриптор одного прогона симулятора.

use std::collections::{HashMap, HashSet};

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

/// SIM-2 P2 S2: к чему отнесён `period_ms` — ко всей сети или к узлу.
///
/// До S2 выбора не было: поток сообщений был фиксирован на сеть, сколько бы
/// в ней ни было участников. Для вопросов ёмкости это искажает сразу два
/// числа — нагрузка при большом N занижена в N раз, а доля announce в эфире
/// растёт «сама собой», потому что растёт только служебный трафик.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RateScaling {
    /// `period_ms` — интервал между отправками во всей сети (поведение
    /// SIM-1; дефолт ради сопоставимости со старыми прогонами).
    #[default]
    PerNetwork,
    /// `period_ms` — интервал отправок КАЖДОГО участника: сетевой интервал
    /// равен `period_ms / nodes`. Нагрузка масштабируется с людьми, как в
    /// жизни.
    PerNode,
}

impl RateScaling {
    /// Сетевой интервал между отправками при данном числе узлов.
    /// Не опускается ниже 1 мс: нулевой период — бесконечный цикл отправок
    /// в виртуальном времени, которое при этом не движется.
    pub fn network_period_ms(&self, period_ms: u64, nodes: u32) -> u64 {
        match self {
            RateScaling::PerNetwork => period_ms.max(1),
            RateScaling::PerNode => (period_ms / nodes.max(1) as u64).max(1),
        }
    }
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
        /// Период между отправками, мс (> 0). Трактовка — [`RateScaling`].
        period_ms: u64,
        /// Полный размер payload'а (маркер + padding); маркер длиннее —
        /// payload равен маркеру.
        payload_bytes: usize,
        pairs: PairSelection,
        /// К чему отнесён `period_ms` (S2).
        rate: RateScaling,
    },
}

/// Событие расписания (S3): исполняется харнесом в виртуальное время
/// `at_ms` от старта прогона. Ключ к сценариям offline/store-and-forward.
#[derive(Debug, Clone)]
pub struct ScheduledEvent {
    pub at_ms: u64,
    pub action: ScheduledAction,
}

/// Действие в момент [`ScheduledEvent::at_ms`].
///
/// Прежде звалось `NetAction` и было только про сеть. `MeetOverAir` вывел
/// расписание за эти рамки — это команда УЗЛУ, а не правка топологии; имя
/// переименовано, чтобы не врало, а компилятор перечислил сайты.
/// Список один и сортируется целиком: порядок «подняли ребро → познакомились
/// → развели» существует только внутри одной шкалы, и разносить его по двум
/// расписаниям значило бы гадать о чередовании.
#[derive(Debug, Clone)]
pub enum ScheduledAction {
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
    /// `SIM-MEET-OVER-AIR`: узел `who` знакомится с `peer` **по эфиру** —
    /// `NodeCommand::RequestPqBundle`, то есть подтяжка PQ-бандла Link'ом у
    /// присутствующего пира (часть А, следом часть Б с пре-ключом).
    ///
    /// Это единственный способ дать узлу пре-ключ пира БЕЗ засева
    /// `known_peers` и БЕЗ поднятия MLS-сессии: `resume_send_after_bundle`
    /// поднимает сессию только под ждущую отправку, а её здесь нет. Разница
    /// принципиальна для офлайн-плеча — конверт заваривается лишь тогда, когда
    /// адресат `!is_established` в момент истечения `SECURE_SEND_ESTABLISH_TTL`.
    MeetOverAir { who: NodeId, peer: NodeId },
    /// `SIM-GROUP-SCENE`: узел `owner` создаёт MLS-группу и зовёт `members`.
    ///
    /// Одна команда `NodeCommand::CreateGroup` запускает всю цепочку
    /// знакомства группы: `min:kp_req` каждому приглашённому → его
    /// `min:kp_resp` → `add_member` → Welcome новому и Commit остальным.
    /// До этого в симуляторе не исполнялся ни один из этих механизмов —
    /// не потому, что сцену забыли, а потому что расписание не умело
    /// говорить узлу «создай группу».
    GroupCreate {
        owner: NodeId,
        members: Vec<NodeId>,
        name: String,
    },
    /// `SIM-GROUP-SCENE`: `who` шлёт сообщение в свою группу.
    ///
    /// Группа берётся из события `GroupCreated`, которое харнес запоминает
    /// на лету: идентификатор рождается внутри узла, и снаружи его иначе не
    /// узнать. Если к моменту действия группы ещё нет (приглашение не
    /// сошлось), действие **пропускается молча** — это состояние сцены, а не
    /// ошибка расписания, и видно оно по нулю в счётчиках, а не по панике.
    GroupSend { who: NodeId, payload_bytes: usize },
    /// TASK-170 (р): `who`, an admin of its group, gives `target` the role
    /// `role` (`Role::to_u8`). The node commits and fans the Commit out to
    /// the remaining members, so this is how a schedule moves the epoch.
    /// Skipped silently when `who` holds no group yet, as `GroupSend` is.
    GroupRole {
        who: NodeId,
        target: NodeId,
        role: u8,
    },
    /// `SIM-OPPORTUNISTIC-SCENE`: `who` шлёт 1-1 сообщение узлу `to` в
    /// назначенный момент.
    ///
    /// Отличие от [`Workload`] принципиально и ради него действие и заводится:
    /// workload шлёт периодически и начинает, когда путь уже сошёлся, поэтому
    /// продакшн всегда успевает поднять Link и едет secure-путём. Одиночная
    /// отправка В МОМЕНТ, когда пути ещё нет, попадает в `PathWaiter`, и
    /// доставку потом доделывает `resume_pending_send` — а он собирает
    /// **opportunistic** пакет (под парой, `pair_send::seal_for_peer`; адресован
    /// destination'у, не `link_id`). Другого способа исполнить этот путь
    /// сценой нет: во всех 27 прежних сценах он давал ноль.
    Send {
        who: NodeId,
        to: NodeId,
        payload_bytes: usize,
    },
    /// TASK-170 acceptance: the node's store locks (`NodeCommand::DekLock`),
    /// as the app locks it in the background. What the node takes while
    /// locked lives only in its memory.
    NodeLock { id: NodeId },
    /// The store opens again under the scene's DEK (`NodeCommand::DekUnlock`).
    NodeUnlock { id: NodeId },
    /// The node's loop stops and starts again on the same store file and
    /// identity, unlocked — as the app starts only unlocked. What it held
    /// only in memory is gone, and so is what was in flight to it.
    /// `forget_pairs`: the pair sidecar is deleted before the start — the
    /// store lost its pairs. `forget_prekeys`: the own prekey sidecar is
    /// deleted too — the node lost its slots and issues a fresh epoch.
    /// TASK-170 (м′): `backup_prekeys` copies the own prekey sidecar aside
    /// once the loop stopped, before anything is deleted; `restore_prekeys`
    /// puts that copy back — the node restored from a backup of its slots.
    NodeRestart {
        id: NodeId,
        forget_pairs: bool,
        forget_prekeys: bool,
        backup_prekeys: bool,
        restore_prekeys: bool,
    },
    /// TASK-170 (м″): the node's wall clock reads `wall_shift_ms` off the
    /// scene's from now on (negative — behind), as a phone's clock set wrong
    /// or put right; its monotonic time is untouched. A shift at 0 is the
    /// clock the node starts with.
    ClockShift { id: NodeId, wall_shift_ms: i64 },
}

/// PKT-F9b: роли LXMF-propagation в сцене.
///
/// До неё симулятор propagation-ноды не знал вовсе: харнес ставил всем узлам
/// `my_propagation_dest = None`, а `propagation.node_dest_hex` не задавал
/// никто — то есть офлайн-плечо (заливка на ноду, доставка с ноды,
/// delete-on-proof) не было представлено в сцене ни разу.
///
/// `PROP-PEER-SYNC-INSTRUMENT`: нод может быть несколько, у каждой свои клиенты
/// и пиры. Прежняя форма (одна нода, без пиров) — частный случай
/// [`PropagationRoles::single`], и старые сцены загружаются в него.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropagationRoles {
    /// Ноды-хранилища сцены в порядке файла. Порядок значим: рука
    /// `peering = "one_sided"` оставляет пиров только ПЕРВОЙ.
    pub nodes: Vec<PropagationNodeRole>,
}

/// Одна propagation-нода сцены.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropagationNodeRole {
    /// Узел получает `my_propagation_dest = lxmf.propagation` и
    /// `config.propagation.enabled`.
    pub node: NodeId,
    /// Узлы-клиенты: им в конфиг прописывается `propagation.node_dest_hex`
    /// ноды (адрес известен только харнесу — identity генерируются на месте).
    pub clients: Vec<NodeId>,
    /// Соседние ноды, с которыми нода синхронизирует очередь: харнес пишет их
    /// адреса `lxmf.propagation` в `config.propagation.peers`. Рычаг `peering`
    /// уже применён загрузчиком — здесь лежит то, что получит узел.
    pub peers: Vec<NodeId>,
}

impl PropagationRoles {
    /// Одна нода без пиров — вся форма сцены до `PROP-PEER-SYNC-INSTRUMENT`.
    pub fn single(node: NodeId, clients: Vec<NodeId>) -> Self {
        Self {
            nodes: vec![PropagationNodeRole {
                node,
                clients,
                peers: Vec::new(),
            }],
        }
    }

    /// Роль узла `id`, если он нода-хранилище.
    pub fn role_of(&self, id: NodeId) -> Option<&PropagationNodeRole> {
        self.nodes.iter().find(|r| r.node == id)
    }

    /// Нода, клиентом которой назначен `client`.
    pub fn node_serving(&self, client: NodeId) -> Option<NodeId> {
        self.nodes
            .iter()
            .find(|r| r.clients.contains(&client))
            .map(|r| r.node)
    }
}

/// PKT-F9b: направленное знакомство «узел `who` знает узел `peer`» — запись
/// адресной книги, засеиваемая в store ДО старта узла.
///
/// Моделирует состояние после **прежнего контакта**: hybrid-identity пира
/// (проверяемая, S8c) + его статический ML-KEM пре-ключ, как после подтяжки
/// PQ-бандла (`ANNOUNCE-A5`: в announce пре-ключа больше нет, единственный
/// источник — бандл, а он требует, чтобы пир был онлайн). Без этого офлайн-
/// плечо недостижимо по построению: `try_pq_offline_propagation` требует
/// пре-ключ адресата, а получить его у отсутствующего адресата неоткуда.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownPeer {
    pub who: NodeId,
    pub peer: NodeId,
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
    #[error("propagation ссылается на узел {node:?} вне диапазона 0..{nodes}")]
    PropagationOutOfRange { node: NodeId, nodes: u32 },
    #[error("propagation: узел {node:?} одновременно нода и её клиент")]
    PropagationNodeIsItsOwnClient { node: NodeId },
    #[error("propagation: в сцене нет ни одной ноды")]
    PropagationNoNodes,
    #[error("propagation: узел {node:?} объявлен нодой дважды")]
    PropagationDuplicateNode { node: NodeId },
    #[error("propagation: клиент {client:?} назначен двум нодам — node_dest_hex у узла один")]
    PropagationClientOfTwoNodes { client: NodeId },
    #[error("propagation: пир {peer:?} ноды {node:?} сам не нода")]
    PropagationPeerIsNotANode { node: NodeId, peer: NodeId },
    #[error("propagation: нода {node:?} — свой собственный пир")]
    PropagationNodeIsItsOwnPeer { node: NodeId },
    #[error("known_peers ссылается на узел {node:?} вне диапазона 0..{nodes}")]
    KnownPeerOutOfRange { node: NodeId, nodes: u32 },
    #[error("known_peers: узел {node:?} «знакомится» сам с собой")]
    KnownPeerSelf { node: NodeId },
}

/// `SIM-GATE-LOAD-SENSITIVITY`: метроном по умолчанию **выключен** — замер
/// 2026-08-06 не нашёл, что ему чинить (см. [`Scenario::clock_step_ms`]).
/// Ноль здесь означает «прибор ведёт себя ровно как до слайса», то есть числа
/// остаются сопоставимыми со всей прежней историей замеров.
pub const DEFAULT_CLOCK_STEP_MS: u64 = 0;

/// `SIM-PROBE-NOT-A-RELIABILITY-SCENE`: по умолчанию доставка — метрика.
/// Ложь ставят только зонды, где ноль доставки заложен постановкой.
pub const DEFAULT_DELIVERY_IS_METRIC: bool = true;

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
    /// PKT-F9b: роли propagation. `None` — сцена без propagation-ноды
    /// (поведение до PKT-F9b и контрфакт-рука любой propagation-сцены).
    pub propagation: Option<PropagationRoles>,
    /// PKT-F9b: предварительные знакомства (см. [`KnownPeer`]).
    pub known_peers: Vec<KnownPeer>,
    /// `SIM-GATE-LOAD-SENSITIVITY`: шаг, которым ограничивается
    /// **авто-перемотка** paused-часов, мс. `0` (дефолт) — не ограничивать.
    ///
    /// **Это рычаг измеренного ОТРИЦАТЕЛЬНОГО результата, а не действующий
    /// механизм.** Подозрение было: под `start_paused` часы двигает сам
    /// рантайм, когда сочтёт себя простаивающим, и прыгает СРАЗУ на ближайший
    /// дедлайн; решение «простаиваю» читает счётчик живых `spawn_blocking`
    /// (`Clock::can_auto_advance`), а тот гонится с планировщиком ОС — значит
    /// проигрыш гонки стоит целого прыжка. Метроном (задача, спящая по
    /// `clock_step_ms`) держит ближайший дедлайн не дальше шага и цену гонки
    /// ограничивает шагом; сетку таймеров он при этом не трогает, у tokio она
    /// и так миллисекундная (`TimeSource::deadline_to_tick` округляет вверх
    /// до мс).
    ///
    /// Замер 2026-08-06, `ble_crowd` N=5, seed'ы 1..3, 2×2 (метроном ×
    /// нагрузка), 72 прогона одним бинарём: **разница неразличима** — прогонов
    /// с `p95` ниже 30-секундной стены 2/18 против 2/18 в тишине и 1/18 против
    /// 1/18 под нагрузкой, максимальное отклонение `p95` 14.5 с в обеих руках.
    /// Прямая проба (`tests/clock_hazard.rs`) объясняет почему: перемотки через
    /// незавершённую блокирующую работу нет вовсе, 0 нс на ~24 000 стыков.
    ///
    /// Оставлен рычагом, чтобы вопрос перепроверялся одной командой
    /// (`--set clock_step_ms=1`), а не переписыванием прибора. Цена включения —
    /// +5% реального времени прогона и несопоставимость с прежними замерами.
    pub clock_step_ms: u64,
    /// `SIM-PROBE-NOT-A-RELIABILITY-SCENE`: считать ли доставку осмысленной
    /// метрикой этой сцены. `false` — сцена измеряет что-то другое, и её
    /// `delivery_ratio` читать нельзя.
    ///
    /// **Зачем флаг, а не «просто знать».** `scale_probe_ring` даёт доставку
    /// **0.000 по постановке**: 400 узлов в кольце, ~100 хопов при бюджете
    /// 120 с — сообщение физически не успевает, и не должно. Сцена меряет
    /// CPU и память под флудом, а не надёжность. Но в сводке кампании её
    /// ноль стоит в той же колонке, что и настоящая доставка остальных сцен,
    /// и читается как провал сети. Это тот же класс, что «ноль без
    /// различителя»: значение есть, а means-у него нет, и по нему делают
    /// вывод.
    ///
    /// Флаг ставится в сценарии (`delivery_is_metric = false`), а не
    /// выводится из имени: имя завтра поменяют, а постановка останется.
    pub delivery_is_metric: bool,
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
            propagation: None,
            known_peers: Vec::new(),
            clock_step_ms: DEFAULT_CLOCK_STEP_MS,
            delivery_is_metric: DEFAULT_DELIVERY_IS_METRIC,
        }
    }
}

impl Scenario {
    /// Nodes whose store is a file under the scene's DEK, so that it can
    /// lock, unlock and outlive a restart: the ones those actions name. The
    /// rest keep an in-memory store, and their runs stay as they were.
    pub fn durable_nodes(&self) -> HashSet<NodeId> {
        self.schedule
            .iter()
            .filter_map(|ev| match ev.action {
                ScheduledAction::NodeLock { id }
                | ScheduledAction::NodeUnlock { id }
                | ScheduledAction::NodeRestart { id, .. } => Some(id),
                _ => None,
            })
            .collect()
    }

    /// Nodes whose wall clock the scene moves (`clock_shift`), each with the
    /// shift it starts with: the one scheduled at 0, else on time. The rest
    /// keep the scene's clock as it was.
    pub fn clock_shifts_at_start(&self) -> HashMap<NodeId, i64> {
        let mut shifts = HashMap::new();
        for ev in &self.schedule {
            if let ScheduledAction::ClockShift { id, wall_shift_ms } = ev.action {
                let start = shifts.entry(id).or_insert(0);
                if ev.at_ms == 0 {
                    *start = wall_shift_ms;
                }
            }
        }
        shifts
    }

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
                ScheduledAction::LinkUp { a, b, .. } | ScheduledAction::LinkDown { a, b } => {
                    check(*a)?;
                    check(*b)?;
                    if a == b {
                        return Err(ScenarioError::SelfLoop { node: *a });
                    }
                }
                ScheduledAction::NodeOffline { id }
                | ScheduledAction::NodeOnline { id }
                | ScheduledAction::NodeLock { id }
                | ScheduledAction::NodeUnlock { id }
                | ScheduledAction::NodeRestart { id, .. }
                | ScheduledAction::ClockShift { id, .. } => check(*id)?,
                // Знакомство с самим собой — та же ошибка формы, что петля
                // ребра: узел уже знает себя, а подтяжка ушла бы по своему же
                // адресу. Ловим здесь, а не в узле: сцена не должна доходить
                // до прогона, чтобы это выяснилось.
                ScheduledAction::MeetOverAir { who, peer } => {
                    check(*who)?;
                    check(*peer)?;
                    if who == peer {
                        return Err(ScenarioError::SelfLoop { node: *who });
                    }
                }
                // Владелец в списке приглашённых — та же ошибка формы: узел
                // приглашал бы сам себя, и `kp_req` ушёл бы по своему адресу.
                ScheduledAction::GroupCreate { owner, members, .. } => {
                    check(*owner)?;
                    for m in members {
                        check(*m)?;
                        if m == owner {
                            return Err(ScenarioError::SelfLoop { node: *owner });
                        }
                    }
                }
                ScheduledAction::GroupSend { who, .. } => check(*who)?,
                ScheduledAction::GroupRole { who, target, .. } => {
                    check(*who)?;
                    check(*target)?;
                    if who == target {
                        return Err(ScenarioError::SelfLoop { node: *who });
                    }
                }
                ScheduledAction::Send { who, to, .. } => {
                    check(*who)?;
                    check(*to)?;
                    if who == to {
                        return Err(ScenarioError::SelfLoop { node: *who });
                    }
                }
            }
        }
        if let Some(roles) = &self.propagation {
            let check = |n: NodeId| -> Result<(), ScenarioError> {
                if n.0 >= self.nodes {
                    return Err(ScenarioError::PropagationOutOfRange {
                        node: n,
                        nodes: self.nodes,
                    });
                }
                Ok(())
            };
            if roles.nodes.is_empty() {
                return Err(ScenarioError::PropagationNoNodes);
            }
            let mut seen_nodes: Vec<NodeId> = Vec::new();
            let mut seen_clients: Vec<NodeId> = Vec::new();
            for role in &roles.nodes {
                check(role.node)?;
                if seen_nodes.contains(&role.node) {
                    return Err(ScenarioError::PropagationDuplicateNode { node: role.node });
                }
                seen_nodes.push(role.node);
                for c in &role.clients {
                    check(*c)?;
                    // Узел не может заливать сам себе: `drive_pending_path` и
                    // secure-flush такой node_dest отфильтровывают (анти-цикл),
                    // то есть сцена молча измеряла бы не то, что описана.
                    if *c == role.node {
                        return Err(ScenarioError::PropagationNodeIsItsOwnClient { node: *c });
                    }
                    // У узла одна `node_dest_hex`: второй ноде клиент молча
                    // достался бы или не достался — в зависимости от порядка.
                    if seen_clients.contains(c) {
                        return Err(ScenarioError::PropagationClientOfTwoNodes { client: *c });
                    }
                    seen_clients.push(*c);
                }
            }
            for role in &roles.nodes {
                for p in &role.peers {
                    check(*p)?;
                    if *p == role.node {
                        return Err(ScenarioError::PropagationNodeIsItsOwnPeer { node: role.node });
                    }
                    // Адрес пира — `lxmf.propagation`, а он есть только у ноды:
                    // пир-не-нода дал бы пустую строку конфига и руку, которая
                    // ничего не исполняет.
                    if roles.role_of(*p).is_none() {
                        return Err(ScenarioError::PropagationPeerIsNotANode {
                            node: role.node,
                            peer: *p,
                        });
                    }
                }
            }
        }
        for kp in &self.known_peers {
            for n in [kp.who, kp.peer] {
                if n.0 >= self.nodes {
                    return Err(ScenarioError::KnownPeerOutOfRange {
                        node: n,
                        nodes: self.nodes,
                    });
                }
            }
            if kp.who == kp.peer {
                return Err(ScenarioError::KnownPeerSelf { node: kp.who });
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
            propagation: None,
            known_peers: Vec::new(),
            clock_step_ms: DEFAULT_CLOCK_STEP_MS,
            delivery_is_metric: DEFAULT_DELIVERY_IS_METRIC,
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
            rate: RateScaling::PerNetwork,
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
            rate: RateScaling::PerNetwork,
        };
        assert!(matches!(
            s.validate(),
            Err(ScenarioError::InvalidWorkload { .. })
        ));
    }

    /// S2: нагрузка на узел обязана расти с числом участников — иначе
    /// большие N меряют сеть, в которой люди молчат.
    #[test]
    fn per_node_rate_scales_network_period_with_nodes() {
        let per_net = RateScaling::PerNetwork;
        let per_node = RateScaling::PerNode;
        assert_eq!(per_net.network_period_ms(1_000, 80), 1_000);
        assert_eq!(per_node.network_period_ms(1_000, 1), 1_000);
        assert_eq!(per_node.network_period_ms(1_000, 10), 100);
        assert_eq!(per_node.network_period_ms(1_000, 80), 12);
        // Пол в 1 мс: иначе цикл отправок не даёт виртуальному времени идти.
        assert_eq!(per_node.network_period_ms(10, 4_000), 1);
        assert_eq!(per_net.network_period_ms(0, 4), 1);
    }
}
