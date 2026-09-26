// SPDX-License-Identifier: Apache-2.0
//! `min-sim` — SIM-1: детерминированный протокол-симулятор для Min.
//!
//! [`SimInterface`] реализует `min_transport::Transport` поверх [`SimNet`] —
//! подставляется в `min_node::node_loop::<T: Transport>` один-в-один вместо
//! `ServerHandle`/`AutoInterfaceHandle`, без единой правки `min-node`/`min-transport`.
//!
//! ## Виртуальное время
//!
//! Делегируется tokio: тесты-потребители должны использовать
//! `#[tokio::test(start_paused = true)]` **без** `flavor = "multi_thread"`
//! (current-thread runtime — детерминизм симулятора требует единственного
//! потока планирования; multi-thread даёт недетерминированный порядок
//! пробуждения задач). [`VirtualClock`] лишь читает paused
//! `tokio::time::Instant`; доставка пакетов в [`SimNet`] использует
//! `tokio::time::sleep` напрямую под тем же paused-clock.
//!
//! S1b: mono/wall-часы самого `min-node` инжектируются через
//! `min_node::Clock` (Virtual = paused tokio-time) — время в симуляции
//! виртуально целиком.
//!
//! **Инвариант блокирующей работы (SIM-2 P0.5, доказан
//! `tests/clock_hazard.rs`):** любая блокирующая операция на пути узла обязана
//! идти через `tokio::task::spawn_blocking`. Незавершённые `spawn_blocking`
//! tokio учитывает и часы при них не перематывает (прыжок ровно 0), а вот
//! пробуждение от сырого `std::thread::spawn` рантайм за работу не считает —
//! часы уезжают на ближайший дедлайн (в контроле — час) и **все задержки
//! прогона становятся вымыслом молча**. Масштаб риск не усиливает: чем больше
//! узлов, тем реже рантайм простаивает. Проба 2026-08-06 подтвердила «прыжок
//! 0» уже не на одном ожидании, а на ~24 000 стыков блокирующих работ при
//! единственном дедлайне в час — ровно 0 нс утечки.
//!
//! ## Хвостовые задержки публиковать нельзя (`SIM-GATE-LOAD-SENSITIVITY`)
//!
//! И это НЕ про часы: на 132 прогонах при фиксированном seed'е `p95` гуляет
//! 6.3–48.4 с, а ось нагрузки машины не даёт ничего (2×2 на 72 прогонах,
//! `p = 0.97`). Причина в том, что `p95` сидит на 30-секундной стене
//! `PQ_BUNDLE_PULL_TTL`, и по какую её сторону упадёт перцентиль, решает
//! счётчик `node.pq_pull_timeout_handshake` (0..5 при том же seed'е —
//! следствие потолка детерминизма ниже). **Публиковать надо счётчик, а не
//! перцентиль на ступеньке.** `p50` (39 мс во всех 132 прогонах), доставка и
//! занятость эфира этим не затронуты — они мимо стены. Подробности и прибор —
//! `tests/clock_hazard.rs`.
//!
//! **Подтверждено вторым прибором 2026-08-23** (180 прогонов campaign-харнессом,
//! точка `capacity_gate` `nodes=5, Random`, две руки с контрфактом: тихо
//! `-c 4-11 --jobs 1` против нагрузки `-c 4,5 --jobs 3`):
//!
//! - доставка `mean = 0.9944`, **`sd = 0.0041`** (внутри seed'а 0.0035..0.0045),
//!   `min = 0.9800` из ста восьмидесяти, `max = 1.0000`;
//! - **нагрузка не даёт ничего**: медиана руки L даже чуть выше руки Q
//!   (0.9950 против 0.9933) — то есть эффект отсутствует в измеримом виде, а
//!   не «слабый». Совпадает с `p = 0.97` по той же оси, снятым независимо;
//! - `0/30` троек ниже пола 0.90 в каждой руке ⇒ частота ниже 0.1; более
//!   редкое этой выборкой не проверялось;
//! - **пол 0.90 отстоит от типичного на 23 σ** — от шума он далеко, краснеть
//!   без регресса не будет.
//!
//! Отсюда: **число «доставка 0.887 под нагрузкой», четыре месяца стоявшее
//! во внутреннем бэклоге как P1, недостижимо** — оно на 26 σ ниже измеренного среднего
//! и на 0.093 ниже худшего из 180 прогонов. База той же записи (0.990)
//! подтверждается точно (1.1 σ). Откуда взялось 0.887 — **осталось
//! неизвестным**; условий того замера в записи не было, и подменять их
//! догадкой не стали.
//!
//! Границы замера: campaign-харнесс (гейтом те же нули сняты отдельно, 0/10
//! в тишине и 0/10 под `-c 0,1`), только точка `nodes=5`, debug. Точки
//! `(15, Random)` и `(15, Repeating)` не проверялись — их полы 0.85 и 0.65 к
//! спорному числу отношения не имеют. `topology.mean_degree = 4.0` ровно во
//! всех 180 прогонах (`full_mesh` при `nodes=5`), поэтому находка о смещении
//! малых seed'ов с `ble_sparse` сюда не переносится.
//!
//! ## Потолок детерминизма (SIM-DET-RNG — зафиксировано, не чинится)
//!
//! Остаточная недетерминированность прогонов — **не часы**:
//! - крипто-слой узла тянет `OsRng` (nonce/эфемерные ключи; red-line —
//!   не сидируется) ⇒ байты и длины пакетов меняются между прогонами;
//! - порядок итерации `HashMap` в `min-node` меняет порядок отправки
//!   ⇒ seeded loss-поток [`SimNet`] бьёт по разным пакетам.
//!
//! Гарантии, закреплённые determinism-тестами
//! (`tests/topology_sim.rs::same_seed_same_send_plan`): под loss
//! детерминирован **план отправок** — последовательность пар
//! `(отправитель, адресат)`, которую выбирает workload-RNG; на loss-free
//! сцене стабильны `sent` и доставка. Бит-экзактность трейсов не обещается.
//! Полный byte-детерминизм потребовал бы сидируемого RNG в крипто-пути — за
//! периметром симулятора.
//!
//! ⚠️ **`SIM-LOSS-FREE-RUNS-ARE-NOT-IDENTICAL`: «loss-free прогоны идентичны
//! полностью» — снято, было ложью.** Замер 2026-08-31: девять прогонов
//! (`tcp_lan`, `loss_p = 0.0`, full_mesh 4, seed 7) дают одинаковые
//! `sent`/`delivered`/`lost`/`p50`/`p95`, но `transport.bytes_on_wire` —
//! **два разных значения** (509429 ×7, 514490 ×2, разброс 0.99%), а
//! `transport.delivered` — 1613/1616, то есть частота расхождения 2 из 9.
//! Тест, который эту гарантию «закреплял», сравнивал пару
//! `(sent, delivered)` — обе половины на loss-free сцене приколочены, и
//! ложное утверждение он поймать не мог. Байты сторожатся теперь ПОЛОСОЙ
//! (`BYTES_ON_WIRE_SPREAD_CEIL`), а не равенством.
//!
//! ⚠️ **`SIM-SENT-IS-ARITHMETIC-NOT-EVIDENCE`: `sent` свидетельством о
//! детерминизме не является.** `sent` инкрементируется ровно раз за итерацию
//! цикла с фиксированным `period_ms`, то есть `sent = duration_ms /
//! period_ms` при любом RNG: RNG выбирает, КТО шлёт, а не СКОЛЬКО. Замер:
//! `ble_crowd`, seeds 1/2/3 × 2 повтора — `sent = 300` во всех шести
//! (`300000/1000`). Контрфакт «`seed_from_u64` → `from_entropy`» оставил бы
//! прежний assert зелёным; новая рука на том же контрфакте краснеет
//! (проверено 2026-09-01).
//!
//! **Следствие для ПРИЁМКИ любых правок (2026-08-23).** Раз порядок отправки
//! недетерминирован по построению и объявлен неустранимым, то **любая правка,
//! чья приёмка формулируется как «прогоны стали совпадать» или «разброс
//! исчез», недостижима — независимо от того, что она правит.** Приёмка обязана
//! опираться на **счётчик механизма**, а не на воспроизводимость прогона.
//!
//! Это тот же принцип, что и в разделе про стену выше («публиковать надо
//! счётчик, а не перцентиль на ступеньке»), только применённый к правкам, а
//! не к публикации чисел. Конкретный случай, на котором он проверен:
//! гипотеза «инлайнить `spawn_blocking` под `virtual_paused`, чтобы убрать
//! зависимость порядка от планировщика ОС» — правка убрала бы ОДИН источник
//! из двух, оставив `HashMap`-порядок, то есть её приёмку («стало
//! детерминированно») построить нечем. Правка не делалась;
//! разбор ведётся внутренне под именем `SIM-GATE-LOAD-SENSITIVITY`.
//!
//! ## Scope
//!
//! **SIM-1 (S1–S5):** топологии line/ring/star/mesh/граф + per-edge
//! [`LinkOverride`]; harness ([`harness::spawn_scenario`]) — N реальных
//! `node_loop` поверх одного [`SimNet`]; workload ([`Workload::Uniform`]) с
//! e2e-метриками ([`LatencyStats`]); радио-модель (пресеты, [`geo`],
//! BLE-фрагментация, schedule); TOML-runner (`examples/run_scenario.rs`) с
//! контрактом [`trace`] (`summary.json` + `trace.ndjson`); web-вьюер и
//! sweep-аналитика — `viz/` в корне репо (standalone, вне workspace).
//!
//! **SIM-2 (P0–P2): инструмент ёмкости.** Наблюдаемость (классы передач,
//! per-node счётчики, атрибуция недоставки) → модель ОБЩЕЙ СРЕДЫ
//! ([`medium`]: эфирное время, CSMA, коллизии у получателя, half-duplex,
//! очередь передатчика) → инструменты сравнения:
//!
//! - [`campaign`] + `examples/run_campaign.rs` — многосидовая кампания с
//!   развёрткой параметра; печатает медиану И разброс. **Одиночный прогон
//!   выводом не является:** `OsRng` в крипто-слое (red-line) даёт разброс
//!   доставки в единицы процентов, то есть порядка типичной дельты правки.
//! - [`RateScaling`] — `period_ms` на сеть либо на участника: без этого
//!   большие толпы меряются при нагрузке, заниженной в N раз.
//! - [`geo::Layout`] — генератор плотности (толпа задаётся радиусом, а не
//!   списком координат), сцена зависит от seed'а.
//! - `tests/capacity_gate.rs` — пол кривой ёмкости в тесте.
//!
//! Что этим уже найдено: `SIM-FIND-10` (relay `LinkProof`/`Data`/`Proof`
//! без подавления дублей ⇒ широковещательный шторм в меше с циклами) и
//! `SIM-FIND-11` (31-фрагментный announce схлопывает радиус визитки до
//! ~4.7 м и даёт хвост p95 в десятки секунд). Детали — в шапках
//! `scenarios/ble_crowd.toml` и `scenarios/ble_sparse.toml`.

pub mod campaign;
mod clock;
pub(crate) mod geo;
pub(crate) mod harness;
mod interface;
mod link;
pub(crate) mod medium;
mod net;
mod presets;
mod report;
pub mod runner;
mod scenario;
pub(crate) mod scenario_file;
pub mod trace;

pub use campaign::{Aggregate, CampaignJson, CampaignPoint, SeedRun, CAMPAIGN_SCHEMA_VERSION};
pub use clock::{VirtualClock, VIRTUAL_CLOCK_TICK_US};
pub use geo::{derive_link, topology_from_positions, DeriveLink, Position, RadioProfile};
pub use harness::{
    plain_send_lxmf, spawn_scenario, SimNodeHandle, SimRun, SpawnArgs, SIM_WALL_EPOCH_MS,
};
pub use interface::SimInterface;
pub use link::{LinkModel, LossModel, MtuPolicy};
pub use medium::{MediumModel, MediumReport};
pub use net::{NodeId, SimNet};
pub use presets::{BLE_FRAG_HEADER, BLE_MTU, LORA_MTU, SLIM_ANNOUNCE_WIRE_BYTES};
pub use report::{LatencyStats, RunReport, SimReport, WorkloadReport};
pub use runner::{run_once, RunOnce, RunOnceArgs, TraceLevel};
pub use scenario::{
    KnownPeer, LinkOverride, PairSelection, PropagationNodeRole, PropagationRoles, RateScaling,
    Scenario, ScenarioError, ScheduledAction, ScheduledEvent, Topology, Workload,
    DEFAULT_CLOCK_STEP_MS, DEFAULT_DELIVERY_IS_METRIC,
};
pub use scenario_file::{
    load_scenario_str, load_scenario_value, set_toml_path, LoadedScenario, ScenarioFileError,
    SCENARIO_SCHEMA_VERSION,
};
pub use trace::{
    PktClass, PktCtx, PktOutcome, SummaryJson, TraceEvent, TraceRecord, TraceSink,
    TransportSummary, SCHEMA_VERSION,
};
