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
//! ## Потолок детерминизма (SIM-DET-RNG — зафиксировано, не чинится)
//!
//! Остаточная недетерминированность прогонов — **не часы**:
//! - крипто-слой узла тянет `OsRng` (nonce/эфемерные ключи; red-line —
//!   не сидируется) ⇒ байты и длины пакетов меняются между прогонами;
//! - порядок итерации `HashMap` в `min-node` меняет порядок отправки
//!   ⇒ seeded loss-поток [`SimNet`] бьёт по разным пакетам.
//!
//! Гарантии, закреплённые determinism-тестами: под loss детерминирован
//! `sent`; loss-free прогоны идентичны полностью. Метрики стабильны,
//! бит-экзактность трейсов не обещается. Полный byte-детерминизм
//! потребовал бы сидируемого RNG в крипто-пути — за периметром симулятора.
//!
//! ## Scope (S1–S5 закрыты)
//!
//! Топологии line/ring/star/mesh/граф + per-edge [`LinkOverride`]; harness
//! ([`harness::spawn_scenario`]) — N реальных `node_loop` поверх одного
//! [`SimNet`]; workload ([`Workload::Uniform`]) с e2e-метриками
//! ([`LatencyStats`]); радио-модель (пресеты, [`geo`], BLE-фрагментация,
//! schedule); TOML-runner (`examples/run_scenario.rs`) с контрактом
//! [`trace`] (`summary.json` + `trace.ndjson`, schema v1); web-вьюер и
//! sweep-аналитика — `viz/` в корне репо (standalone, вне workspace).

mod clock;
pub mod geo;
pub mod harness;
mod interface;
mod link;
mod net;
mod presets;
mod report;
mod scenario;
pub mod scenario_file;
pub mod trace;

pub use clock::VirtualClock;
pub use geo::{derive_link, topology_from_positions, DeriveLink, Position, RadioProfile};
pub use harness::{
    plain_send_lxmf, spawn_scenario, SimNodeHandle, SimRun, SpawnArgs, SIM_WALL_EPOCH_MS,
};
pub use interface::SimInterface;
pub use link::{LinkModel, LossModel, MtuPolicy};
pub use net::{NodeId, SimNet};
pub use presets::{BLE_FRAG_HEADER, BLE_MTU, LORA_MTU};
pub use report::{LatencyStats, RunReport, SimReport, WorkloadReport};
pub use scenario::{
    LinkOverride, NetAction, PairSelection, Scenario, ScenarioError, ScheduledEvent, Topology,
    Workload,
};
pub use scenario_file::{
    load_scenario_str, load_scenario_value, set_toml_path, LoadedScenario, ScenarioFileError,
};
pub use trace::{
    PktOutcome, SummaryJson, TraceEvent, TraceRecord, TraceSink, TransportSummary, SCHEMA_VERSION,
};
