//! `min-sim` — SIM-1 S1: каркас детерминированного протокол-симулятора для Min.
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
//! **Известное ограничение S1** (не устранённое этим срезом): часть
//! `min-node`'s внутренних дедлайнов (`link_registry`, rate-limiter windows,
//! Resource/ratchet-Link TTL) читает `std::time::Instant::now()` — **реальные**
//! часы, не виртуализируемые `start_paused`. Для сценариев, которые не
//! устанавливают Link/ratchet-сессию (plain announce + opportunistic LXMF,
//! как в `tests/loopback_sim.rs`) это не влияет на корректность. Полная
//! инъекция виртуальных часов в `min-node` — отдельный слайс (S1b, вне
//! периметра SIM-1 S1).
//!
//! ## S2 scope (текущий)
//!
//! Топологии line/ring/star/mesh/произвольный граф + per-edge
//! [`LinkOverride`], harness ([`harness::spawn_scenario`]) — N реальных
//! `node_loop` поверх одного [`SimNet`], workload-генератор
//! ([`Workload::Uniform`]) с e2e-метриками и перцентилями
//! ([`LatencyStats`]), duration-enforcement, [`SimNet::disconnect`].
//! Carry: ретрансмит/announce-телеметрия из min-node
//! (`NodeEvent::TelemetrySnapshot` — node.rs-слайс, после мержа PQ-BODY-1)
//! и радио-модель/пресеты/schedule (S3).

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
