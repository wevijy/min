//! `Scenario` — RORO-дескриптор одного прогона симулятора.

use crate::interface::SimInterface;
use crate::link::LinkModel;
use crate::net::SimNet;

/// Топология сети. **S1: только `Direct`** (ровно 2 узла, один канал) —
/// единственный вариант, который умеет строить `Scenario::build`. Полный
/// генератор (line/star/mesh/…) — carry S2.
#[derive(Debug, Clone, Copy)]
pub enum Topology {
    /// Два узла, соединённые одним каналом (`Scenario::links`).
    Direct,
}

/// Нагрузка сценария. **S1 не генерирует трафик сам** — caller шлёт
/// `NodeCommand` вручную поверх узлов, которые вернул `Scenario::build`
/// (см. `crates/min-sim/tests/loopback_sim.rs`). Генератор workload'а
/// (rate, message-size distribution, паттерны отправки) — carry S2.
#[derive(Debug, Clone, Copy, Default)]
pub enum Workload {
    #[default]
    None,
}

/// Дескриптор одного прогона симулятора.
#[derive(Debug, Clone, Copy)]
pub struct Scenario {
    /// Seed для `SimNet`'s RNG — фиксирует потери/дубли/reorder (воспроизводимость).
    pub seed: u64,
    /// Число узлов. S1: должно быть `2` (см. `Topology::Direct`).
    pub nodes: u32,
    pub topology: Topology,
    /// Модель канала, применяемая ко всем рёбрам топологии.
    pub links: LinkModel,
    /// Длительность прогона (виртуальные мс). **S1: не применяется рантаймом
    /// `Scenario::build`** — используется caller'ом как окно для собственных
    /// `tokio::time::timeout`. Runtime-принудительный duration-cutoff — carry S2.
    pub duration_ms: u64,
    pub workload: Workload,
}

impl Scenario {
    /// Построить [`SimNet`] + подключённые [`SimInterface`] по описанию.
    ///
    /// # Panics
    /// Паникует, если `topology`/`nodes` не поддержаны S1-срезом. Это
    /// осознанное ограничение каркаса (единственный поддержанный сценарий —
    /// 2 узла напрямую), не runtime-ошибка вызывающего кода; расширение на
    /// произвольные топологии — carry S2.
    pub fn build(&self) -> (SimNet, Vec<SimInterface>) {
        match self.topology {
            Topology::Direct => {
                assert_eq!(
                    self.nodes, 2,
                    "Topology::Direct поддерживает ровно 2 узла (S1-срез)"
                );
                let net = SimNet::new(self.seed);
                let (_id_a, iface_a) = net.add_node();
                let (_id_b, iface_b) = net.add_node();
                net.connect(iface_a.node_id(), iface_b.node_id(), self.links);
                (net, vec![iface_a, iface_b])
            }
        }
    }
}
