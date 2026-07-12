//! Модель одного канала (ребра) сети симулятора.

/// Параметры канала между двумя узлами. Симметричный: то же самое
/// применяется в обе стороны — S1 не моделирует asymmetric-каналы
/// (carry S2, если понадобится).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LinkModel {
    /// Фиксированная propagation-задержка, мс.
    pub latency_ms: u64,
    /// Пропускная способность, бит/сек — определяет serialization-задержку
    /// пакета (`len*8 / bandwidth_bps`).
    pub bandwidth_bps: u64,
    /// Вероятность потери пакета, `[0.0, 1.0]`.
    pub loss_p: f64,
    /// Вероятность дублирования пакета (доставить копию ещё раз).
    pub dup_p: f64,
    /// Вероятность переупорядочивания: при срабатывании к задержке
    /// добавляется случайный джиттер `0..=base_delay`.
    pub reorder_p: f64,
    /// MTU канала в байтах. Пакеты крупнее — засчитываются как потерянные
    /// (S1 не фрагментирует на уровне транспорта; выше по стеку это уже
    /// делает `min-resource`/Resource-over-Link — см. `min-node/src/resource_session.rs`).
    pub mtu: usize,
}

impl LinkModel {
    /// Идеальный канал: без потерь/дублей/reorder, нулевая латентность,
    /// «бесконечная» пропускная способность и MTU.
    pub fn ideal() -> Self {
        Self {
            latency_ms: 0,
            bandwidth_bps: u64::MAX,
            loss_p: 0.0,
            dup_p: 0.0,
            reorder_p: 0.0,
            mtu: usize::MAX,
        }
    }

    /// Serialization-задержка для `len` байт при `bandwidth_bps`, в мс.
    fn serialization_ms(&self, len: usize) -> u64 {
        if self.bandwidth_bps == 0 {
            return 0;
        }
        let bits = (len as u128) * 8;
        ((bits * 1000) / self.bandwidth_bps as u128) as u64
    }

    /// Суммарная задержка доставки (latency + serialization) для пакета длины `len`.
    pub(crate) fn base_delay_ms(&self, len: usize) -> u64 {
        self.latency_ms.saturating_add(self.serialization_ms(len))
    }
}
