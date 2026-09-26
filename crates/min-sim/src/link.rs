// SPDX-License-Identifier: Apache-2.0
//! Модель одного канала (ребра) сети симулятора.

use serde::Serialize;

/// Модель потерь канала.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub enum LossModel {
    /// Плоская вероятность потери пакета, `[0.0, 1.0]`.
    Uniform { p: f64 },
    /// BLE-семантика: пакет режется на `ceil(len / frag_payload)` фрагментов,
    /// потеря ЛЮБОГО фрагмента = потеря пакета:
    /// `p_pkt = 1 − (1 − p_frag)^n_frags`. Реальная фрагментация на уровне
    /// SimNet не выполняется — только множитель потерь (serialization-задержка
    /// и так считается по полному объёму байт).
    PerFragment { frag_payload: usize, p_frag: f64 },
}

impl LossModel {
    /// Итоговая вероятность потери пакета длины `len`.
    pub fn packet_loss_p(&self, len: usize) -> f64 {
        match *self {
            LossModel::Uniform { p } => p.clamp(0.0, 1.0),
            LossModel::PerFragment {
                frag_payload,
                p_frag,
            } => {
                let frag_payload = frag_payload.max(1);
                let n_frags = len.div_ceil(frag_payload).max(1) as i32;
                let p_frag = p_frag.clamp(0.0, 1.0);
                1.0 - (1.0 - p_frag).powi(n_frags)
            }
        }
    }
}

/// Что делать с пакетом крупнее MTU канала.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum MtuPolicy {
    /// Пакет теряется (S1-поведение; жёсткие датаграммные каналы).
    Drop,
    /// Нижний слой «фрагментирует»: пакет проходит, цена — рост потерь
    /// через [`LossModel::PerFragment`] и serialization-задержка по полному
    /// объёму (BLE-подобные каналы).
    Fragment,
}

/// Параметры канала между двумя узлами. Симметричный: то же самое
/// применяется в обе стороны (asymmetric — carry, если понадобится).
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct LinkModel {
    /// Фиксированная propagation-задержка, мс.
    pub latency_ms: u64,
    /// Пропускная способность, бит/сек — определяет serialization-задержку
    /// пакета (`len*8 / bandwidth_bps`).
    pub bandwidth_bps: u64,
    /// Модель потерь (плоская или пофрагментная).
    pub loss: LossModel,
    /// Вероятность дублирования пакета (доставить копию ещё раз).
    pub dup_p: f64,
    /// Вероятность переупорядочивания: при срабатывании к задержке
    /// добавляется случайный джиттер `0..=base_delay`.
    pub reorder_p: f64,
    /// MTU канала в байтах; поведение при превышении — [`MtuPolicy`].
    pub mtu: usize,
    pub mtu_policy: MtuPolicy,
}

impl LinkModel {
    /// Идеальный канал: без потерь/дублей/reorder, нулевая латентность,
    /// «бесконечная» пропускная способность и MTU.
    pub fn ideal() -> Self {
        Self {
            latency_ms: 0,
            bandwidth_bps: u64::MAX,
            loss: LossModel::Uniform { p: 0.0 },
            dup_p: 0.0,
            reorder_p: 0.0,
            mtu: usize::MAX,
            mtu_policy: MtuPolicy::Drop,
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

    /// `SIM-RADIO-WITHOUT-MEDIUM`: канал ли это, где эфир общий, а значит
    /// цифры ёмкости без [`crate::MediumModel`] недостоверны.
    ///
    /// Признак — фрагментация (радио-MTU) **или** узкая полоса: у BLE 700
    /// кбит/с, у LoRa 5 кбит/с, у Wi-Fi adhoc фрагментация. Проводные пресеты
    /// (`tcp_lan`/`tcp_wan`) не проходят ни по одному.
    ///
    /// Метод, а не выражение на месте: до 2026-08-02 предикат жил инлайном в
    /// `examples/run_scenario.rs` и печатал предупреждение в stderr. Оно было
    /// верным и никем не читалось — четыре радио-сцены прогонялись без модели
    /// среды, включая ту, на которой снята headline-цифра `SIM-FIND-13-S4`.
    /// Теперь тот же предикат сторожит гейт `scenarios_gate`.
    pub fn is_radio(&self) -> bool {
        self.mtu_policy == MtuPolicy::Fragment || self.bandwidth_bps <= 1_000_000
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uniform_loss_is_flat() {
        let loss = LossModel::Uniform { p: 0.25 };
        assert_eq!(loss.packet_loss_p(1), 0.25);
        assert_eq!(loss.packet_loss_p(1_000_000), 0.25);
    }

    #[test]
    fn per_fragment_loss_grows_with_len() {
        // frag_payload=180: 180B = 1 фрагмент, 360B = 2, 187B (A5-announce) = 2.
        let loss = LossModel::PerFragment {
            frag_payload: 180,
            p_frag: 0.02,
        };
        let one = loss.packet_loss_p(180);
        let two = loss.packet_loss_p(360);
        let announce = loss.packet_loss_p(5_428);
        assert!((one - 0.02).abs() < 1e-9);
        assert!((two - (1.0 - 0.98f64.powi(2))).abs() < 1e-9);
        assert!((announce - (1.0 - 0.98f64.powi(31))).abs() < 1e-9);
        assert!(one < two && two < announce);
    }

    #[test]
    fn per_fragment_zero_len_counts_one_fragment() {
        let loss = LossModel::PerFragment {
            frag_payload: 180,
            p_frag: 0.5,
        };
        assert_eq!(loss.packet_loss_p(0), 0.5);
    }
}
