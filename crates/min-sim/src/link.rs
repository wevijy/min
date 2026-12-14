// SPDX-License-Identifier: Apache-2.0
//! Model of one channel (edge) of the simulator network.

use serde::Serialize;

/// Channel loss model.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub enum LossModel {
    /// Flat packet-loss probability, `[0.0, 1.0]`.
    Uniform {
        /// Loss probability per packet, `[0.0, 1.0]` (clamped on use).
        p: f64,
    },
    /// BLE semantics: a packet is cut into `ceil(len / frag_payload)` fragments,
    /// loss of ANY fragment = loss of the packet:
    /// `p_pkt = 1 − (1 − p_frag)^n_frags`. Real fragmentation at the SimNet level is
    /// not performed, only the loss multiplier (the serialization delay is still
    /// computed over the full byte count).
    PerFragment {
        /// Payload bytes per fragment (treated as at least 1).
        frag_payload: usize,
        /// Loss probability per fragment, `[0.0, 1.0]` (clamped on use).
        p_frag: f64,
    },
}

impl LossModel {
    /// Resulting packet-loss probability for a packet of length `len`.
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

/// What to do with a packet larger than the channel MTU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum MtuPolicy {
    /// The packet is lost (S1 behaviour; hard datagram channels).
    Drop,
    /// The lower layer "fragments": the packet gets through, at the cost of higher loss
    /// via [`LossModel::PerFragment`] and a serialization delay over the full
    /// volume (BLE-like channels).
    Fragment,
}

/// Channel parameters between two nodes. Symmetric: the same
/// applies in both directions (asymmetric, carry, if it is ever needed).
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct LinkModel {
    /// Fixed propagation delay, ms.
    pub latency_ms: u64,
    /// Bandwidth, bit/s, determines the serialization delay
    /// of a packet (`len*8 / bandwidth_bps`).
    pub bandwidth_bps: u64,
    /// Loss model (flat or per-fragment).
    pub loss: LossModel,
    /// Probability of duplicating a packet (delivering one more copy).
    pub dup_p: f64,
    /// Reordering probability: when it triggers, the delay is increased
    /// by a random jitter `0..=base_delay`.
    pub reorder_p: f64,
    /// Channel MTU in bytes; behaviour on overflow is [`MtuPolicy`].
    pub mtu: usize,
    /// What happens to a packet over `mtu`.
    pub mtu_policy: MtuPolicy,
}

impl LinkModel {
    /// Ideal channel: no loss/duplicates/reorder, zero latency,
    /// "infinite" bandwidth and MTU.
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

    /// Serialization delay for `len` bytes at `bandwidth_bps`, in ms.
    fn serialization_ms(&self, len: usize) -> u64 {
        if self.bandwidth_bps == 0 {
            return 0;
        }
        let bits = (len as u128) * 8;
        ((bits * 1000) / self.bandwidth_bps as u128) as u64
    }

    /// TASK-738: the time `len` bytes occupy the edge at `bandwidth_bps`,
    /// in µs (a short packet takes well under a millisecond).
    pub(crate) fn serialization_us(&self, len: usize) -> u64 {
        if self.bandwidth_bps == 0 {
            return 0;
        }
        let bits = (len as u128) * 8;
        ((bits * 1_000_000) / self.bandwidth_bps as u128) as u64
    }

    /// Total delivery delay (latency + serialization) for a packet of length `len`.
    pub(crate) fn base_delay_ms(&self, len: usize) -> u64 {
        self.latency_ms.saturating_add(self.serialization_ms(len))
    }

    /// `SIM-RADIO-WITHOUT-MEDIUM`: whether this is a channel where the air is shared,
    /// so the capacity figures without [`crate::MediumModel`] are unreliable.
    ///
    /// The flag is fragmentation (radio MTU) **or** a narrow band: BLE has 700
    /// kbit/s, LoRa 5 kbit/s, Wi-Fi adhoc fragments. Wired presets
    /// (`tcp_lan`/`tcp_wan`) match neither.
    ///
    /// A method, not an expression in place: until 2026-08-02 the predicate lived inline
    /// in `examples/run_scenario.rs` and printed a warning to stderr. It was
    /// correct and nobody read it: four radio scenes ran without a medium
    /// model, including the one that produced the headline figure `SIM-FIND-13-S4`.
    /// Now the same predicate guards the `scenarios_gate` gate.
    pub fn is_radio(&self) -> bool {
        self.mtu_policy == MtuPolicy::Fragment || self.bandwidth_bps <= NARROW_RADIO_BPS
    }

    /// TASK-354: the Link MTU this channel carries, the ceiling over the
    /// interface kind's own ([`min_transport::InterfaceKind::link_mtu`]).
    ///
    /// A real node reads the Link MTU off the interface; a scene may put a
    /// radio model on an edge it connects as TCP, so the model clamps too:
    /// a narrow radio keeps the Reticulum floor, as a real BLE arm does
    /// ([`min_transport::interface_kind::BLE_LINK_MTU`]), and any other
    /// channel carries a Link packet in one frame of its `mtu`.
    pub fn link_mtu_ceiling(&self) -> u32 {
        if self.bandwidth_bps <= NARROW_RADIO_BPS {
            return min_transport::interface_kind::BLE_LINK_MTU;
        }
        u32::try_from(self.mtu).unwrap_or(u32::MAX)
    }
}

/// `SIM-RADIO-WITHOUT-MEDIUM`: at or under this bandwidth a channel is a
/// narrow radio (BLE 700 kbit/s, LoRa 5 kbit/s).
pub const NARROW_RADIO_BPS: u64 = 1_000_000;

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
        // frag_payload=180: 180B = 1 fragment, 360B = 2, 187B (A5-announce) = 2.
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
