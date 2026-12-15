// SPDX-License-Identifier: Apache-2.0
//! SIM-2 P1 — model of the SHARED MEDIUM: airtime, CSMA, collisions, half-duplex,
//! finite transmitter queue.
//!
//! ## Why
//!
//! Until P1 the simulator's channel had **infinite capacity**: a broadcast to `k`
//! neighbours produced `k` independent deliveries, each with its own full
//! serialization delay, in parallel and for free. Load above 100%
//! passed silently. Any figure "how many users the network can bear", measured on
//! such a model, would be falsely optimistic — not approximate,
//! but wrong in sign: the model could not degrade.
//!
//! ## What we model
//!
//! The classic **protocol interference model** on top of the existing
//! connectivity of [`crate::SimNet`] (an edge = "they hear each other"):
//!
//! - **Airtime.** One transmission occupies the medium for
//!   [`MediumModel::airtime_us`] independently of the number of recipients — the radio
//!   is a broadcast medium. This is the main fix: previously 30 neighbours cost as
//!   30 transmissions, now as one.
//! - **CSMA / listen-before-talk.** Before transmitting a node listens: if even one
//!   neighbour is transmitting — a back-off by a random number of slots
//!   (exponential window `cw_min`..`cw_max`).
//! - **Collisions happen at the RECEIVER, not at the sender.** A frame dies if during
//!   its reception at the receiver another transmission began. Hence the hidden-terminal
//!   effect comes out for free: two nodes that do not hear each other pass carrier sense
//!   calmly and jam a common neighbour.
//! - **Half-duplex.** A node does not receive while it is itself transmitting.
//! - **Transmitter queue** of finite depth, drop-tail: overflow is a VISIBLE
//!   loss ([`crate::trace::PktOutcome::QueueDrop`]), not silence.
//!
//! ## What we deliberately do NOT model
//!
//! Capture effect (a strong frame survives a weak one), RTS/CTS, bitrate adaptation,
//! fading and SNR. For the question "where is the ceiling" they give a correction,
//! not an order of magnitude; the protocol model is the accepted minimum of honesty.
//!
//! ## Status of the numbers (P2 S5: provenance)
//!
//! The presets below are **model** values, but not invented: each constant below is
//! spelled out from which arithmetic of the specification it is taken. Provenance matters more
//! than precision, because one can argue only with a derived number — with
//! "just a constant" there is nothing to argue about.
//!
//! The full calibration against hardware (measuring the air between two phones) remains a
//! task for 2 devices. Until then we keep the separation, verified by
//! sensitivity (`ble_crowd.toml`, sweep of `cw_min` 4/16/64):
//!
//! - **A property of the network** (robust to parameters): the drop in delivery as the crowd
//!   grows —
//!   when the contention window changes 16-fold, delivery holds at
//!   0.467/0.517/0.510, that is, the curve is the same.
//! - **A parameter of the model** (must NOT be quoted as a measurement): the collision share —
//!   the same runs give 29.4%/10.7%/2.1%.
//!
//! To check the sensitivity of any conclusion, run a campaign over the parameter:
//! ```text
//! cargo run -p min-sim --release --example run_campaign -- \
//!     crates/min-sim/scenarios/ble_crowd.toml \
//!     --seeds 5 --sweep medium.cw_min=4,16,64 --set nodes=20
//! ```
//! If the delta of the conclusion is smaller than the spread of the point — there is no conclusion.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use rand::rngs::StdRng;
use rand::RngExt;
use serde::Serialize;

use crate::clock::VIRTUAL_CLOCK_TICK_US;
use crate::net::PktMeta;
use crate::trace::{PktClass, PktCtx};

/// Parameters of the shared radio medium. `None` in [`crate::Scenario::medium`] =
/// behaviour before P1 (infinite capacity) — this keeps comparability
/// with old runs on wired presets.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct MediumModel {
    /// Physical radio speed, bit/s. Replaces
    /// `LinkModel::bandwidth_bps` as the source of serialization time:
    /// the air is shared, not "its own for each edge".
    pub bitrate_bps: u64,
    /// Fixed per-frame overhead (preamble, header, turnaround,
    /// link-layer acknowledgement), µs. For small frames it is exactly these,
    /// not the bitrate, that determine the cost of a transmission.
    pub overhead_us: u64,
    /// Duration of one back-off slot, µs.
    pub slot_us: u64,
    /// Initial contention window, slots.
    pub cw_min: u32,
    /// Ceiling of the contention window, slots.
    pub cw_max: u32,
    /// How many times to back off before transmitting "blindly". A finite
    /// number: real radios do not defer a frame indefinitely, they
    /// lose it — and this must be visible as a collision, not as a hang.
    pub max_backoff: u32,
    /// Depth of the transmitter queue, frames. Overflow = drop-tail.
    pub queue_depth: usize,
    /// TASK-652 p.5: a broadcast goes out as one frame per neighbour, as
    /// the field's BLE (a GATT write per peer) and AutoInterface (a UDP
    /// unicast per peer) send it; `false` is one frame every neighbour
    /// hears, as a LoRa radio sends it.
    pub broadcast_per_peer: bool,
    /// TASK-652 p.2: the interface the scene's edges stand for, so a node
    /// hears its neighbours under that address variant (`Ble`, `Udp` for
    /// AutoInterface). `Tcp` keeps every scene as it was.
    pub edge_kind: EdgeKind,
    /// TASK-652 p.7: on an edge with [`crate::LossModel::PerFragment`]
    /// loss, cut each frame into BLE fragments, lose each on its own, and
    /// put what is left through the field's reassembler
    /// (`min_transport::ble::fragment::BleReassembler`), one per direction
    /// of the edge. A lost fragment then costs what it costs in the field:
    /// a lost tail and the next frame's lost start may splice two frames.
    /// `false` loses a frame as a whole, `1 − (1 − p)^n`. On by default in
    /// [`Self::preset_ble`] (TASK-741).
    pub field_reassembly: bool,
}

/// TASK-652 p.2: the interface kind of a scene's edges, as the TOML names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    /// `TransportAddr::Tcp`, the simulator's old and default address.
    Tcp,
    /// `TransportAddr::Ble`: a label per connection.
    Ble,
    /// `TransportAddr::Udp`: AutoInterface.
    Auto,
}

impl EdgeKind {
    /// The interface kind a node sees.
    pub fn interface(self) -> min_transport::InterfaceKind {
        match self {
            Self::Tcp => min_transport::InterfaceKind::Tcp,
            Self::Ble => min_transport::InterfaceKind::Ble,
            Self::Auto => min_transport::InterfaceKind::Auto,
        }
    }

    /// The TOML word: `tcp`, `ble` or `auto`.
    pub fn by_name(name: &str) -> Option<Self> {
        match name {
            "tcp" => Some(Self::Tcp),
            "ble" => Some(Self::Ble),
            "auto" => Some(Self::Auto),
            _ => None,
        }
    }
}

impl MediumModel {
    /// Airtime of a frame of length `len` bytes, µs.
    pub fn airtime_us(&self, len: usize) -> u64 {
        if self.bitrate_bps == 0 {
            return self.overhead_us;
        }
        let bits = (len as u128) * 8;
        let serial_us = (bits * 1_000_000 / self.bitrate_bps as u128) as u64;
        self.overhead_us.saturating_add(serial_us)
    }

    /// Contention window at attempt `attempt` (0-based): `cw_min * 2^attempt`,
    /// capped at `cw_max`.
    pub fn contention_window(&self, attempt: u32) -> u32 {
        let cw = self
            .cw_min
            .max(1)
            .saturating_mul(1u32.checked_shl(attempt.min(31)).unwrap_or(u32::MAX));
        cw.min(self.cw_max.max(self.cw_min.max(1)))
    }

    /// Maximum INITIAL back-off, µs: `(cw_min − 1) × slot_us`.
    ///
    /// It is exactly this that is responsible for spreading stations that started at one moment
    /// of virtual time: before the first attempt a station always waits out a
    /// random number of slots from `0..cw_min` (see `SimNet::carrier_sense`).
    pub fn max_initial_backoff_us(&self) -> u64 {
        u64::from(self.contention_window(0).max(1) - 1).saturating_mul(self.slot_us)
    }

    /// `SIM-COLLISIONS-ARE-A-CLOCK-TICK-ARTIFACT`: whether the WHOLE initial
    /// contention window fits inside one tick of the virtual clock
    /// ([`VIRTUAL_CLOCK_TICK_US`]).
    ///
    /// `true` means that the spreading of stations by slots on this clock is
    /// **not representable**: however many slots there are in the window, the distinguishable
    /// moments
    /// of start remain two — 'the zero draw' and 'the tick'
    /// (measurement — `clock::tests::quantises_sub_millisecond_sleeps`). Collisions and
    /// [`MediumReport::collision_rate`] of such a run are a function of the clock granularity,
    /// not of the CSMA model, and must not be quoted as a measurement.
    ///
    /// Sweep over `slot_us` on `announce_storm.toml` (2026-08-31), which
    /// is what revealed it: **9 µs (shipped) → 1192 collisions (rate 0.2635)**,
    /// 90 → **0**, 900 → 0, 9000 → 0 with unchanged frames 240/241 and airtime
    /// 65/66 ms. This is a cliff, not a curve — the signature of quantisation: a window ten times
    /// wider would reduce collisions roughly tenfold, not to zero.
    ///
    /// ⚠️ TASK-783 (2026-12-15): the transmitter now adds its back-off to the
    /// frame's start in microseconds instead of sleeping it on the clock, and
    /// the same scene gives **0 collisions at 9 µs and at 90 µs** (frames 251,
    /// airtime 68 ms in both). The cliff this flag names is gone; the flag
    /// still reads the window against the tick and stays `true` for
    /// `wifi_adhoc`. Whether it should go is open (TASK-783 notes).
    pub fn contention_below_clock_tick(&self) -> bool {
        self.max_initial_backoff_us() < VIRTUAL_CLOCK_TICK_US
    }

    /// Duration of the back-off at attempt `attempt`, µs: a random number of
    /// slots from `0..cw`. The RNG is a separate seeded stream of the medium
    /// of [`crate::SimNet`] (`MEDIUM_SEED_SALT`), so back-offs are reproducible
    /// and do not re-phase the channel's loss stream.
    pub fn backoff_us(&self, attempt: u32, rng: &mut StdRng) -> u64 {
        let cw = self.contention_window(attempt);
        let slots = rng.random_range(0..cw.max(1)) as u64;
        slots.saturating_mul(self.slot_us)
    }

    /// BLE-like medium. Mesh exchange over BLE is not CSMA in the literal
    /// sense (there are connections and frequency hopping), but competition for the shared
    /// radio resource and half-duplex are reproduced exactly so;
    /// for the question of the ceiling it is a correct first approximation.
    ///
    /// **Where the numbers come from (LE 1M PHY):**
    /// - `bitrate_bps = 700_000` — symbol rate 1 Mbit/s minus
    ///   link-layer framing: LL packet = preamble 1 B, access address 4 B,
    ///   header 2 B, payload ≤ 251 B, MIC 4 B, CRC 3 B, plus T_IFS
    ///   150 µs between packets ⇒ ≈ 885 kbit/s on a full payload, taking into account
    ///   connection housekeeping events — ~700 kbit/s. Consistent with
    ///   [`crate::LinkModel::preset_ble`] (invariant pinned by a test: if the two
    ///   diverged, serialization delay and airtime would contradict each
    ///   other within one run).
    /// - `slot_us = 625` — BLE advertising slot (0.625 ms), the standard
    ///   scheduling granularity.
    /// - `overhead_us = 1_000` — broadcast scheduling (an advertising event
    ///   and scan window). **Here there is a deliberate double count:** link-layer framing
    ///   is already subtracted from the bitrate, so for SMALL frames this 1 ms dominates
    ///   (a 128 B message: 1.5 ms serialization + 1 ms overhead). For the earlier 5428 B
    ///   announce (62 ms) the correction is 1.6% and plays no role. Practical conclusion:
    ///   "the cost of a small message" is a model parameter, "the cost of an announce"
    ///   is almost arithmetic.
    /// - `cw_min/cw_max = 4..64` — BLE has no CSMA; the window models
    ///   competition for advertising channels. The mildest parameter by justification,
    ///   so it is exactly the one we check for sensitivity.
    pub fn preset_ble() -> Self {
        Self {
            bitrate_bps: 700_000,
            overhead_us: 1_000,
            slot_us: 625,
            cw_min: 4,
            cw_max: 64,
            max_backoff: 6,
            queue_depth: 32,
            broadcast_per_peer: false,
            edge_kind: EdgeKind::Tcp,
            // TASK-741 (decision 2026-12-14): the field's reassembler,
            // once its first fragment drops a stale buffer, loses about what
            // the per-packet model does (499 B: 0.0536 against 0.0588 on
            // 10 000 packets), so the BLE medium runs it by default.
            field_reassembly: true,
        }
    }

    /// Wi-Fi adhoc / AutoInterface.
    ///
    /// **Where the numbers come from (802.11g/n, 2.4 GHz):** `slot_us = 9` — aSlotTime
    /// of the standard; `overhead_us = 200` — DIFS 28 µs, preamble/PLCP ~20 µs,
    /// SIFS 10 µs, ACK ~30 µs plus a margin for service headers;
    /// `cw_min = 16`/`cw_max = 1024` — aCWmin=15/aCWmax=1023 (rounded up to
    /// powers of two); `bitrate_bps = 20_000_000` — effective share of the
    /// PHY 54-72 Mbit/s under multicast (without aggregation and rate adaptation).
    pub fn preset_wifi_adhoc() -> Self {
        Self {
            bitrate_bps: 20_000_000,
            overhead_us: 200,
            slot_us: 9,
            cw_min: 16,
            cw_max: 1_024,
            max_backoff: 7,
            queue_depth: 64,
            broadcast_per_peer: false,
            edge_kind: EdgeKind::Tcp,
            field_reassembly: false,
        }
    }

    /// LoRa: long preamble, tiny bitrate, expensive back-off.
    ///
    /// **Where the numbers come from (SF9/BW125, a mesh-typical mode):**
    /// `bitrate_bps = 5_000` — ≈ 5.4 kbit/s by the formula
    /// `SF · BW / 2^SF · CR`; `overhead_us = 12_000` — a preamble of 12.25
    /// symbols at a symbol duration of ~4 ms… ~1 ms depending on SF,
    /// the order of 12 ms is taken; `slot_us = 10_000` — the back-off is comparable to a
    /// symbol; LoRa has no cheap slots.
    pub fn preset_lora() -> Self {
        Self {
            bitrate_bps: 5_000,
            overhead_us: 12_000,
            slot_us: 10_000,
            cw_min: 2,
            cw_max: 16,
            max_backoff: 5,
            queue_depth: 8,
            broadcast_per_peer: false,
            edge_kind: EdgeKind::Tcp,
            field_reassembly: false,
        }
    }

    /// Preset by name (TOML `[medium] preset = "..."`).
    pub fn preset_by_name(name: &str) -> Option<Self> {
        match name {
            "ble" => Some(Self::preset_ble()),
            "wifi_adhoc" => Some(Self::preset_wifi_adhoc()),
            "lora" => Some(Self::preset_lora()),
            _ => None,
        }
    }
}

/// A frame waiting for the air. One transmission is one frame, however many recipients
/// it has (the radio is a broadcast medium).
pub(crate) struct Frame {
    pub bytes: Vec<u8>,
    pub meta: PktMeta,
    pub targets: Vec<crate::net::Hop>,
}

/// Reception going on right now. `collided` is shared with the delivery task:
/// the collision is detected by whoever started transmitting LATER, while BOTH frames die —
/// so the flag must be settable after the fact.
pub(crate) struct InFlightRx {
    /// TASK-783: a reception is an interval, not "from now on": the
    /// transmitter registers a frame up to one clock tick before its start
    /// (see `SimNet::run_tx`), so two receptions of one tick may be
    /// registered out of their start order.
    pub start_us: u64,
    pub end_us: u64,
    pub collided: Arc<AtomicBool>,
}

/// Radio state of one node: queue, air occupancy, ongoing receptions and
/// counters for the report.
#[derive(Default)]
pub(crate) struct RadioState {
    pub queue: VecDeque<Frame>,
    /// Whether this node's transmitter task is already running.
    pub tx_running: bool,
    /// Up to what moment the node is TRANSMITTING (µs of virtual time).
    pub tx_busy_until_us: u64,
    /// TASK-783: from what moment its latest frame is on the air, µs. The
    /// frame is registered up to a clock tick before it starts, so "busy
    /// until" alone would read a frame not yet begun as already going.
    pub tx_busy_from_us: u64,
    pub rx_inflight: Vec<InFlightRx>,

    // --- metrics ---
    /// Frames actually sent on the air.
    pub tx_frames: u64,
    /// Total airtime of own transmissions, µs.
    pub tx_airtime_us: u64,
    /// Time during which the node HEARD the air (own + neighbours), µs —
    /// the **union** of transmission intervals, not their sum.
    ///
    /// `SIM-BUSY-FRACTION-IS-A-SUM-NOT-A-UNION`: until 2026-09-01 a
    /// sum of `airtime_us` accumulated here, so overlapping transmissions added up, and
    /// the value was not bounded by one. The label managed to get into
    /// the publication — `tests/capacity_gate.rs` and a design doc
    /// reported **113% occupancy**, that is, the arithmetic of the metric, not
    /// an overload of the air. The field was renamed rather than "fixed in place",
    /// deliberately: its MEANING changed, and the compiler must lead to
    /// every call site.
    pub heard_union_us: u64,
    /// The moment up to which the air is already counted as busy at the node, µs: the
    /// watershed of the union. See [`RadioState::note_heard`].
    pub heard_until_us: u64,
    /// Own airtime broken down by frame class, µs. Computed
    /// here, not from the trace: the trace writes a line for EACH recipient, and
    /// the air is paid once per transmission — from the trace the share of service
    /// traffic would be inflated in proportion to the node's degree.
    pub airtime_by_class: BTreeMap<PktClass, u64>,
    /// The same, but by MECHANISM ([`PktCtx`]). The `Data` class is one bag, in
    /// which lie the message body, the Resource parts of the PQ bundle and
    /// keepalives; the question "how much air do key bundles cost" at the
    /// class level is unresolvable, and before `SIM-FIND-13-S4` it was answered by parsing a
    /// single `--trace packets` run, that is, without a median over seeds.
    pub airtime_by_ctx: BTreeMap<PktCtx, u64>,
    /// Frames dropped by queue overflow.
    pub queue_drops: u64,
    /// Frames offered to the transmitter (before drop-tail).
    pub offered_frames: u64,
    /// Total time spent by frames waiting for a free air,
    /// µs: both waiting out someone else's transmission and the random back-off. We count
    /// it whole, because the cost of contention for the sender is all of the
    /// waiting, not just its random part.
    pub deferral_us: u64,
    /// Receptions killed in a collision (counted at the receiver).
    pub collisions: u64,
    /// Samples of queue depth at the moment of enqueueing — **only for those
    /// frames that did get into the queue** (`QUEUE-DEPTH-SAMPLE-SATURATES`).
    ///
    /// The range of the value is therefore `[0, MediumModel::queue_depth)`: the ceiling
    /// is unreachable by construction. The earlier version recorded the sample before the cut-off
    /// of the overflow, and every dropped frame added a sample equal to the
    /// ceiling — the distribution described the number of refusals, not the occupancy
    /// of the queue. Refusals are counted by [`RadioState::queue_drops`], the offered
    /// load by [`RadioState::offered_frames`]; here it is exactly the depth.
    pub queue_depth_samples: Vec<u64>,
}

impl RadioState {
    /// Account for a heard transmission `[start_us, end_us)` as a UNION
    /// with what has already been heard, not as an addend.
    ///
    /// Accuracy rests on transmissions being registered in order of non-decreasing
    /// `start_us`. Since TASK-783 that order holds up to one clock tick: a
    /// transmitter registers its frame with the frame's own start, up to a
    /// tick ahead of the clock, so two neighbours' frames of one tick may come
    /// in reverse. If the order is violated, the watershed gives an
    /// **under-count** (an interval that began before an already counted end
    /// would lose its part before that end) — bounded by a tick per such
    /// pair, and guarded by
    /// `medium_tests::busy_fraction_unions_overlapping_transmissions`.
    pub fn note_heard(&mut self, start_us: u64, end_us: u64) {
        let start = start_us.max(self.heard_until_us);
        if end_us > start {
            self.heard_union_us += end_us - start;
        }
        self.heard_until_us = self.heard_until_us.max(end_us);
    }

    /// Remove the finished receptions. Called before the overlap check,
    /// so that the list does not grow without bound.
    pub fn prune_rx(&mut self, now_us: u64) {
        self.rx_inflight.retain(|rx| rx.end_us > now_us);
    }

    /// Register a reception `[start_us, end_us)` at virtual time `now_us`
    /// and return the collision flag, which the delivery task will see.
    ///
    /// A collision is declared if the node's own frame is on the air during the
    /// reception (half-duplex) or another reception overlaps it. In the second case
    /// **both** frames are marked — the collision is symmetric.
    ///
    /// TASK-783: overlap is of intervals, and pruning goes by `now_us`, not by
    /// `start_us`: a frame is registered up to one clock tick before it
    /// starts, so a later registration may start earlier than this one, and
    /// a reception that ended before `start_us` may still overlap it. No
    /// registration starts before `now_us`.
    pub fn begin_rx(&mut self, now_us: u64, start_us: u64, end_us: u64) -> Arc<AtomicBool> {
        self.prune_rx(now_us);
        let flag = Arc::new(AtomicBool::new(false));

        let half_duplex_busy = self.tx_busy_from_us < end_us && self.tx_busy_until_us > start_us;
        let mut overlapping = false;
        for rx in &self.rx_inflight {
            if rx.start_us < end_us && rx.end_us > start_us {
                rx.collided.store(true, Ordering::Relaxed);
                overlapping = true;
            }
        }
        if half_duplex_busy || overlapping {
            flag.store(true, Ordering::Relaxed);
        }

        self.rx_inflight.push(InFlightRx {
            start_us,
            end_us,
            collided: Arc::clone(&flag),
        });
        flag
    }
}

/// Summary of the medium model for a run. `None` in the report if the medium is disabled.
#[derive(Debug, Clone, Serialize)]
pub struct MediumReport {
    /// Parameters the run went with — without them the occupancy figures have nothing to
    /// be compared against.
    pub model: MediumModel,
    /// Frames sent on the air (sum over nodes).
    pub tx_frames: u64,
    /// Frames offered to the transmitters (before drop-tail).
    pub offered_frames: u64,
    /// Dropped by queue overflow.
    pub queue_drops: u64,
    /// Receptions killed in a collision.
    ///
    /// ⚠️ Read only together with [`MediumReport::contention_below_clock_tick`]:
    /// when `true` this number is an artifact of the virtual clock's granularity.
    pub collisions: u64,
    /// `collisions / (collisions + delivered receptions)`.
    ///
    /// ⚠️ The same caveat as for [`MediumReport::collisions`].
    pub collision_rate: f64,
    /// `SIM-COLLISIONS-ARE-A-CLOCK-TICK-ARTIFACT`: this model's contention window
    /// is not representable on the virtual clock
    /// ([`MediumModel::contention_below_clock_tick`]).
    ///
    /// The field lives in the REPORT, not only in the runner's warning, precisely
    /// because a warning once went unread by anyone
    /// (`SIM-RADIO-WITHOUT-MEDIUM`: four radio scenes ran without `[medium]`, while
    /// `run_scenario` shouted about this to stderr on every run). Here the
    /// unreliability travels together with the number — in `summary.json` — and one can no longer
    /// quote `collisions` silently.
    pub contention_below_clock_tick: bool,
    /// Total airtime of all transmissions, ms.
    pub airtime_ms: u64,
    /// Node-averaged fraction of time the channel was busy (own + neighbours).
    ///
    /// The union of intervals, so the value lies in `[0, 1]`
    /// (`SIM-BUSY-FRACTION-IS-A-SUM-NOT-A-UNION`). The earlier version
    /// summed overlapping transmissions and could exceed one.
    pub busy_fraction_mean: f64,
    /// The maximum over nodes — the network bottleneck. The same caveat applies.
    pub busy_fraction_max: f64,
    /// Total waiting for a free air, ms — the cost of contention.
    pub deferral_ms: u64,
    /// Share of airtime by frame class, %. A direct answer to the question "how much
    /// capacity does the crowd's service traffic eat" — first of all announce.
    pub airtime_share_pct: BTreeMap<PktClass, f64>,
    /// Share of airtime by mechanism, %. Breaks the `Data` bag into its parts:
    /// `lxmf` — message body, `resource_part`/`resource_req`/… — PQ-bundle pulling,
    /// `ratchet` — handshake. The key appears only for a mechanism that the scene
    /// actually exercised: absence of the key means "did not happen",
    /// not "not visible".
    pub airtime_share_by_ctx_pct: BTreeMap<PktCtx, f64>,
    /// Percentiles of queue depth at the moment of enqueueing a frame.
    pub queue_depth: Option<crate::report::LatencyStats>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    #[test]
    fn airtime_grows_linearly_with_length() {
        let m = MediumModel::preset_ble();
        // 700 kbit/s ⇒ 700 bit/ms ⇒ 5428 B = 43424 bit ≈ 62.0 ms + overheads
        // (the number from the pre-A5 announce; here it is just a large frame).
        let announce = m.airtime_us(5_428);
        let empty = m.airtime_us(0);
        assert_eq!(empty, m.overhead_us);
        assert!(
            (61_000..=64_000).contains(&(announce - m.overhead_us)),
            "PQ-announce on BLE ≈ 62 ms of airtime, got {} us",
            announce - m.overhead_us
        );
        // Linearity: doubling the length doubles the serialization part
        // (± 1 µs — integer truncation when dividing by the bitrate).
        let a = m.airtime_us(1_000) - m.overhead_us;
        let b = m.airtime_us(2_000) - m.overhead_us;
        assert!(b.abs_diff(a * 2) <= 1, "{b} != 2×{a}");
    }

    #[test]
    fn announce_airtime_is_two_orders_above_a_message() {
        // Why the medium model exists at all: on BLE one PQ announce
        // occupies the air as much as ~40 messages of 128 B.
        let m = MediumModel::preset_ble();
        let announce = m.airtime_us(5_428);
        let msg = m.airtime_us(128);
        assert!(
            announce / msg > 20,
            "announce/message = {}, expected > 20",
            announce / msg
        );
    }

    #[test]
    fn contention_window_doubles_then_saturates() {
        let m = MediumModel::preset_ble();
        assert_eq!(m.contention_window(0), 4);
        assert_eq!(m.contention_window(1), 8);
        assert_eq!(m.contention_window(4), 64);
        // The cw_max ceiling holds even on an absurd attempt (without overflow).
        assert_eq!(m.contention_window(31), 64);
        assert_eq!(m.contention_window(u32::MAX), 64);
    }

    #[test]
    fn backoff_is_bounded_by_window_and_deterministic() {
        let m = MediumModel::preset_ble();
        let mut rng = StdRng::seed_from_u64(7);
        let first: Vec<u64> = (0..8).map(|i| m.backoff_us(i, &mut rng)).collect();
        for (attempt, us) in first.iter().enumerate() {
            let max = m.contention_window(attempt as u32) as u64 * m.slot_us;
            assert!(*us < max.max(1), "delay {us} >= window {max}");
        }
        // The same seed — the same sequence.
        let mut rng2 = StdRng::seed_from_u64(7);
        let again: Vec<u64> = (0..8).map(|i| m.backoff_us(i, &mut rng2)).collect();
        assert_eq!(first, again);
    }

    #[test]
    fn concurrent_receptions_collide_both_ways() {
        let mut radio = RadioState::default();
        // The first reception goes on until 1000 µs.
        let a = radio.begin_rx(0, 0, 1_000);
        assert!(
            !a.load(Ordering::Relaxed),
            "a single reception is not a collision"
        );
        // The second starts in the middle of the first — both die.
        let b = radio.begin_rx(500, 500, 1_500);
        assert!(b.load(Ordering::Relaxed), "the late frame must be marked");
        assert!(
            a.load(Ordering::Relaxed),
            "the early frame also dies — the collision is symmetric"
        );
    }

    /// `SIM-BUSY-FRACTION-IS-A-SUM-NOT-A-UNION`: the watershed merges
    /// intervals and does not count the same air twice.
    #[test]
    fn note_heard_unions_intervals_instead_of_summing_them() {
        let mut radio = RadioState::default();
        radio.note_heard(0, 100);
        assert_eq!(radio.heard_union_us, 100);
        // Overlap: the sum would give 250, the union gives 200.
        radio.note_heard(50, 200);
        assert_eq!(radio.heard_union_us, 200, "the overlap summed, not merged");
        // A gap is counted whole.
        radio.note_heard(300, 400);
        assert_eq!(radio.heard_union_us, 300);
        // An interval inside an already-counted one adds nothing.
        radio.note_heard(320, 380);
        assert_eq!(radio.heard_union_us, 300);
        // An abutting interval — also counted whole.
        radio.note_heard(400, 450);
        assert_eq!(radio.heard_union_us, 350);
        assert_eq!(radio.heard_until_us, 450);
    }

    #[test]
    fn reception_after_previous_ended_is_clean() {
        let mut radio = RadioState::default();
        let a = radio.begin_rx(0, 0, 1_000);
        let b = radio.begin_rx(1_000, 1_000, 2_000);
        assert!(!a.load(Ordering::Relaxed));
        assert!(!b.load(Ordering::Relaxed));
    }

    /// TASK-783: a frame is registered up to a clock tick before it starts,
    /// so a later registration may start earlier. Overlap is of intervals:
    /// receptions registered out of order collide only if they overlap, and
    /// pruning by the clock keeps a finished-later one that an earlier start
    /// still overlaps.
    #[test]
    fn receptions_registered_out_of_order_collide_only_when_they_overlap() {
        let mut radio = RadioState::default();
        let late = radio.begin_rx(0, 500, 900);
        let early = radio.begin_rx(0, 100, 300);
        assert!(!late.load(Ordering::Relaxed), "disjoint: no collision");
        assert!(!early.load(Ordering::Relaxed), "disjoint: no collision");
        let middle = radio.begin_rx(0, 250, 600);
        assert!(middle.load(Ordering::Relaxed), "overlaps both");
        assert!(early.load(Ordering::Relaxed) && late.load(Ordering::Relaxed));
    }

    /// TASK-783: the half-duplex check reads the node's own frame as an
    /// interval: a frame registered ahead does not kill a reception that
    /// ends before it starts.
    #[test]
    fn half_duplex_spares_a_reception_before_the_own_frame_starts() {
        let mut radio = RadioState {
            tx_busy_from_us: 2_000,
            tx_busy_until_us: 5_000,
            ..Default::default()
        };
        let before = radio.begin_rx(1_000, 1_000, 2_000);
        assert!(!before.load(Ordering::Relaxed));
        let during = radio.begin_rx(1_000, 1_500, 2_500);
        assert!(during.load(Ordering::Relaxed));
    }

    #[test]
    fn half_duplex_kills_reception_while_transmitting() {
        let mut radio = RadioState {
            tx_busy_until_us: 5_000,
            ..Default::default()
        };
        let rx = radio.begin_rx(1_000, 1_000, 2_000);
        assert!(
            rx.load(Ordering::Relaxed),
            "a node cannot receive while it transmits"
        );
    }

    #[test]
    fn prune_drops_finished_receptions() {
        let mut radio = RadioState::default();
        radio.begin_rx(0, 0, 1_000);
        radio.begin_rx(2_000, 2_000, 3_000);
        radio.prune_rx(2_500);
        assert_eq!(radio.rx_inflight.len(), 1);
    }

    /// P2 S5: the medium's bitrate and the band of the same-named channel preset must
    /// coincide. If they diverged, in one run the serialization delay of a packet would be
    /// computed at one speed and the air occupancy at another, and the model would
    /// silently contradict itself.
    #[test]
    fn medium_bitrate_matches_link_preset_of_same_name() {
        for name in ["ble", "wifi_adhoc", "lora"] {
            let medium = MediumModel::preset_by_name(name).expect(name);
            let link = crate::LinkModel::preset_by_name(name).expect(name);
            assert_eq!(
                medium.bitrate_bps, link.bandwidth_bps,
                "{name}: medium {} bit/s vs channel {} bit/s",
                medium.bitrate_bps, link.bandwidth_bps
            );
        }
    }

    /// BLE provenance: a 251-byte frame must fit in units of milliseconds, not tens,
    /// otherwise the arithmetic in the docs would have diverged
    /// from the constants.
    #[test]
    fn ble_full_ll_payload_costs_single_digit_milliseconds() {
        let m = MediumModel::preset_ble();
        let us = m.airtime_us(251);
        assert!(
            (2_000..=5_000).contains(&us),
            "251 B on BLE = {us} us, expected 2-5 ms"
        );
        // Double counting of overheads on a small frame — a known boundary of the model:
        // for a 128-byte message the fixed part is at least half.
        let small = m.airtime_us(128);
        assert!(
            m.overhead_us * 3 > small,
            "overhead {} us vs full {} us: if their share has dropped \
             below a third — the docs on «the price of a small message» are outdated",
            m.overhead_us,
            small
        );
        // And on an announce the fixed part is already negligible — that is why
        // "a third of the air on node cards" can be quoted, but "the cost of a message" cannot.
        let announce = m.airtime_us(5_428);
        assert!(m.overhead_us * 20 < announce, "announce = {announce} us");
    }

    /// `SIM-COLLISIONS-ARE-A-CLOCK-TICK-ARTIFACT`: the preset must ITSELF know
    /// whether its contention window is representable on the virtual clock.
    ///
    /// The predicate guards not "the right numbers" but the publication: until it
    /// existed, `docs/sim-coverage-matrix.md` for four months printed
    /// `announce_storm | collisions | 24.3%` as a property of the CSMA model.
    #[test]
    fn only_wifi_adhoc_contention_falls_below_the_clock_tick() {
        let wifi = MediumModel::preset_wifi_adhoc();
        // cw_min = 16, slot_us = 9 ⇒ maximum 15 × 9 = 135 µs out of 1000.
        assert_eq!(wifi.max_initial_backoff_us(), 135);
        assert!(
            wifi.contention_below_clock_tick(),
            "the whole wifi_adhoc window ({} us) fits into the tick {VIRTUAL_CLOCK_TICK_US} us",
            wifi.max_initial_backoff_us()
        );

        // Discriminating power: BLE and LoRa cross the millisecond boundary, and their
        // collisions are not a quantisation artifact. The row
        // `announce_storm_lora | 0.0%` in the coverage matrix is correct.
        for name in ["ble", "lora"] {
            let m = MediumModel::preset_by_name(name).expect(name);
            assert!(
                !m.contention_below_clock_tick(),
                "{name}: window {} us must be wider than the tick {VIRTUAL_CLOCK_TICK_US} us",
                m.max_initial_backoff_us()
            );
        }
        assert_eq!(MediumModel::preset_ble().max_initial_backoff_us(), 3 * 625);
        assert_eq!(MediumModel::preset_lora().max_initial_backoff_us(), 10_000);
    }

    /// The predicate's threshold is exactly one tick, checked from both sides of the boundary.
    /// Without this arm the predicate could return a constant and stay green
    /// on the test above.
    #[test]
    fn contention_predicate_flips_exactly_at_the_clock_tick() {
        // cw_min = 11 ⇒ maximum = 10 slots, and the tick divides evenly by them.
        let base = MediumModel {
            cw_min: 11,
            cw_max: 11,
            ..MediumModel::preset_wifi_adhoc()
        };
        // Exactly one tick — already representable.
        let at_tick = MediumModel {
            slot_us: VIRTUAL_CLOCK_TICK_US / 10,
            ..base
        };
        assert_eq!(at_tick.max_initial_backoff_us(), VIRTUAL_CLOCK_TICK_US);
        assert!(!at_tick.contention_below_clock_tick());

        let below = MediumModel {
            slot_us: at_tick.slot_us - 1,
            ..base
        };
        assert!(below.max_initial_backoff_us() < VIRTUAL_CLOCK_TICK_US);
        assert!(below.contention_below_clock_tick());

        // Degenerate window (`cw_min = 1`): the back-off is always 0, there is no
        // spreading at all — and the predicate must recognise this, not divide by zero.
        let degenerate = MediumModel {
            cw_min: 1,
            cw_max: 1,
            ..base
        };
        assert_eq!(degenerate.max_initial_backoff_us(), 0);
        assert!(degenerate.contention_below_clock_tick());
    }

    #[test]
    fn preset_by_name_covers_radio_presets() {
        for name in ["ble", "wifi_adhoc", "lora"] {
            assert!(MediumModel::preset_by_name(name).is_some(), "{name}");
        }
        // Wired medium presets have none — they have no shared air.
        assert!(MediumModel::preset_by_name("tcp_lan").is_none());
    }

    #[test]
    fn lora_cannot_carry_pq_announce_in_reasonable_time() {
        // Illustrating the boundary: 5428 B at 5 kbit/s — that is ~8.7 s of air.
        let m = MediumModel::preset_lora();
        let s = m.airtime_us(5_428) / 1_000_000;
        assert!(s >= 8, "PQ-announce on LoRa = {s} s of airtime");
    }
}
