// SPDX-License-Identifier: Apache-2.0
//! Per-process announce rate-limiter.
//!
//! Reference: `Reticulum.py::ANNOUNCE_CAP = 2.0` — the ceiling on the channel width
//! allocated to announce traffic. Protection against floods (storm reconnects,
//! low-throughput channels such as BLE/LoRa).
//!
//! Pure logic: a sliding-window byte counter, no sockets, no tokio.
//! The caller invokes [`AnnounceRateLimiter::can_send`] before sending; if false,
//! it skips the tick. After a successful send — [`AnnounceRateLimiter::record_sent`].
//!
//! [`IncomingPerSourceLimiter`] — a separate guard: a pre-verify limit on
//! announce frequency on the incoming path, keyed by the source address of the transport-
//! level. The CPU vector of Ed25519 verify is closed BEFORE the verify itself (otherwise
//! verify becomes a DoS amplifier).

use min_identity::ADDRESS_LEN;
use min_packet::path::TAG_LEN;
use std::collections::HashMap;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

use min_transport::TransportAddr;

/// `ANNOUNCE-CAP-BANDWIDTH`: the bandwidth from which the announce budget is computed.
///
/// We take the **smaller** of what the transport reported and what stands in the
/// config. Neither "the transport outranks" nor "the config outranks": both numbers are upper
/// bounds, and the limiter must respect the tighter one. An operator who set
/// 5 kbit/s expressed "do not make more noise than this", and a physically fast interface
/// has no right to override it; a transport that reported 5 kbit/s states a fact, and
/// a generous config does not cancel it. In any case the budget cannot end up ABOVE
/// each of the inputs — this is the very property for which
/// `min` was chosen.
///
/// `None` from the transport means "don't know" and therefore takes no part at all:
/// an unknown value has no right to raise the estimate or to zero it.
pub fn effective_capacity_bps(from_transport: Option<u64>, from_config: u64) -> u64 {
    match from_transport {
        Some(measured) => measured.min(from_config),
        None => from_config,
    }
}

/// Sliding-window byte counter that keeps our outgoing announces under
/// `cap_percent` of the interface bandwidth.
pub struct AnnounceRateLimiter {
    capacity_bps: u64,
    cap_percent: f32,
    window: Duration,
    samples: VecDeque<(Instant, u64)>,
}

impl AnnounceRateLimiter {
    /// Limiter for an interface of `capacity_bps` bits/s, allowing announces
    /// `cap_percent` percent of it, averaged over `window`.
    pub fn new(capacity_bps: u64, cap_percent: f32, window: Duration) -> Self {
        Self {
            capacity_bps,
            cap_percent,
            window,
            samples: VecDeque::new(),
        }
    }

    /// Can we send `bytes` right now without exceeding the cap?
    pub fn can_send(&mut self, now: Instant, bytes: u64) -> bool {
        self.expire(now);
        let total: u64 = self.samples.iter().map(|(_, b)| b).sum::<u64>() + bytes;
        // bits per window → bps
        let projected_bps = (total * 8) / self.window.as_secs().max(1);
        projected_bps <= self.cap_bps()
    }

    /// Whether the cap lets no announce through at all: a node silent on
    /// purpose (`rate_cap_percent = 0`, `Config::validate_numeric`). Sends
    /// that keep a budget of their own ask this first, so that the budget
    /// does not become a way around the operator's zero.
    pub fn is_silent(&self) -> bool {
        self.cap_bps() == 0
    }

    fn cap_bps(&self) -> u64 {
        ((self.capacity_bps as f64) * (self.cap_percent as f64) / 100.0) as u64
    }

    /// Record that we sent `bytes` at the moment `now`.
    pub fn record_sent(&mut self, now: Instant, bytes: u64) {
        self.samples.push_back((now, bytes));
    }

    fn expire(&mut self, now: Instant) {
        while let Some(&(t, _)) = self.samples.front() {
            if now.saturating_duration_since(t) > self.window {
                self.samples.pop_front();
            } else {
                break;
            }
        }
    }

    /// Bytes in the window (for debug logs).
    pub fn bytes_in_window(&mut self, now: Instant) -> u64 {
        self.expire(now);
        self.samples.iter().map(|(_, b)| b).sum()
    }
}

// ───────────────────────────────────────────────────────────────────────────
// SEC-10 carry: per-source incoming rate-limiter.
// ───────────────────────────────────────────────────────────────────────────

/// SIM-FIND-5: the ceiling on incoming announces from one transport NEIGHBOUR per window.
/// A neighbour in a multi-hop mesh legitimately relays announces of MANY authors:
/// line-12 gives, via a hub neighbour, 11 authors × 6/min = 66/60s plus PATH_RESPONSE
/// bursts of convergence; 128 ≈ 2× headroom. The CPU budget holds: 128/min ≈ 2.1
/// verify/s (Ed25519+ML-DSA-65) per neighbour — the SEC-10 CPU-DoS target is preserved.
/// (It was 10 — it choked convergence: distant nodes did not receive paths.)
pub const PER_NEIGHBOR_ANNOUNCE_CAPACITY: u32 = 128;
/// SIM-FIND-5: the ceiling per AUTHOR (`destination_hash`) per window —
/// network-inbound in total, regardless of how many neighbours the copies came through;
/// a global key limits relay amplification: k neighbours ≠ k×10/min). The semantics
/// of the former 10/60s SEC-10 (RNS ANNOUNCE_RATE_TARGET ≈ 1.7/60s, ×6 headroom).
/// ⚠️ **The former residual was REFUTED by measurement, not outbid**
/// (`ANNOUNCE-LIMITER-KEYED-ON-ATTACKER-CHOSEN-ADDR`, arm C, 2026-09-01).
/// It went like this: "dest_hash before verify is not authenticated — an attacker can
/// burn the victim's inner budget for ≤1 window; the cost to us is bounded by the external
/// per-neighbour cap". The counterfactual on the ONLY lever — the source — showed
/// that the external cap constrains nothing: with a fixed source **128 of 300** were admitted,
/// with a changing one — **300 of 300**. The key of the external axis
/// (`TransportAddr::Udp { addr, scope_id }`) on `auto_iface` is chosen by the attacker
/// themself, and changing the low bits of the address opens a new bucket.
///
/// Therefore the author axis is no longer charged by the CLAIMED address: admission
/// ([`IncomingPerSourceLimiter::allow`]) only ASKS it, and the card is credited to the author
/// via [`IncomingPerSourceLimiter::charge_originator`] — after
/// `verify()`. The reference is built the same way: RNS checks the signature before crediting
/// (`Transport.py:1676-1679`).
///
/// # ANNOUNCE-A6: re-calibration was not needed (verified by counterfactual)
///
/// A6 S2 lowered the lower bound of the card interval to 60 s, and the arithmetic
/// said the cap would start to bite: a node of degree `d` receives `d + 1` copies
/// of each card per round (neighbours relay it once each), so at
/// `d ≥ 9` ten admissions per window are no longer enough. Measurement confirmed it —
/// `ble_crowd` N=15 with `relay_all` and a 60 s interval gives
/// `announce_suppressed = 1114` out of `rx = 8134` (13.7%), whereas
/// `ble_sparse` (degree ≈5, interval 240 s) gives exactly zero.
///
/// **But raising the cap does not help.** The counterfactual `PER_ORIGINATOR = 64` on the same
/// 3 seeds: delivery **0.143** [0.130..0.210] against **0.270**
/// [0.133..0.323] at a cap of 10; the share of announces on the air did not move
/// (1.2% against 1.1%). The reason is in WHAT is being suppressed: the excess copies are
/// duplicates of ONE round, arriving from different neighbours, and the first of them had already
/// given both the path and the reason to resume. The scene breaks not on cards but on
/// data (91% of the air, 100% occupancy), so admitting more copies
/// only adds work to an already overloaded medium.
///
/// The residual cost, accepted consciously: among the suppressed copies there may be one
/// that arrived by a SHORTER path, and then the route improvement
/// is lost silently. It is not opened as a `SIM-FIND` — the effect is not separated from
/// the noise in any of the measured scenes; if it is ever needed, the fix must be not the cap but
/// making the shorter copy take priority over the duplicate (relay dedup already has such a rule:
/// `hops` strictly less).
pub const PER_ORIGINATOR_ANNOUNCE_CAPACITY: u32 = 10;
/// The counting window (both axes) — the same 60s as the outgoing limiter.
pub const PER_SOURCE_ANNOUNCE_WINDOW: Duration = Duration::from_secs(60);
/// Cap on the number of tracked sources (a mirror of `MAX_KNOWN_DESTINATIONS=4096`
/// in `min-path::PathTable`). On overflow — LRU-evict by `window_start`.
pub const PER_SOURCE_MAX_SOURCES: usize = 4096;
/// Cap on the number of tracked authors (the originator axis; a forged dest_hash flood
/// must not inflate the map). LRU-evict by `window_start`, as for per-source.
pub const MAX_TRACKED_ORIGINATORS: usize = 4096;

/// `ANNOUNCE-LIMITER-DROPS-INSTEAD-OF-HOLDING`, verify-budget remnant: node-
/// wide cap on admitted-path `verify()` calls per window. Four times
/// [`PER_NEIGHBOR_ANNOUNCE_CAPACITY`] — enough headroom for several
/// simultaneously busy real neighbours (each individually far under its own
/// 128/min cap on every measured scene, per that constant's own doc) while
/// still bounding a Sybil attacker's TOTAL admitted-path verify cost no
/// matter how many distinct addresses they present. Not re-derived from a
/// fresh sim run: `cargo test --workspace` (`capacity_gate`,
/// `relay_storm_gate`, `announce_hold_sim`) is the regression check — their
/// pinned floors are on delivery ratios, not this number, and it only matters
/// here if one of them goes red.
pub const ANNOUNCE_VERIFY_BUDGET_CAPACITY: u32 = 4 * PER_NEIGHBOR_ANNOUNCE_CAPACITY;

#[derive(Debug, Clone, Copy)]
struct SourceBucket {
    /// How many announces were accepted in the current window.
    count: u32,
    /// Start of the current window.
    window_start: Instant,
}

/// SIM-FIND-5: a hybrid rate limiter for INCOMING announces. Two axes:
/// - **per-neighbour** (`TransportAddr` from `TransportEvent::Packet { from }`):
///   Tcp/Udp by SocketAddr/Ipv6+scope, BLE by identity-hash. An external CPU-DoS
///   guard (a high cap — a neighbour legitimately relays many authors).
/// - **per-originator** (`destination_hash` of the announce, parsed pre-verify
///   for free): the semantics of the former 10/60s SEC-10, globally across network-inbound.
///
/// Admission = both axes under the cap. On admission **only the neighbour axis** is charged:
/// it is keyed on what is visible from the transport. On admission the author axis is
/// only queried — before `verify()` the `destination_hash` is a CLAIM by the sender, not
/// a fact, and debiting someone else's budget by it would hand the attacker a lever against
/// a specific victim. Crediting the author is a separate
/// [`IncomingPerSourceLimiter::charge_originator`] after a successful `verify()`.
///
/// The pre-verify guard stays intact: admission is still called BEFORE the Ed25519/ML-DSA-
/// verify and before the relay broadcast, and the neighbour axis is charged where it was charged.
///
/// Splitting the source does not raise the work ceiling for an attacker, and this is a measurement,
/// not an argument: a flow from changing sources already passes in full today if it
/// names DIFFERENT authors (300 of 300, arm
/// `announce_limiter_forged_originator`). The author axis never constrained
/// such a flow — it constrained only its targeted variant, the very one
/// that hit the victim.
pub struct IncomingPerSourceLimiter {
    buckets: HashMap<TransportAddr, SourceBucket>,
    originators: HashMap<[u8; ADDRESS_LEN], SourceBucket>,
    capacity: u32,
    originator_capacity: u32,
    window: Duration,
    max_sources: usize,
    max_originators: usize,
}

/// Fixed-window peek: `true` if the key is under the cap (the window
/// resets on crossing; a new key is inserted with count=0, LRU-evict on overflow).
/// The increment is a separate [`bump`] ONLY on admission of both axes.
fn bucket_under_cap<K: Copy + Eq + std::hash::Hash>(
    map: &mut HashMap<K, SourceBucket>,
    key: K,
    cap: u32,
    window: Duration,
    max_entries: usize,
    now: Instant,
) -> bool {
    if let Some(bucket) = map.get_mut(&key) {
        if now.saturating_duration_since(bucket.window_start) > window {
            bucket.count = 0;
            bucket.window_start = now;
        }
        return bucket.count < cap;
    }
    evict_oldest_if_full(map, max_entries);
    map.insert(
        key,
        SourceBucket {
            count: 0,
            window_start: now,
        },
    );
    cap > 0
}

/// Read-only: is the key under the cap? No insertion, no window reset, no increment.
///
/// A separate function, not a flag on [`bucket_under_cap`]: an insertion by the
/// CLAIMED key is half of the same defect. An attacker who named
/// `MAX_TRACKED_ORIGINATORS` strangers' addresses would otherwise evict the buckets of
/// real authors by LRU, and the cap would stop counting exactly where it is needed.
/// Now only the authors whose signature we verified live in the author map.
fn bucket_peek_under_cap<K: Eq + std::hash::Hash>(
    map: &HashMap<K, SourceBucket>,
    key: &K,
    cap: u32,
    window: Duration,
    now: Instant,
) -> bool {
    match map.get(key) {
        // No bucket ⇒ nothing has been credited to the author in this window yet.
        None => cap > 0,
        // Window expired ⇒ the counter resets anyway on the first credit.
        Some(bucket) if now.saturating_duration_since(bucket.window_start) > window => cap > 0,
        Some(bucket) => bucket.count < cap,
    }
}

fn bump<K: Copy + Eq + std::hash::Hash>(map: &mut HashMap<K, SourceBucket>, key: K) {
    if let Some(bucket) = map.get_mut(&key) {
        bucket.count += 1;
    }
}

/// `EVICT-OLDEST-THIRD-COPY`: the minimum selection itself lives as one copy in
/// [`crate::relay::evict_oldest`]; only the overflow condition remains here.
fn evict_oldest_if_full<K: Copy + Eq + std::hash::Hash>(
    map: &mut HashMap<K, SourceBucket>,
    max_entries: usize,
) {
    if map.len() < max_entries {
        return;
    }
    crate::relay::evict_oldest(map, |b: &SourceBucket| b.window_start);
}

impl Default for IncomingPerSourceLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl IncomingPerSourceLimiter {
    /// Limiter with the production per-neighbour and per-originator ceilings
    /// and no tracked source.
    pub fn new() -> Self {
        Self {
            buckets: HashMap::new(),
            originators: HashMap::new(),
            capacity: PER_NEIGHBOR_ANNOUNCE_CAPACITY,
            originator_capacity: PER_ORIGINATOR_ANNOUNCE_CAPACITY,
            window: PER_SOURCE_ANNOUNCE_WINDOW,
            max_sources: PER_SOURCE_MAX_SOURCES,
            max_originators: MAX_TRACKED_ORIGINATORS,
        }
    }

    /// Test injection of the caps — the production call is always `new()`.
    pub fn with_caps(
        capacity: u32,
        originator_capacity: u32,
        window: Duration,
        max_sources: usize,
        max_originators: usize,
    ) -> Self {
        Self {
            buckets: HashMap::new(),
            originators: HashMap::new(),
            capacity,
            originator_capacity,
            window,
            max_sources,
            max_originators,
        }
    }

    /// Pre-verify admission. `true` — accept the packet; `false` — refuse it.
    ///
    /// `originator` = `destination_hash`, as the sender NAMED it. Before
    /// `verify()` this is a claim, so the author axis here is only
    /// queried: a genuine author who exhausted their window is still
    /// cut off, while a forgery does not spend anyone's budget. Crediting is a separate
    /// [`Self::charge_originator`] after a successful `verify()`.
    ///
    /// The neighbour axis is charged here: it is keyed on what the transport gives,
    /// and there is nothing to wait for on it.
    pub fn allow(
        &mut self,
        from: TransportAddr,
        originator: [u8; ADDRESS_LEN],
        now: Instant,
    ) -> bool {
        let originator_ok = bucket_peek_under_cap(
            &self.originators,
            &originator,
            self.originator_capacity,
            self.window,
            now,
        );
        let neighbor_ok = bucket_under_cap(
            &mut self.buckets,
            from,
            self.capacity,
            self.window,
            self.max_sources,
            now,
        );
        if neighbor_ok && originator_ok {
            bump(&mut self.buckets, from);
            true
        } else {
            false
        }
    }

    /// The neighbour axis alone, charged on admission.
    fn allow_neighbour(&mut self, from: TransportAddr, now: Instant) -> bool {
        let ok = bucket_under_cap(
            &mut self.buckets,
            from,
            self.capacity,
            self.window,
            self.max_sources,
            now,
        );
        if ok {
            bump(&mut self.buckets, from);
        }
        ok
    }

    /// Credit the card to the AUTHOR. Call only where authorship is proven:
    /// after `verify()` (for a card), or where there is nothing to prove and the admission
    /// is itself the event (a path request carries no signature at all).
    ///
    /// The separation from [`Self::allow`] is the essence of the fix
    /// `ANNOUNCE-LIMITER-KEYED-ON-ATTACKER-CHOSEN-ADDR`: while crediting went by the
    /// claimed address, anyone could burn the victim's budget.
    pub fn charge_originator(&mut self, originator: [u8; ADDRESS_LEN], now: Instant) {
        // The result is not needed: admission already happened above. The call here is for the
        // insertion of the bucket and the reset of an expired window — the counter must reflect
        // what actually passed verify, even if it is the last card in the window.
        let _ = bucket_under_cap(
            &mut self.originators,
            originator,
            self.originator_capacity,
            self.window,
            self.max_originators,
            now,
        );
        bump(&mut self.originators, originator);
    }

    /// Number of transport addresses (neighbours) with a live bucket.
    #[cfg(test)]
    pub fn tracked_sources(&self) -> usize {
        self.buckets.len()
    }

    /// Number of announce originators with a live bucket.
    #[cfg(test)]
    pub fn tracked_originators(&self) -> usize {
        self.originators.len()
    }

    /// Cards credited to `originator` in its live window.
    #[cfg(test)]
    pub fn originator_charges(&self, originator: &[u8; ADDRESS_LEN]) -> u32 {
        self.originators.get(originator).map_or(0, |b| b.count)
    }
}

/// TASK-908: how many copies of one path request are answered when the answer
/// goes only to the neighbour a copy came from. One ask reaches us once per
/// path between the two nodes (three or four copies over Wi-Fi), and any one
/// of those paths may be the only one that carries the answer back.
pub const PATH_ANSWERS_PER_ASK_DIRECT: u32 = 4;
/// The same for an answer that is broadcast: the first one reaches everybody.
pub const PATH_ANSWERS_PER_ASK_BROADCAST: u32 = 1;

/// TASK-908: which path requests for our own addresses get an answer.
///
/// The per-address cap ([`PER_ORIGINATOR_ANNOUNCE_CAPACITY`]) counts asks, not
/// copies: copies of one ask share its `tag`. The tag is not authenticated, so
/// a replayed one buys no more than the `per_ask` answers of its ask. Whatever
/// the number of source addresses, one of our addresses gives at most
/// `PER_ORIGINATOR_ANNOUNCE_CAPACITY * per_ask` answers per window: 40 direct
/// or 10 broadcast.
#[derive(Default)]
pub struct PathAnswerLimiter {
    rl: IncomingPerSourceLimiter,
    /// Asks admitted in the window: answers given and when the ask came. Only
    /// an admitted ask gets here, so the per-address cap bounds the map.
    asks: HashMap<([u8; ADDRESS_LEN], [u8; TAG_LEN]), SourceBucket>,
}

impl PathAnswerLimiter {
    /// Limiter with the production ceilings and no ask seen.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether this copy of the ask `tag` for `target` is answered; charges
    /// everything it has to.
    pub fn admit(
        &mut self,
        from: TransportAddr,
        target: [u8; ADDRESS_LEN],
        tag: [u8; TAG_LEN],
        per_ask: u32,
        now: Instant,
    ) -> bool {
        let window = self.rl.window;
        let live = |ask: &SourceBucket| now.saturating_duration_since(ask.window_start) <= window;
        let key = (target, tag);
        if let Some(ask) = self.asks.get_mut(&key).filter(|ask| live(ask)) {
            let ok = ask.count < per_ask && self.rl.allow_neighbour(from, now);
            ask.count += u32::from(ok);
            return ok;
        }
        if !self.rl.allow(from, target, now) {
            return false;
        }
        self.rl.charge_originator(target, now);
        self.asks.retain(|_, ask| live(ask));
        self.asks.insert(
            key,
            SourceBucket {
                count: 1,
                window_start: now,
            },
        );
        true
    }

    /// Admission by the neighbour's own cap, with nothing charged to `target`.
    pub fn admit_neighbour(
        &mut self,
        from: TransportAddr,
        target: [u8; ADDRESS_LEN],
        now: Instant,
    ) -> bool {
        self.rl.allow(from, target, now)
    }
}

/// `ANNOUNCE-LIMITER-DROPS-INSTEAD-OF-HOLDING`, verify-budget remnant:
/// [`IncomingPerSourceLimiter::allow`] only bounds the per-neighbour axis
/// (keyed on `TransportAddr`) and the per-originator axis (keyed on a
/// pre-verify claim, and only ever tightening, never widening, the total).
/// Neither axis has a node-wide ceiling, so an attacker presenting N distinct
/// transport addresses — Sybil TCP connections, or spoofed UDP source tuples
/// on `auto_iface`, the same lever `ANNOUNCE-LIMITER-KEYED-ON-ATTACKER-CHOSEN-
/// ADDR` used against the originator axis — gets N × `PER_NEIGHBOR_ANNOUNCE_
/// CAPACITY` worth of Ed25519+ML-DSA-65 `verify()` admitted, unbounded in N
/// (`tests::without_a_global_budget_the_neighbor_axis_alone_scales_with_
/// address_count`).
///
/// This budget adds a third axis, keyed on nothing (one counter for the whole
/// node), checked in ADDITION to the per-source gate, not instead of it. An
/// announce that clears the per-source gate but finds this budget spent is
/// held exactly like a per-source refusal
/// (`crate::announce_hold::HeldAnnounces`): refused work still gets a later
/// chance, it is just not free to `verify()` on demand.
///
/// Charged at admission (`try_consume`), not after `verify()`: unlike the
/// originator axis — whose key is an unauthenticated claim until verified —
/// the resource this bounds is the `verify()` CPU work itself, spent the
/// moment we decide to call it regardless of whether the signature turns out
/// valid.
pub struct AnnounceVerifyBudget {
    capacity: u32,
    window: Duration,
    count: u32,
    window_start: Option<Instant>,
}

impl AnnounceVerifyBudget {
    /// Budget of `capacity` admitted verifications per fixed `window`, starting empty.
    pub fn new(capacity: u32, window: Duration) -> Self {
        Self {
            capacity,
            window,
            count: 0,
            window_start: None,
        }
    }

    /// `true` and charges the budget if the current window still has room;
    /// `false` and leaves the budget untouched otherwise. Fixed window, reset
    /// on the first call after it elapses — same semantics as
    /// [`bucket_under_cap`], without the `HashMap` indirection a keyless,
    /// node-wide counter does not need.
    pub fn try_consume(&mut self, now: Instant) -> bool {
        match self.window_start {
            Some(start) if now.saturating_duration_since(start) <= self.window => {}
            _ => {
                self.window_start = Some(now);
                self.count = 0;
            }
        }
        if self.count >= self.capacity {
            return false;
        }
        self.count += 1;
        true
    }
}

#[cfg(test)]
mod tests;
