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
use std::collections::HashMap;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

use min_transport::TransportAddr;

/// Sliding window for counting bandwidth. The reference RNS uses ~60s.
/// The real default is supplied by the caller from `config.announce.window_secs` —
/// this constant exists for documentation and tests.
#[allow(dead_code)]
pub const DEFAULT_WINDOW: Duration = Duration::from_secs(60);
/// If no capacity is set, we assume 1 Mbps (reasonable for Wi-Fi/Ethernet).
/// For BLE/LoRa the caller must pass the real capacity via the config.
/// The real default is supplied by the caller from `config.announce.capacity_bps`.
///
/// `ANNOUNCE-CAP-BANDWIDTH`, first half: a channel for the real bandwidth
/// now exists — [`min_transport::Transport::capacity_bps`] — and the budget
/// is computed via [`effective_capacity_bps`]. The former carry (`SIM-FIND-7`)
/// described exactly its absence: on LoRa (5 kbit/s) the allowed 2% of the
/// implied 1 Mbit/s = 20 kbit/s, i.e. **four times the whole channel
/// bandwidth** — the limiter constrained nothing exactly where it was needed.
///
/// The second half is still open: no production transport reports its bandwidth yet
/// (all answer `None` explicitly, with the reasoning why), so for now it comes from config.
/// So today the value still comes from the config. A number proving that the limit triggers
/// is also not there yet — the simulator scene provides it.
#[allow(dead_code)]
pub const DEFAULT_CAPACITY_BPS: u64 = 1_000_000;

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

pub struct AnnounceRateLimiter {
    capacity_bps: u64,
    cap_percent: f32,
    window: Duration,
    samples: VecDeque<(Instant, u64)>,
}

impl AnnounceRateLimiter {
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
        let cap_bps = ((self.capacity_bps as f64) * (self.cap_percent as f64) / 100.0) as u64;
        projected_bps <= cap_bps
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

    #[cfg(test)]
    pub fn tracked_sources(&self) -> usize {
        self.buckets.len()
    }

    #[cfg(test)]
    pub fn tracked_originators(&self) -> usize {
        self.originators.len()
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
mod tests {
    use super::*;

    /// A6: the numbers in the tests below are in units of a REAL card. Before A5 here
    /// stood "announce ~ 240 B", which understated it twice even then (the real
    /// was 7008 B); after the slim it is **187 B** (golden vector 175 B of packet +
    /// 12 B of profile v2). A test calibration that diverged from the wire guards
    /// not what actually travels.
    const ANNOUNCE_WIRE_BYTES: u64 = 187;

    fn limiter() -> AnnounceRateLimiter {
        // 1 Mbps * 2% / 60s window = 150_000 bytes per window ⇒ ~800 cards.
        AnnounceRateLimiter::new(DEFAULT_CAPACITY_BPS, 2.0, DEFAULT_WINDOW)
    }

    #[test]
    fn empty_state_can_send_normal_announce() {
        let mut l = limiter();
        assert!(l.can_send(Instant::now(), ANNOUNCE_WIRE_BYTES));
    }

    #[test]
    fn many_small_sends_eventually_block() {
        let mut l = limiter();
        let t0 = Instant::now();
        // Window budget = 1 Mbit/s × 2% × 60 s / 8 = 150_000 B ⇒ ~802 cards.
        // Send 700 — it must pass (under the cap).
        for i in 0..700 {
            assert!(
                l.can_send(t0 + Duration::from_millis(i), ANNOUNCE_WIRE_BYTES),
                "i={i}"
            );
            l.record_sent(t0 + Duration::from_millis(i), ANNOUNCE_WIRE_BYTES);
        }
        // Next — past the gap.
        let bytes_in_window = l.bytes_in_window(t0 + Duration::from_millis(700));
        assert!(bytes_in_window > 100_000, "{bytes_in_window}");
    }

    #[test]
    fn samples_expire_after_window() {
        let mut l = limiter();
        let t0 = Instant::now();
        for i in 0..600 {
            l.record_sent(t0 + Duration::from_millis(i), ANNOUNCE_WIRE_BYTES);
        }
        // After DEFAULT_WINDOW + 1s all samples must expire.
        let later = t0 + DEFAULT_WINDOW + Duration::from_secs(1);
        assert_eq!(l.bytes_in_window(later), 0);
        // And we can send again without limits.
        assert!(l.can_send(later, ANNOUNCE_WIRE_BYTES));
    }

    #[test]
    fn rate_cap_blocks_huge_burst() {
        let mut l = limiter();
        let t0 = Instant::now();
        // Burst of 10 MB in one packet — more than capacity * cap_percent => false.
        assert!(!l.can_send(t0, 10_000_000));
    }

    #[test]
    fn low_bitrate_link_blocks_normal_announce() {
        // LoRa-style: 9600 bit/s, 2% = 192 bit/s = 24 B/s = 1440 B/min.
        // A slim card (187 B) fits seven times; the eighth no longer does.
        let mut l = AnnounceRateLimiter::new(9600, 2.0, DEFAULT_WINDOW);
        let t0 = Instant::now();
        for i in 0..7 {
            assert!(l.can_send(t0 + Duration::from_millis(i * 100), ANNOUNCE_WIRE_BYTES));
            l.record_sent(t0 + Duration::from_millis(i * 100), ANNOUNCE_WIRE_BYTES);
        }
        // The eighth would exceed 1440 B / 60 s — refusal.
        assert!(!l.can_send(t0 + Duration::from_secs(1), ANNOUNCE_WIRE_BYTES));
    }

    // ─── SEC-10 carry: IncomingPerSourceLimiter ─────────────────────────────

    fn ip(octet: u8) -> TransportAddr {
        use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
        TransportAddr::Tcp(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(192, 168, 0, octet),
            5000,
        )))
    }

    /// An author (destination_hash) with a unique number — so that the tests
    /// of the per-neighbour axis do not hit the originator cap.
    fn dst(n: u8) -> [u8; ADDRESS_LEN] {
        [n; ADDRESS_LEN]
    }

    /// The real stream of ONE GENUINE card: admission, then crediting the author —
    /// exactly what `node_loop` does (`node.rs`: `allow` before relay,
    /// `charge_originator` inside `if let Some(outcome) =
    /// handle_incoming_announce`, i.e. after `verify()`).
    ///
    /// The arms about the AUTHOR cap call this helper, not a bare `allow`: the cap
    /// counts the verified, and running it through a bare admission would mean
    /// guarding the wrong mechanism (`ANNOUNCE-LIMITER-KEYED-ON-ATTACKER-CHOSEN-ADDR`).
    fn admit_verified(
        l: &mut IncomingPerSourceLimiter,
        from: TransportAddr,
        author: [u8; ADDRESS_LEN],
        now: Instant,
    ) -> bool {
        if l.allow(from, author, now) {
            l.charge_originator(author, now);
            true
        } else {
            false
        }
    }

    /// with_caps with a roomy originator axis (we test the neighbour axis).
    fn neighbor_limiter(
        cap: u32,
        window: Duration,
        max_sources: usize,
    ) -> IncomingPerSourceLimiter {
        IncomingPerSourceLimiter::with_caps(cap, u32::MAX, window, max_sources, 4096)
    }

    #[test]
    fn sec10_per_source_blocks_after_capacity() {
        let mut l = neighbor_limiter(3, Duration::from_secs(60), 16);
        let t0 = Instant::now();
        assert!(l.allow(ip(1), dst(1), t0));
        assert!(l.allow(ip(1), dst(2), t0));
        assert!(l.allow(ip(1), dst(3), t0));
        // Number 4 from the same source in the same window — refused.
        assert!(!l.allow(ip(1), dst(4), t0));
    }

    #[test]
    fn sec10_per_source_isolates_sources() {
        // One source must not take another's budget.
        let mut l = neighbor_limiter(2, Duration::from_secs(60), 16);
        let t0 = Instant::now();
        assert!(l.allow(ip(1), dst(1), t0));
        assert!(l.allow(ip(1), dst(2), t0));
        assert!(!l.allow(ip(1), dst(3), t0));
        // ip(2) is fresh, with its own budget:
        assert!(l.allow(ip(2), dst(4), t0));
        assert!(l.allow(ip(2), dst(5), t0));
        assert!(!l.allow(ip(2), dst(6), t0));
    }

    #[test]
    fn sec10_per_source_window_resets() {
        let window = Duration::from_secs(60);
        let mut l = neighbor_limiter(2, window, 16);
        let t0 = Instant::now();
        assert!(l.allow(ip(1), dst(1), t0));
        assert!(l.allow(ip(1), dst(2), t0));
        assert!(!l.allow(ip(1), dst(3), t0));
        // After the window — the count resets.
        assert!(l.allow(ip(1), dst(4), t0 + window + Duration::from_secs(1)));
    }

    #[test]
    fn sec10_per_source_lru_evicts_oldest_when_full() {
        let mut l = neighbor_limiter(10, Duration::from_secs(60), 2);
        let t0 = Instant::now();
        // 2 sources have taken the cap.
        assert!(l.allow(ip(1), dst(1), t0));
        assert!(l.allow(ip(2), dst(2), t0 + Duration::from_secs(1)));
        assert_eq!(l.tracked_sources(), 2);
        // The third source triggers LRU-evict of ip(1) (smallest window_start).
        assert!(l.allow(ip(3), dst(3), t0 + Duration::from_secs(2)));
        assert_eq!(l.tracked_sources(), 2);
        // ip(1) was evicted ⇒ if it returns, it is counted from scratch.
        assert!(l.allow(ip(1), dst(4), t0 + Duration::from_secs(3)));
    }

    // ─── SIM-FIND-5: hybrid originator axis ───────────────────────────────

    #[test]
    fn hybrid_many_originators_one_neighbor_all_pass() {
        // line-12 shape: 12 authors × 6 announces via ONE neighbour per window.
        // With the former per-neighbour cap=10, only 10 of 72 passed.
        let mut l = IncomingPerSourceLimiter::new();
        let t0 = Instant::now();
        let mut admitted = 0;
        for round in 0..6u8 {
            for author in 0..12u8 {
                if l.allow(
                    ip(1),
                    dst(author),
                    t0 + Duration::from_secs(round as u64 * 10),
                ) {
                    admitted += 1;
                }
            }
        }
        assert_eq!(admitted, 72, "all legitimate multi-hop announces pass");
    }

    #[test]
    fn hybrid_single_originator_capped() {
        // One author hits PER_ORIGINATOR_ANNOUNCE_CAPACITY,
        // even when the neighbour axis is far from its cap.
        let mut l = IncomingPerSourceLimiter::new();
        let t0 = Instant::now();
        for _ in 0..PER_ORIGINATOR_ANNOUNCE_CAPACITY {
            assert!(admit_verified(&mut l, ip(1), dst(7), t0));
        }
        assert!(
            !admit_verified(&mut l, ip(1), dst(7), t0),
            "the 11th from the same author is rejected"
        );
        // Another author via the same neighbour — passes.
        assert!(admit_verified(&mut l, ip(1), dst(8), t0));
    }

    #[test]
    fn hybrid_originator_cap_is_global_across_neighbors() {
        // Copies of one author via k neighbours do NOT give k×cap (anti-relay-
        // amplification): the key is global.
        let mut l = IncomingPerSourceLimiter::with_caps(100, 4, Duration::from_secs(60), 16, 16);
        let t0 = Instant::now();
        assert!(admit_verified(&mut l, ip(1), dst(7), t0));
        assert!(admit_verified(&mut l, ip(2), dst(7), t0));
        assert!(admit_verified(&mut l, ip(3), dst(7), t0));
        assert!(admit_verified(&mut l, ip(1), dst(7), t0));
        assert!(
            !admit_verified(&mut l, ip(2), dst(7), t0),
            "the author's 5th copy summed across all neighbours is rejected"
        );
    }

    #[test]
    fn hybrid_forged_dest_flood_capped_by_neighbor_cap() {
        // A flood with invented dest_hash does not get around the external per-neighbour cap.
        let mut l = IncomingPerSourceLimiter::new();
        let t0 = Instant::now();
        let mut admitted = 0u32;
        for i in 0..=PER_NEIGHBOR_ANNOUNCE_CAPACITY {
            if l.allow(
                ip(1),
                dst((i % 250) as u8),
                t0 + Duration::from_millis(i as u64),
            ) {
                admitted += 1;
            }
        }
        assert_eq!(
            admitted, PER_NEIGHBOR_ANNOUNCE_CAPACITY,
            "the 129th (over the cap) is rejected"
        );
    }

    #[test]
    fn hybrid_denial_does_not_burn_other_axis_budget() {
        // A refusal on the originator axis does NOT increment the neighbour budget.
        let mut l = IncomingPerSourceLimiter::with_caps(2, 1, Duration::from_secs(60), 16, 16);
        let t0 = Instant::now();
        assert!(admit_verified(&mut l, ip(1), dst(7), t0));
        // dst(7) exhausted → refusal; the neighbour budget must remain 1/2.
        assert!(!admit_verified(&mut l, ip(1), dst(7), t0));
        assert!(!admit_verified(&mut l, ip(1), dst(7), t0));
        // The second admission from the neighbour is still available (another author).
        assert!(admit_verified(&mut l, ip(1), dst(8), t0));
    }

    #[test]
    fn hybrid_originator_window_resets() {
        let window = Duration::from_secs(60);
        let mut l = IncomingPerSourceLimiter::with_caps(100, 2, window, 16, 16);
        let t0 = Instant::now();
        assert!(admit_verified(&mut l, ip(1), dst(7), t0));
        assert!(admit_verified(&mut l, ip(1), dst(7), t0));
        assert!(!admit_verified(&mut l, ip(1), dst(7), t0));
        assert!(admit_verified(
            &mut l,
            ip(1),
            dst(7),
            t0 + window + Duration::from_secs(1)
        ));
    }

    #[test]
    fn hybrid_originator_map_lru_bounded() {
        let mut l =
            IncomingPerSourceLimiter::with_caps(u32::MAX, 10, Duration::from_secs(60), 16, 2);
        let t0 = Instant::now();
        assert!(admit_verified(&mut l, ip(1), dst(1), t0));
        assert!(admit_verified(
            &mut l,
            ip(1),
            dst(2),
            t0 + Duration::from_secs(1)
        ));
        assert_eq!(l.tracked_originators(), 2);
        // A third author → LRU-evict of dst(1).
        assert!(admit_verified(
            &mut l,
            ip(1),
            dst(3),
            t0 + Duration::from_secs(2)
        ));
        assert_eq!(l.tracked_originators(), 2);
    }

    /// `ANNOUNCE-LIMITER-KEYED-ON-ATTACKER-CHOSEN-ADDR`, acceptance: forgeries with
    /// the victim's address do not spend its budget.
    ///
    /// Measurement BEFORE the fix (arm C, `announce_limiter_forged_originator`): of 30
    /// forgeries the limiter admitted exactly 10 — that is, the whole author budget
    /// burned — and the victim's genuine card was then DROPPED for 60 s.
    #[test]
    fn a_forged_flood_does_not_burn_the_victims_author_budget() {
        let mut l = IncomingPerSourceLimiter::new();
        let t0 = Instant::now();
        let victim = dst(0x7E);

        // The forgeries come from CHANGING sources: the external axis never fires,
        // its bucket is new every time.
        let forgeries = PER_ORIGINATOR_ANNOUNCE_CAPACITY * 3;
        let mut admitted = 0u32;
        for i in 0..forgeries {
            if l.allow(ip((i % 250) as u8), victim, t0) {
                admitted += 1;
            }
            // verify() of the forgery fails ⇒ `charge_originator` is not called.
        }
        // Evidence of execution: the forgeries DID reach admission and were not screened
        // out earlier by the external axis — otherwise the arm would be green past the mechanism.
        assert_eq!(
            admitted, forgeries,
            "all forgeries must pass admission: verify cuts them, not the victim's budget"
        );

        // The effect for which it all exists: the victim's genuine card from an honest
        // neighbour passes and is credited to it.
        assert!(
            admit_verified(&mut l, ip(200), victim, t0),
            "the victim's card must pass after the forgery flood"
        );
        assert_eq!(
            l.tracked_originators(),
            1,
            "exactly one — the verified one — must appear in the author map"
        );
    }

    /// The reverse half, without which the fix is indistinguishable from "the author axis
    /// was removed": a VERIFIED author still hits its own cap.
    #[test]
    fn the_author_cap_still_bites_for_verified_announces() {
        let mut l = IncomingPerSourceLimiter::new();
        let t0 = Instant::now();
        for i in 0..PER_ORIGINATOR_ANNOUNCE_CAPACITY {
            assert!(
                admit_verified(&mut l, ip((i % 250) as u8), dst(7), t0),
                "card {i} of the verified author must pass"
            );
        }
        assert!(
            !l.allow(ip(200), dst(7), t0),
            "an author who exhausted the window is cut BEFORE verify — the cap is live"
        );
        // And it is global across neighbours: a change of source does not get around it.
        assert!(!l.allow(ip(201), dst(7), t0));
    }

    /// The second half of the same defect: a claimed address no longer opens a
    /// bucket. Otherwise a flow of invented authors from `MAX_TRACKED_ORIGINATORS` would
    /// evict the real ones by LRU, and the cap would stop counting where it is needed.
    #[test]
    fn a_forged_flood_does_not_populate_the_author_map() {
        let mut l =
            IncomingPerSourceLimiter::with_caps(u32::MAX, 10, Duration::from_secs(60), 16, 2);
        let t0 = Instant::now();
        for i in 0..50u32 {
            assert!(
                l.allow(ip(1), dst((i % 250) as u8), t0),
                "admission does not depend on the claimed author"
            );
        }
        assert_eq!(
            l.tracked_originators(),
            0,
            "no author bucket is created by a claim"
        );
    }

    /// `ANNOUNCE-CAP-BANDWIDTH`, acceptance "nothing changes on the default":
    /// a transport that does not know its bandwidth must leave the config value
    /// untouched. Today ALL production transports answer this way, so this is
    /// the behaviour of the whole fleet, not an edge case.
    #[test]
    fn unknown_transport_capacity_leaves_the_config_value_untouched() {
        assert_eq!(
            effective_capacity_bps(None, DEFAULT_CAPACITY_BPS),
            DEFAULT_CAPACITY_BPS
        );
        assert_eq!(effective_capacity_bps(None, 5_000), 5_000);
    }

    /// The tighter bound wins, from whichever side it came.
    /// Both arms are needed: the rule "the transport outranks" would pass only the first,
    /// "the config outranks" only the second, and both would silently allow a budget above
    /// one of the declared ceilings.
    #[test]
    fn the_narrower_bound_wins_from_either_side() {
        assert_eq!(
            effective_capacity_bps(Some(5_000), DEFAULT_CAPACITY_BPS),
            5_000,
            "a slow interface does not get noisy under a generous config"
        );
        assert_eq!(
            effective_capacity_bps(Some(DEFAULT_CAPACITY_BPS), 5_000),
            5_000,
            "a fast interface does not override the operator's ban"
        );
    }

    /// Degenerate input: zero bandwidth. We check not "nicely" but that the budget does not
    /// become GREATER than zero — otherwise "the interface is silent" would turn into
    /// permission to send.
    #[test]
    fn zero_capacity_is_not_widened() {
        assert_eq!(effective_capacity_bps(Some(0), DEFAULT_CAPACITY_BPS), 0);
        assert_eq!(effective_capacity_bps(None, 0), 0);
    }

    /// `ANNOUNCE-RATE-CAP-ACCEPTS-NEGATIVE-AND-NAN`, the half "what exactly
    /// breaks". The measurement is taken here with the real type, not a probe on `rustc`:
    /// `cap_bps = (capacity * percent / 100.0) as u64`, the `f64 → u64` cast
    /// in Rust is **saturating**, so a negative percentage and `NaN` give exactly
    /// `0`, and with a zero ceiling `can_send` is falsely false for ANY real card
    /// (187 B in a 60 s window = 24 bps > 0). The node stops announcing itself at all.
    ///
    /// The arm stays green after the fix as well: it guards the arithmetic
    /// of the limiter, not the loader. The config must cut off such a percentage
    /// (`Config::validate_numeric`) — here it is proven WHY.
    #[test]
    fn negative_or_nan_cap_percent_silences_the_node() {
        let control = limiter().can_send(Instant::now(), ANNOUNCE_WIRE_BYTES);
        assert!(control, "control: at 2% the real card passes");

        for percent in [-1.0f32, f32::NAN] {
            let mut l = AnnounceRateLimiter::new(DEFAULT_CAPACITY_BPS, percent, DEFAULT_WINDOW);
            assert!(
                !l.can_send(Instant::now(), ANNOUNCE_WIRE_BYTES),
                "percent={percent}: the card must be cut by a zero ceiling"
            );
        }
    }

    // ─── ANNOUNCE-LIMITER-DROPS-INSTEAD-OF-HOLDING: AnnounceVerifyBudget ────

    /// Control: WITHOUT a node-wide budget, the per-neighbour axis alone lets
    /// admitted verify work scale linearly with how many distinct transport
    /// addresses the attacker presents — each address gets its own,
    /// independent `PER_NEIGHBOR_ANNOUNCE_CAPACITY`.
    #[test]
    fn without_a_global_budget_the_neighbor_axis_alone_scales_with_address_count() {
        let mut l = neighbor_limiter(
            PER_NEIGHBOR_ANNOUNCE_CAPACITY,
            PER_SOURCE_ANNOUNCE_WINDOW,
            4096,
        );
        let t0 = Instant::now();
        let addresses: u8 = 8;
        let mut admitted = 0u32;
        for addr in 0..addresses {
            for author in 0..PER_NEIGHBOR_ANNOUNCE_CAPACITY {
                if l.allow(ip(addr), dst((author % 250) as u8), t0) {
                    admitted += 1;
                }
            }
        }
        assert_eq!(
            admitted,
            u32::from(addresses) * PER_NEIGHBOR_ANNOUNCE_CAPACITY,
            "8 addresses give exactly 8x the ceiling of one — along this axis total spend is not \
                bounded"
        );
    }

    /// Treatment: WITH the global budget consulted alongside the per-source
    /// gate, the same 8-address flood (1024 admits without a ceiling) is
    /// capped at [`ANNOUNCE_VERIFY_BUDGET_CAPACITY`] regardless of how the
    /// traffic is spread across addresses.
    #[test]
    fn a_global_verify_budget_caps_admits_across_however_many_neighbor_addresses() {
        let mut l = neighbor_limiter(
            PER_NEIGHBOR_ANNOUNCE_CAPACITY,
            PER_SOURCE_ANNOUNCE_WINDOW,
            4096,
        );
        let mut budget =
            AnnounceVerifyBudget::new(ANNOUNCE_VERIFY_BUDGET_CAPACITY, PER_SOURCE_ANNOUNCE_WINDOW);
        let t0 = Instant::now();
        let addresses: u8 = 8; // 8 × 128 = 1024, well above the 512 budget ceiling
        let mut admitted = 0u32;
        for addr in 0..addresses {
            for author in 0..PER_NEIGHBOR_ANNOUNCE_CAPACITY {
                if l.allow(ip(addr), dst((author % 250) as u8), t0) && budget.try_consume(t0) {
                    admitted += 1;
                }
            }
        }
        assert_eq!(
            admitted, ANNOUNCE_VERIFY_BUDGET_CAPACITY,
            "8 addresses (without the ceiling they would give 1024) still hit the node-wide \
                ceiling"
        );
    }

    #[test]
    fn verify_budget_resets_after_the_window() {
        let mut budget = AnnounceVerifyBudget::new(2, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(budget.try_consume(t0));
        assert!(budget.try_consume(t0));
        assert!(
            !budget.try_consume(t0),
            "ceiling exhausted within the window"
        );
        assert!(
            budget.try_consume(t0 + Duration::from_secs(61)),
            "window expired — counter reset"
        );
    }
}
