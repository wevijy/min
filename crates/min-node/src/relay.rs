// SPDX-License-Identifier: Apache-2.0
//! Pure-logic helpers for `transport-mode = on` relay logic.
//!
//! Reference: `RNS/Transport.py::transport_outgoing` (~lines 1100-1200).
//!
//! When relaying:
//! 1. `hops++`. If `hops > MAX_HOPS` → drop (loop guard).
//! 2. HEADER_1 → HEADER_2: we insert `transport_id` = hash of the intermediate node
//!    (our long-term identity hash).
//! 3. Anti-loop tag cache for path-request: a single `(target_hash, tag)` pair
//!    is forwarded only once per window.
//!
//! Pure logic — no sockets, no I/O, no tokio. The caller invokes the helpers,
//! applies (or not) their outputs, and sends via `ServerSender::broadcast_except`.

use min_identity::{ADDRESS_LEN, TRUNCATED_HASH_LEN};
use min_packet::TAG_LEN;
use std::collections::HashMap;
use std::time::{Duration, Instant};

use min_packet::{AnnouncePacket, DataPacket, LinkProof, LinkRequest, PathRequest, ProofPacket};

/// Reference RNS `Transport.PATHFINDER_E = 1`-ish — we use 128 as a safety margin.
/// In practice a mesh of 5-10 hops is already a lot; 128 is overkill.
///
/// **ANNOUNCE-A6: do NOT lower it, verified by measurement.** An adaptive ceiling by
/// node degree was considered (BitChat tactic: TTL 7, at degree ≥6 clamped to 5). The hop
/// histogram on the heaviest relay scene
/// (`ble_sparse` r=60, `--trace packets`, 112k pkt events) showed
/// a maximum of **10** hops, with 1.1% of events at `hops ≥ 7` and
/// 0.3% at `hops ≥ 8`. After duplicate suppression (SIM-FIND-10 for `Data`,
/// A6 for announce) flooding is damped by DEDUP, not by this counter: each node
/// relays a packet roughly once, and the total cost is ≈ N regardless of the
/// ceiling. The ceiling cuts only the floods whose diameter exceeds it — i.e. a
/// gain of ≤1% of airtime, and the price is paid exactly by long-range deliveries
/// (`line_conv_L12` — 11 hops). It adds no safety either:
/// an attacker with `hops = 0` gets ≤N relays anyway; dedup bounds it.
pub const MAX_HOPS: u8 = 128;

/// Time-to-live for tag-cache entries. Reference RNS `PR_TAG_WINDOW = 30s`.
pub const TAG_CACHE_TTL: Duration = Duration::from_secs(30);

/// SIM-FIND-13: how long we remember the identity of an already relayed `LinkRequest`.
///
/// Same meaning as [`DATA_RELAY_MEMORY_TTL`]: this is NOT a suppression window —
/// suppression is done by the hop counter ([`PacketDedup`]); this is only a lifetime limit
/// for an entry in the table, and therefore it is long.
///
/// **Why there was a window here, and why that proved to be a mistake.** SIM-FIND-4 damped
/// LR duplicates with a 500 ms window, chosen SMALLER than the initiator's retransmit backoff base
/// (1 s), so as not to swallow a deliberate retry. The doc of
/// [`DATA_RELAY_MEMORY_TTL`] warns about this construction ("a short window lets through a copy
/// that came back around the loop"), but the LR itself kept it: SIM-FIND-10 moved
/// `Data` to hops, A6 — announce, and nobody touched this arm.
/// Measurement `ble_sparse` r=30 (degree 15.9, `--trace packets`): **394 originals of
/// LR produced 530,163 relays** — amplification ×1346 and a flat plateau of copies
/// across ALL 128 hop levels, i.e. 72% of the scene's airtime. A copy traverses the mesh
/// for longer than 500 ms; by the time it returns the window has expired, and the loop opens again
/// on every node.
pub const LR_RELAY_MEMORY_TTL: Duration = Duration::from_secs(30);

/// SIM-FIND-10: how long we remember the identity of a relayed Data.
///
/// This is NOT a "suppression window" — suppression is governed by the hop counter (see
/// [`PacketDedup`]); the TTL is only needed so the table does not grow forever. Therefore
/// it may be long: it must survive a copy's trip around the loop (under
/// congestion a frame sits in the queue for seconds — measurement `ble_sparse` r=60: wait
/// 4.1e6 ms over 3e5 frames, p95 queue depth = 32 frames).
///
/// NOT A WINDOW, WHY. A window keyed on one identity does not work in either direction:
/// a short one (500 ms, as for LR) lets through the copy that came back around the loop —
/// exactly this is what gave rise to the storm; a long one eats the HONEST retransmit, because
/// the re-send is byte-identical to the original (`outbox_retry_frame` keeps the
/// ready ciphertext; the ratchet re-sends handshake stages via
/// `HS_RETRANSMIT_BASE` = 1 s). What separates them is not time but `hops`.
pub const DATA_RELAY_MEMORY_TTL: Duration = Duration::from_secs(30);

/// SIM-FIND-10: minimum gap between relays of copies that arrived at the SAME
/// hop distance. Such copies are brought by equidistant neighbours within one
/// flood burst (tens of ms) — we suppress them; a genuine retransmit arrives
/// no sooner than `HS_RETRANSMIT_BASE` (1 s), so it passes.
///
/// INVARIANT: strictly LESS than both `HS_RETRANSMIT_BASE` and
/// `RATCHET_LR_RETRANSMIT_BASE` (both 1 s) — otherwise the relay swallows the deliberate
/// retry of the initiator. With SIM-FIND-13 this gap is shared by `Data`, announce and
/// `LinkRequest`: all three distinguish loop and retransmit the same way.
pub const SAME_HOPS_RELAY_GAP: Duration = Duration::from_millis(500);

/// ANNOUNCE-A6: how long we remember the identity of an already relayed announce.
///
/// A separate constant from [`DATA_RELAY_MEMORY_TTL`], because an announce has
/// a different source of repeats. A byte-identical Data comes back as an HONEST
/// retransmit (the same ciphertext), and there the TTL is a compromise. An announce has no repeat
/// at all: `random_hash` carries 5 random bytes + a timestamp,
/// so every new announce yields a different key by construction, and one and the
/// same key means exactly one thing — a copy that came back through the network. So the TTL
/// is needed only to survive a copy's trip across the mesh diameter under congestion
/// (`ble_sparse` r=60 measurement: airtime wait up to single seconds per frame), and
/// long here is safer than short: a short one reopens the loop, while a
/// long one merely takes a place in the table with its cap.
pub const ANNOUNCE_RELAY_MEMORY_TTL: Duration = Duration::from_secs(60);

/// SIM-FIND-10: TTL of a reverse-path entry. It covers the window in which the LP is awaited
/// by the initiator and the window in which the sender awaits delivery-proof (30 s).
///
/// `PKT-F16`: the LP-wait window stopped being a single number — it grows with
/// the distance to the addressee — and this constant became its CEILING
/// (`link_budget::LINK_PROOF_WAIT_MAX`), not a value "with margin". It cannot be otherwise:
/// an LP that returns to the relay with an expired entry is dropped, so
/// waiting for it longer than the TTL here means waiting for a packet with nowhere to go.
/// The invariant is guarded by
/// `node::lr_retransmit_tests::reverse_path_ttl_outlives_answer_windows`.
pub const REVERSE_PATH_TTL: Duration = Duration::from_secs(30);

/// SIM-FIND-10: cap on the entries of the reverse table. A flood of LR/Data from a foreign node
/// would otherwise grow it without bound (memory DoS). On overflow we evict the
/// OLDEST entry: a fresh reverse path is worth more than a stale one.
pub const REVERSE_PATH_CAP: usize = 4096;

/// SIM-FIND-13 S2: how long we remember a Link's path that passes through us.
///
/// Exactly as long as the Link itself lives: `link_state::STALE_TIME` = 720 s
/// (`KEEPALIVE` 360 s × 2). Shorter is impossible — the entry would expire in the middle of a live
/// session, and the Link's traffic would fall back to broadcast flooding, i.e.
/// exactly what S2 moves away from. It is refreshed by every packet that passes,
/// so the ceiling touches only idle links. Overflow is
/// bounded by [`REVERSE_PATH_CAP`] with eviction of the oldest entry: a foreign flood of
/// LRs would otherwise grow the table without limit (the same memory DoS as the reverse
/// paths).
pub const LINK_PATH_TTL: Duration = Duration::from_secs(720);

/// `TAGCACHE-HAS-NO-CAP`: cap on the entries of the anti-loop cache of path-requests.
///
/// The ceiling is the same as [`REVERSE_PATH_CAP`] and `MAX_KNOWN_DESTINATIONS`, and for
/// the same reason: the key `(target_hash, tag)` is chosen entirely by the path-request's sender,
/// so an unauthenticated neighbour could grow the map
/// without limit — the TTL on the stream does not help, it only sets how many
/// seconds the stream manages to accumulate. Of the node's 14 tables, only
/// two had no ceiling, and this is one of them.
pub const TAG_CACHE_CAP: usize = REVERSE_PATH_CAP;

/// Cache `(target_hash, tag) → first_seen` for the anti-loop path-request.
pub struct TagCache {
    seen: HashMap<([u8; ADDRESS_LEN], [u8; TAG_LEN]), Instant>,
    ttl: Duration,
    cap: usize,
}

impl Default for TagCache {
    fn default() -> Self {
        Self::new()
    }
}

impl TagCache {
    /// Empty cache with the production window [`TAG_CACHE_TTL`] and cap
    /// [`TAG_CACHE_CAP`].
    pub fn new() -> Self {
        Self::with_ttl(TAG_CACHE_TTL)
    }

    /// Cache with a non-standard window.
    pub fn with_ttl(ttl: Duration) -> Self {
        Self::with_ttl_and_cap(ttl, TAG_CACHE_CAP)
    }

    /// Cache with a non-standard window and cap — for tests
    /// `TAGCACHE-HAS-NO-CAP` (with the production cap of 4096 a unit test is impractical).
    pub fn with_ttl_and_cap(ttl: Duration, cap: usize) -> Self {
        Self {
            seen: HashMap::new(),
            ttl,
            cap,
        }
    }

    /// Record `(target, tag)` as seen. Returns `true` if this is a new record
    /// (the caller must forward), `false` if a duplicate within the window.
    ///
    /// `RELAY-DEDUP-FULL-SCAN-PER-PACKET`: expiry is checked **on its own
    /// record**, not by a full pass of the map on every packet. The full pass
    /// ([`Self::gc`]) remains, but is called only when the cap is reached, i.e.
    /// once per cap of records, not once per packet. The decision does not change:
    /// the former `retain` removed exactly the records that are read here as
    /// expired.
    pub fn try_record(
        &mut self,
        target: [u8; ADDRESS_LEN],
        tag: [u8; TAG_LEN],
        now: Instant,
    ) -> bool {
        let key = (target, tag);
        if let Some(first_seen) = self.seen.get_mut(&key) {
            if now.saturating_duration_since(*first_seen) <= self.ttl {
                return false;
            }
            *first_seen = now;
            return true;
        }
        self.make_room(now);
        self.seen.insert(key, now);
        true
    }

    /// Free room for a new record: first drop expired ones, and only if
    /// that did not help — evict the oldest.
    fn make_room(&mut self, now: Instant) {
        if self.seen.len() < self.cap {
            return;
        }
        self.gc(now);
        if self.seen.len() >= self.cap {
            evict_oldest(&mut self.seen, |t: &Instant| *t);
        }
    }

    /// Delete records older than the cache TTL.
    pub fn gc(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.seen
            .retain(|_, t| now.saturating_duration_since(*t) <= ttl);
    }

    /// Number of `(target, tag)` records held, expired ones included until GC.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// `true` when no record is held.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// SIM-FIND-10: cache of identities of already relayed packets (analogue of RNS
/// `Transport.packet_hashlist`). The key is the relay-invariant `packet_hash`
/// (see [`min_packet::compute_packet_hash`]: neither `hops` nor `transport_id`
/// is part of it, so a copy that came back around the loop yields THE SAME key).
///
/// **The decision is made by `hops`, not by time.** This is the core of the fix. Dedup by
/// "identity seen within a window" structurally does not work here: a re-send
/// is byte-identical to the original (see [`DATA_RELAY_MEMORY_TTL`]), so
/// any window either lets the loop through or swallows the retransmit. But a copy
/// that came back around the loop ALWAYS traversed more hops than the shortest path
/// by which we already saw this packet — while the source's retransmit arrives at
/// the same distance as the original. Hence the rule:
///
/// - identity not seen → relay, remember `hops`;
/// - `hops` LESS than remembered → a shorter path was found, relay;
/// - `hops` EQUAL to remembered → either an equidistant neighbour in a flood burst,
///   or a retransmit; distinguish by the gap [`SAME_HOPS_RELAY_GAP`];
/// - `hops` GREATER than remembered → a loop, drop for the whole TTL.
///
/// Difference from [`TagCache`]: bounded in size (a flood does not grow memory),
/// keyed by a single hash, and takes `hops` into account.
pub struct PacketDedup {
    /// `identity → (minimum seen hops, when last relayed)`.
    /// The key is a relay-invariant packet hash, not an address: it stays 16 bytes.
    /// For `Data`/announce this is `packet_hash`, for `LinkRequest` — `link_id`
    /// (SIM-FIND-13); neither hashes `hops`.
    seen: HashMap<[u8; TRUNCATED_HASH_LEN], (u8, Instant)>,
    ttl: Duration,
    cap: usize,
}

impl PacketDedup {
    /// Empty dedup whose records live `ttl`, capped at [`REVERSE_PATH_CAP`].
    pub fn new(ttl: Duration) -> Self {
        Self {
            seen: HashMap::new(),
            ttl,
            cap: REVERSE_PATH_CAP,
        }
    }

    /// `true` — relay the packet, `false` — duplicate, drop.
    ///
    /// `hops` — the counter from the RECEIVED packet (before the increment by the relay).
    ///
    /// `RELAY-DEDUP-FULL-SCAN-PER-PACKET`: TTL is checked **on the found
    /// record**, not by a full `retain` of the map on every relay packet.
    /// The former order made two full passes per packet — an unconditional
    /// `retain` and a `min_by_key` on eviction — and on a busy table the share of
    /// `retain` grew to 0.759 with 20% on the mandatory SHA-256. The decision after
    /// the move does not change: an expired record is read here exactly as
    /// it was read by the absence after `retain`.
    pub fn try_record(&mut self, packet_hash: [u8; 16], hops: u8, now: Instant) -> bool {
        if let Some((min_hops, last_pass)) = self.seen.get_mut(&packet_hash) {
            if now.saturating_duration_since(*last_pass) > self.ttl {
                // The record expired — the same case as "not seen".
                *min_hops = hops;
                *last_pass = now;
                return true;
            }
            if hops < *min_hops {
                *min_hops = hops;
                *last_pass = now;
                return true;
            }
            if hops == *min_hops && now.saturating_duration_since(*last_pass) >= SAME_HOPS_RELAY_GAP
            {
                *last_pass = now;
                return true;
            }
            return false;
        }
        self.make_room(now);
        self.seen.insert(packet_hash, (hops, now));
        true
    }

    /// Free room for a new record: first drop the expired ones, and only if
    /// that did not help — evict the oldest. Both full passes live here,
    /// i.e. once per `cap` insertions, not once per packet.
    fn make_room(&mut self, now: Instant) {
        if self.seen.len() < self.cap {
            return;
        }
        self.gc(now);
        if self.seen.len() >= self.cap {
            evict_oldest(&mut self.seen, |(_, t)| *t);
        }
    }

    /// Delete records last relayed more than the TTL ago.
    pub fn gc(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.seen
            .retain(|_, (_, t)| now.saturating_duration_since(*t) <= ttl);
    }

    /// Number of packet identities held, expired ones included until GC.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// `true` when no packet identity is held.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// SIM-FIND-10: the reverse-path table (analogue of RNS `Transport.link_table` for
/// LinkProof and `Transport.reverse_table` for Proof).
///
/// Why at all: LP is addressed by `link_id`, Proof by `packet_hash`; neither
/// carries a destination_hash, so they cannot be routed by the path table,
/// and before this they went by FLOOD. But the reverse path is known for free: when
/// an LR (or Data) passed through us, we saw which neighbour it came from —
/// that is where the answer must return. One unicast instead of broadcast removes
/// the amplification structurally, without a dedup window.
///
/// The entry is ONE-SHOT ([`Self::take`]): one LR that passed authorizes exactly one
/// return of the LP. A lost LP is healed by the initiator's LR re-send (SIM-FIND-6, backoff
/// 1s/2s/4s) — it lays the entry again, so one-shot does not break
/// recovery, but it prevents looping on repeated copies of the answer.
pub struct ReversePathTable<A> {
    /// The key is `link_id` or `packet_hash` (whichever the answer is addressed by),
    /// not an address.
    entries: HashMap<[u8; TRUNCATED_HASH_LEN], (A, Instant)>,
    ttl: Duration,
    cap: usize,
}

impl<A> ReversePathTable<A> {
    /// Empty table whose entries live `ttl`, capped at [`REVERSE_PATH_CAP`].
    pub fn new(ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            ttl,
            cap: REVERSE_PATH_CAP,
        }
    }

    /// Remember: the answer to `key` must be given to the neighbour `via`. A repeat record
    /// updates both the neighbour and the time (a fresh path matters more than the old one).
    pub fn record(&mut self, key: [u8; TRUNCATED_HASH_LEN], via: A, now: Instant) {
        self.gc(now);
        if !self.entries.contains_key(&key) && self.entries.len() >= self.cap {
            evict_oldest(&mut self.entries, |(_, t)| *t);
        }
        self.entries.insert(key, (via, now));
    }

    /// Take the reverse path (one-shot). `None` — there is no path or it has expired,
    /// then the packet is dropped: a blind flood as a fallback would return the storm.
    pub fn take(&mut self, key: &[u8; TRUNCATED_HASH_LEN], now: Instant) -> Option<A> {
        let (via, at) = self.entries.remove(key)?;
        if now.saturating_duration_since(at) > self.ttl {
            return None;
        }
        Some(via)
    }

    /// PKT-F14: look at the record WITHOUT consuming it.
    ///
    /// Needed where the decision "whether to forward" is taken AFTER the signature
    /// check. Consuming the record before the check would mean handing the right to burn it
    /// to the first passer-by: one-shot here suppresses duplicates of the real
    /// answer, and does not issue a mandate to a forgery. The same order that A6-S1 fixed
    /// for announces ("first verification, then the dedup record").
    pub fn peek(&self, key: &[u8; TRUNCATED_HASH_LEN], now: Instant) -> Option<&A> {
        let (via, at) = self.entries.get(key)?;
        if now.saturating_duration_since(*at) > self.ttl {
            return None;
        }
        Some(via)
    }

    /// Delete entries recorded more than the TTL ago.
    pub fn gc(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.entries
            .retain(|_, (_, t)| now.saturating_duration_since(*t) <= ttl);
    }

    /// Number of reverse paths held, expired ones included until GC.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// `true` when no reverse path is held.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// SIM-FIND-13 S2: from which side of the Link a packet came to us.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkSide {
    /// Nearer the initiator — the side from which the `LinkRequest` came.
    Initiator,
    /// Nearer the responder — the side from which the `LinkProof` returned.
    Responder,
}

/// SIM-FIND-13 S2: the path of an established Link passing through us — both
/// neighbours between which we stand.
///
/// **Why.** Measurement of a dense scene: `Data` = 96% of airtime, and **100% of this `Data`
/// is addressed to `link_id`, not to an address** (`DataTarget::Single` — exactly 0
/// transmissions). That is, "directed forwarding by the path table" would not route
/// anything at all here: a Link packet has no `destination_hash`.
/// But the path is known for free — the handshake laid it: the LR passed from
/// the initiator, the LP returned from the responder, and every transit node saw from
/// which neighbour each came. From then on the Link's traffic goes along this pair
/// like a switched label: it arrived from the initiator's side — we give it to the
/// responder's side, and vice versa.
///
/// Difference from [`ReversePathTable`], whose entry is ONE-SHOT: there one passing
/// LR authorizes one LP return. Here the entry must survive the whole Link (thousands of
/// packets, [`LINK_PATH_TTL`]), so it is refreshed, not consumed.
///
/// **The fallback is DROP, and this is a measured decision, not caution.** If the pair
/// does not exist (the LP did not return through us, the entry was evicted or expired),
/// the packet is dropped. The "safe" fallback to broadcast looked more reasonable and was
/// rejected by measurement: nodes off the chain are exactly those that do not know the path,
/// and the fallback made them flood, leaving amplification ≈ N. `ble_sparse` r=30, 5
/// seeds: with the fallback 406..480 frames/message and delivery **0.000**, with
/// the drop 58..117 and **0.263**. The safeguard against message loss was
/// what prevented them from arriving.
pub struct LinkPathTable<A> {
    entries: HashMap<[u8; min_packet::LINK_ID_LEN], LinkPath<A>>,
    ttl: Duration,
    cap: usize,
}

struct LinkPath<A> {
    toward_initiator: Option<A>,
    toward_responder: Option<A>,
    last_seen: Instant,
}

impl<A: PartialEq + Clone> LinkPathTable<A> {
    /// Empty table whose idle entries live `ttl`, capped at [`REVERSE_PATH_CAP`].
    pub fn new(ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            ttl,
            cap: REVERSE_PATH_CAP,
        }
    }

    /// Remember the neighbour on one of the Link's sides. A repeat record updates
    /// both the neighbour and the time: a fresh path matters more than the old one.
    ///
    /// Exception (TASK-195): the initiator side of a Link already confirmed by a
    /// LinkProof is not rewritten. `hops` in LR are not signed, and a repeat LR
    /// with a lower count from another neighbour passes dedup — without this rule
    /// it would pull the Link's traffic to the repeater. Before the LP, a repeat LR
    /// (the initiator's
    /// retry) still moves the path.
    pub fn record(
        &mut self,
        link_id: [u8; min_packet::LINK_ID_LEN],
        side: LinkSide,
        via: A,
        now: Instant,
    ) {
        self.gc(now);
        if !self.entries.contains_key(&link_id) && self.entries.len() >= self.cap {
            evict_oldest(&mut self.entries, |p: &LinkPath<A>| p.last_seen);
        }
        let path = self.entries.entry(link_id).or_insert_with(|| LinkPath {
            toward_initiator: None,
            toward_responder: None,
            last_seen: now,
        });
        match side {
            LinkSide::Initiator if path.toward_responder.is_some() => return,
            LinkSide::Initiator => path.toward_initiator = Some(via),
            LinkSide::Responder => path.toward_responder = Some(via),
        }
        path.last_seen = now;
    }

    /// Where to forward a Link packet that came from neighbour `from`: to the
    /// OPPOSITE side. `None` — there is no path; the caller must decide itself
    /// (the fallback is broadcast, see the type's docs).
    ///
    /// `from` matches neither side ⇒ also `None`: this is a copy that arrived
    /// by flood, bypassing the path, and forwarding it would breed a second branch.
    pub fn next_hop(
        &mut self,
        link_id: &[u8; min_packet::LINK_ID_LEN],
        from: &A,
        now: Instant,
    ) -> Option<A> {
        let ttl = self.ttl;
        let path = self.entries.get_mut(link_id)?;
        if now.saturating_duration_since(path.last_seen) > ttl {
            return None;
        }
        let via = if path.toward_initiator.as_ref() == Some(from) {
            path.toward_responder.clone()?
        } else if path.toward_responder.as_ref() == Some(from) {
            path.toward_initiator.clone()?
        } else {
            return None;
        };
        path.last_seen = now;
        Some(via)
    }

    /// Delete Link paths that carried no packet for longer than the TTL.
    pub fn gc(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.entries
            .retain(|_, p| now.saturating_duration_since(p.last_seen) <= ttl);
    }

    /// Number of Link paths held, expired ones included until GC.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// `true` when no Link path is held.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Evict the record with the oldest timestamp. Called only on
/// overflow of the cap, so a linear pass over ≤ cap records is acceptable.
///
/// The key is parameterized: SIM-FIND-13 S2 added a second table keyed by
/// `link_id`. It is also 16 bytes, and a hard-coded `[u8; TRUNCATED_HASH_LEN]`
/// would keep compiling — i.e. the width coupling would be silent.
///
/// `EVICT-OLDEST-THIRD-COPY`: `pub(crate)`, because the second user —
/// [`crate::announce_rate`], where the same minimum selection lay as a copy.
/// The third site (`min-path::PathTable::evict_oldest_if_full`) cannot be merged:
/// the dependency direction is reversed — `min-node` depends on `min-path`.
pub(crate) fn evict_oldest<K: Copy + Eq + std::hash::Hash, V>(
    map: &mut HashMap<K, V>,
    at: impl Fn(&V) -> Instant,
) {
    if let Some(oldest) = map.iter().min_by_key(|(_, v)| at(v)).map(|(k, _)| *k) {
        map.remove(&oldest);
    }
}

/// Prepare a relayed copy of an announce packet. Returns `None` if hops are already
/// exceeded (drop needed).
///
/// `our_transport_id` — our long-term identity hash (`ADDRESS_LEN` = 24 bytes,
/// see the signature), with which we mark ourselves as an intermediate node in HEADER_2.
pub fn prepare_relayed_announce(
    src: &AnnouncePacket,
    our_transport_id: [u8; ADDRESS_LEN],
) -> Option<AnnouncePacket> {
    if src.hops >= MAX_HOPS {
        return None;
    }
    let mut relayed = src.clone();
    relayed.hops = src.hops.saturating_add(1);
    // If HEADER_2 was already there (transport_id filled by a previous relay), we rewrite
    // only if the sender is us — otherwise keep the original (loop detection
    // is done via hops). In practice for the MVP we always write our id — this gives a
    // clear "last hop" semantics, which RNS uses.
    relayed.transport_id = Some(our_transport_id);
    Some(relayed)
}

/// ANNOUNCE-A6: what to do with a foreign announce — the outcome of [`relay_announce`].
#[derive(Debug)]
pub enum AnnounceRelay {
    /// Relay these bytes. `hops` — already incremented (for logs).
    Send {
        /// The relayed announce, serialized with our transport id.
        wire: Vec<u8>,
        /// Hop count of the relayed copy.
        hops: u8,
    },
    /// The signature did not match (or the address did not match the known PQ key of the peer) —
    /// such a thing is not multiplied.
    Unverified(min_packet::AnnounceVerifyError),
    /// We have already relayed a copy of this announce — a loop.
    Duplicate,
    /// `RELAY-DEDUP-LOG-CONFLATES-TWO-CAUSES`: the frame hash was not computed.
    ///
    /// Previously this case returned [`Self::Duplicate`] — **literally the same
    /// variant** as a real repeat, and one value answered two different
    /// questions. Measurement established that on the live path the case is unreachable
    /// (corpus of 65 announces, zero hits with a working positive
    /// control), so it has no counter: it is a violated length invariant,
    /// not a network event.
    Unhashable,
    /// The hop counter is exhausted.
    HopLimit,
    /// This is the answer to someone's path-request (`context = 0x0B`) — address-directed in
    /// meaning, not ours to multiply. RNS: `Transport.py:1872`.
    PathResponse,
    /// AUDIT-4: the relayed copy (with our transport id) is `len` bytes, past
    /// [`min_packet::mtu::RELAYED_WIRE_MAX`]. The receive cap on `app_data` is
    /// wider than the wire on purpose (a node accepts what others send), so
    /// the relay checks the copy itself, as `prepare_relayed_data` does.
    Oversize {
        /// Wire length of the relayed copy, in bytes.
        len: usize,
    },
}

/// ANNOUNCE-A6: the relay decision for an announce — **two rules in one place**,
/// because both are about one thing: do not pay airtime for someone else's junk.
///
/// 1. **Verification before relay** (`SEC-ANNOUNCE-RELAY-PREVERIFY`). Before A5 the order was
///    deliberately reversed: the announce carried an ML-DSA signature, and verifying before relay
///    itself became a CPU amplifier, so the vector was blunted with the limiter (SEC-10).
///    After the slim-down only one Ed25519 remained in the announce — the reason for
///    the order moved
///    into the bundle together with the PQ material. `known_mldsa = Some` (peer verified) gives
///    as a bonus a refusal to relay a forgery to its address: it will not match by
///    `DestinationMismatch` at the FIRST node that knows this peer.
/// 2. **Duplicate suppression** — exactly what SIM-FIND-10 did for `Data`:
///    the decision is by `hops`, not by time. The key is relay-invariant
///    (`compute_packet_hash` hashes neither `hops` nor `transport_id`), so
///    a copy that came back around the loop is recognised; and a NEW announce from the same author
///    always yields a different key, because `random_hash` carries random bytes and
///    a timestamp.
///
/// The order between them matters: first verification, then the dedup record — otherwise
/// a forgery would occupy the slot and silence the genuine announce under the same key.
pub fn relay_announce(
    src: &AnnouncePacket,
    our_transport_id: [u8; ADDRESS_LEN],
    known_mldsa: Option<&[u8; min_identity::ML_DSA_65_PUB_LEN]>,
    dedup: &mut PacketDedup,
    now: Instant,
) -> AnnounceRelay {
    // `PATH-RESPONSE-CONTEXT`, arm 3. A path-request response does not go further —
    // and this is not a decoration of semantics, but compensation for arm 2.
    //
    // Before the flip the suppression came for free: the answer from the table was
    // byte-for-byte that
    // same announce (`hops`/`transport_id` are not in the hash), so at the neighbour it
    // matched the dedup key of an already seen copy. But `compute_packet_hash`
    // hashes the tail FROM the address field, i.e. **together with the context byte** —
    // and as soon as the answer is marked `0x0B` the key diverges, dedup stays silent, and the
    // answer would go as a flood. RNS suppresses explicitly for exactly this reason:
    // an accepted PATH_RESPONSE is not put into the announce table (`Transport.py:1872`).
    //
    // The verification is intentionally placed BEFORE `verify`: a packet we would not relay anyway
    // must not cost us an Ed25519 verification. Path acceptance is
    // not affected by this — the path is written by `handle_incoming_announce`, not this function.
    if src.is_path_response {
        return AnnounceRelay::PathResponse;
    }
    if let Err(e) = src.verify(known_mldsa) {
        return AnnounceRelay::Unverified(e);
    }
    let Some(relayed) = prepare_relayed_announce(src, our_transport_id) else {
        return AnnounceRelay::HopLimit;
    };
    let wire = relayed.to_bytes();
    if wire.len() > min_packet::mtu::RELAYED_WIRE_MAX {
        return AnnounceRelay::Oversize { len: wire.len() };
    }
    // The decision by the `hops` of the RECEIVED packet: the loop always traversed more hops
    // than the shortest path by which we had already seen this announce.
    let Some(key) = min_packet::compute_packet_hash(&wire) else {
        return AnnounceRelay::Unhashable;
    };
    if !dedup.try_record(key, src.hops, now) {
        return AnnounceRelay::Duplicate;
    }
    AnnounceRelay::Send {
        wire,
        hops: relayed.hops,
    }
}

/// Prepare a relayed copy of a data packet. Returns `None` if hops are exceeded
/// or the copy does not fit the MTU.
///
/// `RELAY-DOES-NOT-CHECK-MTU`: `ensure_within_mtu`/`ensure_relayable`
/// exist, but all their sites stand on SENDING — on the relay path there was not
/// one. `DataPacket::from_bytes` checks only the lower bounds, so
/// a single oversize Data frame (the only length-variable entity on
/// this path: the announce has its own `app_data` ceiling, path-request and
/// link-request have fixed length) was relayed by every node of the segment with
/// `transport.mode != Off`.
///
/// Measured by [`DataPacket::wire_len`], not `to_bytes().len()`: serialization
/// here would be superfluous — the caller assembles the bytes itself, and only if the packet
/// passed.
/// Whether the already relayed copy exceeds the wire budget — and by how much.
///
/// As a separate function, because the decision "drop or count" is made by the
/// caller (`min-packet/src/mtu.rs:38`), and the fact of the excess must be
/// observable on its own: otherwise the only witness is a log line,
/// and a test does not turn red from it.
pub fn oversize_for_relay(relayed: &DataPacket) -> Option<usize> {
    let len = relayed.wire_len();
    (len > min_packet::mtu::RELAYED_WIRE_MAX).then_some(len)
}

/// Prepare a relayed copy of a data packet: `hops` + 1 and our transport id.
/// `None` when the hops are exhausted or the copy is past
/// [`min_packet::mtu::RELAYED_WIRE_MAX`] (see [`oversize_for_relay`]).
pub fn prepare_relayed_data(
    src: &DataPacket,
    our_transport_id: [u8; ADDRESS_LEN],
) -> Option<DataPacket> {
    if src.hops >= MAX_HOPS {
        return None;
    }
    let mut relayed = src.clone();
    relayed.hops = src.hops.saturating_add(1);
    relayed.transport_id = Some(our_transport_id);
    if let Some(len) = oversize_for_relay(&relayed) {
        // `RELAY-DOES-NOT-CHECK-MTU` (R): the drop is safe now, not from the very
        // start — and this decision rests on the measurement results, not a half-measure.
        // The ceiling
        // here is RNS's `MTU - IFAC_MIN_SIZE` = 499 B.
        //
        // History: until 2026-09-02 the blocker was an unsegmented group
        // meta (4040 B in one frame); the send half of segmentation removed it
        // (`3f96fc1`). The remaining blocker was the 1-1 PQXDH/MLS handshake over a
        // Link (BUNDLE_REQUEST/RESPONSE_AND_KP/WELCOME, 988..2056 B on the
        // wire — the ML-KEM-1024 key alone, 1568 B, is three times the ceiling)
        // — the length layout and the history of the blocker are in
        // `tests/relay_mtu_ceiling_blocker.rs`.
        //
        // This was the last legitimate source of oversize on the RELAY
        // path: oversize handshake stages no longer go that way — they go
        // as a Resource over the already-up Link
        // (`node::send_ratchet_stage`/`ratchet_session::wrap_handshake_resource`),
        // the same trick as the group meta over PKT-F12. The bare relay has no
        // legitimate traffic left to carry above the ceiling, so the drop now
        // does not kill delivery, it cuts off anomalous traffic.
        tracing::debug!(
            len,
            max = min_packet::mtu::RELAYED_WIRE_MAX,
            "RELAY-OVERSIZE: oversized Data dropped at the relay"
        );
        return None;
    }
    Some(relayed)
}

/// Prepare a relayed copy of a path-request. Returns `None` if hops are exceeded.
pub fn prepare_relayed_path_request(
    src: &PathRequest,
    our_transport_id: [u8; ADDRESS_LEN],
) -> Option<PathRequest> {
    if src.hops >= MAX_HOPS {
        return None;
    }
    let mut relayed = src.clone();
    relayed.hops = src.hops.saturating_add(1);
    relayed.transport_id = Some(our_transport_id);
    Some(relayed)
}

/// PKT-F15: a pause before answering a foreign path-request. RNS
/// `PATH_REQUEST_GRACE = 0.4` (`Transport.py:81`) — "let those who are
/// closer answer first".
///
/// Our meaning is the same, plus one more on top: in a mesh the requested path is known to ALL
/// neighbours at once, and without the pause they would all answer in one burst. The pause + cancel
/// on an overheard announce (`pending_path_answers`) leave on the air, as
/// a rule, a single answer.
pub const PATH_REQUEST_GRACE: Duration = Duration::from_millis(400);

/// PKT-F15: outcome of [`path_answer_from_table`].
#[derive(Debug)]
pub enum PathAnswer {
    /// Answer with these bytes (the addressee's announce, `hops` already incremented).
    Send(Vec<u8>),
    /// We do not know a path to the requested address — nothing to answer with.
    Unknown,
    /// We know the path but did not store the announce (the record was restored
    /// from a disk snapshot).
    /// RNS in this same situation writes a warning and does not answer (`Transport.py:2939`).
    NoCachedAnnounce,
    /// The asker is our next hop to the addressee: answering it by our own
    /// path through it would close a loop (RNS `Transport.py:2947`).
    RequestorIsNextHop,
    /// The announce in the cache does not parse, or has exhausted its hop counter.
    Unusable,
}

/// PKT-F15: answer a foreign path-request from our own table.
///
/// **Why.** Until now only the addressee itself answered a path: for a foreign address the node
/// logged "not own — relay-only" and just relayed the request, and
/// the `path_table` was never read in the handler. So resolution worked
/// only while the addressee itself was on the air and answering; asleep or out of range — two
/// attempts of 15 s each and `Failed{NoPath}`, although the neighbours around hold both the path to
/// it and its identity. RNS gives the path via the FIRST node that knows it
/// (`Transport.py:2933-2994`).
///
/// **Why exactly the stored bytes.** We cannot rebuild a foreign announce —
/// the signature is the author's, and `random_hash` and `app_data` belong to the author.
/// So the answer is a re-emission of the stored packet, exactly as a relay
/// would relay it: `hops + 1` and our `transport_id`. The requester
/// gets the same distance it would get if the announce came by flood through us.
///
/// **RNS's `block_rebroadcasts` comes for free with us.** RNS specifically marks
/// such an answer so that neighbours do not multiply it further. For us this is done by
/// [`PacketDedup`]: the announce key is relay-invariant, and the answer's `hops` is GREATER
/// than already seen ⇒ neighbours recognise it as a loop copy and do not relay it.
/// Accepting and recording the path does not hinder them — acceptance does not consult the dedup.
pub fn path_answer_from_table(
    pr: &PathRequest,
    entry: Option<&min_path::PathEntry>,
    our_transport_id: [u8; ADDRESS_LEN],
) -> PathAnswer {
    let Some(entry) = entry else {
        return PathAnswer::Unknown;
    };
    // The asker = our next_hop to the target: our path to it goes THROUGH him, and
    // answering him with the same path is pointless.
    if let (Some(req), Some(next)) = (pr.transport_id, entry.transport_id) {
        if req == next {
            return PathAnswer::RequestorIsNextHop;
        }
    }
    let Some(wire) = entry.announce_wire.as_ref() else {
        return PathAnswer::NoCachedAnnounce;
    };
    let Ok(cached) = AnnouncePacket::from_bytes(wire) else {
        return PathAnswer::Unusable;
    };
    match prepare_relayed_announce(&cached, our_transport_id) {
        Some(mut relayed) => {
            // `PATH-RESPONSE-CONTEXT`: the answer is marked with context `0x0B`.
            // The cached announce arrived as an ordinary announce, so the flag
            // is set here, not inherited. RNS does the same, only
            // in two steps: `block_rebroadcasts = True` in the announce table
            // (`Transport.py:2962`) and `announce_context = PATH_RESPONSE` on
            // the re-emission (`Transport.py:582`).
            relayed.is_path_response = true;
            PathAnswer::Send(relayed.to_bytes())
        }
        None => PathAnswer::Unusable,
    }
}

/// SIM-FIND-1: prepare a relayed copy of a `LinkRequest`. Returns `None` if
/// hops are exceeded.
///
/// LR is a HEADER_1 packet (no `transport_id` slot), so relay only
/// increments `hops` (loop guard). `link_id` is computed from masked flags +
/// destination + the initiator's keys (`compute_link_id`), NOT from `hops` — both
/// sides get an identical id regardless of hop count. A non-target node
/// silently drops the LR (`handle_incoming_link_request` → `None`), so the flood
/// is safe (symmetric to relay of Data).
pub fn prepare_relayed_link_request(src: &LinkRequest) -> Option<LinkRequest> {
    if src.hops >= MAX_HOPS {
        return None;
    }
    let mut relayed = src.clone();
    relayed.hops = src.hops.saturating_add(1);
    Some(relayed)
}

/// SIM-FIND-13: what to do with a foreign `LinkRequest` — outcome of [`relay_link_request`].
#[derive(Debug)]
pub enum LinkRequestRelay {
    /// Relay. `link_id` is handed out, because the caller must
    /// lay the reverse path along it for the future `LinkProof`, and it is computed
    /// here — there is no need to hash it a second time.
    Send {
        /// The relayed copy, hops incremented.
        lr: LinkRequest,
        /// The Link id computed from the LR.
        link_id: [u8; min_packet::LINK_ID_LEN],
    },
    /// We have already relayed a copy of this LR — a loop.
    Duplicate,
    /// The hop counter is exhausted.
    HopLimit,
}

/// SIM-FIND-13: the relay decision for a `LinkRequest` — by `hops`, not by time.
///
/// The same criterion SIM-FIND-10 gave to `Data` and A6 to announces, and for the same
/// reason: **time does not distinguish a copy that came back around the loop from an honest
/// retransmit, but `hops` does.** A loop always arrives farther than the shortest
/// path by which we already saw this LR; the initiator's repeat arrives at the
/// same distance and later than [`SAME_HOPS_RELAY_GAP`].
///
/// The key is `compute_link_id`: it hashes the destination address and the ephemeral keys
/// of the initiator, but NOT `hops`, so it is relay-invariant. The former key
/// `(destination_hash, link_id)` was redundant — the address is already inside link_id.
/// A new attempt to raise a session takes new ephemeral keys, and so by
/// construction yields a different key: copies of one attempt are suppressed, not the attempts.
pub fn relay_link_request(
    src: &LinkRequest,
    dedup: &mut PacketDedup,
    now: Instant,
) -> LinkRequestRelay {
    let Some(relayed) = prepare_relayed_link_request(src) else {
        return LinkRequestRelay::HopLimit;
    };
    let link_id = min_packet::compute_link_id(src);
    // The decision by the `hops` of the RECEIVED packet (`src.hops`, not `relayed.hops`) —
    // symmetric to the `Data` arm.
    if !dedup.try_record(link_id, src.hops, now) {
        return LinkRequestRelay::Duplicate;
    }
    LinkRequestRelay::Send {
        lr: relayed,
        link_id,
    }
}

/// SIM-FIND-1: prepare a relayed copy of a `LinkProof`. Returns `None` if
/// hops are exceeded. HEADER_1 — relay only increments `hops`. The LP is addressed
/// by `link_id`; only the initiator with a pending link consumes it, others
/// silently ignore it.
pub fn prepare_relayed_link_proof(src: &LinkProof) -> Option<LinkProof> {
    if src.hops >= MAX_HOPS {
        return None;
    }
    let mut relayed = src.clone();
    relayed.hops = src.hops.saturating_add(1);
    Some(relayed)
}

/// PKT-F14: what a transit node remembered about a `LinkRequest` that passed through it.
///
/// Previously the record was a single `via` and answered exactly one question — "where
/// to return the LinkProof". But checking that the LP is genuine cannot be done
/// with a single `via`:
/// the LP signature is made with the RESPONDER's long-term key, and its address is
/// only in the LR. Hence the second field.
#[derive(Debug, Clone)]
pub struct LinkTransit<A> {
    /// The neighbour from which the LR came ⇒ return the LinkProof there.
    pub via: A,
    /// The responder's address from the LR: the key by which the LP is verified is looked up by it.
    pub dest_hash: [u8; ADDRESS_LEN],
}

/// PKT-F14: outcome of [`relay_link_proof`].
#[derive(Debug)]
pub enum LinkProofRelay<A> {
    /// Forward this copy to the neighbour `via` (the LR's reverse path).
    Send {
        /// The relayed copy, signature verified, hops incremented.
        lp: LinkProof,
        /// The neighbour the LR came from.
        via: A,
    },
    /// This LR did not pass through us — we are not on the Link's chain.
    NoReversePath,
    /// The LR passed, but we have no responder keys — nothing to verify the signature with.
    UnknownResponder,
    /// The signature did not match the responder's key — a forgery.
    Unverified,
    /// The hop counter is exhausted.
    HopLimit,
}

/// PKT-F14: the decision to forward a `LinkProof` by a transit node — **with a check
/// of the signature before anything changes in our tables**.
///
/// **What was.** Transit routed by an UNVERIFIED LP: it wrote
/// the `Responder` side into [`LinkPathTable`] unconditionally and first thing, then
/// consumed the one-shot `link_table` record. Any node within
/// range could forge the LP: `link_id` = a hash of the broadcast `LinkRequest` fields
/// ([`min_packet::compute_link_id`]), i.e. computable by anyone who heard the LR, and
/// the signature was not checked at all — an empty one would do. One such packet gave two
/// failures at once: it burned the reverse-path record (the genuine LP went into the "no
/// path, drop" branch, the session did not come up) and redirected all the Link's traffic to
/// the attacker.
///
/// **Order of gates** (`RNS/Transport.py:2160-2195` holds at this very place
/// four):
/// 1. a record of the passed LR exists (RNS: `destination_hash in link_table`);
/// 2. the LP signature is verified with the responder's key (RNS: `peer_identity.validate`);
/// 3. only now does the caller consume the record and write the path.
///
/// **We do not have two of RNS's gates, and this is deliberate.** `packet.hops ==
/// link_entry[REM_HOPS]` and "the LP came from the interface the LR went out on"
/// rely on RNS routing the LR **by** the path table and knowing
/// the distance to the addressee. We flood the LR (SIM-FIND-1: otherwise multi-hop secure is
/// not established at all), so neither an expected hop count nor a single
/// next-hop exists for us at that moment. The signature carries the weight.
///
/// **The cost of an honest refusal.** If we do not know the responder's keys — we do not forward
/// ([`LinkProofRelay::UnknownResponder`]); RNS behaves the same here
/// (`Identity.recall` returned `None` ⇒ the LP is not transported). So transit
/// works only for those whose announce we have seen. The residual TOFU cost
/// remains: if the core-only record about a peer was forged by the first announce
/// (A5-S5), we will verify the LP of "that" peer with the wrong key too — this trade-off is already
/// accepted and is remedied by binding the bundle, not here.
pub fn relay_link_proof<A: Clone>(
    lp: &LinkProof,
    transit: Option<&LinkTransit<A>>,
    responder: Option<&min_identity::PublicIdentity>,
) -> LinkProofRelay<A> {
    let Some(transit) = transit else {
        return LinkProofRelay::NoReversePath;
    };
    let Some(responder) = responder else {
        return LinkProofRelay::UnknownResponder;
    };
    if !link_proof_authentic(lp, responder) {
        return LinkProofRelay::Unverified;
    }
    let Some(relayed) = prepare_relayed_link_proof(lp) else {
        return LinkProofRelay::HopLimit;
    };
    LinkProofRelay::Send {
        lp: relayed,
        via: transit.via.clone(),
    }
}

/// PKT-F14: does the LP signature verify against the responder's long-term Ed25519?
///
/// The transcript is built exactly as at the endpoints
/// (`link_initiator::complete_initiated_link` for classic,
/// `pq_link::finish_pq_link` for PQ), but the branch here is DIFFERENT, and this is
/// deliberate: an endpoint knows which Link it opened and must reject an LP "of another
/// kind"; transit does not know, and must judge by the packet itself
/// — if an ML-KEM ciphertext is present, the transcript is PQ.
///
/// The ML-DSA signature (S8c-6) is NOT checked here: a classical forger is stopped by
/// Ed25519, and a quantum forge is still broken at the initiator,
/// which checks ML-DSA against the key bound into the address. Paying for it on every
/// transit node is pointless.
fn link_proof_authentic(lp: &LinkProof, responder: &min_identity::PublicIdentity) -> bool {
    let Some(signalling) = lp.signalling else {
        return false;
    };
    let responder_ed25519 = responder.sign_pub_bytes();
    let signed = match &lp.responder_mlkem_ct {
        Some(ct) => min_packet::link::signed_data_for_proof_pq(
            &lp.link_id,
            &lp.responder_x25519_pub,
            &responder_ed25519,
            Some(&signalling),
            ct,
        ),
        None => min_packet::signed_data_for_proof(
            &lp.link_id,
            &lp.responder_x25519_pub,
            &responder_ed25519,
            Some(&signalling),
        ),
    };
    responder.verify(&signed, &lp.signature)
}

/// SIM-FIND-1: prepare a relayed copy of a `ProofPacket`. Returns `None` if
/// hops are exceeded. HEADER_1: relay only increments `hops`. The Proof is addressed
/// by `packet_hash`; a node without a matching pending receipt ignores it.
pub fn prepare_relayed_proof(src: &ProofPacket) -> Option<ProofPacket> {
    if src.hops >= MAX_HOPS {
        return None;
    }
    let mut relayed = src.clone();
    relayed.hops = src.hops.saturating_add(1);
    Some(relayed)
}

/// `PROOF-BURNS-REVERSE-PATH-UNVERIFIED`: the [`RelayState::reverse_table`] record
/// of a single Data that passed through us.
///
/// The Proof is addressed by `packet_hash`, but signed with the RECIPIENT's key of the Data
/// (`handlers::push_delivery_proofs`, received at a propagation node); its address
/// is only in the Data itself. Without a second field, the Proof cannot be verified.
#[derive(Debug, Clone)]
pub struct ProofTransit<A> {
    /// The neighbour the Data came from ⇒ return the Proof there.
    pub via: A,
    /// The Data's addressee: the key that verifies the Proof is looked up by it.
    pub dest_hash: [u8; ADDRESS_LEN],
}

/// Outcome of [`relay_proof`].
#[derive(Debug)]
pub enum ProofRelay<A> {
    /// Forward this copy to neighbour `via` (the Data's reverse path).
    Send {
        /// The relayed copy, signature verified, hops incremented.
        proof: ProofPacket,
        /// The neighbour the Data came from.
        via: A,
    },
    /// This Data did not pass through us, or the record is already consumed.
    NoReversePath,
    /// The Data passed, but we have no key for its addressee: nothing to verify with.
    UnknownProver,
    /// The signature does not match the addressee's key: a forgery.
    Unverified,
    /// The hop counter is exhausted.
    HopLimit,
}

/// The decision to forward a `Proof` by a transit node: **the reverse-path record
/// is consumed only after the signature is checked**.
///
/// **What was.** The Proof branch of the node loop removed the one-shot record first
/// line. Anyone who heard the Data can compute `packet_hash`, so one
/// forged Proof burned the reverse path, and the genuine one went into the "no reverse
/// path, drop" branch: the sender got no delivery confirmation.
///
/// **Order**: as in [`relay_link_proof`] (PKT-F14): record exists → hop counter
/// not exhausted → the Data's addressee key exists → signature matches → only
/// now `take`.
///
/// **Deliberate divergence from RNS.** `Transport.py:2245-2256` does not check the
/// Proof signature in transit; its gate is "the Proof came in on the interface
/// the packet went out on". We flood a single Data (`broadcast_except`), so no single
/// outgoing neighbour exists, and the signature carries the weight.
///
/// **The cost of an honest refusal** is the same as for an LP: no addressee key in RAM,
/// so the Proof is not forwarded ([`ProofRelay::UnknownProver`]); the record stays for
/// the next copy.
pub fn relay_proof<A: Clone>(
    table: &mut ReversePathTable<ProofTransit<A>>,
    proof: &ProofPacket,
    prover_of: impl FnOnce(&[u8; ADDRESS_LEN]) -> Option<min_identity::PublicIdentity>,
    now: Instant,
) -> ProofRelay<A> {
    let Some(transit) = table.peek(&proof.packet_hash, now).cloned() else {
        return ProofRelay::NoReversePath;
    };
    // `hops` is outside the signature: an exhausted counter likewise may not consume
    // the record, and a packet that would not go out anyway is not signature-checked.
    let Some(relayed) = prepare_relayed_proof(proof) else {
        return ProofRelay::HopLimit;
    };
    let Some(prover) = prover_of(&transit.dest_hash) else {
        return ProofRelay::UnknownProver;
    };
    if !proof.verify(&prover) {
        return ProofRelay::Unverified;
    }
    table.take(&proof.packet_hash, now);
    ProofRelay::Send {
        proof: relayed,
        via: transit.via,
    }
}

// ───────────────────────────────────────────────────────────────────────────
// `PATH-REQUEST-RELAY-NOT-RATE-LIMITED`: a detector for path-request bursts.
// ───────────────────────────────────────────────────────────────────────────

/// Rate threshold for incoming `PathRequest` from ONE neighbour, in Hz.
///
/// Reference: `RNS/Interfaces/Interface.py::IC_PR_BURST_FREQ = 8`
/// (`should_ingress_limit_pr`). The number is taken whole from the reference, not tuned:
/// we have no measurement of our own of production path-request rates, and inventing a
/// threshold where a measured one exists means a literal with no source.
///
/// What the threshold means for OUR load: a node resolving one address sends
/// at most `PATHFINDER_R + 1 = 2` requests per `request_timeout_secs = 15`
/// (`config::PathfinderConfig`), i.e. ≈0.13 Hz. Eight Hz means ~60
/// simultaneous resolutions from one neighbour, which normal operation never produces.
pub const PATH_REQUEST_BURST_FREQ_HZ: f64 = 8.0;

/// How long the limit holds after the rate has fallen below the threshold.
///
/// Reference: `IC_BURST_HOLD = 15` s. The hysteresis is not decoration: without it
/// a flow running right at the threshold would toggle the limiter on every
/// packet, and half of a burst would pass through.
pub const PATH_REQUEST_BURST_HOLD: Duration = Duration::from_secs(15);

/// Age after which a sample leaves the rate window.
///
/// Reference: `PR_FREQ_DECAY = 1 / PR_MINFREQ_HZ = 10` s.
pub const PATH_REQUEST_FREQ_DECAY: Duration = Duration::from_secs(10);

/// Depth of the sample window. Reference: `IA_FREQ_SAMPLES = 48`.
pub const PATH_REQUEST_FREQ_SAMPLES: usize = 48;

/// Below this many samples in the window, the rate is not computed at all.
///
/// Reference: `IC_DEQUE_MIN_SAMPLE = 2` with the condition `n > MIN_SAMPLE`, i.e.
/// the reference starts counting at three. The point is not to declare a burst from two
/// requests arriving in a row: `n / span` over two samples can be arbitrarily large.
pub const PATH_REQUEST_FREQ_MIN_SAMPLES: usize = 3;

/// Cap on tracked neighbours. The same as [`REVERSE_PATH_CAP`] and
/// [`TAG_CACHE_CAP`], for the same reason: the key comes from the transport, but on
/// `auto_iface` the sender itself chooses the low bits
/// (`ANNOUNCE-LIMITER-KEYED-ON-ATTACKER-CHOSEN-ADDR`), so the map must
/// have a limit. Eviction is of the oldest by last access.
pub const PATH_REQUEST_MAX_SOURCES: usize = REVERSE_PATH_CAP;

/// The rate window of one neighbour plus the hysteresis state.
struct PathRequestSource {
    /// Arrival times of non-duplicate `PathRequest`s, see
    /// [`PathRequestRelayLimiter::should_relay`].
    samples: std::collections::VecDeque<Instant>,
    /// When the limit was switched on; `None` means the limit is off.
    burst_since: Option<Instant>,
    /// For eviction when the map overflows.
    last_seen: Instant,
}

/// `PATH-REQUEST-RELAY-NOT-RATE-LIMITED`: the relay limiter for
/// `PathRequest`, keyed on the NEIGHBOUR the request came from.
///
/// # Why
///
/// A unique `(target_hash, tag)` gave an unconditional `broadcast_except` to all
/// neighbours. `tag` is 16 bytes chosen by the sender, and `PathRequest` has no signature,
/// so a repeat costs nothing and buys one
/// relay from EVERY node of the mesh. Measured (`min-sim`,
/// `tests/path_request_storm.rs`, an 8-node line, 5 seeds): **8.00
/// relays per request**, and the value is linear in the attacker's rate:
/// doubling the number of requests gave ×1.99.
///
/// # Why a BURST detector, not a quota
///
/// The neighbouring backlog line `ANNOUNCE-LIMITER-DROPS-INSTEAD-OF-HOLDING`
/// describes a quota defect: the announce limiter is a fixed window
/// (10 per 60 s, `announce_rate::PER_ORIGINATOR_ANNOUNCE_CAPACITY`), and everything
/// over the quota it DROPS. The quota has two consequences, neither wanted here:
///
/// 1. The quota goes to whoever is faster. A 10 Hz flow takes the window within
///    seconds, and a slow legitimate neighbour in the same bucket
///    gets zero until the window ends. The burst detector does not fire at all,
///    while the rate stays below the threshold, so normal traffic is not touched at all —
///    not "touched little", but not touched.
/// 2. A dropped announce is unrecoverable: the next one may not come for 240 s, and the route
///    to the new addressee is erased. A dropped `PathRequest` is a request,
///    repeated by construction, with a FRESH tag,
///    (`pathfinder::random_tag`, `PATHFINDER_R`), so a repeat hits neither
///    our dedup nor anyone's memory. That is why a drop is allowed here,
///    and not there.
///
/// # What remains as a cost, and it is measured, not assumed
///
/// The limit is per NEIGHBOUR, so one neighbour's flow does not lock out the
/// others: at a node adjacent to both the attacker and a legitimate source,
/// legitimate requests pass in full (measured: 5 of 5 across all seeds).
/// Further down the chain the discriminator disappears: both flows arrive from
/// ONE relaying neighbour, and the first few burst requests
/// that got through before the detector fired switch it on at the next
/// node too. This cost is measured by the same test (`legit_far`), see its header;
/// it is cured not here but by the request being repeated.
///
/// # Implementation
///
/// Mirrors the reference `Interface.should_ingress_limit_pr`: a sliding window of timestamps,
/// rate `n / span`, switch on above the threshold,
/// switch off only when the rate has fallen AND [`PATH_REQUEST_BURST_HOLD`] has passed.
///
/// Two differences from the reference, both deliberate:
/// - the reference drops ONE expired sample per call; here ALL are dropped, otherwise the rate
///   keeps being counted over a window that no longer exists,
///   and answers the wrong question;
/// - the reference, in the call that lifts the limit, still says "limit"; here it passes.
///   An extra drop on the tail
///   of a burst guards nothing.
pub struct PathRequestRelayLimiter<A> {
    sources: HashMap<A, PathRequestSource>,
    burst_freq_hz: f64,
    hold: Duration,
    decay: Duration,
    max_samples: usize,
    min_samples: usize,
    max_sources: usize,
}

impl<A: Copy + Eq + std::hash::Hash> Default for PathRequestRelayLimiter<A> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: Copy + Eq + std::hash::Hash> PathRequestRelayLimiter<A> {
    /// Limiter with the production `PATH_REQUEST_*` thresholds and no sources.
    pub fn new() -> Self {
        Self {
            sources: HashMap::new(),
            burst_freq_hz: PATH_REQUEST_BURST_FREQ_HZ,
            hold: PATH_REQUEST_BURST_HOLD,
            decay: PATH_REQUEST_FREQ_DECAY,
            max_samples: PATH_REQUEST_FREQ_SAMPLES,
            min_samples: PATH_REQUEST_FREQ_MIN_SAMPLES,
            max_sources: PATH_REQUEST_MAX_SOURCES,
        }
    }

    /// Should a `PathRequest` arriving from `from` at time `now` be relayed?
    ///
    /// Called **after** the dedup on `(target_hash, tag)`, and only for new
    /// requests: a copy that came back around the loop is not new load from
    /// the neighbour, and charging it would count node degree as the attacker's rate:
    /// in a mesh each request arrives `d` times, at degree `d`.
    pub fn should_relay(&mut self, from: A, now: Instant) -> bool {
        let max_samples = self.max_samples;
        let decay = self.decay;
        let min_samples = self.min_samples;
        let burst_freq_hz = self.burst_freq_hz;
        let hold = self.hold;

        if !self.sources.contains_key(&from) && self.sources.len() >= self.max_sources {
            evict_oldest(&mut self.sources, |s: &PathRequestSource| s.last_seen);
        }
        let source = self
            .sources
            .entry(from)
            .or_insert_with(|| PathRequestSource {
                samples: std::collections::VecDeque::with_capacity(max_samples),
                burst_since: None,
                last_seen: now,
            });
        source.last_seen = now;
        if source.samples.len() == max_samples {
            source.samples.pop_front();
        }
        source.samples.push_back(now);
        while source
            .samples
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) > decay)
        {
            source.samples.pop_front();
        }

        let freq = source.frequency_hz(now, min_samples);
        match source.burst_since {
            Some(since) => {
                if freq < burst_freq_hz && now.saturating_duration_since(since) > hold {
                    source.burst_since = None;
                    true
                } else {
                    false
                }
            }
            None => {
                if freq > burst_freq_hz {
                    source.burst_since = Some(now);
                    false
                } else {
                    true
                }
            }
        }
    }

    /// How many neighbours are tracked (for tests of the cap).
    pub fn tracked_sources(&self) -> usize {
        self.sources.len()
    }

    /// Whether this neighbour is limited now: for tests and logs only; the decision
    /// is taken by [`Self::should_relay`].
    pub fn is_limiting(&self, from: &A) -> bool {
        self.sources
            .get(from)
            .is_some_and(|s| s.burst_since.is_some())
    }
}

impl PathRequestSource {
    /// `n / span` over the window. Fewer than `min_samples` samples gives zero: on two
    /// back-to-back requests the ratio is arbitrarily large and is not a burst
    /// by itself.
    fn frequency_hz(&self, now: Instant, min_samples: usize) -> f64 {
        if self.samples.len() < min_samples {
            return 0.0;
        }
        let Some(oldest) = self.samples.front() else {
            return 0.0;
        };
        let span = now.saturating_duration_since(*oldest).as_secs_f64();
        if span <= 0.0 {
            return 0.0;
        }
        self.samples.len() as f64 / span
    }
}

/// State needed ONLY by the relay: three dedup windows, the tag cache, reverse
/// paths, and its own transport_id.
///
/// Before this, seven separate locals lived among the 63 locals of `node_loop` (50 of
/// them `mut`) and were threaded through the whole `select!` arm of 3150 lines. Gathered into
/// one struct, they give the relay code exactly what it needs, instead of the whole
/// environment of the loop.
pub struct RelayState<A> {
    /// Anti-loop cache of relayed path-requests, keyed on `(target_hash, tag)`.
    pub tag_cache: TagCache,
    /// `PATH-REQUEST-RELAY-NOT-RATE-LIMITED`: the relay limiter for
    /// path-requests, keyed on the source neighbour.
    pub path_request_rl: PathRequestRelayLimiter<A>,
    /// Duplicate suppression for relayed LinkRequests (`SIM-FIND-13`).
    pub lr_dedup: PacketDedup,
    /// Duplicate suppression for relayed Data (`SIM-FIND-10`).
    pub data_dedup: PacketDedup,
    /// Duplicate suppression for relayed announces (`ANNOUNCE-A6`).
    pub announce_dedup: PacketDedup,
    /// Reverse paths for Link transit (`SIM-FIND-10`).
    pub link_table: ReversePathTable<LinkTransit<A>>,
    /// The Link path, for all of its traffic (`SIM-FIND-13 S2`).
    pub link_paths: LinkPathTable<A>,
    /// Reverse paths for Proofs: a single Data's `packet_hash` → neighbour and
    /// addressee (`PROOF-BURNS-REVERSE-PATH-UNVERIFIED`).
    pub reverse_table: ReversePathTable<ProofTransit<A>>,
    /// This node's address, substituted as transport_id of the relayed packet.
    pub our_transport_id: [u8; ADDRESS_LEN],
}

impl<A: Copy + Eq + std::hash::Hash> RelayState<A> {
    /// Empty relay state with the production windows, stamping relayed packets
    /// with `our_transport_id`.
    pub fn new(our_transport_id: [u8; ADDRESS_LEN]) -> Self {
        Self {
            tag_cache: TagCache::new(),
            path_request_rl: PathRequestRelayLimiter::new(),
            lr_dedup: PacketDedup::new(LR_RELAY_MEMORY_TTL),
            data_dedup: PacketDedup::new(DATA_RELAY_MEMORY_TTL),
            announce_dedup: PacketDedup::new(ANNOUNCE_RELAY_MEMORY_TTL),
            link_table: ReversePathTable::new(REVERSE_PATH_TTL),
            link_paths: LinkPathTable::new(LINK_PATH_TTL),
            reverse_table: ReversePathTable::new(REVERSE_PATH_TTL),
            our_transport_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::{Destination, PrivateIdentity};

    fn fake_announce(hops: u8) -> AnnouncePacket {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        let mut p = AnnouncePacket::build(&id, &dest, [0u8; 10], b"x");
        p.hops = hops;
        p
    }

    #[test]
    fn tag_cache_first_record_succeeds() {
        let mut c = TagCache::new();
        let now = Instant::now();
        assert!(c.try_record([1; ADDRESS_LEN], [2; 16], now));
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn tag_cache_duplicate_within_ttl_rejected() {
        let mut c = TagCache::new();
        let t0 = Instant::now();
        c.try_record([1; ADDRESS_LEN], [2; 16], t0);
        let same = c.try_record([1; ADDRESS_LEN], [2; 16], t0 + Duration::from_secs(10));
        assert!(!same);
    }

    /// `TAGCACHE-HAS-NO-CAP`: the key `(target_hash, tag)` is chosen entirely by
    /// the path-request sender, so without a cap the map grew by exactly
    /// as many entries as the neighbour could send within the TTL. Instrument: map growth on
    /// a known larger number of unique keys than the cap.
    #[test]
    fn tag_cache_is_capped() {
        let cap = 8;
        let mut c = TagCache::with_ttl_and_cap(TAG_CACHE_TTL, cap);
        let t0 = Instant::now();
        let mut accepted = 0usize;
        for i in 0..1000u32 {
            let mut target = [0u8; ADDRESS_LEN];
            target[..4].copy_from_slice(&i.to_be_bytes());
            if c.try_record(target, [7; TAG_LEN], t0) {
                accepted += 1;
            }
            assert!(
                c.len() <= cap,
                "the map outgrew the ceiling at iteration {i}: {}",
                c.len()
            );
        }
        // Execution evidence: the insert path was run by each of the 1000 iterations,
        // so the cap was exercised by a thousand attempts, not zero.
        assert_eq!(
            accepted, 1000,
            "all keys are unique — each passed insertion"
        );
        assert_eq!(c.len(), cap, "the map stands exactly at the ceiling");
    }

    /// `RELAY-DEDUP-FULL-SCAN-PER-PACKET`: expiry is read from the record itself,
    /// not by a full pass over the map. The decision is unchanged: a record past
    /// the TTL is relayed again.
    #[test]
    fn packet_dedup_expired_entry_is_relayed_again_without_gc() {
        let mut d = PacketDedup::new(Duration::from_secs(10));
        let t0 = Instant::now();
        assert!(d.try_record([1; 16], 3, t0));
        // The gap here must be SMALLER than `SAME_HOPS_RELAY_GAP` (500 ms): at the same
        // distance and later than the gap, a repeat is deliberately passed — this is
        // the initiator's retransmit, not a loop (an invariant of the constant). Taking
        // one second here would measure not the dedup but that very rule.
        assert!(
            !d.try_record([1; 16], 3, t0 + Duration::from_millis(100)),
            "within TTL and within the gap — duplicate"
        );
        assert!(
            d.try_record([1; 16], 3, t0 + Duration::from_secs(11)),
            "past TTL the record must read as new, without an explicit gc"
        );
    }

    #[test]
    fn packet_dedup_is_capped() {
        let mut d = PacketDedup::new(Duration::from_secs(600));
        let t0 = Instant::now();
        for i in 0..(REVERSE_PATH_CAP as u32 + 500) {
            let mut key = [0u8; 16];
            key[..4].copy_from_slice(&i.to_be_bytes());
            assert!(d.try_record(key, 1, t0), "key {i} is unique");
            assert!(d.len() <= REVERSE_PATH_CAP);
        }
        assert_eq!(d.len(), REVERSE_PATH_CAP);
    }

    // ─── RELAY-DOES-NOT-CHECK-MTU ───────────────────────────────────────────

    fn data_with_token(len: usize) -> DataPacket {
        DataPacket::new([9; ADDRESS_LEN], vec![0xAB; len], 0x00)
    }

    /// Exceeding the budget is **visible** — exactly at the boundary, not "somewhere near".
    ///
    /// Both halves are required. A frame at the ceiling must stay silent; otherwise
    /// a function declaring everything oversize would pass. A frame one byte
    /// larger must name the length, otherwise a function that counts
    /// nothing would pass.
    #[test]
    fn oversize_is_seen_exactly_at_the_budget_edge() {
        let our = [1; ADDRESS_LEN];
        let base = prepare_relayed_data(&data_with_token(0), our)
            .expect("an empty packet must pass")
            .wire_len();
        let room = min_packet::mtu::RELAYED_WIRE_MAX - base;

        let exact = prepare_relayed_data(&data_with_token(room), our)
            .expect("a frame exactly at budget passes");
        assert_eq!(exact.wire_len(), min_packet::mtu::RELAYED_WIRE_MAX);
        assert_eq!(
            oversize_for_relay(&exact),
            None,
            "exactly at budget — not oversized"
        );

        // One byte over budget, `prepare_relayed_data` now drops the frame
        // (see `oversize_data_is_dropped_now_that_the_pq_handshake_routes_via_resource`
        // below): `oversize_for_relay` is checked here on a copy assembled
        // by hand with the same assembly that `prepare_relayed_data` does internally
        // before its decision to drop.
        let mut over = data_with_token(room + 1);
        over.hops = over.hops.saturating_add(1);
        over.transport_id = Some(our);
        assert_eq!(
            oversize_for_relay(&over),
            Some(min_packet::mtu::RELAYED_WIRE_MAX + 1),
            "one byte over budget — oversized, and the length is named"
        );
        assert!(
            prepare_relayed_data(&data_with_token(room + 1), our).is_none(),
            "oversized is now dropped at the relay"
        );
    }

    /// An oversize Data is **dropped** at the relay — the blocker is lifted.
    ///
    /// `RELAY-DOES-NOT-CHECK-MTU` (R): the last legitimate source of
    /// oversize on this path, the 1-1 PQXDH/MLS handshake over a Link,
    /// (BUNDLE_REQUEST/RESPONSE_AND_KP/WELCOME), NO LONGER goes raw
    /// as a relayed frame: oversize stages go as a Resource over the already
    /// established Link (`node::send_ratchet_stage`,
    /// `ratchet_session::wrap_handshake_resource`), by the same method that
    /// group meta used earlier (`3f96fc1`). The length layout and the history of
    /// the blocker: `tests/relay_mtu_ceiling_blocker.rs`.
    ///
    /// The arm turns red if the drop is ever removed without the replacement: then
    /// an oversize frame would be relayed raw again, bypassing the Resource.
    #[test]
    fn oversize_data_is_dropped_now_that_the_pq_handshake_routes_via_resource() {
        let our = [1; ADDRESS_LEN];
        // 4040 B is not a round number: that is how much the group meta weighed in one
        // frame before segmentation. The frame class is unchanged: a length is a length.
        let welcome_sized = data_with_token(4040);
        assert!(
            prepare_relayed_data(&welcome_sized, our).is_none(),
            "oversized is dropped: legitimate traffic of that length is no longer carried raw by \
                the relay"
        );
        // 64 KiB — beyond any legitimate frame. Also dropped.
        assert!(prepare_relayed_data(&data_with_token(64 * 1024), our).is_none());
    }

    #[test]
    fn tag_cache_duplicate_after_ttl_accepted() {
        let mut c = TagCache::new();
        let t0 = Instant::now();
        c.try_record([1; ADDRESS_LEN], [2; 16], t0);
        let later = c.try_record(
            [1; ADDRESS_LEN],
            [2; 16],
            t0 + TAG_CACHE_TTL + Duration::from_secs(1),
        );
        assert!(later);
    }

    // ---- SIM-FIND-10: PacketDedup ----

    /// The core of SIM-FIND-10: a looped copy (more hops) is suppressed for ANY
    /// length of time, while the source's retransmit (same hops, later than the gap) passes.
    /// This pair of properties is incompatible with dedup on a single time window.
    #[test]
    fn packet_dedup_kills_loop_copy_but_passes_retransmit() {
        let mut d = PacketDedup::new(DATA_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        assert!(d.try_record([7; 16], 0, t0), "the first copy is relayed");

        // The copy came back around the loop: more hops. The LR window (500 ms) would have
        // let it through — exactly this gap produced the storm. The hops rule suppresses
        // it both at 3 s and at 25 s.
        assert!(!d.try_record([7; 16], 2, t0 + Duration::from_secs(3)));
        assert!(!d.try_record([7; 16], 5, t0 + Duration::from_secs(25)));

        // Source retransmit: the same hops as the original, after
        // HS_RETRANSMIT_BASE. It must pass, otherwise the relay silently eats
        // the delivery retry.
        assert!(
            d.try_record([7; 16], 0, t0 + Duration::from_secs(1)),
            "a retransmit at the same distance must pass"
        );
    }

    /// Equidistant neighbours bring the copy within a single flood burst —
    /// those are duplicates, not a retransmit.
    #[test]
    fn packet_dedup_suppresses_same_hops_burst() {
        let mut d = PacketDedup::new(DATA_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        assert!(d.try_record([7; 16], 1, t0));
        assert!(!d.try_record([7; 16], 1, t0 + Duration::from_millis(10)));
        assert!(!d.try_record([7; 16], 1, t0 + Duration::from_millis(499)));
        // Beyond the gap, it is already a retransmit.
        assert!(d.try_record([7; 16], 1, t0 + SAME_HOPS_RELAY_GAP));
    }

    /// A shorter path is new route information: relay at once.
    #[test]
    fn packet_dedup_passes_strictly_shorter_path() {
        let mut d = PacketDedup::new(DATA_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        assert!(d.try_record([7; 16], 3, t0));
        assert!(d.try_record([7; 16], 1, t0 + Duration::from_millis(5)));
        // hops=1 is now remembered, and a copy with hops=3 is a loop.
        assert!(!d.try_record([7; 16], 3, t0 + Duration::from_millis(10)));
    }

    /// SIM-FIND-10: a copy arriving via a DIFFERENT neighbour must yield the same
    /// dedup key: the relay wrote its own `transport_id` and incremented `hops`,
    /// but the packet identity does not change. Without this property, dedup at the
    /// relay would not work at all.
    #[test]
    fn relayed_copy_keeps_dedup_identity() {
        let original = fake_announce(0);
        let hash_of = |a: &AnnouncePacket| min_packet::compute_packet_hash(&a.to_bytes()).unwrap();
        let via_r1 = prepare_relayed_announce(&original, [0x5A; ADDRESS_LEN]).unwrap();
        let via_r2 = prepare_relayed_announce(&original, [0xA5; ADDRESS_LEN]).unwrap();
        assert_eq!(hash_of(&original), hash_of(&via_r1));
        assert_eq!(hash_of(&via_r1), hash_of(&via_r2));
    }

    // ─── ANNOUNCE-A6: relay_announce ────────────────────────────────────────

    /// The announce of a concrete identity (needed to forge its address).
    fn announce_of(id: &PrivateIdentity, hops: u8) -> (AnnouncePacket, Destination) {
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        let mut p = AnnouncePacket::build(id, &dest, [0u8; 10], b"x");
        p.hops = hops;
        (p, dest)
    }

    fn is_send(d: &AnnounceRelay) -> bool {
        matches!(d, AnnounceRelay::Send { .. })
    }

    #[test]
    fn relay_announce_passes_genuine_and_suppresses_loop() {
        let mut d = PacketDedup::new(ANNOUNCE_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        let (a, _) = announce_of(&PrivateIdentity::generate(), 1);
        assert!(is_send(&relay_announce(
            &a,
            [1; ADDRESS_LEN],
            None,
            &mut d,
            t0
        )));
        // The same announce, returned around the loop with a larger hop count.
        let mut looped = a.clone();
        looped.hops = 3;
        assert!(matches!(
            relay_announce(&looped, [1; ADDRESS_LEN], None, &mut d, t0),
            AnnounceRelay::Duplicate
        ));
    }

    /// The dedup key must tell DIFFERENT announces of one author apart, otherwise
    /// suppression would eat a path update and the network would silently stop converging.
    /// They are told apart by `random_hash` (5 random bytes + a timestamp).
    #[test]
    fn relay_announce_does_not_suppress_a_fresh_card_of_same_author() {
        let mut d = PacketDedup::new(ANNOUNCE_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        let first = AnnouncePacket::build(&id, &dest, [7u8; 10], b"x");
        let second = AnnouncePacket::build(&id, &dest, [9u8; 10], b"x");
        assert!(is_send(&relay_announce(
            &first,
            [1; ADDRESS_LEN],
            None,
            &mut d,
            t0
        )));
        assert!(
            is_send(&relay_announce(&second, [1; ADDRESS_LEN], None, &mut d, t0)),
            "a new card from the same author is not a duplicate"
        );
    }

    /// AUDIT-4: a card that fits the receive cap (`MAX_APP_DATA_LEN` = 512)
    /// can still be past the wire once a relay adds its transport id. Such a
    /// copy is not sent; one that fits still is.
    #[test]
    fn relay_announce_refuses_a_copy_past_the_wire() {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
        let fat = AnnouncePacket::build(
            &id,
            &dest,
            [3u8; 10],
            &vec![b'x'; min_packet::announce::MAX_APP_DATA_LEN],
        );
        let mut d = PacketDedup::new(ANNOUNCE_RELAY_MEMORY_TTL);
        match relay_announce(&fat, [1; ADDRESS_LEN], None, &mut d, Instant::now()) {
            AnnounceRelay::Oversize { len } => {
                assert!(len > min_packet::mtu::RELAYED_WIRE_MAX, "{len}")
            }
            other => panic!("expected Oversize, got {other:?}"),
        }
        let (slim, _) = announce_of(&id, 0);
        assert!(is_send(&relay_announce(
            &slim,
            [1; ADDRESS_LEN],
            None,
            &mut d,
            Instant::now()
        )));
    }

    /// `SEC-ANNOUNCE-RELAY-PREVERIFY`: we do not multiply a broken signature.
    #[test]
    fn relay_announce_refuses_broken_signature() {
        let mut d = PacketDedup::new(ANNOUNCE_RELAY_MEMORY_TTL);
        let (mut a, _) = announce_of(&PrivateIdentity::generate(), 0);
        a.signature[0] ^= 0xFF;
        assert!(matches!(
            relay_announce(&a, [1; ADDRESS_LEN], None, &mut d, Instant::now()),
            AnnounceRelay::Unverified(_)
        ));
    }

    /// A node that knows the peer's PQ key refuses to CARRY a forgery to
    /// its address: a path hijack dies at the first node that knows, before it reaches
    /// those who cannot verify.
    #[test]
    fn relay_announce_refuses_forgery_on_known_peer_address() {
        let mut d = PacketDedup::new(ANNOUNCE_RELAY_MEMORY_TTL);
        let victim = PrivateIdentity::generate();
        let attacker = PrivateIdentity::generate();
        let (_, victim_dest) = announce_of(&victim, 0);
        // A forgery: foreign core keys, the victim's address and name, a flawless signature.
        let mut forged = AnnouncePacket::build(&attacker, &victim_dest, [3u8; 10], b"");
        forged.destination_hash = victim_dest.hash;
        forged.name_hash = victim_dest.name_hash;
        assert!(
            forged.verify(None).is_ok(),
            "the forgery's signature is valid"
        );

        let known = victim.mldsa_public_bytes();
        assert!(matches!(
            relay_announce(
                &forged,
                [1; ADDRESS_LEN],
                Some(&known),
                &mut d,
                Instant::now()
            ),
            AnnounceRelay::Unverified(min_packet::AnnounceVerifyError::DestinationMismatch)
        ));
    }

    /// Order "check → record in dedup": a rejected announce does NOT take
    /// the slot. Otherwise a forgery would suppress the genuine announce under the same key —
    /// suppression would turn from a defence into a weapon.
    #[test]
    fn rejected_announce_does_not_burn_a_dedup_slot() {
        let mut d = PacketDedup::new(ANNOUNCE_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        let (genuine, _) = announce_of(&PrivateIdentity::generate(), 1);
        let mut broken = genuine.clone();
        broken.signature[0] ^= 0xFF;
        assert!(matches!(
            relay_announce(&broken, [1; ADDRESS_LEN], None, &mut d, t0),
            AnnounceRelay::Unverified(_)
        ));
        assert!(d.is_empty(), "the rejected card did not reach the table");
        assert!(
            is_send(&relay_announce(
                &genuine,
                [1; ADDRESS_LEN],
                None,
                &mut d,
                t0
            )),
            "the genuine card must pass after the rejected one"
        );
    }

    #[test]
    fn relay_announce_drops_at_hop_limit() {
        let mut d = PacketDedup::new(ANNOUNCE_RELAY_MEMORY_TTL);
        let (a, _) = announce_of(&PrivateIdentity::generate(), MAX_HOPS);
        assert!(matches!(
            relay_announce(&a, [1; ADDRESS_LEN], None, &mut d, Instant::now()),
            AnnounceRelay::HopLimit
        ));
    }

    #[test]
    fn packet_dedup_distinct_hashes_independent() {
        let mut d = PacketDedup::new(DATA_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        assert!(d.try_record([1; 16], 0, t0));
        assert!(
            d.try_record([2; 16], 0, t0),
            "another packet is not a duplicate"
        );
    }

    #[test]
    fn packet_dedup_is_bounded_by_cap() {
        let mut d = PacketDedup::new(DATA_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        // More than cap unique hashes within the window: memory does not grow.
        for i in 0..(REVERSE_PATH_CAP + 64) {
            let mut k = [0u8; 16];
            k[..8].copy_from_slice(&(i as u64).to_be_bytes());
            d.try_record(k, 0, t0);
        }
        assert!(d.len() <= REVERSE_PATH_CAP, "len = {}", d.len());
    }

    // ---- SIM-FIND-10: ReversePathTable ----

    #[test]
    fn reverse_path_returns_recorded_neighbour() {
        let mut t = ReversePathTable::new(REVERSE_PATH_TTL);
        let t0 = Instant::now();
        t.record([9; 16], "peer-A", t0);
        assert_eq!(
            t.take(&[9; 16], t0 + Duration::from_secs(1)),
            Some("peer-A")
        );
    }

    #[test]
    fn reverse_path_entry_is_single_use() {
        let mut t = ReversePathTable::new(REVERSE_PATH_TTL);
        let t0 = Instant::now();
        t.record([9; 16], "peer-A", t0);
        assert!(t.take(&[9; 16], t0).is_some());
        assert!(
            t.take(&[9; 16], t0).is_none(),
            "one LR pass authorizes one LP return"
        );
    }

    #[test]
    fn reverse_path_unknown_key_is_none_not_flood() {
        let mut t: ReversePathTable<&str> = ReversePathTable::new(REVERSE_PATH_TTL);
        assert!(t.take(&[0xEE; 16], Instant::now()).is_none());
    }

    #[test]
    fn reverse_path_expired_entry_is_none() {
        let mut t = ReversePathTable::new(REVERSE_PATH_TTL);
        let t0 = Instant::now();
        t.record([9; 16], "peer-A", t0);
        assert!(t
            .take(&[9; 16], t0 + REVERSE_PATH_TTL + Duration::from_secs(1))
            .is_none());
    }

    #[test]
    fn reverse_path_record_refreshes_neighbour() {
        let mut t = ReversePathTable::new(REVERSE_PATH_TTL);
        let t0 = Instant::now();
        t.record([9; 16], "peer-A", t0);
        t.record([9; 16], "peer-B", t0 + Duration::from_secs(1));
        assert_eq!(
            t.take(&[9; 16], t0 + Duration::from_secs(2)),
            Some("peer-B"),
            "a fresh return path matters more than the old one"
        );
    }

    #[test]
    fn reverse_path_is_bounded_by_cap() {
        let mut t = ReversePathTable::new(REVERSE_PATH_TTL);
        let t0 = Instant::now();
        for i in 0..(REVERSE_PATH_CAP + 64) {
            let mut k = [0u8; 16];
            k[..8].copy_from_slice(&(i as u64).to_be_bytes());
            t.record(k, i, t0);
        }
        assert!(t.len() <= REVERSE_PATH_CAP, "len = {}", t.len());
    }

    #[test]
    fn prepare_relayed_announce_increments_hops_and_sets_transport_id() {
        let a = fake_announce(3);
        let our_id = [0xAA; ADDRESS_LEN];
        let relayed = prepare_relayed_announce(&a, our_id).expect("under MAX_HOPS");
        assert_eq!(relayed.hops, 4);
        assert_eq!(relayed.transport_id, Some(our_id));
    }

    #[test]
    fn prepare_relayed_announce_drops_at_max_hops() {
        let a = fake_announce(MAX_HOPS);
        assert!(prepare_relayed_announce(&a, [0; ADDRESS_LEN]).is_none());
    }

    #[test]
    fn relayed_announce_wire_format_is_header2_roundtrip() {
        let a = fake_announce(0);
        let our_id = [0x77; ADDRESS_LEN];
        let relayed = prepare_relayed_announce(&a, our_id).unwrap();
        let bytes = relayed.to_bytes();
        let parsed = AnnouncePacket::from_bytes(&bytes).expect("HEADER_2 parses");
        assert_eq!(parsed.transport_id, Some(our_id));
        assert_eq!(parsed.hops, 1);
        // The signature stays valid — the router's wire bytes do not touch the signed fields.
        let _ = parsed
            .verify(None)
            .expect("the signature survives the relay: hops/transport_id are not part of it");
    }

    #[test]
    fn relayed_data_wire_format_is_header2_roundtrip() {
        // Assembling a minimally valid DataPacket stub.
        let token: Vec<u8> = vec![0xABu8; 96];
        let mut p = DataPacket::new([0x11; ADDRESS_LEN], token, 0x00);
        p.hops = 5;
        let our_id = [0x99; ADDRESS_LEN];
        let relayed = prepare_relayed_data(&p, our_id).unwrap();
        let bytes = relayed.to_bytes();
        let parsed = DataPacket::from_bytes(&bytes).expect("HEADER_2 parses");
        assert_eq!(parsed.transport_id, Some(our_id));
        assert_eq!(parsed.hops, 6);
    }

    fn fake_link_request(hops: u8) -> LinkRequest {
        LinkRequest {
            destination_hash: [0x11; ADDRESS_LEN],
            hops,
            initiator_x25519_pub: [0x22; 32],
            initiator_ed25519_pub: [0x33; 32],
            signalling: None,
            restore_marker: None,
            initiator_mlkem_ek: None,
        }
    }

    fn fake_link_proof(hops: u8) -> LinkProof {
        LinkProof {
            link_id: [0x44; 16],
            hops,
            signature: [0x55; 64],
            responder_x25519_pub: [0x66; 32],
            signalling: None,
            responder_mlkem_ct: None,
            responder_mldsa_sig: None,
        }
    }

    #[test]
    fn prepare_relayed_link_request_increments_hops_only() {
        let lr = fake_link_request(2);
        let r = prepare_relayed_link_request(&lr).expect("under MAX_HOPS");
        assert_eq!(r.hops, 3);
        // Everything else is unchanged — compute_link_id is stable for both sides.
        assert_eq!(r.destination_hash, lr.destination_hash);
        assert_eq!(r.initiator_x25519_pub, lr.initiator_x25519_pub);
        assert_eq!(
            min_packet::compute_link_id(&r),
            min_packet::compute_link_id(&lr),
            "link_id must not depend on hops"
        );
    }

    // ---- SIM-FIND-13 S2: LinkPathTable ----

    const L1: [u8; min_packet::LINK_ID_LEN] = [0xA1; min_packet::LINK_ID_LEN];

    /// The core of S2: the packet goes to the OPPOSITE side of the path, both ways.
    #[test]
    fn link_path_forwards_to_the_opposite_side() {
        let mut t: LinkPathTable<u8> = LinkPathTable::new(LINK_PATH_TTL);
        let t0 = Instant::now();
        t.record(L1, LinkSide::Initiator, 10, t0);
        t.record(L1, LinkSide::Responder, 20, t0);
        assert_eq!(
            t.next_hop(&L1, &10, t0),
            Some(20),
            "from the initiator — onward"
        );
        assert_eq!(
            t.next_hop(&L1, &20, t0),
            Some(10),
            "back — to the initiator"
        );
    }

    /// We know only one side (the LP came back not through us) ⇒ there is no next_hop,
    /// and the caller must broadcast. Otherwise incomplete path knowledge would
    /// turn into message loss.
    #[test]
    fn link_path_with_one_known_side_yields_no_next_hop() {
        let mut t: LinkPathTable<u8> = LinkPathTable::new(LINK_PATH_TTL);
        let t0 = Instant::now();
        t.record(L1, LinkSide::Initiator, 10, t0);
        assert_eq!(t.next_hop(&L1, &10, t0), None);
    }

    /// A copy that arrived by flood bypassing the path (the neighbour is neither side),
    /// is NOT forwarded along the path: otherwise the link would get a second branch.
    #[test]
    fn link_path_ignores_a_neighbour_off_the_path() {
        let mut t: LinkPathTable<u8> = LinkPathTable::new(LINK_PATH_TTL);
        let t0 = Instant::now();
        t.record(L1, LinkSide::Initiator, 10, t0);
        t.record(L1, LinkSide::Responder, 20, t0);
        assert_eq!(t.next_hop(&L1, &99, t0), None);
    }

    /// The record lives for the whole Link, not one transfer: traffic refreshes it.
    /// One-shot semantics (as in `ReversePathTable`) would kill the second packet.
    #[test]
    fn link_path_survives_traffic_and_expires_only_on_silence() {
        let mut t: LinkPathTable<u8> = LinkPathTable::new(LINK_PATH_TTL);
        let mut at = Instant::now();
        t.record(L1, LinkSide::Initiator, 10, at);
        t.record(L1, LinkSide::Responder, 20, at);
        // A thousand packets at half the TTL — the path must stay alive.
        for _ in 0..1000 {
            at += LINK_PATH_TTL / 2;
            assert_eq!(t.next_hop(&L1, &10, at), Some(20));
        }
        // Silence longer than the TTL — the record goes (otherwise the table is eternal).
        assert_eq!(t.next_hop(&L1, &10, at + LINK_PATH_TTL * 2), None);
    }

    /// A foreign LR flood must not grow the table without limit (memory DoS) —
    /// the same cap as for reverse paths.
    #[test]
    fn link_path_is_bounded_by_cap() {
        let mut t: LinkPathTable<u8> = LinkPathTable::new(LINK_PATH_TTL);
        let t0 = Instant::now();
        for i in 0..(REVERSE_PATH_CAP + 100) {
            let mut key = [0u8; min_packet::LINK_ID_LEN];
            key[..8].copy_from_slice(&(i as u64).to_be_bytes());
            t.record(
                key,
                LinkSide::Initiator,
                1,
                t0 + Duration::from_millis(i as u64),
            );
        }
        assert!(t.len() <= REVERSE_PATH_CAP, "the table grew to {}", t.len());
    }

    /// Topology changes — a repeated write of a side updates the neighbour, not
    /// keeps the first one forever.
    #[test]
    fn link_path_record_refreshes_the_side() {
        let mut t: LinkPathTable<u8> = LinkPathTable::new(LINK_PATH_TTL);
        let t0 = Instant::now();
        t.record(L1, LinkSide::Initiator, 10, t0);
        t.record(L1, LinkSide::Responder, 20, t0);
        t.record(L1, LinkSide::Responder, 30, t0 + Duration::from_secs(1));
        assert_eq!(t.next_hop(&L1, &10, t0 + Duration::from_secs(1)), Some(30));
    }

    /// TASK-195: hops in an LR are not signed, so a replayed LR with fewer
    /// hops from another neighbour passes the dedup. Once the verified LP has
    /// laid the responder side, the initiator side is fixed: the replay must
    /// not turn the Link's traffic toward the replayer.
    #[test]
    fn an_established_link_path_keeps_its_initiator_side() {
        let mut t: LinkPathTable<u8> = LinkPathTable::new(LINK_PATH_TTL);
        let t0 = Instant::now();
        t.record(L1, LinkSide::Initiator, 10, t0);
        t.record(L1, LinkSide::Responder, 20, t0);
        let t1 = t0 + Duration::from_secs(1);
        t.record(L1, LinkSide::Initiator, 66, t1);
        assert_eq!(t.next_hop(&L1, &20, t1), Some(10));
        assert_eq!(
            t.next_hop(&L1, &66, t1),
            None,
            "the replayer is off the path"
        );
    }

    /// Control for TASK-195: before the LP, a repeated LR (the initiator's
    /// retry after a lost LP) still moves the initiator side.
    #[test]
    fn a_pending_link_path_follows_the_repeated_lr() {
        let mut t: LinkPathTable<u8> = LinkPathTable::new(LINK_PATH_TTL);
        let t0 = Instant::now();
        t.record(L1, LinkSide::Initiator, 10, t0);
        t.record(L1, LinkSide::Initiator, 30, t0 + Duration::from_secs(1));
        t.record(L1, LinkSide::Responder, 20, t0 + Duration::from_secs(1));
        assert_eq!(t.next_hop(&L1, &20, t0 + Duration::from_secs(1)), Some(30));
    }

    // ---- SIM-FIND-13: relay_link_request ----

    /// The core of the fix: a copy that came back around the loop is suppressed at 3 s and at
    /// 25 s — exactly the two cases that the former 500 ms window
    /// let through, and which produced the measured ×1346.
    #[test]
    fn relay_lr_kills_loop_copy_beyond_the_old_window() {
        let mut d = PacketDedup::new(LR_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        assert!(matches!(
            relay_link_request(&fake_link_request(0), &mut d, t0),
            LinkRequestRelay::Send { .. }
        ));
        for (hops, after) in [(2u8, 3u64), (5, 25)] {
            assert!(
                matches!(
                    relay_link_request(
                        &fake_link_request(hops),
                        &mut d,
                        t0 + Duration::from_secs(after)
                    ),
                    LinkRequestRelay::Duplicate
                ),
                "a copy looping (hops={hops}) must die out after {after}s"
            );
        }
    }

    /// The other side: the initiator's deliberate retransmit (the same LR, the same
    /// distance, later than the gap) must pass — otherwise the relay silently eats
    /// SIM-FIND-6, and establishment is lost on a drop of one LR.
    #[test]
    fn relay_lr_passes_initiator_retransmit_at_same_hops() {
        let mut d = PacketDedup::new(LR_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        let lr = fake_link_request(1);
        assert!(matches!(
            relay_link_request(&lr, &mut d, t0),
            LinkRequestRelay::Send { .. }
        ));
        // Within the gap — a flood burst from equidistant neighbours, suppressed.
        assert!(matches!(
            relay_link_request(&lr, &mut d, t0 + Duration::from_millis(100)),
            LinkRequestRelay::Duplicate
        ));
        // After RATCHET_LR_RETRANSMIT_BASE (1 s) — an honest repeat, let through.
        assert!(matches!(
            relay_link_request(&lr, &mut d, t0 + Duration::from_secs(1)),
            LinkRequestRelay::Send { .. }
        ));
    }

    /// A shorter path to us must pass: otherwise the first copy,
    /// arriving by a detour, closes the direct one forever.
    #[test]
    fn relay_lr_passes_shorter_path() {
        let mut d = PacketDedup::new(LR_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        assert!(matches!(
            relay_link_request(&fake_link_request(4), &mut d, t0),
            LinkRequestRelay::Send { .. }
        ));
        assert!(matches!(
            relay_link_request(
                &fake_link_request(1),
                &mut d,
                t0 + Duration::from_millis(10)
            ),
            LinkRequestRelay::Duplicate | LinkRequestRelay::Send { .. }
        ));
        match relay_link_request(
            &fake_link_request(0),
            &mut d,
            t0 + Duration::from_millis(20),
        ) {
            LinkRequestRelay::Send { lr, .. } => assert_eq!(lr.hops, 1, "relay increments hops"),
            other => panic!("the short path must pass, got {other:?}"),
        }
    }

    /// The key is link_id, and it belongs to ONE attempt: the next attempt takes
    /// new ephemeral keys, and suppression does not touch it. If the key were
    /// the single `destination_hash`, a second attempt to the same addressee would not go out.
    #[test]
    fn relay_lr_does_not_suppress_a_new_attempt_to_same_destination() {
        let mut d = PacketDedup::new(LR_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        let first = fake_link_request(0);
        assert!(matches!(
            relay_link_request(&first, &mut d, t0),
            LinkRequestRelay::Send { .. }
        ));
        let mut second = fake_link_request(0);
        second.initiator_x25519_pub = [0xAA; 32]; // new attempt = new ephemeral keys
        assert_ne!(
            min_packet::compute_link_id(&first),
            min_packet::compute_link_id(&second),
            "different ephemeral keys must give a different link_id"
        );
        assert!(matches!(
            relay_link_request(&second, &mut d, t0 + Duration::from_millis(10)),
            LinkRequestRelay::Send { .. }
        ));
    }

    /// The `link_id` handed out is the very one the LinkProof is addressed by;
    /// otherwise the reverse path is laid with the wrong key and the LP does not come back.
    #[test]
    fn relay_lr_returns_the_link_id_used_by_link_proof() {
        let mut d = PacketDedup::new(LR_RELAY_MEMORY_TTL);
        let lr = fake_link_request(3);
        match relay_link_request(&lr, &mut d, Instant::now()) {
            LinkRequestRelay::Send { link_id, .. } => {
                assert_eq!(link_id, min_packet::compute_link_id(&lr));
                // Relay invariance: the relayed copy has the same id.
                let relayed = prepare_relayed_link_request(&lr).unwrap();
                assert_eq!(link_id, min_packet::compute_link_id(&relayed));
            }
            other => panic!("expected Send, got {other:?}"),
        }
    }

    #[test]
    fn relay_lr_stops_at_hop_limit() {
        let mut d = PacketDedup::new(LR_RELAY_MEMORY_TTL);
        assert!(matches!(
            relay_link_request(&fake_link_request(MAX_HOPS), &mut d, Instant::now()),
            LinkRequestRelay::HopLimit
        ));
    }

    #[test]
    fn prepare_relayed_link_request_drops_at_max_hops() {
        assert!(prepare_relayed_link_request(&fake_link_request(MAX_HOPS)).is_none());
    }

    #[test]
    fn relayed_link_request_wire_roundtrip() {
        let r = prepare_relayed_link_request(&fake_link_request(0)).unwrap();
        let parsed = LinkRequest::from_bytes(&r.to_bytes()).expect("LR parses");
        assert_eq!(parsed.hops, 1);
        assert_eq!(parsed.destination_hash, r.destination_hash);
    }

    #[test]
    fn prepare_relayed_link_proof_increments_hops_only() {
        let lp = fake_link_proof(4);
        let r = prepare_relayed_link_proof(&lp).expect("under MAX_HOPS");
        assert_eq!(r.hops, 5);
        assert_eq!(r.link_id, lp.link_id);
        assert_eq!(r.signature, lp.signature);
    }

    #[test]
    fn prepare_relayed_link_proof_drops_at_max_hops() {
        assert!(prepare_relayed_link_proof(&fake_link_proof(MAX_HOPS)).is_none());
    }

    #[test]
    fn prepare_relayed_proof_increments_hops_only() {
        let id = PrivateIdentity::generate();
        let mut p = min_packet::ProofPacket::build([0xAB; 16], min_packet::ProofKind::Packet, &id);
        p.hops = 7;
        let r = prepare_relayed_proof(&p).expect("under MAX_HOPS");
        assert_eq!(r.hops, 8);
        assert_eq!(r.packet_hash, p.packet_hash);
        assert_eq!(r.signature, p.signature);
    }

    #[test]
    fn prepare_relayed_proof_drops_at_max_hops() {
        let id = PrivateIdentity::generate();
        let mut p = min_packet::ProofPacket::build([0xAB; 16], min_packet::ProofKind::Packet, &id);
        p.hops = MAX_HOPS;
        assert!(prepare_relayed_proof(&p).is_none());
    }

    // ---- PROOF-BURNS-REVERSE-PATH-UNVERIFIED: the Proof is verified before `take` ----

    const DATA_DEST: [u8; ADDRESS_LEN] = [0x24; ADDRESS_LEN];
    const DATA_HASH: [u8; TRUNCATED_HASH_LEN] = [0xAB; TRUNCATED_HASH_LEN];

    /// Transit scene: a single Data to `DATA_DEST` passed through us from
    /// neighbour 7. Returns the table and the recipient who will sign the Proof.
    fn proof_transit_scene(now: Instant) -> (ReversePathTable<ProofTransit<u8>>, PrivateIdentity) {
        let mut table = ReversePathTable::new(REVERSE_PATH_TTL);
        table.record(
            DATA_HASH,
            ProofTransit {
                via: 7,
                dest_hash: DATA_DEST,
            },
            now,
        );
        (table, PrivateIdentity::generate())
    }

    fn key_of(
        recipient: &PrivateIdentity,
    ) -> impl FnOnce(&[u8; ADDRESS_LEN]) -> Option<min_identity::PublicIdentity> + '_ {
        |dest| (*dest == DATA_DEST).then(|| recipient.public())
    }

    #[test]
    fn forged_data_proof_does_not_burn_the_reverse_path() {
        let now = Instant::now();
        let (mut table, recipient) = proof_transit_scene(now);
        // Anyone who heard the Data can compute `packet_hash`; signing it
        // with the recipient's key — no.
        let forger = PrivateIdentity::generate();
        let forged = ProofPacket::build(DATA_HASH, min_packet::ProofKind::Packet, &forger);
        let genuine = ProofPacket::build(DATA_HASH, min_packet::ProofKind::Packet, &recipient);

        let forged_out = relay_proof(&mut table, &forged, key_of(&recipient), now);
        let genuine_out = relay_proof(&mut table, &genuine, key_of(&recipient), now);

        assert!(
            matches!(forged_out, ProofRelay::Unverified),
            "forgery: {forged_out:?}"
        );
        assert!(
            matches!(genuine_out, ProofRelay::Send { via: 7, .. }),
            "genuine Proof after the forgery: {genuine_out:?}"
        );
    }

    #[test]
    fn genuine_proof_is_relayed_once() {
        let now = Instant::now();
        let (mut table, recipient) = proof_transit_scene(now);
        let genuine = ProofPacket::build(DATA_HASH, min_packet::ProofKind::Lxmf, &recipient);

        let first = relay_proof(&mut table, &genuine, key_of(&recipient), now);
        let second = relay_proof(&mut table, &genuine, key_of(&recipient), now);

        match first {
            ProofRelay::Send { proof, via: 7 } => assert_eq!(proof.hops, genuine.hops + 1),
            other => panic!("genuine Proof: {other:?}"),
        }
        assert!(
            matches!(second, ProofRelay::NoReversePath),
            "duplicate response: {second:?}"
        );
    }

    #[test]
    fn proof_with_unknown_recipient_key_keeps_the_entry() {
        let now = Instant::now();
        let (mut table, recipient) = proof_transit_scene(now);
        let genuine = ProofPacket::build(DATA_HASH, min_packet::ProofKind::Packet, &recipient);

        let blind = relay_proof(&mut table, &genuine, |_| None, now);
        let seen = relay_proof(&mut table, &genuine, key_of(&recipient), now);

        assert!(
            matches!(blind, ProofRelay::UnknownProver),
            "without a key: {blind:?}"
        );
        assert!(
            matches!(seen, ProofRelay::Send { via: 7, .. }),
            "key appeared: {seen:?}"
        );
    }

    #[test]
    fn exhausted_hops_do_not_burn_the_reverse_path() {
        let now = Instant::now();
        let (mut table, recipient) = proof_transit_scene(now);
        let genuine = ProofPacket::build(DATA_HASH, min_packet::ProofKind::Packet, &recipient);
        let mut exhausted = genuine.clone();
        exhausted.hops = MAX_HOPS;

        let dropped = relay_proof(&mut table, &exhausted, key_of(&recipient), now);
        let relayed = relay_proof(&mut table, &genuine, key_of(&recipient), now);

        assert!(
            matches!(dropped, ProofRelay::HopLimit),
            "exhausted counter: {dropped:?}"
        );
        assert!(
            matches!(relayed, ProofRelay::Send { via: 7, .. }),
            "genuine Proof after exhaustion: {relayed:?}"
        );
    }

    #[test]
    fn proof_without_transit_has_no_reverse_path() {
        let now = Instant::now();
        let (mut table, recipient) = proof_transit_scene(now);
        let other = ProofPacket::build([0xCD; 16], min_packet::ProofKind::Packet, &recipient);
        assert!(matches!(
            relay_proof(&mut table, &other, key_of(&recipient), now),
            ProofRelay::NoReversePath
        ));
    }

    // ---- PKT-F14: transit verifies the LinkProof before it edits the tables ----

    const RESPONDER_DEST: [u8; ADDRESS_LEN] = [0x42; ADDRESS_LEN];

    /// The genuine classic LP of the responder. The transcript is built not "as in
    /// relay.rs" but as the responder itself builds it (`handlers.rs`); the check
    /// for non-looping is the test
    /// [`genuine_proof_is_accepted_by_both_transit_and_initiator`], where the SAME
    /// LP is fed to the endpoint.
    fn genuine_classic_lp(lr: &LinkRequest, responder: &PrivateIdentity) -> LinkProof {
        let link_id = min_packet::compute_link_id(lr);
        let ephemeral = PrivateIdentity::generate();
        let responder_x25519_pub = ephemeral.public().encryption_pub_bytes();
        let responder_ed25519 = responder.public().sign_pub_bytes();
        let signalling =
            min_packet::signalling_bytes(min_packet::RNS_MTU, min_packet::SIGNALLING_MODE);
        let signed = min_packet::signed_data_for_proof(
            &link_id,
            &responder_x25519_pub,
            &responder_ed25519,
            Some(&signalling),
        );
        LinkProof {
            link_id,
            hops: 0,
            signature: responder.sign(&signed),
            responder_x25519_pub,
            signalling: Some(signalling),
            responder_mlkem_ct: None,
            responder_mldsa_sig: None,
        }
    }

    /// Transit scene: the initiator sends an LR to `responder`, the LR passed through us from
    /// neighbour 7. Returns `(lr, responder-identity, link_table record)`.
    fn transit_scene() -> (LinkRequest, PrivateIdentity, LinkTransit<u8>) {
        let responder = PrivateIdentity::generate();
        let built = crate::link_initiator::build_direct_link_request(
            RESPONDER_DEST,
            responder.public().to_bytes(),
        );
        let transit = LinkTransit {
            via: 7u8,
            dest_hash: RESPONDER_DEST,
        };
        (built.lr, responder, transit)
    }

    /// The core of F14: anyone in range could forge an LP. `link_id` is computed from
    /// the fields of the broadcast LR, and the signature was not checked at all before — that
    /// is, an empty one would do. Now this is `Unverified`.
    #[test]
    fn forged_link_proof_is_rejected() {
        let (lr, responder, transit) = transit_scene();
        let attacker_lp = LinkProof {
            // everything the attacker needs, he took from the overheard LR
            link_id: min_packet::compute_link_id(&lr),
            hops: 0,
            signature: [0u8; 64],
            responder_x25519_pub: [0xAA; 32],
            signalling: Some(min_packet::signalling_bytes(
                min_packet::RNS_MTU,
                min_packet::SIGNALLING_MODE,
            )),
            responder_mlkem_ct: None,
            responder_mldsa_sig: None,
        };
        assert!(matches!(
            relay_link_proof(&attacker_lp, Some(&transit), Some(&responder.public())),
            LinkProofRelay::Unverified
        ));
    }

    /// The second half of the F14 cost: a forgery must not BURN the one-shot record
    /// of the reverse path. Otherwise the genuine LP goes into "no path, drop", and the session
    /// does not come up at all — a refusal from a single packet.
    #[test]
    fn forged_proof_does_not_burn_the_reverse_path() {
        let (lr, responder, transit) = transit_scene();
        let mut table: ReversePathTable<LinkTransit<u8>> = ReversePathTable::new(REVERSE_PATH_TTL);
        let link_id = min_packet::compute_link_id(&lr);
        let now = Instant::now();
        table.record(link_id, transit, now);

        let forged = LinkProof {
            link_id,
            hops: 0,
            signature: [0u8; 64],
            responder_x25519_pub: [0xAA; 32],
            signalling: Some(min_packet::signalling_bytes(
                min_packet::RNS_MTU,
                min_packet::SIGNALLING_MODE,
            )),
            responder_mlkem_ct: None,
            responder_mldsa_sig: None,
        };
        // Order as in the node: peek (without consuming) → decision → take only on Send.
        let peeked = table.peek(&link_id, now).cloned();
        assert!(matches!(
            relay_link_proof(&forged, peeked.as_ref(), Some(&responder.public())),
            LinkProofRelay::Unverified
        ));
        assert_eq!(table.len(), 1, "a forgery does not consume the record");

        let genuine = genuine_classic_lp(&lr, &responder);
        let peeked = table.peek(&link_id, now).cloned();
        assert!(matches!(
            relay_link_proof(&genuine, peeked.as_ref(), Some(&responder.public())),
            LinkProofRelay::Send { via: 7, .. }
        ));
    }

    /// Non-looping: the SAME byte-for-byte LP must be accepted both by transit and by
    /// the endpoint. If the transit transcript diverges from the initiator's transcript,
    /// the test fails on one of the halves.
    #[test]
    fn genuine_proof_is_accepted_by_both_transit_and_initiator() {
        let responder = PrivateIdentity::generate();
        let built = crate::link_initiator::build_direct_link_request(
            RESPONDER_DEST,
            responder.public().to_bytes(),
        );
        let lp = genuine_classic_lp(&built.lr, &responder);
        let transit = LinkTransit {
            via: 7u8,
            dest_hash: RESPONDER_DEST,
        };
        assert!(matches!(
            relay_link_proof(&lp, Some(&transit), Some(&responder.public())),
            LinkProofRelay::Send { .. }
        ));
        assert!(
            crate::link_initiator::complete_initiated_link(&built.pending, &lp).is_some(),
            "the endpoint must accept the same LP"
        );
    }

    /// A PQ-LP (S6-A4/S8c-6) carries an ML-KEM ciphertext; its signature covers a DIFFERENT
    /// transcript. Transit chooses the variant from the packet itself — the endpoint
    /// by which Link it opened.
    #[test]
    fn genuine_pq_proof_is_accepted_by_transit() {
        let responder = PrivateIdentity::generate();
        let built = crate::pq_link::build_pq_link_request(
            RESPONDER_DEST,
            responder.public().to_bytes(),
            Some(Box::new(responder.mldsa_public_bytes())),
        );
        let (lp, _) = crate::pq_link::respond_pq_link(&built.lr, &responder).expect("respond");
        let transit = LinkTransit {
            via: 3u8,
            dest_hash: RESPONDER_DEST,
        };
        assert!(matches!(
            relay_link_proof(&lp, Some(&transit), Some(&responder.public())),
            LinkProofRelay::Send { via: 3, .. }
        ));
    }

    /// The LR did not pass through us — we are not on the chain, nothing to forward and nowhere to.
    #[test]
    fn link_proof_without_transit_entry_is_dropped() {
        let (lr, responder, _) = transit_scene();
        let lp = genuine_classic_lp(&lr, &responder);
        assert!(matches!(
            relay_link_proof::<u8>(&lp, None, Some(&responder.public())),
            LinkProofRelay::NoReversePath
        ));
    }

    /// There are no responder keys — nothing to verify with. An honest refusal, not "let's pass
    /// just in case": RNS at this point (`Identity.recall` → `None`) also
    /// does not transport the LP.
    #[test]
    fn link_proof_from_unknown_responder_is_dropped() {
        let (lr, responder, transit) = transit_scene();
        let lp = genuine_classic_lp(&lr, &responder);
        assert!(matches!(
            relay_link_proof(&lp, Some(&transit), None),
            LinkProofRelay::UnknownResponder
        ));
    }

    /// The signature was made NOT by the one whose address stood in the LR: an impostor neighbour
    /// signs with its own genuine key. The check runs against the key
    /// of the addressee, so it fails.
    #[test]
    fn link_proof_signed_by_another_identity_is_rejected() {
        let (lr, responder, transit) = transit_scene();
        let impostor = PrivateIdentity::generate();
        let lp = genuine_classic_lp(&lr, &impostor);
        assert!(matches!(
            relay_link_proof(&lp, Some(&transit), Some(&responder.public())),
            LinkProofRelay::Unverified
        ));
    }

    /// `peek` does not consume, `take` does — otherwise the check "before" would be
    /// impossible, and the one-shot record would stop suppressing duplicate answers.
    #[test]
    fn peek_does_not_consume_take_does() {
        let mut table: ReversePathTable<u8> = ReversePathTable::new(REVERSE_PATH_TTL);
        let now = Instant::now();
        table.record([9; TRUNCATED_HASH_LEN], 5u8, now);
        assert_eq!(table.peek(&[9; TRUNCATED_HASH_LEN], now), Some(&5u8));
        assert_eq!(table.len(), 1);
        assert_eq!(table.take(&[9; TRUNCATED_HASH_LEN], now), Some(5u8));
        assert!(table.is_empty());
        assert_eq!(table.peek(&[9; TRUNCATED_HASH_LEN], now), None);
    }

    // ---- PKT-F15: answer a foreign path-request from our own table ----

    const US: [u8; ADDRESS_LEN] = [0xEE; ADDRESS_LEN];

    fn path_request_for(
        target: [u8; ADDRESS_LEN],
        requestor: Option<[u8; ADDRESS_LEN]>,
    ) -> PathRequest {
        PathRequest {
            target_hash: target,
            tag: [0x11; TAG_LEN],
            transport_id: requestor,
            hops: 0,
        }
    }

    /// A table with the path to the announce's author, set up by the normal announce intake.
    fn table_with_path(announce: &AnnouncePacket) -> min_path::PathTable {
        let mut t = min_path::PathTable::new();
        let pub_id = announce.verify(None).expect("the test card is valid");
        t.record(announce, pub_id);
        t
    }

    /// The core of F15: a node that is not the addressee itself returns the path from its table.
    /// The answer is a re-emission of the STORED announce: `hops + 1`, our `transport_id`,
    /// the author's signature untouched.
    #[test]
    fn path_answer_reemits_the_cached_card() {
        let card = fake_announce(2);
        let table = table_with_path(&card);
        let pr = path_request_for(card.destination_hash, None);

        let PathAnswer::Send(wire) =
            path_answer_from_table(&pr, table.get(&card.destination_hash), US)
        else {
            panic!("path known ⇒ must answer");
        };
        let answer = AnnouncePacket::from_bytes(&wire).expect("the response parses");
        assert_eq!(answer.destination_hash, card.destination_hash);
        assert_eq!(answer.hops, 3, "re-emission = one more hop");
        assert_eq!(answer.transport_id, Some(US));
        assert_eq!(
            answer.signature, card.signature,
            "the signature is the author's"
        );
    }

    /// Non-looping: the answer must remain a VERIFIABLE announce. If the
    /// re-emission rebuilt the packet rather than carrying the author's bytes, verify
    /// at the recipient would break — and we would learn of it only on the network.
    #[test]
    fn path_answer_still_verifies_as_a_genuine_card() {
        let card = fake_announce(0);
        let table = table_with_path(&card);
        let pr = path_request_for(card.destination_hash, None);

        let PathAnswer::Send(wire) =
            path_answer_from_table(&pr, table.get(&card.destination_hash), US)
        else {
            panic!("path known ⇒ must answer");
        };
        let answer = AnnouncePacket::from_bytes(&wire).expect("the response parses");
        assert!(
            answer.verify(None).is_ok(),
            "a re-emitted card must pass verify"
        );
    }

    /// No path — nothing to answer with. This is not an error, but the norm for a node that
    /// does not know the addressee: the request goes on by flood, as before.
    #[test]
    fn path_answer_without_path_is_unknown() {
        let pr = path_request_for([0x77; ADDRESS_LEN], None);
        assert!(matches!(
            path_answer_from_table(&pr, None, US),
            PathAnswer::Unknown
        ));
    }

    /// The path was restored from a disk snapshot — the announce is not there. An honest refusal:
    /// it cannot be rebuilt, the signature is the author's.
    #[test]
    fn path_answer_refuses_when_card_was_not_cached() {
        let card = fake_announce(1);
        let pub_id = card.verify(None).unwrap();
        let mut table = min_path::PathTable::new();
        table.seed(
            card.destination_hash,
            min_path::PathEntry {
                public_identity: pub_id,
                hops: 1,
                transport_id: None,
                app_data: Vec::new(),
                last_seen: Instant::now(),
                announce_wire: None,
            },
        );
        let pr = path_request_for(card.destination_hash, None);
        assert!(matches!(
            path_answer_from_table(&pr, table.get(&card.destination_hash), US),
            PathAnswer::NoCachedAnnounce
        ));
    }

    /// The asker is the one THROUGH whom our path to the target lies. Answering him with our
    /// path would be telling him about himself (RNS `Transport.py:2947`).
    #[test]
    fn path_answer_not_returned_to_our_own_next_hop() {
        let mut card = fake_announce(1);
        card.transport_id = Some([0xAB; ADDRESS_LEN]);
        let table = table_with_path(&card);
        let pr = path_request_for(card.destination_hash, Some([0xAB; ADDRESS_LEN]));
        assert!(matches!(
            path_answer_from_table(&pr, table.get(&card.destination_hash), US),
            PathAnswer::RequestorIsNextHop
        ));
    }

    /// A stored announce at the hop ceiling: nothing to re-emit, otherwise we
    /// would ourselves create a packet beyond the counter.
    #[test]
    fn path_answer_refuses_at_hop_limit() {
        let card = fake_announce(MAX_HOPS);
        let table = table_with_path(&card);
        let pr = path_request_for(card.destination_hash, None);
        assert!(matches!(
            path_answer_from_table(&pr, table.get(&card.destination_hash), US),
            PathAnswer::Unusable
        ));
    }

    /// Neighbours do not re-multiply the table answer, but **no longer for free**; the swap
    /// of the mechanism is essential here.
    ///
    /// Previously suppression was a side effect: the answer was byte-for-byte the same
    /// announce, and the neighbour recognised it by the dedup key. `PATH-RESPONSE-CONTEXT`
    /// removed that effect — `compute_packet_hash` hashes the context byte, and
    /// a marked answer yields a DIFFERENT key (this is proven by
    /// `marking_the_answer_breaks_the_free_dedup_suppression` below). It is now held by
    /// an explicit `is_path_response` check, as in RNS.
    #[test]
    fn path_answer_is_not_rebroadcast_by_neighbours() {
        let card = fake_announce(1);
        let table = table_with_path(&card);
        let pr = path_request_for(card.destination_hash, None);
        let PathAnswer::Send(wire) =
            path_answer_from_table(&pr, table.get(&card.destination_hash), US)
        else {
            panic!("path known");
        };

        // The neighbour has already seen this announce at a distance of 1 hop.
        let mut dedup = PacketDedup::new(ANNOUNCE_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        let seen = prepare_relayed_announce(&card, [0x01; ADDRESS_LEN]).unwrap();
        assert!(dedup.try_record(
            min_packet::compute_packet_hash(&seen.to_bytes()).unwrap(),
            card.hops,
            t0
        ));

        let answer = AnnouncePacket::from_bytes(&wire).unwrap();
        assert!(
            answer.is_path_response,
            "the response must carry context 0x0B"
        );
        assert!(
            matches!(
                relay_announce(&answer, [0x02; ADDRESS_LEN], None, &mut dedup, t0),
                AnnounceRelay::PathResponse
            ),
            "neighbours must not relay a response from the table — and the reason must be named, \
                not a coincidence of dedup keys"
        );
    }

    /// **Measurement that forces the suppression leg to ship in the same commit.**
    /// Marking the answer with context `0x0B` changes its `packet_hash`, because
    /// the tail FROM the address field is hashed — together with the context byte. So
    /// the former "free suppression" would not have worked once after the flip, and without
    /// an explicit check the answer would go out by flood.
    #[test]
    fn marking_the_answer_breaks_the_free_dedup_suppression() {
        let card = fake_announce(1);
        let relayed = prepare_relayed_announce(&card, US).expect("hops within bounds");
        let plain_key = min_packet::compute_packet_hash(&relayed.to_bytes()).unwrap();

        let mut marked = relayed.clone();
        marked.is_path_response = true;
        let marked_key = min_packet::compute_packet_hash(&marked.to_bytes()).unwrap();

        assert_ne!(
            plain_key, marked_key,
            "if the keys matched — the context is not in the hash, and the whole reasoning about \
                losing free suppression is wrong"
        );

        // And the direct consequence: a marked answer is NOT caught by dedup
        // on the key of an unmarked copy.
        let mut dedup = PacketDedup::new(ANNOUNCE_RELAY_MEMORY_TTL);
        let t0 = Instant::now();
        assert!(dedup.try_record(plain_key, card.hops, t0));
        assert!(
            dedup.try_record(marked_key, card.hops, t0),
            "a marked response for dedup is a NEW packet, i.e. it would be relayed"
        );
    }

    /// Control arm: an ordinary foreign announce (context `NONE`) must
    /// be relayed as before. Without it, "answers are not relayed" would be
    /// indistinguishable from "the relay is broken altogether".
    #[test]
    fn a_plain_announce_is_still_relayed() {
        let card = fake_announce(1);
        let mut dedup = PacketDedup::new(ANNOUNCE_RELAY_MEMORY_TTL);
        assert!(!card.is_path_response);
        assert!(is_send(&relay_announce(
            &card,
            US,
            None,
            &mut dedup,
            Instant::now()
        )));
    }

    // ─── `PATH-REQUEST-RELAY-NOT-RATE-LIMITED`: burst detector ────────────

    /// Neighbour addresses for limiter tests. `u32` instead of `TransportAddr` —
    /// the limiter is generic over the key, and the test needs exactly distinguishable keys.
    const NEIGHBOUR_A: u32 = 1;
    const NEIGHBOUR_B: u32 = 2;

    /// Feed `n` requests from `who` at step `step` and return how many of them
    /// are allowed to relay. The count of EXAMINED requests is returned together with
    /// it: zero allowed by itself does not tell "throttled" from "not called".
    fn feed(
        limiter: &mut PathRequestRelayLimiter<u32>,
        who: u32,
        start: Instant,
        n: usize,
        step: Duration,
    ) -> (usize, usize) {
        let mut allowed = 0;
        for i in 0..n {
            if limiter.should_relay(who, start + step * i as u32) {
                allowed += 1;
            }
        }
        (allowed, n)
    }

    #[test]
    fn quiet_neighbour_is_never_limited() {
        let mut l = PathRequestRelayLimiter::<u32>::new();
        let t0 = Instant::now();
        // 0.5 Hz — four times below the 8 Hz threshold and four times above the normal
        // resolution rate of one address (≈0.13 Hz).
        let (allowed, considered) = feed(&mut l, NEIGHBOUR_A, t0, 40, Duration::from_secs(2));
        assert_eq!(
            (allowed, considered),
            (40, 40),
            "the burst detector fired on traffic below the threshold — this is a quota, not a \
                detector"
        );
        assert!(!l.is_limiting(&NEIGHBOUR_A));
    }

    #[test]
    fn burst_above_threshold_is_limited() {
        let mut l = PathRequestRelayLimiter::<u32>::new();
        let t0 = Instant::now();
        // 20 Hz — twice the threshold.
        let (allowed, considered) = feed(&mut l, NEIGHBOUR_A, t0, 100, Duration::from_millis(50));
        assert_eq!(considered, 100);
        assert!(
            allowed < 5,
            "a 20 Hz burst let through {allowed} of {considered} requests"
        );
        assert!(l.is_limiting(&NEIGHBOUR_A));
    }

    /// The neighbour axis is the very property for which the limiter is keyed on
    /// `from`: one neighbour's flow does not lock out the others.
    #[test]
    fn burst_from_one_neighbour_does_not_lock_another() {
        let mut l = PathRequestRelayLimiter::<u32>::new();
        let t0 = Instant::now();
        let (flood_allowed, _) = feed(&mut l, NEIGHBOUR_A, t0, 100, Duration::from_millis(50));
        assert!(
            flood_allowed < 5,
            "neighbour A is not choked, the test is meaningless"
        );

        // B sends rarely, interleaved in time with A's flow.
        let (allowed, considered) = feed(&mut l, NEIGHBOUR_B, t0, 5, Duration::from_secs(1));
        assert_eq!(
            (allowed, considered),
            (5, 5),
            "legitimate neighbour B lost requests due to neighbour A's flood"
        );
    }

    /// Hysteresis: after the flow dies down, the limit holds for a further
    /// [`PATH_REQUEST_BURST_HOLD`], and only then is lifted.
    #[test]
    fn limit_holds_after_burst_stops_then_releases() {
        let mut l = PathRequestRelayLimiter::<u32>::new();
        let t0 = Instant::now();
        feed(&mut l, NEIGHBOUR_A, t0, 100, Duration::from_millis(50));
        assert!(l.is_limiting(&NEIGHBOUR_A));

        // The flow has died down; within the hold window the request still does not pass.
        let inside_hold = t0 + PATH_REQUEST_BURST_HOLD / 2;
        assert!(!l.should_relay(NEIGHBOUR_A, inside_hold));
        assert!(l.is_limiting(&NEIGHBOUR_A));

        // Past the hold window and with the rate fallen — the limit is lifted.
        let after_hold = t0 + PATH_REQUEST_BURST_HOLD + Duration::from_secs(1);
        assert!(l.should_relay(NEIGHBOUR_A, after_hold));
        assert!(!l.is_limiting(&NEIGHBOUR_A));
    }

    /// Two requests in a row are not a burst. `n / span` over a pair of samples
    /// can be arbitrarily large, and without a lower bound on the sample count the detector
    /// would fire on any two packets arriving within one millisecond.
    #[test]
    fn two_back_to_back_requests_are_not_a_burst() {
        let mut l = PathRequestRelayLimiter::<u32>::new();
        let t0 = Instant::now();
        let (allowed, considered) = feed(&mut l, NEIGHBOUR_A, t0, 2, Duration::from_millis(1));
        assert_eq!((allowed, considered), (2, 2));
        assert!(!l.is_limiting(&NEIGHBOUR_A));
    }

    /// The neighbour map has a cap: the key comes from the transport, but on
    /// `auto_iface` the sender itself chooses the low bits
    /// (`ANNOUNCE-LIMITER-KEYED-ON-ATTACKER-CHOSEN-ADDR`), so without
    /// a cap it is a memory DoS.
    #[test]
    fn source_map_is_capped() {
        let mut l = PathRequestRelayLimiter::<u32>::new();
        let t0 = Instant::now();
        let over = PATH_REQUEST_MAX_SOURCES + 100;
        for i in 0..over {
            l.should_relay(i as u32, t0 + Duration::from_millis(i as u64));
        }
        assert_eq!(
            l.tracked_sources(),
            PATH_REQUEST_MAX_SOURCES,
            "{over} neighbours considered, ceiling {PATH_REQUEST_MAX_SOURCES}"
        );
    }
}
