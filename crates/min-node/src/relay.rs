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
/// (`link::budget::LINK_PROOF_WAIT_MAX`), not a value "with margin". It cannot be otherwise:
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
/// Exactly as long as the Link itself lives: `link::state::STALE_TIME` = 720 s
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

    /// TASK-488: keep only the entries whose value `keep` accepts.
    pub fn retain(&mut self, mut keep: impl FnMut(&A) -> bool) {
        self.entries.retain(|_, (via, _)| keep(via));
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
    /// A LinkProof passed: the initiator side is frozen (TASK-195), and
    /// stays so when a neighbour's label goes (TASK-488).
    confirmed: bool,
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
            confirmed: false,
            last_seen: now,
        });
        match side {
            LinkSide::Initiator if path.confirmed => return,
            LinkSide::Initiator => path.toward_initiator = Some(via),
            LinkSide::Responder => {
                path.toward_responder = Some(via);
                path.confirmed = true;
            }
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

    /// TASK-380: whether a `LinkRequest` for `link_id` from neighbour `from`
    /// must not pass. It must not when the Link is already confirmed through
    /// us and `from` is not its initiator side: the copy would lay an LP return
    /// path that the initiator side, fixed by TASK-195, no longer follows.
    pub fn refuses_initiator(
        &self,
        link_id: &[u8; min_packet::LINK_ID_LEN],
        from: &A,
        now: Instant,
    ) -> bool {
        let Some(path) = self.entries.get(link_id) else {
            return false;
        };
        if now.saturating_duration_since(path.last_seen) > self.ttl {
            return false;
        }
        path.confirmed && path.toward_initiator.as_ref() != Some(from)
    }

    /// Delete Link paths that carried no packet for longer than the TTL.
    pub fn gc(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.entries
            .retain(|_, p| now.saturating_duration_since(p.last_seen) <= ttl);
    }

    /// TASK-488: clear `via` from every Link path, side by side. A
    /// confirmed path keeps its entry until its TTL even with a side gone:
    /// the entry is what refuses the initiator slot to anyone else
    /// (TASK-195), and `link_id` is public to whoever heard the LR, so a
    /// dropped entry would let a replay of that LR from another label take
    /// the slot. An unconfirmed path with no side left goes: before the LP
    /// any LR copy moves the path anyway.
    pub fn forget_neighbour(&mut self, via: &A) {
        self.entries.retain(|_, p| {
            if p.toward_initiator.as_ref() == Some(via) {
                p.toward_initiator = None;
            }
            if p.toward_responder.as_ref() == Some(via) {
                p.toward_responder = None;
            }
            p.confirmed || p.toward_initiator.is_some() || p.toward_responder.is_some()
        });
    }

    /// Number of Link paths held, expired ones included until GC.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// `true` when no Link path is held.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// TASK-377: whether we are a link of `link_id`'s chain — its path is
    /// held and not expired. A pure read: unlike [`Self::next_hop`] it does
    /// not refresh the path.
    pub fn carries(&self, link_id: &[u8; min_packet::LINK_ID_LEN], now: Instant) -> bool {
        self.entries
            .get(link_id)
            .is_some_and(|p| now.saturating_duration_since(p.last_seen) <= self.ttl)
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
/// TASK-625: the copy is marked relayed (HEADER_2) and names no relay — our
/// identity hash used to go into every frame we passed on.
pub fn prepare_relayed_announce(src: &AnnouncePacket) -> Option<AnnouncePacket> {
    if src.hops >= MAX_HOPS {
        return None;
    }
    let mut relayed = src.clone();
    relayed.hops = src.hops.saturating_add(1);
    relayed.relayed = true;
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
    let Some(relayed) = prepare_relayed_announce(src) else {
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

/// Whether the already relayed copy exceeds the wire budget — and by how much.
///
/// As a separate function, because the decision "drop or count" is made by the
/// caller (`min-packet/src/mtu.rs:38`), and the fact of the excess must be
/// observable on its own: otherwise the only witness is a log line,
/// and a test does not turn red from it.
pub fn oversize_for_relay(relayed: &DataPacket) -> Option<usize> {
    oversize_within(relayed, min_packet::mtu::RELAYED_WIRE_MAX)
}

/// TASK-354: [`oversize_for_relay`] against a ceiling of `max` wire bytes.
fn oversize_within(relayed: &DataPacket, max: usize) -> Option<usize> {
    let len = relayed.wire_len();
    (len > max).then_some(len)
}

/// Prepare a relayed copy of a data packet: `hops` + 1 and our transport id.
/// `None` when the hops are exhausted or the copy is past
/// [`min_packet::mtu::RELAYED_WIRE_MAX`] (see [`oversize_for_relay`]).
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
pub fn prepare_relayed_data(src: &DataPacket) -> Option<DataPacket> {
    prepare_relayed_data_within(src, min_packet::mtu::RELAYED_WIRE_MAX)
}

/// TASK-354: [`prepare_relayed_data`] against a ceiling of `max` wire bytes.
/// A Link packet may be as large as the largest MTU a Link negotiates
/// (`min_packet::mtu::relayed_wire_max_for`); anything else stays at the
/// Reticulum floor.
pub fn prepare_relayed_data_within(src: &DataPacket, max: usize) -> Option<DataPacket> {
    if src.hops >= MAX_HOPS {
        return None;
    }
    let mut relayed = src.clone();
    relayed.hops = src.hops.saturating_add(1);
    relayed.relayed = true;
    if let Some(len) = oversize_within(&relayed, max) {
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
            max,
            "RELAY-OVERSIZE: oversized Data dropped at the relay"
        );
        return None;
    }
    Some(relayed)
}

/// Prepare a relayed copy of a path-request. Returns `None` if hops are exceeded.
///
/// TASK-625: only `hops` changes; no relay names itself in the request.
pub fn prepare_relayed_path_request(src: &PathRequest) -> Option<PathRequest> {
    if src.hops >= MAX_HOPS {
        return None;
    }
    let mut relayed = src.clone();
    relayed.hops = src.hops.saturating_add(1);
    Some(relayed)
}

/// PKT-F15: a pause before answering a foreign path-request. RNS
/// `PATH_REQUEST_GRACE = 0.4` (`Transport.py:81`) — "let those who are
/// closer answer first".
///
/// Our meaning is the same, plus one more on top: in a mesh the requested path is known to ALL
/// neighbours at once, and without the pause they would all answer in one burst. The pause + cancel
/// on an overheard relayed announce (`pending_path_answers`) leave on the
/// air, as a rule, a single answer. The addressee's own card does not cancel
/// (TASK-376): it reaches one hop only.
pub const PATH_REQUEST_GRACE: Duration = Duration::from_millis(400);

/// How long a relay keeps a path request it passed on without a path of its
/// own (TASK-376), and for that long retells it to every neighbour that
/// connects (TASK-610).
///
/// RNS keeps it `PATH_REQUEST_TIMEOUT = 15` s (`Transport.py:79`, `:3021`):
/// there the target announces itself, and a request only shortens the wait.
/// A Min contact does not announce its rendezvous addresses, so the request
/// is the only way it is found, and it must outlive the gap until the
/// contact's next connection. Decision 2026-11-16: ten minutes. The
/// cost is that "someone seeks this address" stays in a relay's memory that
/// long.
pub const DISCOVERY_PATH_REQUEST_TTL: Duration = Duration::from_secs(600);

/// TASK-376: cap on waiting path requests. The target is chosen by the
/// request's unsigned sender, so a flood of requests for made-up targets
/// must not grow the table: past the cap the oldest entry goes. The same
/// ceiling as [`REVERSE_PATH_CAP`], and for the same reason.
pub const DISCOVERY_PATH_REQUEST_CAP: usize = REVERSE_PATH_CAP;

/// TASK-610: how many of the waiting requests one neighbour may have been
/// the first to ask. Under the burst detector a neighbour passes up to
/// [`PATH_REQUEST_BURST_FREQ_HZ`] requests a second — more than
/// [`DISCOVERY_PATH_REQUEST_CAP`] within [`DISCOVERY_PATH_REQUEST_TTL`], so
/// without a share of its own one neighbour would push out everyone else's
/// requests. Past the share its own oldest request goes.
pub const DISCOVERY_PER_NEIGHBOUR_CAP: usize = DISCOVERY_PATH_REQUEST_CAP / 8;

/// TASK-610: neighbours remembered as waiting for one target. An answer is
/// not relayed, so each of them is answered by us or by nobody; the bound
/// keeps one entry's size out of the sender's hands.
pub const DISCOVERY_ASKERS_PER_TARGET: usize = 4;

/// TASK-610: waiting requests retold to one neighbour that connects — the
/// freshest first. Decision 2026-11-16: 32, about 2 KB at 67 bytes a
/// request, which is what a BLE connection can take at its start.
pub const DISCOVERY_RETELL_PER_CONNECTION: usize = 32;

/// TASK-610: the gap between two retold requests. Four a second stays under
/// the neighbour's burst detector ([`PATH_REQUEST_BURST_FREQ_HZ`]), which
/// would otherwise drop the retelling as a storm.
pub const DISCOVERY_RETELL_INTERVAL: Duration = Duration::from_millis(250);

/// TASK-610: neighbours with a retelling not yet finished: a row of
/// connections must not grow the queue. Past it a newcomer is not queued;
/// the seeker's next request reaches it.
pub const DISCOVERY_RETELL_NEIGHBOURS: usize = 8;

/// One target somebody waits for.
struct WaitingPathRequest<A> {
    /// The neighbours that asked, the first of them first.
    askers: Vec<A>,
    /// The request as we passed it on, for retelling.
    wire: Vec<u8>,
    deadline: Instant,
}

/// TASK-376: path requests a relay passed on while it knew no path, by
/// target — the analogue of RNS `discovery_path_requests`
/// (`Transport.py:2995-3022`).
///
/// **Why.** An answer to a path request is not relayed (arm 3 of
/// [`relay_announce`]), so it reaches only the neighbours of whoever gave
/// it. Once the knower stands two relays away from the requester, the
/// relay between them hears the answer, learns the path and keeps it to
/// itself. RNS closes this here: the relay remembers who asked, and the
/// card that arrives for the target is sent on to that neighbour at once
/// (`Transport.py:1969-1995`). Each relay on the way back does the same.
///
/// TASK-610: the same memory is what a relay retells to a neighbour that
/// connects ([`Self::live_for`]): a contact that returns behind a relay is
/// found on that event, not on the seeker's next timer.
pub struct DiscoveryPathRequests<A> {
    entries: HashMap<[u8; ADDRESS_LEN], WaitingPathRequest<A>>,
    /// How many entries each neighbour was the first to ask.
    owned: HashMap<A, usize>,
    cap: usize,
    per_neighbour: usize,
}

impl<A: Copy + Eq + std::hash::Hash> DiscoveryPathRequests<A> {
    /// Empty table, capped at [`DISCOVERY_PATH_REQUEST_CAP`], with
    /// [`DISCOVERY_PER_NEIGHBOUR_CAP`] to a neighbour.
    pub fn new() -> Self {
        Self::with_caps(DISCOVERY_PATH_REQUEST_CAP, DISCOVERY_PER_NEIGHBOUR_CAP)
    }

    /// Table with non-standard caps — for tests.
    pub fn with_caps(cap: usize, per_neighbour: usize) -> Self {
        Self {
            entries: HashMap::new(),
            owned: HashMap::new(),
            cap,
            per_neighbour,
        }
    }

    /// Remember that `via` waits for a path to `target`, and `wire`, the
    /// request as we passed it on. A repeat while the entry lives renews its
    /// term and its request, and adds `via` to those waiting.
    pub fn record(&mut self, target: [u8; ADDRESS_LEN], via: A, wire: Vec<u8>, now: Instant) {
        let deadline = now + DISCOVERY_PATH_REQUEST_TTL;
        if let Some(entry) = self.entries.get_mut(&target) {
            if now <= entry.deadline {
                if !entry.askers.contains(&via) && entry.askers.len() < DISCOVERY_ASKERS_PER_TARGET
                {
                    entry.askers.push(via);
                }
                entry.wire = wire;
                entry.deadline = deadline;
                return;
            }
            self.remove(&target);
        }
        if self.owned.get(&via).copied().unwrap_or(0) >= self.per_neighbour {
            let oldest = self
                .entries
                .iter()
                .filter(|(_, e)| e.askers.first() == Some(&via))
                .min_by_key(|(_, e)| e.deadline)
                .map(|(k, _)| *k);
            if let Some(oldest) = oldest {
                self.remove(&oldest);
            }
        }
        // Both full passes only at the cap, not per request
        // (`RELAY-DEDUP-FULL-SCAN-PER-PACKET`).
        if self.entries.len() >= self.cap {
            let dead: Vec<_> = self
                .entries
                .iter()
                .filter(|(_, e)| now > e.deadline)
                .map(|(k, _)| *k)
                .collect();
            for key in dead {
                self.remove(&key);
            }
            if self.entries.len() >= self.cap {
                let oldest = self
                    .entries
                    .iter()
                    .min_by_key(|(_, e)| e.deadline)
                    .map(|(k, _)| *k);
                if let Some(oldest) = oldest {
                    self.remove(&oldest);
                }
            }
        }
        *self.owned.entry(via).or_insert(0) += 1;
        self.entries.insert(
            target,
            WaitingPathRequest {
                askers: vec![via],
                wire,
                deadline,
            },
        );
    }

    /// The neighbours waiting for `target`, once: the entry goes either way.
    pub fn take(&mut self, target: &[u8; ADDRESS_LEN], now: Instant) -> Vec<A> {
        match self.remove(target) {
            Some(entry) if now <= entry.deadline => entry.askers,
            _ => Vec::new(),
        }
    }

    /// TASK-610: the live requests to retell to `neighbour`, which has just
    /// connected — the freshest first, at most `limit`, and none it asked
    /// itself.
    pub fn live_for(&self, neighbour: &A, now: Instant, limit: usize) -> Vec<Vec<u8>> {
        let mut live: Vec<_> = self
            .entries
            .values()
            .filter(|e| now <= e.deadline && !e.askers.contains(neighbour))
            .collect();
        live.sort_by_key(|e| std::cmp::Reverse(e.deadline));
        live.truncate(limit);
        live.into_iter().map(|e| e.wire.clone()).collect()
    }

    /// TASK-488: keep only the neighbours `keep` accepts; a request nobody
    /// waits for any more goes.
    pub fn retain(&mut self, mut keep: impl FnMut(&A) -> bool) {
        self.entries.retain(|_, e| {
            e.askers.retain(|a| keep(a));
            !e.askers.is_empty()
        });
        self.owned.clear();
        for e in self.entries.values() {
            *self.owned.entry(e.askers[0]).or_insert(0) += 1;
        }
    }

    /// Number of waiting requests, expired ones included until the cap clears them.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// `true` when no request waits.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn remove(&mut self, target: &[u8; ADDRESS_LEN]) -> Option<WaitingPathRequest<A>> {
        let entry = self.entries.remove(target)?;
        if let Some(owner) = entry.askers.first() {
            if let Some(n) = self.owned.get_mut(owner) {
                *n -= 1;
                if *n == 0 {
                    self.owned.remove(owner);
                }
            }
        }
        Some(entry)
    }
}

impl<A: Copy + Eq + std::hash::Hash> Default for DiscoveryPathRequests<A> {
    fn default() -> Self {
        Self::new()
    }
}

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
/// would relay it: `hops + 1`, marked relayed. The requester
/// gets the same distance it would get if the announce came by flood through us.
///
/// **RNS's `block_rebroadcasts` comes for free with us.** RNS specifically marks
/// such an answer so that neighbours do not multiply it further. For us this is done by
/// [`PacketDedup`]: the announce key is relay-invariant, and the answer's `hops` is GREATER
/// than already seen ⇒ neighbours recognise it as a loop copy and do not relay it.
/// Accepting and recording the path does not hinder them — acceptance does not consult the dedup.
///
/// `asker_is_next_hop`: the neighbour that asked is the one our path to the
/// target came from ([`RelayState::next_hop_is`]). TASK-625: the caller knows
/// both neighbours locally; the wire no longer names them.
pub fn path_answer_from_table(
    entry: Option<&min_path::PathEntry>,
    asker_is_next_hop: bool,
) -> PathAnswer {
    let Some(entry) = entry else {
        return PathAnswer::Unknown;
    };
    // The asker = our next_hop to the target: our path to it goes THROUGH him, and
    // answering him with the same path is pointless.
    if asker_is_next_hop {
        return PathAnswer::RequestorIsNextHop;
    }
    let Some(wire) = entry.announce_wire.as_ref() else {
        return PathAnswer::NoCachedAnnounce;
    };
    let Ok(cached) = AnnouncePacket::from_bytes(wire) else {
        return PathAnswer::Unusable;
    };
    match prepare_relayed_announce(&cached) {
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
    /// We have already relayed a copy of this LR — a loop, or a copy off the
    /// path of a Link already confirmed through us (TASK-380).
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
/// (`link::initiator::complete_initiated_link` for classic,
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
    match &lp.responder_mlkem_ct {
        Some(ct) => responder.verify(
            &min_packet::link::signed_data_for_proof_pq(
                &lp.link_id,
                &lp.responder_x25519_pub,
                &responder_ed25519,
                Some(&signalling),
                ct,
            ),
            &lp.signature,
        ),
        // TASK-469: a classical LP is either a plain proof or the
        // responder's refusal of a restore-LR; its key signs both.
        None => {
            responder.verify(
                &min_packet::signed_data_for_proof(
                    &lp.link_id,
                    &lp.responder_x25519_pub,
                    &responder_ed25519,
                    Some(&signalling),
                ),
                &lp.signature,
            ) || responder.verify(
                &crate::link::restore::refused_proof_signed_data(
                    &lp.link_id,
                    &lp.responder_x25519_pub,
                    &responder_ed25519,
                    &signalling,
                ),
                &lp.signature,
            )
        }
    }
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
/// (`handlers::push_delivery_proof`, received at a propagation node); its address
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

/// TASK-743: how long an address keeps a claim of an identity after that
/// identity's last own announce came by it. A few announce periods
/// (240 s): a neighbour that stops announcing on an address is not left
/// out there for long.
pub const NEIGHBOUR_CLAIM_TTL: Duration = Duration::from_secs(15 * 60);

/// TASK-743: identities one address may claim; past it the oldest claim
/// goes. A neighbour is one identity.
pub const NEIGHBOUR_CLAIMS_PER_ADDR: usize = 4;

/// TASK-743: addresses holding claims; past it the least recently heard
/// goes.
pub const NEIGHBOUR_CLAIM_ADDRS_MAX: usize = 256;

/// TASK-743: the interface an address lies on; a neighbour holds one
/// address per interface.
pub trait OnInterface {
    /// The interface of this address.
    fn interface(&self) -> min_transport::InterfaceKind;
}

impl OnInterface for min_transport::TransportAddr {
    fn interface(&self) -> min_transport::InterfaceKind {
        min_transport::InterfaceKind::of(self)
    }
}

/// TASK-743: one identity's key, the public key its announces carry.
pub type ClaimedIdentity = [u8; min_packet::announce::PUBLIC_KEY_LEN];

/// TASK-743: which addresses each identity's own announces (`hops` 0) came
/// by, for split-horizon by neighbour.
///
/// A relay left out only the address a frame came by, so a neighbour on
/// BLE and TCP got its own announces back over the other interface
/// (`dual_interface_neighbour_sim`: 12 in 30 s). No frame names its sender
/// (TASK-625); an own announce names its identity.
///
/// `hops` is not signed, so any peer may hand us another node's announce
/// as its own: a claim proves nothing about the claimant. It is therefore
/// used only where a false one hurts the claimant alone:
/// - an announce of identity I is not relayed back to any address that
///   claimed I ([`Self::addresses_of`]): the claimant goes without I's
///   announces;
/// - two addresses are one neighbour ([`Self::same`]) only when they lie on
///   different interfaces and share a claim that no two addresses on one
///   interface make: a neighbour holds one address per interface, so a
///   second claimant there is a replay, and that identity ties nothing.
///   Never through a third address. A tie by a shared frame, merged
///   transitively, let one replaying node cut two honest neighbours apart
///   (`a_replayed_own_announce_does_not_cut_two_neighbours_apart`: 3 → 0),
///   and a replayer on the victim's interface made N refuse the victim a
///   path answer (`a_claim_of_a_neighbours_identity_does_not_cost_it_path_answers`:
///   1 → 0; security reviews 2026-12-14). Left open: a replayer on an
///   interface the victim does not use toward us looks like its second
///   radio; it can make us refuse the victim answers for paths whose next
///   hop is the replayer itself, a path through the replayer, and the
///   request is still passed on.
///
/// Claims are recorded only for an announce whose signature holds
/// (`recv::on_packet`), after the per-source and node-wide gates. No claim
/// routes anything to an address (TASK-195).
pub struct NeighbourAliases<A> {
    /// Address → the identities whose own announce came by it, and when last.
    claims: HashMap<A, Vec<(ClaimedIdentity, Instant)>>,
}

impl<A: Copy + Eq + std::hash::Hash> Default for NeighbourAliases<A> {
    fn default() -> Self {
        Self {
            claims: HashMap::new(),
        }
    }
}

impl<A: Copy + Eq + std::hash::Hash> NeighbourAliases<A> {
    /// An own announce (`hops` 0) of `identity` came by `from`.
    pub fn note_own_announce(&mut self, identity: ClaimedIdentity, from: A, now: Instant) {
        self.claims.retain(|_, ids| {
            ids.retain(|(_, at)| now.saturating_duration_since(*at) <= NEIGHBOUR_CLAIM_TTL);
            !ids.is_empty()
        });
        if !self.claims.contains_key(&from) && self.claims.len() >= NEIGHBOUR_CLAIM_ADDRS_MAX {
            evict_oldest(&mut self.claims, |ids| {
                ids.iter().map(|(_, at)| *at).max().unwrap_or(now)
            });
        }
        let ids = self.claims.entry(from).or_default();
        ids.retain(|(id, _)| *id != identity);
        if ids.len() >= NEIGHBOUR_CLAIMS_PER_ADDR {
            ids.remove(0);
        }
        ids.push((identity, now));
    }

    /// The addresses that claimed `identity`.
    pub fn addresses_of(&self, identity: &ClaimedIdentity) -> Vec<A> {
        self.claims
            .iter()
            .filter(|(_, ids)| ids.iter().any(|(id, _)| id == identity))
            .map(|(addr, _)| *addr)
            .collect()
    }

    /// The other addresses sharing a claim with `addr`.
    pub fn others(&self, addr: &A) -> Vec<A> {
        let Some(mine) = self.claims.get(addr) else {
            return Vec::new();
        };
        self.claims
            .iter()
            .filter(|(other, ids)| {
                *other != addr && ids.iter().any(|(id, _)| mine.iter().any(|(m, _)| m == id))
            })
            .map(|(other, _)| *other)
            .collect()
    }

    /// Whether `a` and `b` are one neighbour: the same address, or two on
    /// different interfaces sharing a claim no other address on either
    /// interface makes.
    pub fn same(&self, a: &A, b: &A) -> bool
    where
        A: OnInterface,
    {
        if a == b {
            return true;
        }
        if a.interface() == b.interface() {
            return false;
        }
        let (Some(x), Some(y)) = (self.claims.get(a), self.claims.get(b)) else {
            return false;
        };
        x.iter()
            .filter(|(i, _)| y.iter().any(|(j, _)| i == j))
            .any(|(i, _)| !self.contested(i))
    }

    /// Whether two addresses on one interface claim `identity`.
    fn contested(&self, identity: &ClaimedIdentity) -> bool
    where
        A: OnInterface,
    {
        let addrs = self.addresses_of(identity);
        let kinds: std::collections::HashSet<_> =
            addrs.iter().map(OnInterface::interface).collect();
        kinds.len() != addrs.len()
    }

    /// `addr` is gone; its claims go with it.
    pub fn forget(&mut self, addr: &A) {
        self.claims.remove(addr);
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
    /// Path requests passed on without a path of our own (TASK-376).
    pub discovery: DiscoveryPathRequests<A>,
    /// TASK-610: waiting requests still to retell to a neighbour that
    /// connected, by neighbour; the neighbours take turns
    /// ([`Self::next_retell`]).
    retell: std::collections::VecDeque<(A, Vec<Vec<u8>>)>,
    /// TASK-625: the neighbour each accepted announce came from — our next
    /// hop to its address, known locally now that no frame names it.
    next_hops: HashMap<[u8; ADDRESS_LEN], (A, Instant)>,
    /// TASK-743: which addresses are one neighbour.
    pub aliases: NeighbourAliases<A>,
}

/// TASK-625: how many next hops [`RelayState`] remembers — one per address
/// of the path table, whose cap it follows.
pub const NEXT_HOPS_MAX: usize = min_path::MAX_KNOWN_DESTINATIONS;

impl<A: Copy + Eq + std::hash::Hash> Default for RelayState<A> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: Copy + Eq + std::hash::Hash> RelayState<A> {
    /// Empty relay state with the production windows.
    pub fn new() -> Self {
        Self {
            tag_cache: TagCache::new(),
            path_request_rl: PathRequestRelayLimiter::new(),
            lr_dedup: PacketDedup::new(LR_RELAY_MEMORY_TTL),
            data_dedup: PacketDedup::new(DATA_RELAY_MEMORY_TTL),
            announce_dedup: PacketDedup::new(ANNOUNCE_RELAY_MEMORY_TTL),
            link_table: ReversePathTable::new(REVERSE_PATH_TTL),
            link_paths: LinkPathTable::new(LINK_PATH_TTL),
            reverse_table: ReversePathTable::new(REVERSE_PATH_TTL),
            discovery: DiscoveryPathRequests::new(),
            retell: std::collections::VecDeque::new(),
            next_hops: HashMap::new(),
            aliases: NeighbourAliases::default(),
        }
    }

    /// TASK-625: the path to `dest` was written from an announce that came
    /// from neighbour `from`. The oldest is forgotten past [`NEXT_HOPS_MAX`].
    pub fn note_next_hop(&mut self, dest: [u8; ADDRESS_LEN], from: A, now: Instant) {
        if !self.next_hops.contains_key(&dest) && self.next_hops.len() >= NEXT_HOPS_MAX {
            evict_oldest(&mut self.next_hops, |(_, at)| *at);
        }
        self.next_hops.insert(dest, (from, now));
    }

    /// TASK-625: whether `asker` is the neighbour our path to `dest` came
    /// from, so answering it from our table would hand it its own path.
    /// TASK-743: over any of its interfaces.
    pub fn next_hop_is(&self, dest: &[u8; ADDRESS_LEN], asker: &A) -> bool
    where
        A: OnInterface,
    {
        self.next_hops
            .get(dest)
            .is_some_and(|(hop, _)| self.aliases.same(hop, asker))
    }

    /// One `LinkRequest` from neighbour `from`: the dedup decision and, when
    /// relayed, both tables the pass lays.
    ///
    /// SIM-FIND-10: the LR pass lays the return path for the LinkProof: it is
    /// addressed by link_id, has no destination_hash, and the path table cannot
    /// route it by that. PKT-F14: together with the neighbour we remember the
    /// address of the responder; without it there is no way to verify the
    /// signature of the returning LP. S2: the same pass is half of the path for
    /// all of the Link's traffic.
    ///
    /// TASK-380: on a Link confirmed through us, only the initiator side may
    /// pass an LR — the initiator's retry after a lost LP. A copy from another
    /// neighbour is refused before the dedup, so its fewer hops do not lower
    /// the bar that the next retry is judged by. python-rns gets the same
    /// outcome differently: an LR is routed to one next hop, its
    /// `packet_hashlist` drops any repeat of the bytes, and `link_table` is
    /// written once per `link_id`; there is no LR retry there to keep alive.
    pub fn admit_link_request(
        &mut self,
        lr: &LinkRequest,
        from: A,
        now: Instant,
    ) -> LinkRequestRelay {
        let link_id = min_packet::compute_link_id(lr);
        if self.link_paths.refuses_initiator(&link_id, &from, now) {
            return LinkRequestRelay::Duplicate;
        }
        let decision = relay_link_request(lr, &mut self.lr_dedup, now);
        if let LinkRequestRelay::Send { link_id, .. } = &decision {
            self.link_table.record(
                *link_id,
                LinkTransit {
                    via: from,
                    dest_hash: lr.destination_hash,
                },
                now,
            );
            self.link_paths
                .record(*link_id, LinkSide::Initiator, from, now);
        }
        decision
    }
}

impl<A: Copy + Eq + std::hash::Hash> RelayState<A> {
    /// TASK-488: forget neighbour `via`: its side of the Link paths through
    /// it, and the answers (LinkProof, Proof, path) waiting to go to it.
    /// For an address that never comes back — a BLE label names one
    /// connection, and a reconnect brings a new one — so nothing kept under
    /// it can match again. Not moved to the new label: the radio gives no
    /// tie between the two by design, and guessing one from traffic is the
    /// unsigned path takeover TASK-195 closed; for the same reason a
    /// confirmed path keeps refusing its initiator slot to other labels
    /// ([`LinkPathTable::forget_neighbour`]).
    pub fn forget_neighbour(&mut self, via: &A) {
        self.link_paths.forget_neighbour(via);
        self.link_table.retain(|t| t.via != *via);
        self.reverse_table.retain(|t| t.via != *via);
        self.discovery.retain(|asked| asked != via);
        self.retell.retain(|(to, _)| to != via);
    }

    /// TASK-610: `neighbour` has connected — queue for it the requests
    /// somebody still waits on ([`DiscoveryPathRequests::live_for`]). They
    /// leave one per [`DISCOVERY_RETELL_INTERVAL`] ([`Self::next_retell`]).
    pub fn retell_to(&mut self, neighbour: A, now: Instant) {
        // A neighbour that flaps is queued once, with the fresh set.
        self.retell.retain(|(to, _)| *to != neighbour);
        if self.retell.len() >= DISCOVERY_RETELL_NEIGHBOURS {
            return;
        }
        // Stored last first: `next_retell` pops from the end.
        let mut wires = self
            .discovery
            .live_for(&neighbour, now, DISCOVERY_RETELL_PER_CONNECTION);
        if wires.is_empty() {
            return;
        }
        wires.reverse();
        self.retell.push_back((neighbour, wires));
    }

    /// TASK-610: the next retold request and the neighbour it goes to. The
    /// neighbours take turns, so a row of connections delays another
    /// neighbour's retelling by one interval each and no more.
    pub fn next_retell(&mut self) -> Option<(A, Vec<u8>)> {
        let (to, mut wires) = self.retell.pop_front()?;
        let wire = wires.pop()?;
        if !wires.is_empty() {
            self.retell.push_back((to, wires));
        }
        Some((to, wire))
    }

    /// TASK-610: retold requests not yet sent.
    pub fn retell_pending(&self) -> usize {
        self.retell.iter().map(|(_, wires)| wires.len()).sum()
    }
}

/// TASK-487: the ends of traffic this node is itself — the addresses it
/// answers for and the Links it holds or is raising.
pub trait OwnEnds {
    /// Whether `dest` is an address of this node.
    fn is_our_address(&self, dest: &[u8; ADDRESS_LEN]) -> bool;
    /// Whether `link_id` is a Link this node is an end of, raised or pending.
    fn is_our_link(&self, link_id: &[u8; min_packet::LINK_ID_LEN]) -> bool;
}

/// TASK-487: whether `packet` ends at this node, so the relay leaves it to
/// the local handlers: a request for our path, a single packet or a
/// `LinkRequest` to our address, and any packet of one of our own Links
/// (its `LinkRequest` coming back to us round a loop included). The rule of
/// python-rns, which forwards only a packet whose `transport_id` names it
/// (`Transport.py:1546`); ours never does.
///
/// Before it, the relay ran on every packet ahead of the local dispatch:
/// a `LinkRequest` to us was flooded on and laid a transit path for our own
/// Link, a single packet to us was flooded on, and our own `LinkRequest`
/// that came back by a second connection was taken for someone else's, so
/// the peer's Link traffic was sent back the way it came. Announces have
/// their own gate in the receive path, with the same addresses.
pub fn ends_here(packet: &min_transport::IncomingPacket, own: &impl OwnEnds) -> bool {
    use min_packet::DataTarget;
    use min_transport::IncomingPacket;
    match packet {
        // TASK-593: a nearby packet is for the neighbour it reached.
        IncomingPacket::Data(d) if d.context == min_packet::CONTEXT_NEARBY => true,
        IncomingPacket::Data(d) => match &d.target {
            DataTarget::Single(dest) => own.is_our_address(dest),
            DataTarget::Link(link_id) => own.is_our_link(link_id),
        },
        IncomingPacket::LinkRequest(lr) => {
            own.is_our_address(&lr.destination_hash)
                || own.is_our_link(&min_packet::compute_link_id(lr))
        }
        IncomingPacket::LinkProof(lp) => own.is_our_link(&lp.link_id),
        IncomingPacket::PathRequest(pr) => own.is_our_address(&pr.target_hash),
        IncomingPacket::Announce(_)
        | IncomingPacket::Proof(_)
        | IncomingPacket::PreauthFragment(_) => false,
    }
}

#[cfg(test)]
mod tests;
