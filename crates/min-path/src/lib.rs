// SPDX-License-Identifier: Apache-2.0
//! In-memory path table: `destination_hash → PublicIdentity` plus meta.
//!
//! Filled from accepted `AnnouncePacket`s. After `verify()` we store
//! `destination → public_key`, so that we can later `encrypt` to the destination.
//!
//! **3e Task #32 (G2):** `PathEntry.last_seen` + `PathTable::gc(now, ttl)` —
//! evicts entries older than TTL. Reference RNS `Transport.py: DESTINATION_TIMEOUT = 7*24*60*60`
//! (1 week). Caller ticks `gc` periodically (run_server / run_auto loop).
//!
//! **`PATH-TABLE-ACCEPTS-ANY-ANNOUNCE`:** an entry is updated not by any
//! announce, but only by one that passes the accept rule ([`PathTable::record_at`]).
//! Before this, `insert` was unconditional, and a verbatim replay of a foreign announce
//! overwrote `transport_id`, that is, the next hop to the destination.

#![warn(missing_docs)]

use std::collections::HashMap;
use std::time::{Duration, Instant};

use min_identity::{PublicIdentity, ADDRESS_LEN};
use min_packet::announce::RANDOM_HASH_LEN;
use min_packet::AnnouncePacket;

/// Default TTL for path entries = 7 days (`DESTINATION_TIMEOUT` in RNS).
pub const DEFAULT_PATH_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// SEC-10: hard cap on the path table size to protect against announce-flood DoS.
/// Without a cap, a rogue attacker on an open segment (default: no IFAC,
/// see [SEC-16]) sends unique announces → unbounded HashMap →
/// RAM exhaustion → Android kills. TTL gc does not help under a flood.
///
/// 4096 destinations — on the order of tens of MB with PathEntries filled with
/// long `app_data`; for a P2P messenger this is a lot (not an infrastructure-
/// router). On overflow, the entry with the smallest `last_seen` is evicted
/// (LRU on top of the existing TTL gc — we free room for the new dest).
pub const MAX_KNOWN_DESTINATIONS: usize = 4096;

/// `PATH-TABLE-ACCEPTS-ANY-ANNOUNCE`: how many `random_hash` values of ONE AND THE SAME
/// timestamp we remember per entry. Reference RNS
/// `Transport.MAX_RANDOM_BLOBS = 64` with the comment «so announces can't be
/// replayed to forge paths» (`Transport.py:1746-1757`).
///
/// In RNS the blob list has two meanings at once: it is also the timebase of the path
/// (`timebase_from_random_blobs` = the maximum of `blob[5..10]` over the list). We
/// keep the timebase as a separate number, so the list is needed for exactly
/// one case — two DIFFERENT announces with the same emission second —
/// and it is cleared completely when the timestamp grows. Hence its real
/// length: single digits, not 64.
pub const MAX_RANDOM_BLOBS: usize = 64;

/// TASK-205: how far ahead of our clock an announce's emission stamp may be.
/// Covers ordinary clock skew between phones; a stamp beyond it is refused.
pub const MAX_EMITTED_AHEAD: Duration = Duration::from_secs(60 * 60);

/// What the node knows about one destination: who it is, how far, and
/// through which hop.
#[derive(Clone, Debug)]
pub struct PathEntry {
    /// The identity the announce was signed by; messages to the
    /// destination are encrypted to it.
    pub public_identity: PublicIdentity,
    /// Hop count the announce arrived with.
    pub hops: u8,
    /// The next hop to the destination: the transport that relayed the
    /// announce, `None` when it was heard directly.
    pub transport_id: Option<[u8; ADDRESS_LEN]>,
    /// The announce's application data (the profile, for an LXMF
    /// destination).
    pub app_data: Vec<u8>,
    /// Moment of the last update (write/refresh after a re-announce).
    pub last_seen: Instant,
    /// PKT-F15: bytes of the announce this entry was created from, exactly as they
    /// arrived on the wire.
    ///
    /// Needed to answer a foreign path request: we cannot rebuild the announce
    /// from scratch, because the signature is the author's. RNS keeps them in a separate
    /// packet cache (`Transport.cache`, keyed in `path_table[..][IDX_PT_PACKET]`); we keep them
    /// directly in the entry, so "I know the path" and "I can answer" can
    /// never diverge.
    ///
    /// `None` — the entry was loaded from a disk snapshot ([`PathTable::seed`]), where
    /// no announce exists. Honest cost: right after a restart the node knows the path, but
    /// it cannot answer for it until it hears a fresh announce. RNS's cache
    /// survives a restart on disk — this is a deliberate difference, not a forgotten
    /// piece of code (177 B × 4096 entries in RAM versus yet another table on disk).
    pub announce_wire: Option<Vec<u8>>,
}

impl PathEntry {
    /// The identity address of this peer — **only** if the PQ key is known.
    ///
    /// ANNOUNCE-A2: for a core-only entry (PQ bundle not yet received)
    /// `PublicIdentity::hash()` would return a hash of the core keys of the same width —
    /// a value that looks like an address but is not one. Therefore here
    /// it is an `Option`, not a silent substitution.
    pub fn identity_hash(&self) -> Option<[u8; ADDRESS_LEN]> {
        self.public_identity
            .is_pq_bound()
            .then(|| self.public_identity.hash())
    }

    /// ANNOUNCE-A2: whether the peer's PQ key has been received. `false` ⇒ we know the path,
    /// but not the bundle — it is absent (the entry point for lazy fetching in A4).
    pub fn is_pq_bound(&self) -> bool {
        self.public_identity.is_pq_bound()
    }
}

/// Emission timestamp of an announce: `random_hash[5..10]`, 5 bytes big-endian
/// unix-seconds (the reference RNS `Identity.get_random_hash` format; we build it with
/// `min_node::handlers::generate_random_hash`). RNS reads the same field
/// via `Transport.timebase_from_random_blob`.
fn announce_emitted(packet: &AnnouncePacket) -> u64 {
    let mut be = [0u8; 8];
    be[3..8].copy_from_slice(&packet.random_hash[5..RANDOM_HASH_LEN]);
    u64::from_be_bytes(be)
}

/// Table entry: the path itself plus memory of the announces it was created from.
/// Private — only [`PathEntry`] is still exposed outside, so
/// the replay memory cannot drift from the entry: it lives in the same
/// value, not in a second map that must be cleaned in sync.
struct Record {
    entry: PathEntry,
    /// Emission timestamp of the last ACCEPTED announce.
    emitted: u64,
    /// `random_hash` values of accepted announces with the [`Record::emitted`] timestamp.
    /// Length ≤ [`MAX_RANDOM_BLOBS`].
    blobs: Vec<[u8; RANDOM_HASH_LEN]>,
    /// TASK-423: the blobs (a subset of [`Record::blobs`]) whose announcer's
    /// own copy was already passed up by [`PathTable::pass_own_copy`].
    own_passed: Vec<[u8; RANDOM_HASH_LEN]>,
}

impl Record {
    /// Accept rule for an announce to an already known address. Reference RNS
    /// `Transport.py:1744-1817`: in ALL branches where "the destination is known" requires
    /// either a later emission timestamp or a previously unheard blob.
    ///
    /// - timestamp NEWER — the announce is fresh, accept;
    /// - timestamp the SAME — accept only if we have not yet heard such a `random_hash`;
    ///   (two different announces in the same second are legitimate; a verbatim
    ///   repeat is not);
    /// - timestamp OLDER — it is an entry from the past, reject.
    ///
    /// Note on `hops`: the hop counter is NOT part of the rule, and this is
    /// deliberate. It is not signed, so "arrived via a shorter path"
    /// is assigned by the sender of the copy itself — that is, exactly the party the rule
    /// protects against. For the same reason RNS looks at `hops` only together with
    /// the blob.
    fn accepts(&self, emitted: u64, blob: &[u8; RANDOM_HASH_LEN]) -> bool {
        match emitted.cmp(&self.emitted) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Equal => !self.blobs.contains(blob),
            std::cmp::Ordering::Less => false,
        }
    }
}

/// The path table: one [`PathEntry`] per destination, capped at
/// [`MAX_KNOWN_DESTINATIONS`]; when full, the least recently seen entry
/// that is not PQ-bound makes room.
pub struct PathTable {
    by_destination: HashMap<[u8; ADDRESS_LEN], Record>,
    /// SEC-10: the limit on `by_destination.len()`. Production = `MAX_KNOWN_
    /// DESTINATIONS`; tests may lower it via [`PathTable::with_cap`].
    max_destinations: usize,
    /// P0 observability: how many entries were evicted by the cap over the lifetime of the
    /// table. A non-zero value means the network is larger than the node
    /// can remember — the path to an evicted destination will have to be
    /// re-established via a path request. A key capacity signal.
    evictions: u64,
}

impl Default for PathTable {
    fn default() -> Self {
        Self {
            by_destination: HashMap::new(),
            max_destinations: MAX_KNOWN_DESTINATIONS,
            evictions: 0,
        }
    }
}

impl PathTable {
    /// An empty table with the production cap.
    pub fn new() -> Self {
        Self::default()
    }

    /// PathTable with an arbitrary cap — for SEC-10 behaviour tests
    /// (with the production cap of 4096 an eviction unit test is impractically slow).
    /// Production call: always `new()`.
    pub fn with_cap(max_destinations: usize) -> Self {
        Self {
            by_destination: HashMap::new(),
            max_destinations,
            evictions: 0,
        }
    }

    /// Write an entry from an accepted announce (last-seen = now).
    /// `verify` must have succeeded before this. `false` — the announce was rejected
    /// by the accept rule (see [`PathTable::record_at`]).
    pub fn record(&mut self, packet: &AnnouncePacket, public_identity: PublicIdentity) -> bool {
        self.record_at(packet, public_identity, Instant::now())
    }

    /// [`PathTable::record_at`] behind a bound on the emission stamp: an
    /// announce stamped later than `now_unix_secs + MAX_EMITTED_AHEAD` is
    /// rejected (TASK-205).
    ///
    /// The acceptance rule wants a newer stamp than the last one accepted, so
    /// one announce from the far future — a peer whose clock ran ahead, or a
    /// deliberate stamp — would make every honest announce "older" and freeze
    /// the path until TTL-gc, seven days. Refusing it costs a peer whose clock
    /// is more than [`MAX_EMITTED_AHEAD`] fast its path; accepting it and
    /// storing a clamped stamp instead would let a replay of it rewrite the
    /// path again and again.
    pub fn record_announce_at(
        &mut self,
        packet: &AnnouncePacket,
        public_identity: PublicIdentity,
        at: Instant,
        now_unix_secs: u64,
    ) -> bool {
        let limit = now_unix_secs.saturating_add(MAX_EMITTED_AHEAD.as_secs());
        if announce_emitted(packet) > limit {
            return false;
        }
        self.record_at(packet, public_identity, at)
    }

    /// Same as `record`, but with an explicit timestamp — for tests.
    /// There is no upper bound on the emission timestamp here — it is set by
    /// [`PathTable::record_announce_at`].
    ///
    /// Returns `true` if the entry was updated, and `false` if the announce
    /// was rejected as a repeat or as stale ([`Record::accepts`]).
    /// A rejected announce does not touch the entry at all — including `last_seen`,
    /// so a stream of repeats cannot keep a foreign entry alive against TTL gc.
    pub fn record_at(
        &mut self,
        packet: &AnnouncePacket,
        public_identity: PublicIdentity,
        at: Instant,
    ) -> bool {
        let emitted = announce_emitted(packet);
        // Take everything needed from the previous entry BEFORE mutating the table.
        let (kept_identity, mut blobs, mut own_passed) =
            match self.by_destination.get(&packet.destination_hash) {
                None => (None, Vec::new(), Vec::new()),
                Some(prev) => {
                    if !prev.accepts(emitted, &packet.random_hash) {
                        return false;
                    }
                    // Blobs are remembered within ONE timestamp: when the timestamp grows,
                    // past repeats can no longer be accepted by number.
                    let (blobs, own_passed) = if emitted == prev.emitted {
                        (prev.blobs.clone(), prev.own_passed.clone())
                    } else {
                        (Vec::new(), Vec::new())
                    };
                    // `ANNOUNCE-CORE-ONLY-REBINDS-IDENTITY`: the RAM mirror of the rule
                    // A2 (`Store::known_dest_upsert`). A slim announce (core-only)
                    // updates the PATH, but has no right to set its own keys:
                    // a core-only announce cannot be recomputed into an address (the ML-DSA key is not
                    // part of it) ⇒ so it has no right to replace keys either.
                    //
                    // `ANNOUNCE-REBINDS-ROUTE-FOR-CORE-ONLY-PEER`: "updates
                    // the PATH" should be read as "updates the path of ITS OWN entry". Here
                    // an announce with a FOREIGN core key for an occupied address no longer
                    // gets through — it is cut off by `handlers::pinned_core_key` before
                    // `known_dest_upsert`, because otherwise it steered `next_hop`
                    // to itself (the keys stayed intact, that is, the cost was
                    // a route-level DoS). The rule about KEYS still applies here:
                    // it also holds the case when the path was created not from an announce.
                    //
                    // The previous revision mirrored the WRONG rule: it kept the key
                    // only if the previous entry was PQ-bound. With
                    // a core-only predecessor (the usual case after A5) the branch
                    // fell through to `_ => public_identity` and took the key of the announce
                    // that arrived last — that is, a foreign key went into
                    // `min_crypto::pair_envelope::seal` as the destination's key. On disk this never
                    // happened: `DO UPDATE SET` there does not contain
                    // `identity_pub`.
                    let kept = (!public_identity.is_pq_bound())
                        .then(|| prev.entry.public_identity.clone());
                    (kept, blobs, own_passed)
                }
            };
        if blobs.len() >= MAX_RANDOM_BLOBS {
            blobs.remove(0);
        }
        blobs.push(packet.random_hash);
        own_passed.retain(|blob| blobs.contains(blob));
        let public_identity = kept_identity.unwrap_or(public_identity);
        let entry = PathEntry {
            public_identity,
            hops: packet.hops,
            transport_id: packet.transport_id,
            app_data: packet.app_data.clone(),
            last_seen: at,
            // PKT-F15: we store the announce as it arrived. `to_bytes` here is
            // not a rebuild: `AnnouncePacket` roundtrip is byte-exact
            // (`relayed_announce_wire_format_is_header2_roundtrip`), and the signature
            // and `random_hash` live in the fields themselves.
            announce_wire: Some(packet.to_bytes()),
        };
        // SEC-10: cap+LRU evict BEFORE insert (only if the dest is new;
        // refresh of an existing one — no growth, does not trigger evict).
        self.evict_oldest_if_full(&packet.destination_hash);
        self.by_destination.insert(
            packet.destination_hash,
            Record {
                entry,
                emitted,
                blobs,
                own_passed,
            },
        );
        true
    }

    /// SEC-10: if the new key AND the table is full — evict the entry with
    /// the smallest `last_seen`. For an existing key — no-op (it is
    /// a refresh, the size does not grow).
    ///
    /// `PATH-LRU-HAS-NO-PROTECTED-CLASS`: bare `min_by_key(last_seen)` did not
    /// distinguish a peer we actually talk to from one heard once, and
    /// flooded entries always carry `last_seen = now` ⇒ structurally
    /// they ended up as the last candidates for eviction. The protected class —
    /// **PQ-bound entries**: `is_pq_bound` means that the peer's bundle
    /// arrived and matched its address, that is, this entry has already been paid for
    /// with work that a flooder of foreign announces cannot do (after A5
    /// an announce carries no PQ key at all, it arrives only in the bundle). Therefore
    /// we first evict the oldest UNbound one, and only if there are none —
    /// the oldest overall.
    fn evict_oldest_if_full(&mut self, incoming_key: &[u8; ADDRESS_LEN]) {
        if self.by_destination.contains_key(incoming_key) {
            return;
        }
        if self.by_destination.len() < self.max_destinations {
            return;
        }
        let victim = self
            .by_destination
            .iter()
            .filter(|(_, r)| !r.entry.is_pq_bound())
            .min_by_key(|(_, r)| r.entry.last_seen)
            .map(|(k, _)| *k)
            .or_else(|| {
                self.by_destination
                    .iter()
                    .min_by_key(|(_, r)| r.entry.last_seen)
                    .map(|(k, _)| *k)
            });
        if let Some(oldest_key) = victim {
            self.by_destination.remove(&oldest_key);
            self.evictions += 1;
        }
    }

    /// P0: how many entries were evicted by the cap over the table's lifetime.
    /// `> 0` ⇒ the node can no longer fit the network into `MAX_KNOWN_DESTINATIONS`.
    pub fn evictions(&self) -> u64 {
        self.evictions
    }

    /// The path to `destination_hash`, if one is known.
    pub fn get(&self, destination_hash: &[u8; ADDRESS_LEN]) -> Option<&PathEntry> {
        self.by_destination.get(destination_hash).map(|r| &r.entry)
    }

    /// `packet` is an announce this table has already accepted: the same
    /// emission stamp and a blob already heard with it. Such a copy is the
    /// one announce arriving a second time (another interface, another
    /// neighbour), not news (TASK-343; RNS drops it by the same blob,
    /// `Transport.py:1744-1817`).
    pub fn already_heard(&self, packet: &AnnouncePacket) -> bool {
        self.by_destination
            .get(&packet.destination_hash)
            .is_some_and(|r| {
                r.emitted == announce_emitted(packet) && r.blobs.contains(&packet.random_hash)
            })
    }

    /// TASK-423: whether `packet`, a copy of an announce already accepted
    /// ([`PathTable::already_heard`]), is the announcer's own copy that still
    /// has to reach the app: it came straight from the announcer (`hops` 0,
    /// no `transport_id`), the copy accepted for it came through a relay
    /// (`hops > 0`), and no own copy of this announce was passed before.
    /// `true` marks it passed, so a replay of it is a plain copy again.
    ///
    /// The path is not touched: like [`Record::accepts`], this reads `hops`,
    /// which nobody signs, only together with a blob already heard.
    pub fn pass_own_copy(&mut self, packet: &AnnouncePacket) -> bool {
        if packet.hops != 0 || packet.transport_id.is_some() || !self.already_heard(packet) {
            return false;
        }
        let Some(record) = self.by_destination.get_mut(&packet.destination_hash) else {
            return false;
        };
        if record.entry.hops == 0 || record.own_passed.contains(&packet.random_hash) {
            return false;
        }
        record.own_passed.push(packet.random_hash);
        true
    }

    /// The emission stamp of the announce the path of `destination_hash` was
    /// last accepted by: what a fresh announce of it has to exceed.
    pub fn emitted(&self, destination_hash: &[u8; ADDRESS_LEN]) -> Option<u64> {
        self.by_destination.get(destination_hash).map(|r| r.emitted)
    }

    /// Direct insert of an entry (warm-up from a persistent snapshot, no AnnouncePacket).
    /// use `record`/`record_at` when a signed AnnouncePacket is available; `seed` is for
    /// building an entry by hand from the disk cache. Overwrites the existing entry.
    ///
    /// Memory of accepted announces is **carried over** in this case: `seed` changes
    /// the path contents (disk, PQ bundle), but does not cancel what we have already
    /// heard — otherwise a bundle would open a window for replaying an old announce.
    pub fn seed(&mut self, destination_hash: [u8; ADDRESS_LEN], entry: PathEntry) {
        let carried = self
            .by_destination
            .get(&destination_hash)
            .map(|r| (r.emitted, r.blobs.clone(), r.own_passed.clone()));
        // SEC-10: the same cap+LRU applies to snapshot warm-up.
        self.evict_oldest_if_full(&destination_hash);
        let (emitted, blobs, own_passed) = carried.unwrap_or((0, Vec::new(), Vec::new()));
        self.by_destination.insert(
            destination_hash,
            Record {
                entry,
                emitted,
                blobs,
                own_passed,
            },
        );
    }

    /// Number of known destinations.
    pub fn len(&self) -> usize {
        self.by_destination.len()
    }

    /// No destination is known.
    pub fn is_empty(&self) -> bool {
        self.by_destination.is_empty()
    }

    /// Every known destination with its path, in no particular order.
    pub fn destinations(&self) -> impl Iterator<Item = (&[u8; ADDRESS_LEN], &PathEntry)> {
        self.by_destination.iter().map(|(k, r)| (k, &r.entry))
    }

    /// Contact-delete S2: remove an entry by destination_hash precisely.
    /// Returns `true` if a row was present. Idempotent.
    ///
    /// This is also RNS `Transport.expire_path`: there the entry is not deleted, but
    /// given a zero timestamp, so the next announce passes as if into
    /// an empty table. We intentionally have no separate method for this — it would
    /// have no meaning of its own.
    pub fn remove(&mut self, destination_hash: &[u8; ADDRESS_LEN]) -> bool {
        self.by_destination.remove(destination_hash).is_some()
    }

    /// Remove entries where `now - last_seen > ttl`. Returns the number evicted.
    /// Call periodically (for example, run_server tick, every minute).
    pub fn gc(&mut self, now: Instant, ttl: Duration) -> usize {
        self.gc_with(now, |_, _| ttl)
    }

    /// [`Self::gc`] with a TTL per entry: `ttl_of` names it from the
    /// destination and the entry. TASK-600: a rendezvous address lives one
    /// period, not the seven days of an identity's.
    pub fn gc_with(
        &mut self,
        now: Instant,
        mut ttl_of: impl FnMut(&[u8; ADDRESS_LEN], &PathEntry) -> Duration,
    ) -> usize {
        let before = self.by_destination.len();
        self.by_destination.retain(|dest, r| {
            now.saturating_duration_since(r.entry.last_seen) <= ttl_of(dest, &r.entry)
        });
        before - self.by_destination.len()
    }
}

#[cfg(test)]
mod tests;
