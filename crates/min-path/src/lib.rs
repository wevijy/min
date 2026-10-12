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
        let (kept_identity, mut blobs) = match self.by_destination.get(&packet.destination_hash) {
            None => (None, Vec::new()),
            Some(prev) => {
                if !prev.accepts(emitted, &packet.random_hash) {
                    return false;
                }
                // Blobs are remembered within ONE timestamp: when the timestamp grows,
                // past repeats can no longer be accepted by number.
                let blobs = if emitted == prev.emitted {
                    prev.blobs.clone()
                } else {
                    Vec::new()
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
                let kept =
                    (!public_identity.is_pq_bound()).then(|| prev.entry.public_identity.clone());
                (kept, blobs)
            }
        };
        if blobs.len() >= MAX_RANDOM_BLOBS {
            blobs.remove(0);
        }
        blobs.push(packet.random_hash);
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
            .map(|r| (r.emitted, r.blobs.clone()));
        // SEC-10: the same cap+LRU applies to snapshot warm-up.
        self.evict_oldest_if_full(&destination_hash);
        let (emitted, blobs) = carried.unwrap_or((0, Vec::new()));
        self.by_destination.insert(
            destination_hash,
            Record {
                entry,
                emitted,
                blobs,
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
        let before = self.by_destination.len();
        self.by_destination
            .retain(|_, r| now.saturating_duration_since(r.entry.last_seen) <= ttl);
        before - self.by_destination.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::{Destination, PrivateIdentity};
    use min_packet::AnnouncePacket;

    /// `random_hash` with a given emission timestamp: 5 "random" bytes (here —
    /// the discriminator `tag`) + 5 bytes of big-endian seconds, exactly as on the wire.
    fn emitted_at(secs: u64, tag: u8) -> [u8; 10] {
        let mut rh = [tag; 10];
        let be = secs.to_be_bytes();
        rh[5..10].copy_from_slice(&be[3..8]);
        rh
    }

    #[test]
    fn record_then_get_returns_entry() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let announce = AnnouncePacket::build(&alice, &dest, [0u8; 10], b"alice-meta");
        let pub_id = announce
            .verify(Some(&alice.mldsa_public_bytes()))
            .expect("self-verify");

        let mut table = PathTable::new();
        table.record(&announce, pub_id.clone());
        assert_eq!(table.len(), 1);
        let entry = table.get(&dest.hash).unwrap();
        assert_eq!(entry.public_identity.to_bytes(), pub_id.to_bytes());
        assert_eq!(entry.app_data, b"alice-meta");
    }

    #[test]
    fn record_overwrites_same_destination() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let a1 = AnnouncePacket::build(&alice, &dest, [1u8; 10], b"v1");
        let a2 = AnnouncePacket::build(&alice, &dest, [2u8; 10], b"v2");
        let pub_id = alice.public();

        let mut t = PathTable::new();
        t.record(&a1, pub_id.clone());
        t.record(&a2, pub_id);
        assert_eq!(t.len(), 1);
        assert_eq!(t.get(&dest.hash).unwrap().app_data, b"v2");
    }

    /// ANNOUNCE-A4: a slim announce (core-only) refreshes the PATH, but does not lower an already
    /// verified identity. The RAM mirror of the A2 rule on disk; without it the lazy
    /// bundle fetch would download 6.9 KB after every announce from the peer.
    #[test]
    fn core_only_announce_refreshes_path_but_keeps_bound_identity() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let fat = AnnouncePacket::build(&alice, &dest, [0u8; 10], b"v1");
        let mut slim = AnnouncePacket::build(&alice, &dest, [1u8; 10], b"v2");
        slim.hops = 4;
        let core_only = PublicIdentity::from_bytes(&alice.public().to_bytes()).unwrap();
        assert!(!core_only.is_pq_bound());

        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(60);
        let mut t = PathTable::new();
        t.record_at(&fat, alice.public(), t0);
        assert!(t.get(&dest.hash).unwrap().is_pq_bound());

        t.record_at(&slim, core_only, t1);
        let entry = t.get(&dest.hash).unwrap();
        assert!(
            entry.is_pq_bound(),
            "a peer's PQ key must not be lost from a slim card"
        );
        assert_eq!(entry.identity_hash(), Some(dest.identity_hash));
        // The path fields were updated — the announce did its job.
        assert_eq!(entry.hops, 4);
        assert_eq!(entry.app_data, b"v2");
        assert_eq!(entry.last_seen, t1);
    }

    /// The reverse direction is allowed: a core-only entry is promoted to bound,
    /// otherwise the first slim announce would lock the peer into an unverified state.
    ///
    /// The second announce here carries a DIFFERENT `random_hash` — the accept rule
    /// (`PATH-TABLE-ACCEPTS-ANY-ANNOUNCE`) requires that, and this is not a tweak
    /// to fit the fix: on the wire two announces of one peer are never byte-identical,
    /// since `random_hash` carries 5 random bytes and a timestamp.
    #[test]
    fn bound_identity_upgrades_core_only_entry() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let first = AnnouncePacket::build(&alice, &dest, [0u8; 10], b"v1");
        let second = AnnouncePacket::build(&alice, &dest, [1u8; 10], b"v2");
        let core_only = PublicIdentity::from_bytes(&alice.public().to_bytes()).unwrap();

        let t0 = Instant::now();
        let mut t = PathTable::new();
        assert!(t.record_at(&first, core_only, t0));
        assert!(!t.get(&dest.hash).unwrap().is_pq_bound());

        assert!(t.record_at(&second, alice.public(), t0 + Duration::from_secs(1)));
        assert!(t.get(&dest.hash).unwrap().is_pq_bound());
    }

    #[test]
    fn gc_evicts_expired_entries() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let a_dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let b_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let a_announce = AnnouncePacket::build(&alice, &a_dest, [0u8; 10], b"alice");
        let b_announce = AnnouncePacket::build(&bob, &b_dest, [0u8; 10], b"bob");

        let t0 = Instant::now();
        let mut t = PathTable::new();
        t.record_at(&a_announce, alice.public(), t0);
        t.record_at(&b_announce, bob.public(), t0 + Duration::from_secs(60));

        // TTL = 100s, now = t0 + 120s.
        // Alice: last_seen=t0, 120s have passed > 100s → evict.
        // Bob: last_seen=t0+60, 60s have passed ≤ 100s → keep.
        let evicted = t.gc(t0 + Duration::from_secs(120), Duration::from_secs(100));
        assert_eq!(evicted, 1);
        assert_eq!(t.len(), 1);
        assert!(t.get(&b_dest.hash).is_some());
        assert!(t.get(&a_dest.hash).is_none());
    }

    #[test]
    fn gc_keeps_everything_if_ttl_not_reached() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let a = AnnouncePacket::build(&alice, &dest, [0u8; 10], b"a");
        let t0 = Instant::now();
        let mut t = PathTable::new();
        t.record_at(&a, alice.public(), t0);

        let evicted = t.gc(t0 + Duration::from_secs(50), Duration::from_secs(100));
        assert_eq!(evicted, 0);
        assert_eq!(t.len(), 1);
    }

    /// SEC-10: when the cap overflows, a new entry evicts the
    /// oldest by `last_seen` (LRU). Refreshing an existing entry (the same
    /// dest_hash) does NOT trigger evict — it is an update, not growth.
    #[test]
    fn sec10_cap_lru_evicts_oldest() {
        let a = PrivateIdentity::generate();
        let b = PrivateIdentity::generate();
        let c = PrivateIdentity::generate();
        let a_dest = Destination::single_input(&a.public(), "lxmf", &["delivery"]).unwrap();
        let b_dest = Destination::single_input(&b.public(), "lxmf", &["delivery"]).unwrap();
        let c_dest = Destination::single_input(&c.public(), "lxmf", &["delivery"]).unwrap();
        let a_ann = AnnouncePacket::build(&a, &a_dest, [0u8; 10], b"a");
        let b_ann = AnnouncePacket::build(&b, &b_dest, [0u8; 10], b"b");
        let c_ann = AnnouncePacket::build(&c, &c_dest, [0u8; 10], b"c");

        let t0 = Instant::now();
        let mut t = PathTable::with_cap(2);
        t.record_at(&a_ann, a.public(), t0);
        t.record_at(&b_ann, b.public(), t0 + Duration::from_secs(10));
        assert_eq!(t.len(), 2);
        assert_eq!(t.evictions(), 0, "no evictions before overflow");

        // Inserting the third → cap exceeded → the oldest (a) is evicted.
        t.record_at(&c_ann, c.public(), t0 + Duration::from_secs(20));
        assert_eq!(t.len(), 2, "cap respected");
        assert!(t.get(&a_dest.hash).is_none(), "oldest (a) evicted");
        assert!(t.get(&b_dest.hash).is_some());
        assert!(t.get(&c_dest.hash).is_some());
        assert_eq!(t.evictions(), 1, "P0: eviction counted");

        // Refresh of the existing dest (b) — evicts nothing, the size stays the same.
        let b_ann2 = AnnouncePacket::build(&b, &b_dest, [1u8; 10], b"b-v2");
        t.record_at(&b_ann2, b.public(), t0 + Duration::from_secs(30));
        assert_eq!(t.len(), 2);
        assert!(
            t.get(&c_dest.hash).is_some(),
            "c NOT evicted by the refresh of b"
        );
        assert_eq!(t.evictions(), 1, "refresh does not increment the counter");
    }

    #[test]
    fn record_refreshes_last_seen_for_existing_entry() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let a1 = AnnouncePacket::build(&alice, &dest, [1u8; 10], b"v1");
        let a2 = AnnouncePacket::build(&alice, &dest, [2u8; 10], b"v2");
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(120);
        let mut t = PathTable::new();
        t.record_at(&a1, alice.public(), t0);
        t.record_at(&a2, alice.public(), t1);
        // last_seen must be t1 — after a re-announce the peer counts as alive.
        assert_eq!(t.get(&dest.hash).unwrap().last_seen, t1);
    }

    /// Contact-delete S2: targeted remove is idempotent and does not touch
    /// neighbours.
    #[test]
    fn remove_is_targeted_and_idempotent() {
        let a = PrivateIdentity::generate();
        let b = PrivateIdentity::generate();
        let a_dest = Destination::single_input(&a.public(), "lxmf", &["delivery"]).unwrap();
        let b_dest = Destination::single_input(&b.public(), "lxmf", &["delivery"]).unwrap();
        let a_ann = AnnouncePacket::build(&a, &a_dest, [0u8; 10], b"a");
        let b_ann = AnnouncePacket::build(&b, &b_dest, [0u8; 10], b"b");
        let mut t = PathTable::new();
        t.record(&a_ann, a.public());
        t.record(&b_ann, b.public());
        assert_eq!(t.len(), 2);
        assert!(t.remove(&a_dest.hash));
        assert_eq!(t.len(), 1);
        assert!(t.get(&a_dest.hash).is_none());
        assert!(t.get(&b_dest.hash).is_some(), "neighbour b untouched");
        // Idempotent: a repeated remove → false, the size does not change.
        assert!(!t.remove(&a_dest.hash));
        assert_eq!(t.len(), 1);
    }

    // ─── PATH-TABLE-ACCEPTS-ANY-ANNOUNCE ────────────────────────────────────

    /// A verbatim replay of a foreign announce has no right to rewrite the path.
    ///
    /// The scenario is the one the rule exists for: an attacker recorded a foreign
    /// announce from the wire and sends it again, changing the UNSIGNED fields
    /// (`hops`, `transport_id`). The signature stays flawless — the only way to tell
    /// a replay from the original is that we have already heard it.
    #[test]
    fn replayed_announce_does_not_rewrite_next_hop() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let mut genuine = AnnouncePacket::build(&alice, &dest, [0u8; 10], b"v1");
        genuine.hops = 2;
        genuine.transport_id = Some([0xAA; ADDRESS_LEN]);

        let t0 = Instant::now();
        let mut t = PathTable::new();
        assert!(t.record_at(&genuine, alice.public(), t0));
        assert_eq!(
            t.get(&dest.hash).unwrap().transport_id,
            Some([0xAA; ADDRESS_LEN])
        );

        // The same signed material, a foreign next-hop and a "shorter" path.
        let mut replayed = genuine.clone();
        replayed.hops = 0;
        replayed.transport_id = Some([0xEE; ADDRESS_LEN]);
        assert!(
            replayed.verify(None).is_ok(),
            "the replay's signature is valid"
        );

        let accepted = t.record_at(&replayed, alice.public(), t0 + Duration::from_secs(30));
        assert!(
            !accepted,
            "a replay of an already-heard card must not be accepted"
        );
        let entry = t.get(&dest.hash).unwrap();
        assert_eq!(
            entry.transport_id,
            Some([0xAA; ADDRESS_LEN]),
            "next-hop is still the one named by the genuine card"
        );
        assert_eq!(entry.hops, 2);
        assert_eq!(
            entry.last_seen, t0,
            "a rejected card does not refresh last_seen — otherwise a stream of replays \
             could keep someone else's entry alive past TTL-gc"
        );
    }

    /// A stale announce (emission timestamp OLDER than an already accepted one) is rejected too:
    /// otherwise it would be enough to hold back an earlier copy and submit it later.
    #[test]
    fn older_announce_does_not_rewrite_the_path() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let older = AnnouncePacket::build(&alice, &dest, emitted_at(1_000, 0xA1), b"old");
        let newer = AnnouncePacket::build(&alice, &dest, emitted_at(2_000, 0xB2), b"new");

        let t0 = Instant::now();
        let mut t = PathTable::new();
        assert!(t.record_at(&newer, alice.public(), t0));
        assert!(!t.record_at(&older, alice.public(), t0 + Duration::from_secs(1)));
        assert_eq!(t.get(&dest.hash).unwrap().app_data, b"new");
        assert_eq!(t.emitted(&dest.hash), Some(2_000), "the accepted stamp");
    }

    /// TASK-205: one announce stamped a day ahead must not freeze the path
    /// against the honest announces that follow it.
    #[test]
    fn a_future_stamp_does_not_freeze_the_path() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let now = 1_000_000u64;
        let day = 24 * 60 * 60;
        let future = AnnouncePacket::build(&alice, &dest, emitted_at(now + day, 0xF0), b"future");
        let honest = AnnouncePacket::build(&alice, &dest, emitted_at(now + 10, 0x01), b"honest");

        let t0 = Instant::now();
        let mut t = PathTable::new();
        assert!(!t.record_announce_at(&future, alice.public(), t0, now));
        assert!(t.record_announce_at(&honest, alice.public(), t0, now + 10));
        assert_eq!(t.get(&dest.hash).unwrap().app_data, b"honest");
    }

    /// Control to the arm above: skew inside the tolerance is accepted.
    #[test]
    fn a_stamp_within_the_tolerance_is_accepted() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let now = 1_000_000u64;
        let ahead = now + MAX_EMITTED_AHEAD.as_secs();
        let ann = AnnouncePacket::build(&alice, &dest, emitted_at(ahead, 0x02), b"skewed");
        let mut t = PathTable::new();
        assert!(t.record_announce_at(&ann, alice.public(), Instant::now(), now));
    }

    /// Two DIFFERENT announces of the same second are legitimate (the simulator with virtual
    /// clocks packs many rounds into one real second), and the rule
    /// lets them through: it distinguishes not by time but by `random_hash`.
    #[test]
    fn distinct_announce_in_the_same_second_is_accepted() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let first = AnnouncePacket::build(&alice, &dest, emitted_at(7_000, 0x01), b"a");
        let second = AnnouncePacket::build(&alice, &dest, emitted_at(7_000, 0x02), b"b");

        let t0 = Instant::now();
        let mut t = PathTable::new();
        assert!(t.record_at(&first, alice.public(), t0));
        assert!(t.record_at(&second, alice.public(), t0 + Duration::from_secs(1)));
        assert_eq!(t.get(&dest.hash).unwrap().app_data, b"b");
        // ...but a repeat of the first of them — no longer.
        assert!(!t.record_at(&first, alice.public(), t0 + Duration::from_secs(2)));
    }

    /// The blob ring does not grow without bound and is reset when the timestamp grows.
    #[test]
    fn blob_ring_is_capped_and_reset_by_a_newer_timestamp() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let t0 = Instant::now();
        let mut t = PathTable::new();
        // More than MAX_RANDOM_BLOBS different announces in the same second.
        for i in 0..(MAX_RANDOM_BLOBS as u16 + 20) {
            let a = AnnouncePacket::build(&alice, &dest, emitted_at(5_000, i as u8), b"x");
            // The first 256 seeds are distinct by construction of `emitted_at`.
            t.record_at(&a, alice.public(), t0);
        }
        let ring = t.by_destination.get(&dest.hash).unwrap().blobs.len();
        assert_eq!(ring, MAX_RANDOM_BLOBS, "the ring holds the RNS ceiling");

        let later = AnnouncePacket::build(&alice, &dest, emitted_at(5_001, 0), b"y");
        assert!(t.record_at(&later, alice.public(), t0));
        assert_eq!(
            t.by_destination.get(&dest.hash).unwrap().blobs.len(),
            1,
            "the label grew — past blobs are no longer needed"
        );
    }

    // ─── ANNOUNCE-CORE-ONLY-REBINDS-IDENTITY ────────────────────────────────

    /// A slim announce (core-only) does NOT set its own keys into an already created entry —
    /// even if the previous entry is also core-only. This is the RAM mirror of the A2 rule
    /// on disk (`known_dest_upsert`: `identity_pub` is not in the list
    /// of `DO UPDATE SET`), and before the fix it mirrored the wrong rule.
    ///
    /// What broke without it: `path_entry.public_identity` goes directly into
    /// `min_crypto::pair_envelope::seal(&recipient_pub, …)`, so a key substitution is
    /// a loss of confidentiality, not a refusal.
    #[test]
    fn core_only_announce_never_rebinds_a_known_identity() {
        let alice = PrivateIdentity::generate();
        let attacker = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let alice_core = PublicIdentity::from_bytes(&alice.public().to_bytes()).unwrap();
        let attacker_core = PublicIdentity::from_bytes(&attacker.public().to_bytes()).unwrap();
        assert!(!alice_core.is_pq_bound() && !attacker_core.is_pq_bound());

        let first = AnnouncePacket::build(&alice, &dest, emitted_at(1_000, 1), b"alice");
        // Forgery: a foreign address, own keys, an honest self-signature.
        let attacker_dest =
            Destination::single_input(&attacker.public(), "lxmf", &["delivery"]).unwrap();
        let mut forged =
            AnnouncePacket::build(&attacker, &attacker_dest, emitted_at(2_000, 2), b"eve");
        forged.destination_hash = dest.hash;

        let t0 = Instant::now();
        let mut t = PathTable::new();
        assert!(t.record_at(&first, alice_core.clone(), t0));
        // The forgery has the right to update the path fields — it has no key.
        assert!(t.record_at(&forged, attacker_core.clone(), t0 + Duration::from_secs(1)));
        let entry = t.get(&dest.hash).unwrap();
        assert_eq!(
            entry.public_identity.to_bytes(),
            alice_core.to_bytes(),
            "the destination key was replaced by a core-only card — that is the leak"
        );
        assert_ne!(entry.public_identity.to_bytes(), attacker_core.to_bytes());
        assert_eq!(
            entry.app_data, b"eve",
            "path fields were updated in the process"
        );
    }

    // ─── PATH-LRU-HAS-NO-PROTECTED-CLASS ────────────────────────────────────

    /// On overflow an UNCONFIRMED entry is evicted, even if it is
    /// fresher than a confirmed one. Before the fix `min_by_key(last_seen)` chose
    /// a silent verified contact, while flooded announces always carry
    /// `last_seen = now` and therefore ended up as the last candidates.
    #[test]
    fn lru_evicts_unbound_before_pq_bound() {
        let contact = PrivateIdentity::generate();
        let flood = PrivateIdentity::generate();
        let fresh = PrivateIdentity::generate();
        let c_dest = Destination::single_input(&contact.public(), "lxmf", &["delivery"]).unwrap();
        let f_dest = Destination::single_input(&flood.public(), "lxmf", &["delivery"]).unwrap();
        let n_dest = Destination::single_input(&fresh.public(), "lxmf", &["delivery"]).unwrap();
        let c_ann = AnnouncePacket::build(&contact, &c_dest, emitted_at(1_000, 1), b"c");
        let f_ann = AnnouncePacket::build(&flood, &f_dest, emitted_at(1_000, 2), b"f");
        let n_ann = AnnouncePacket::build(&fresh, &n_dest, emitted_at(1_000, 3), b"n");
        let flood_core = PublicIdentity::from_bytes(&flood.public().to_bytes()).unwrap();

        let t0 = Instant::now();
        let mut t = PathTable::with_cap(2);
        // The verified contact is the OLDEST by last_seen.
        assert!(t.record_at(&c_ann, contact.public(), t0));
        // The flooded core-only entry is fresher.
        assert!(t.record_at(&f_ann, flood_core, t0 + Duration::from_secs(10)));
        assert!(t.get(&c_dest.hash).unwrap().is_pq_bound());
        assert!(!t.get(&f_dest.hash).unwrap().is_pq_bound());

        t.record_at(&n_ann, fresh.public(), t0 + Duration::from_secs(20));
        assert_eq!(t.len(), 2, "cap respected");
        assert!(
            t.get(&c_dest.hash).is_some(),
            "a verified contact survived eviction although it is the oldest"
        );
        assert!(
            t.get(&f_dest.hash).is_none(),
            "an unverified entry was evicted"
        );
        assert_eq!(t.evictions(), 1);
    }

    /// `seed` does not open a window for a replay: the memory of heard announces
    /// survives a rebuild of the entry from the bundle/disk.
    #[test]
    fn seed_carries_replay_memory() {
        let alice = PrivateIdentity::generate();
        let dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let ann = AnnouncePacket::build(&alice, &dest, emitted_at(9_000, 3), b"v1");
        let t0 = Instant::now();
        let mut t = PathTable::new();
        assert!(t.record_at(&ann, alice.public(), t0));

        let seeded = PathEntry {
            public_identity: alice.public(),
            hops: 1,
            transport_id: None,
            app_data: Vec::new(),
            last_seen: t0,
            announce_wire: None,
        };
        t.seed(dest.hash, seeded);
        assert!(
            !t.record_at(&ann, alice.public(), t0 + Duration::from_secs(1)),
            "after seed, the old card is still a replay"
        );
    }
}
