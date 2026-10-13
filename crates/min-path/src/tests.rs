// SPDX-License-Identifier: Apache-2.0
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
    let mut forged = AnnouncePacket::build(&attacker, &attacker_dest, emitted_at(2_000, 2), b"eve");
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
