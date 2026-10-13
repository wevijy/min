// SPDX-License-Identifier: Apache-2.0
use super::*;

/// Core-only record (PQ key not yet received).
fn entry(h: u8, hops: u8, last_seen: i64, next: Option<u8>) -> KnownDest {
    KnownDest {
        dest_hash: [h; ADDRESS_LEN],
        identity_pub: vec![h; CORE_PUBLIC_LEN],
        next_hop: next.map(|n| [n; ADDRESS_LEN]),
        hops,
        last_seen_ms: last_seen,
        prekey: None,
    }
}

/// A signed prekey whose three halves are all derived from `fill`.
fn test_prekey(fill: u8) -> PeerPrekey {
    PeerPrekey {
        x25519_pub: [fill; PREKEY_X25519_LEN],
        mlkem_ek: vec![fill; 1568],
        valid_until: 1_800_000_000 + u64::from(fill),
    }
}

/// Bound record: the same peer, but with a PQ key. The store does not
/// parse the blob — only its length matters here.
fn hybrid_entry(h: u8, hops: u8, last_seen: i64, next: Option<u8>) -> KnownDest {
    KnownDest {
        identity_pub: vec![h; HYBRID_PUBLIC_LEN],
        ..entry(h, hops, last_seen, next)
    }
}

/// TASK-303 STORE2-12: a prekey column that no writer produces — a
/// half of the wrong width, or a negative expiry — is a damaged row, not
/// "no prekey" and not "expired at 0".
#[test]
fn a_damaged_prekey_is_an_error_not_an_absence() {
    let store = Store::open_in_memory().unwrap();
    let mut row = entry(1, 1, 100, None);
    row.prekey = Some(test_prekey(7));
    store.known_dest_upsert(&row).unwrap();
    for damage in [
        "UPDATE known_destinations SET prekey_x25519 = x'0102'",
        "UPDATE known_destinations SET prekey_x25519 = zeroblob(32), prekey_valid_until = -5",
    ] {
        store.conn.execute(damage, []).unwrap();
        let read = store.known_dest_prekey([1; ADDRESS_LEN]);
        assert!(read.is_err(), "{damage}: {read:?}");
        assert!(store.known_dest_get([1; ADDRESS_LEN]).is_err(), "{damage}");
    }
}

/// TASK-303: a row of the wrong width is skipped and counted; the rest of
/// the warm-up still loads. It used to fail the whole query, and the
/// node skipped warming its path table.
#[test]
fn one_damaged_row_does_not_fail_the_warm_up() {
    let store = Store::open_in_memory().unwrap();
    store.known_dest_upsert(&entry(1, 1, 100, None)).unwrap();
    store.known_dest_upsert(&entry(2, 1, 200, None)).unwrap();
    store
        .conn
        .execute(
            "UPDATE known_destinations SET next_hop = x'00' WHERE dest_hash = ?1",
            [&[2u8; ADDRESS_LEN][..]],
        )
        .unwrap();
    let loaded = store.known_dest_load_recent(10).unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].dest_hash, [1; ADDRESS_LEN]);
    assert_eq!(store.unreadable_rows_skipped(), 1);
}

/// A6 S5: an unverified record is replaceable — otherwise an announce "first mover"
/// for someone else's address would lock the peer until the path TTL expired.
#[test]
fn forget_unverified_removes_core_only_row() {
    let store = Store::open_in_memory().unwrap();
    store.known_dest_upsert(&entry(1, 2, 100, Some(9))).unwrap();
    assert!(store
        .known_dest_forget_unverified([1; ADDRESS_LEN])
        .unwrap());
    assert!(store.known_dest_get([1; ADDRESS_LEN]).unwrap().is_none());
    // The slot is free: the next announce takes it as a new record.
    store.known_dest_upsert(&entry(1, 1, 200, Some(3))).unwrap();
    let back = store.known_dest_get([1; ADDRESS_LEN]).unwrap().unwrap();
    assert_eq!(back.hops, 1);
}

/// **Key property**: nobody deletes an identity proven by the bundle.
/// The condition lives in SQL, so the property holds regardless of
/// which code calls the method.
#[test]
fn forget_unverified_never_touches_a_bound_row() {
    let store = Store::open_in_memory().unwrap();
    store
        .known_dest_upsert(&hybrid_entry(1, 2, 100, Some(9)))
        .unwrap();
    assert!(!store
        .known_dest_forget_unverified([1; ADDRESS_LEN])
        .unwrap());
    let kept = store.known_dest_get([1; ADDRESS_LEN]).unwrap().unwrap();
    assert!(
        kept.is_pq_bound(),
        "PQ binding survived an attempt to forget it"
    );
}

#[test]
fn forget_unverified_on_unknown_dest_is_noop() {
    let store = Store::open_in_memory().unwrap();
    assert!(!store
        .known_dest_forget_unverified([42; ADDRESS_LEN])
        .unwrap());
}

// ─── KNOWN-DEST-NEVER-PURGED ────────────────────────────────────────────

/// The table was the only persistent one without TTL and without a cap: TTL
/// was applied only as a filter ON READ, and rows stayed on disk
/// forever. The instrument is the row count after cleanup, and it is also the execution
/// proof: before cleanup there are exactly as many rows as expected.
#[test]
fn prune_drops_expired_rows() {
    let store = Store::open_in_memory().unwrap();
    let ttl_ms = 1_000i64;
    let now_ms = 10_000i64;
    // 1 fresh, 2 expired.
    store.known_dest_upsert(&entry(1, 0, now_ms, None)).unwrap();
    store.known_dest_upsert(&entry(2, 0, 8_000, None)).unwrap();
    store.known_dest_upsert(&entry(3, 0, 100, None)).unwrap();
    assert_eq!(store.known_dest_load_all().unwrap().len(), 3);

    let pruned = store.known_dest_prune(1024, ttl_ms, now_ms).unwrap();
    assert_eq!(pruned, 2, "both expired ones removed");
    let left = store.known_dest_load_all().unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].dest_hash, [1; ADDRESS_LEN]);
}

/// The second half of the cleanup: the cap. Without it, a stream of announces grew the table
/// on disk even when the RAM cap was already evicting.
#[test]
fn prune_enforces_the_row_cap_keeping_the_freshest() {
    let store = Store::open_in_memory().unwrap();
    for i in 1..=10u8 {
        store
            .known_dest_upsert(&entry(i, 0, 1_000 + i as i64, None))
            .unwrap();
    }
    assert_eq!(store.known_dest_load_all().unwrap().len(), 10);

    // TTL deliberately does not fire here — only the cap cuts.
    let pruned = store.known_dest_prune(4, i64::MAX / 4, 2_000).unwrap();
    assert_eq!(pruned, 6);
    let mut left = store.known_dest_load_all().unwrap();
    left.sort_by_key(|e| e.last_seen_ms);
    assert_eq!(left.len(), 4);
    assert_eq!(
        left.iter().map(|e| e.dest_hash[0]).collect::<Vec<_>>(),
        vec![7, 8, 9, 10],
        "the freshest remained, not the first ones at random"
    );
}

#[test]
fn prune_on_a_table_within_limits_removes_nothing() {
    let store = Store::open_in_memory().unwrap();
    store.known_dest_upsert(&entry(1, 0, 500, None)).unwrap();
    assert_eq!(store.known_dest_prune(4096, 1_000, 1_000).unwrap(), 0);
    assert_eq!(store.known_dest_load_all().unwrap().len(), 1);
}

// ─── PATH-WARMUP-UNORDERED-OVER-CAP ─────────────────────────────────────

/// Warm-up must get the MOST RECENT rows, not arbitrary ones: PathTable has its own cap,
/// and the extras will be evicted anyway — the question is
/// which. Without `ORDER BY` SQLite's scan order decided it.
#[test]
fn load_recent_returns_the_freshest_in_order() {
    let store = Store::open_in_memory().unwrap();
    for i in 1..=6u8 {
        store
            .known_dest_upsert(&entry(i, 0, 100 * i as i64, None))
            .unwrap();
    }
    let recent = store.known_dest_load_recent(3).unwrap();
    assert_eq!(
        recent.iter().map(|e| e.dest_hash[0]).collect::<Vec<_>>(),
        vec![6, 5, 4],
        "descending by last_seen_ms, exactly limit rows"
    );
    // Execution proof: without the cap all six are visible — that is, the truncation
    // was done by `LIMIT`, not by an empty table.
    assert_eq!(store.known_dest_load_all().unwrap().len(), 6);
}

#[test]
fn upsert_and_load_all() {
    let store = Store::open_in_memory().unwrap();
    store.known_dest_upsert(&entry(1, 0, 100, None)).unwrap();
    store.known_dest_upsert(&entry(2, 3, 200, Some(7))).unwrap();
    let mut loaded = store.known_dest_load_all().unwrap();
    loaded.sort_by_key(|e| e.dest_hash[0]);
    assert_eq!(loaded.len(), 2);
    assert_eq!(loaded[0].dest_hash, [1; ADDRESS_LEN]);
    assert_eq!(loaded[0].hops, 0);
    assert!(loaded[0].next_hop.is_none());
    assert_eq!(loaded[1].next_hop, Some([7; ADDRESS_LEN]));
    assert_eq!(loaded[1].hops, 3);
}

#[test]
fn upsert_replaces_existing() {
    let store = Store::open_in_memory().unwrap();
    store.known_dest_upsert(&entry(1, 5, 100, None)).unwrap();
    store.known_dest_upsert(&entry(1, 2, 200, Some(9))).unwrap();
    let loaded = store.known_dest_load_all().unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].hops, 2);
    assert_eq!(loaded[0].last_seen_ms, 200);
    assert_eq!(loaded[0].next_hop, Some([9; ADDRESS_LEN]));
}

/// A3b: a point read sees the same row as `load_all`, and honestly
/// returns `None` for an unknown address.
#[test]
fn get_single_row() {
    let store = Store::open_in_memory().unwrap();
    let mut e = entry(1, 4, 300, Some(8));
    e.prekey = Some(test_prekey(0x33));
    store.known_dest_upsert(&e).unwrap();

    let got = store
        .known_dest_get([1; ADDRESS_LEN])
        .unwrap()
        .expect("row exists");
    assert_eq!(got.dest_hash, [1; ADDRESS_LEN]);
    assert_eq!(got.identity_pub.len(), CORE_PUBLIC_LEN);
    assert_eq!(got.next_hop, Some([8; ADDRESS_LEN]));
    assert_eq!(got.hops, 4);
    assert_eq!(got.last_seen_ms, 300);
    assert_eq!(got.prekey, Some(test_prekey(0x33)));

    assert!(store.known_dest_get([2; ADDRESS_LEN]).unwrap().is_none());
}

#[test]
fn remove() {
    let store = Store::open_in_memory().unwrap();
    store.known_dest_upsert(&entry(1, 0, 0, None)).unwrap();
    store.known_dest_remove([1; ADDRESS_LEN]).unwrap();
    assert!(store.known_dest_load_all().unwrap().is_empty());
}

#[test]
fn prekey_roundtrip_and_lookup() {
    let store = Store::open_in_memory().unwrap();
    // A peer WITHOUT a prekey: both load_all and the point lookup give None.
    store.known_dest_upsert(&entry(1, 0, 100, None)).unwrap();
    assert!(store.known_dest_load_all().unwrap()[0].prekey.is_none());
    assert!(store.known_dest_prekey([1; ADDRESS_LEN]).unwrap().is_none());

    // A peer WITH a prekey: the value survives the round-trip and is fetched point-wise.
    let pk = test_prekey(0xAB);
    let mut e = entry(2, 0, 200, None);
    e.prekey = Some(pk.clone());
    store.known_dest_upsert(&e).unwrap();
    assert_eq!(
        store.known_dest_prekey([2; ADDRESS_LEN]).unwrap(),
        Some(pk.clone())
    );
    let loaded = store
        .known_dest_load_all()
        .unwrap()
        .into_iter()
        .find(|k| k.dest_hash == [2; ADDRESS_LEN])
        .unwrap();
    assert_eq!(loaded.prekey, Some(pk));

    // Unknown dest_hash — also None (no row).
    assert!(store.known_dest_prekey([9; ADDRESS_LEN]).unwrap().is_none());
}

/// TTL against which the mark's expiry is checked. The value is
/// arbitrary and small: the node policy (`PREKEY_WANTED_TTL_MS`) has nothing to do with it —
/// the store must compute with the number it was given.
const TEST_TTL_MS: i64 = 1_000;

#[test]
fn prekey_wanted_survives_the_bundle_binding_that_replaces_the_row() {
    // `BUNDLE-B-LAZY-PULL`: the mark is set BEFORE anything is known about the peer
    // (the QR carries one dest_hash), and must survive the hybrid upsert —
    // which replaces the `known_destinations` row whole. The column in this
    // table would be zeroed on every bundle binding.
    let store = Store::open_in_memory().unwrap();
    let dest = [1u8; ADDRESS_LEN];
    assert!(!store
        .prekey_wanted_is_set(dest, 1_000, TEST_TTL_MS)
        .unwrap());

    store.prekey_wanted_mark(dest, 1_000).unwrap();
    assert!(store
        .prekey_wanted_is_set(dest, 1_000, TEST_TTL_MS)
        .unwrap());
    // The peer's row still does not exist — the intent does not depend on it.
    assert!(store.known_dest_get(dest).unwrap().is_none());

    // The peer became known: part A is bound, the row replaced whole.
    store
        .known_dest_upsert(&hybrid_entry(1, 0, 100, None))
        .unwrap();
    assert!(
        store
            .prekey_wanted_is_set(dest, 1_000, TEST_TTL_MS)
            .unwrap(),
        "bundle binding erased the intent — part B will never be requested"
    );
}

/// `PREKEY-WANTED-NEVER-EXPIRES`: the gate looks at the AGE of the mark, and
/// the boundary is checked by an exact number — "roughly one TTL" would not tell a
/// working expiry from one drifted by an order of magnitude.
#[test]
fn prekey_wanted_expires_exactly_at_the_ttl_edge() {
    let store = Store::open_in_memory().unwrap();
    let dest = [1u8; ADDRESS_LEN];
    store.prekey_wanted_mark(dest, 5_000).unwrap();

    // Exactly TTL old — still an intent (the boundary is inclusive).
    assert!(store
        .prekey_wanted_is_set(dest, 5_000 + TEST_TTL_MS, TEST_TTL_MS)
        .unwrap());
    // One millisecond later — no longer.
    assert!(!store
        .prekey_wanted_is_set(dest, 5_001 + TEST_TTL_MS, TEST_TTL_MS)
        .unwrap());

    // A new deliberate action renews the mark: the TTL measures time since the
    // LAST contact with the peer, not since the first.
    store.prekey_wanted_mark(dest, 9_000).unwrap();
    assert!(store
        .prekey_wanted_is_set(dest, 9_000 + TEST_TTL_MS, TEST_TTL_MS)
        .unwrap());
    // And this is an UPDATE, not a second row: otherwise a "fresh" and an "expired"
    // mark of one peer would coexist, and GC would clear half of them.
    let rows: i64 = store
        .conn
        .query_row("SELECT COUNT(*) FROM prekey_wanted", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows, 1);
}

/// GC deletes EXACTLY the expired rows. The control arm inside the scene is
/// a fresh mark of a neighbouring peer: without it, "deleted the expired one" is
/// indistinguishable from "wiped the table entirely".
#[test]
fn prekey_wanted_gc_removes_exactly_the_stale_marks() {
    let store = Store::open_in_memory().unwrap();
    let stale = [1u8; ADDRESS_LEN];
    let edge = [2u8; ADDRESS_LEN];
    let fresh = [3u8; ADDRESS_LEN];
    let now = 10_000;
    store
        .prekey_wanted_mark(stale, now - TEST_TTL_MS - 1)
        .unwrap();
    store.prekey_wanted_mark(edge, now - TEST_TTL_MS).unwrap();
    store.prekey_wanted_mark(fresh, now).unwrap();

    assert_eq!(store.prekey_wanted_gc(now, TEST_TTL_MS).unwrap(), 1);
    assert!(!store.prekey_wanted_is_set(stale, now, TEST_TTL_MS).unwrap());
    assert!(store.prekey_wanted_is_set(edge, now, TEST_TTL_MS).unwrap());
    assert!(store.prekey_wanted_is_set(fresh, now, TEST_TTL_MS).unwrap());

    // Idempotence: no expired ones remain, a second cleanup takes nothing.
    assert_eq!(store.prekey_wanted_gc(now, TEST_TTL_MS).unwrap(), 0);
}

#[test]
fn hybrid_upsert_clears_prekey_when_absent() {
    // A peer that earlier announced a prekey, then sent a VERIFIABLE (hybrid)
    // record without one — a downgrade/key rotation. Full row replacement,
    // lookup honestly returns None instead of the stale key.
    let store = Store::open_in_memory().unwrap();
    let mut e = hybrid_entry(1, 0, 100, None);
    e.prekey = Some(test_prekey(0x11));
    store.known_dest_upsert(&e).unwrap();
    assert!(store.known_dest_prekey([1; ADDRESS_LEN]).unwrap().is_some());

    store
        .known_dest_upsert(&hybrid_entry(1, 0, 200, None))
        .unwrap();
    assert!(store.known_dest_prekey([1; ADDRESS_LEN]).unwrap().is_none());
}

/// ANNOUNCE-A2, the main invariant: a core-only upsert updates the path and does NOT
/// touch the PQ material. Without this, the slim announce (A5) would wipe the bundle
/// obtained by A3 on every announce receipt — and the bundle would be fetched forever.
#[test]
fn core_only_upsert_refreshes_path_but_keeps_pq_material() {
    let store = Store::open_in_memory().unwrap();
    let mut bound = hybrid_entry(1, 5, 100, None);
    bound.prekey = Some(test_prekey(0x11));
    store.known_dest_upsert(&bound).unwrap();

    // A slim announce from the same peer arrived: another path, no PQ key.
    store.known_dest_upsert(&entry(1, 2, 200, Some(9))).unwrap();

    let loaded = store.known_dest_load_all().unwrap();
    assert_eq!(loaded.len(), 1);
    let row = &loaded[0];
    // The path fields updated…
    assert_eq!(row.hops, 2);
    assert_eq!(row.last_seen_ms, 200);
    assert_eq!(row.next_hop, Some([9; ADDRESS_LEN]));
    // …and the PQ material is in place.
    assert!(row.is_pq_bound(), "identity_pub remained hybrid");
    assert_eq!(row.identity_pub, vec![1u8; HYBRID_PUBLIC_LEN]);
    assert_eq!(
        store.known_dest_prekey([1; ADDRESS_LEN]).unwrap(),
        Some(test_prekey(0x11))
    );
}

/// The first meeting with a peer via a slim announce: there is no row — core-only
/// is inserted as is and honestly marked "PQ not received".
#[test]
fn core_only_insert_creates_unbound_row() {
    let store = Store::open_in_memory().unwrap();
    store.known_dest_upsert(&entry(1, 3, 100, Some(4))).unwrap();
    let loaded = store.known_dest_load_all().unwrap();
    assert_eq!(loaded.len(), 1);
    assert!(!loaded[0].is_pq_bound());
    assert_eq!(loaded[0].identity_pub.len(), CORE_PUBLIC_LEN);
    assert_eq!(loaded[0].hops, 3);
}

/// A bound record over a core-only one is the normal completion of A3: the bundle is received,
/// verified against the address, the row becomes full.
#[test]
fn hybrid_upsert_upgrades_core_only_row() {
    let store = Store::open_in_memory().unwrap();
    store.known_dest_upsert(&entry(1, 3, 100, None)).unwrap();
    let mut bound = hybrid_entry(1, 1, 200, None);
    bound.prekey = Some(test_prekey(0x22));
    store.known_dest_upsert(&bound).unwrap();

    let loaded = store.known_dest_load_all().unwrap();
    assert_eq!(loaded.len(), 1);
    assert!(loaded[0].is_pq_bound());
    assert_eq!(loaded[0].hops, 1);
    assert!(store.known_dest_prekey([1; ADDRESS_LEN]).unwrap().is_some());
}

/// A blob of another length is rejected at write time: warm-up would silently skip such a
/// row, and the path to the peer would vanish without a trace.
#[test]
fn upsert_rejects_identity_pub_of_other_length() {
    let store = Store::open_in_memory().unwrap();
    for len in [0usize, 32, 63, 65, HYBRID_PUBLIC_LEN - 1] {
        let mut e = entry(1, 0, 100, None);
        e.identity_pub = vec![0u8; len];
        let err = store.known_dest_upsert(&e).unwrap_err();
        assert!(
            matches!(err, StoreError::InvalidIdentityPub { got } if got == len),
            "len={len} → {err}"
        );
    }
    assert!(store.known_dest_load_all().unwrap().is_empty());
}
