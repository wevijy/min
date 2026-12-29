// SPDX-License-Identifier: Apache-2.0
use super::*;
use min_ratchet::pqxdh::derive_static_mlkem_from_seed;
use min_ratchet::prekey_rotation::LegacyEpochZero;
use min_store::known_dest::KnownDest;

/// Unix seconds at which test peers issue their first prekey epoch.
const T0: u64 = 1_800_000_000;

/// `SIM-FIND-13-S3`: an attempt dies from SILENCE, not from age.
///
/// The former wall by `created_at` cut down a transfer that was steadily going:
/// the `ble_sparse` r=30 measurement gave 60 such deaths per run at an average
/// assembly of 34%, and the next attempt started the same 17 parts from zero.
/// The reverse side is right here: "going, but not converging" must end —
/// otherwise the pull slot to the peer stays occupied forever.
#[test]
fn pull_expires_on_silence_but_hard_ceiling_still_ends_it() {
    let t0 = tokio::time::Instant::now();
    let mut pull = BundlePull {
        peer: [0x11; ADDRESS_LEN],
        want: PqBundleWant::Verify,
        created_at: t0,
        phase: BundlePullPhase::AwaitingBundle {
            req_wire: vec![0xC2],
            last_req_sent: t0,
            attempts: 0,
        },
        lr_wire: Vec::new(),
        challenge: [0; FRESHNESS_LEN],
        last_lr_sent: t0,
        last_progress: t0,
        part_a: None,
    };

    assert!(
        !pull.expired(t0 + PQ_BUNDLE_PULL_TTL - Duration::from_secs(1)),
        "before the end of the silence window the attempt is alive"
    );
    assert!(
        pull.expired(t0 + PQ_BUNDLE_PULL_TTL),
        "the full silence window — dead"
    );

    // Bytes flowed at the 25th second ⇒ at the 50th the attempt is alive, although by the old
    // rule (the wall from created_at) it would already be dead.
    pull.note_progress(t0 + Duration::from_secs(25));
    assert!(
        !pull.expired(t0 + Duration::from_secs(50)),
        "a transfer with progress survives the previous TTL wall"
    );

    // …but not forever: progress 5 s before the ceiling does not cancel it.
    pull.note_progress(t0 + PQ_BUNDLE_PULL_HARD_TTL - Duration::from_secs(5));
    assert!(
        pull.expired(t0 + PQ_BUNDLE_PULL_HARD_TTL),
        "the hard ceiling ends the attempt even with fresh progress"
    );
}

struct Peer {
    priv_id: PrivateIdentity,
    dest: Destination,
    spk: PrekeyPublic,
}

fn peer() -> Peer {
    let priv_id = PrivateIdentity::generate();
    let dest = Destination::single_input(&priv_id.public(), "lxmf", &["delivery"]).unwrap();
    let spk = OfflinePrekeyStore::new(T0).current();
    Peer { priv_id, dest, spk }
}

/// The stored form a sender must end up with for this signed prekey.
fn stored(spk: &PrekeyPublic) -> PeerPrekey {
    PeerPrekey {
        x25519_pub: spk.x25519_pub,
        mlkem_ek: spk.mlkem_ek.to_vec(),
        valid_until: spk.valid_until,
    }
}

impl Peer {
    fn part_a_wire(&self) -> Vec<u8> {
        build_own_part_a(&self.priv_id, &self.dest)
    }
    fn part_b_wire(&self) -> Vec<u8> {
        build_own_part_b(&self.priv_id, &self.dest, &self.spk, [0x5A; FRESHNESS_LEN])
    }
    fn core(&self) -> PublicIdentity {
        PublicIdentity::from_bytes(&self.priv_id.public().to_bytes()).unwrap()
    }
}

/// Record the peer the way the recipient of a slim announce knows it: address, path,
/// core keys — and no PQ material at all.
fn seed_core_only(store: &min_store::Store, table: &mut PathTable, p: &Peer, hops: u8) {
    store
        .known_dest_upsert(&KnownDest {
            dest_hash: p.dest.hash,
            identity_pub: p.core().stored_bytes(),
            next_hop: Some([0x42; ADDRESS_LEN]),
            hops,
            last_seen_ms: 1_000,
            prekey: None,
        })
        .unwrap();
    table.seed(
        p.dest.hash,
        PathEntry {
            public_identity: p.core(),
            hops,
            app_data: Vec::new(),
            last_seen: std::time::Instant::now(),
            announce_wire: None,
        },
    );
}

#[test]
fn bound_bundle_lands_in_store_and_path_table() {
    let store = min_store::Store::open_in_memory().unwrap();
    let mut table = PathTable::new();
    let p = peer();
    seed_core_only(&store, &mut table, &p, 3);
    assert!(!table.get(&p.dest.hash).unwrap().is_pq_bound());

    bind_verified_part_a(&p.part_a_wire(), p.dest.hash, &mut table, &store, 9_000).unwrap();
    bind_verified_part_b(
        &p.part_b_wire(),
        p.dest.hash,
        &NO_CHALLENGE,
        &table,
        &store,
        NOW_MS,
    )
    .unwrap();

    // Disk: the row became bound, the pre-key appeared, the path is NOT overwritten.
    let row = store.known_dest_get(p.dest.hash).unwrap().unwrap();
    assert!(row.is_pq_bound());
    assert_eq!(row.prekey, Some(stored(&p.spk)));
    assert_eq!(row.next_hop, Some([0x42; ADDRESS_LEN]));
    assert_eq!(row.hops, 3);
    assert_eq!(row.last_seen_ms, NOW_MS);

    // RAM: the same process no longer treats the peer as core-only (otherwise A4
    // would re-trigger the pull in a loop until restart).
    let entry = table.get(&p.dest.hash).unwrap();
    assert!(entry.is_pq_bound());
    assert_eq!(entry.identity_hash(), Some(p.dest.identity_hash));
    assert_eq!(entry.hops, 3);
}

/// A challenge no test part B carries (they use `0x5A`).
const NO_CHALLENGE: [u8; FRESHNESS_LEN] = [0xEE; FRESHNESS_LEN];

/// The scene's clock: the prekeys under test are issued at [`T0`].
const NOW_MS: i64 = (T0 * 1000) as i64;

/// A peer whose part A is bound, ready for part B binds.
fn bound_peer(store: &min_store::Store, table: &mut PathTable) -> Peer {
    let p = peer();
    seed_core_only(store, table, &p, 1);
    bind_verified_part_a(&p.part_a_wire(), p.dest.hash, table, store, 9_000).unwrap();
    p
}

fn part_b_of(p: &Peer, spk: &PrekeyPublic, freshness: [u8; FRESHNESS_LEN]) -> Vec<u8> {
    build_own_part_b(&p.priv_id, &p.dest, spk, freshness)
}

fn held_prekey(store: &min_store::Store, p: &Peer) -> Option<PeerPrekey> {
    store.known_dest_get(p.dest.hash).unwrap().unwrap().prekey
}

/// TASK-170 §3.0 future ceiling: an honest slot is never valid more than
/// `T` ahead, so part B past `now + T + PAIR_CLOCK_SKEW` is refused —
/// from any source, the owner included.
#[test]
fn part_b_from_beyond_the_future_ceiling_is_refused() {
    let store = min_store::Store::open_in_memory().unwrap();
    let mut table = PathTable::new();
    let p = bound_peer(&store, &mut table);
    let ahead = OfflinePrekeyStore::new(T0 + PAIR_CLOCK_SKEW_SECS + 60).current();
    let challenge = [0x33; FRESHNESS_LEN];

    let err = bind_verified_part_b(
        &part_b_of(&p, &ahead, challenge),
        p.dest.hash,
        &challenge,
        &table,
        &store,
        NOW_MS,
    )
    .unwrap_err();
    assert!(matches!(err, BundleBindError::Future { .. }), "{err:?}");
    assert_eq!(held_prekey(&store, &p), None);

    // At the edge of the skew the owner's slot is accepted.
    let inside = OfflinePrekeyStore::new(T0 + PAIR_CLOCK_SKEW_SECS).current();
    bind_verified_part_b(
        &part_b_of(&p, &inside, challenge),
        p.dest.hash,
        &challenge,
        &table,
        &store,
        NOW_MS,
    )
    .unwrap();
    assert_eq!(held_prekey(&store, &p), Some(stored(&inside)));
}

/// TASK-170 §3.0 forward-only: a part B not proven to come from the owner
/// never rolls `valid_until` back, and an equal one changes nothing.
#[test]
fn relayed_part_b_only_moves_forward() {
    let store = min_store::Store::open_in_memory().unwrap();
    let mut table = PathTable::new();
    let p = bound_peer(&store, &mut table);
    let newer = OfflinePrekeyStore::new(T0 + 3600).current();
    let older = OfflinePrekeyStore::new(T0).current();
    let same_epoch = OfflinePrekeyStore::new(T0 + 3600).current();
    assert_eq!(newer.valid_until, same_epoch.valid_until);
    assert_ne!(newer.x25519_pub, same_epoch.x25519_pub);

    let bind = |spk: &PrekeyPublic| {
        bind_verified_part_b(
            &part_b_of(&p, spk, [0x5A; FRESHNESS_LEN]),
            p.dest.hash,
            &NO_CHALLENGE,
            &table,
            &store,
            NOW_MS,
        )
    };
    bind(&newer).unwrap();
    let err = bind(&older).unwrap_err();
    assert!(matches!(err, BundleBindError::Rollback { .. }), "{err:?}");
    assert_eq!(held_prekey(&store, &p), Some(stored(&newer)));

    bind(&same_epoch).unwrap();
    assert_eq!(
        held_prekey(&store, &p),
        Some(stored(&newer)),
        "an equal valid_until changes nothing"
    );
}

fn cached_of(p: &Peer, spk: &PrekeyPublic, freshness: [u8; FRESHNESS_LEN]) -> Vec<u8> {
    PqBundleCached {
        core_pub: p.priv_id.public().to_bytes(),
        part_a: PqBundlePartA::build(&p.priv_id, &p.dest),
        part_b: PqBundlePartB::from_bytes(&part_b_of(p, spk, freshness)).unwrap(),
    }
    .to_bytes()
}

/// TASK-170 §3.0: a cache answer binds a peer this node knew only by
/// address — its identity with no path, and its prekey.
#[test]
fn a_cache_answer_binds_a_peer_known_by_address_alone() {
    let store = min_store::Store::open_in_memory().unwrap();
    let mut table = PathTable::new();
    let p = peer();
    let bound = bind_verified_cached(
        &cached_of(&p, &p.spk, [0x5A; FRESHNESS_LEN]),
        p.dest.hash,
        &NO_CHALLENGE,
        &mut table,
        &store,
        NOW_MS,
    )
    .unwrap();
    assert!(!bound.from_owner, "a relayed answer");
    assert_eq!(bound.row.valid_until, p.spk.valid_until);
    assert_eq!(bound.row.core_pub, p.priv_id.public().to_bytes());
    let row = store.known_dest_get(p.dest.hash).unwrap().unwrap();
    assert!(row.is_pq_bound());
    assert_eq!(row.hops, NO_PATH_HOPS, "no path seeded from a cache");
    assert_eq!(row.prekey, Some(stored(&p.spk)));

    let other = peer();
    let row_of = |store: &min_store::Store| {
        store
            .known_dest_get(p.dest.hash)
            .unwrap()
            .map(|r| (r.identity_pub, r.prekey))
    };
    let before = row_of(&store);
    let err = bind_verified_cached(
        &cached_of(&other, &other.spk, [0x5A; FRESHNESS_LEN]),
        p.dest.hash,
        &NO_CHALLENGE,
        &mut table,
        &store,
        NOW_MS,
    )
    .unwrap_err();
    assert!(matches!(err, BundleBindError::Verify(_)), "{err:?}");
    assert!(store.known_dest_get(other.dest.hash).unwrap().is_none());
    assert_eq!(
        row_of(&store),
        before,
        "another address's answer leaves the peer's row as it was"
    );
}

/// TASK-170 §3.0: a cache answer moves part B forward only, unless the
/// owner answered with the challenge.
#[test]
fn a_cache_answer_moves_part_b_forward_unless_the_owner_answers() {
    let store = min_store::Store::open_in_memory().unwrap();
    let mut table = PathTable::new();
    let p = peer();
    let newer = OfflinePrekeyStore::new(T0 + 3600).current();
    let older = OfflinePrekeyStore::new(T0).current();
    let challenge = [0x33; FRESHNESS_LEN];
    let mut bind = |spk: &PrekeyPublic, freshness| {
        bind_verified_cached(
            &cached_of(&p, spk, freshness),
            p.dest.hash,
            &challenge,
            &mut table,
            &store,
            NOW_MS,
        )
    };
    assert!(!bind(&newer, [0x5A; FRESHNESS_LEN]).unwrap().from_owner);
    let err = bind(&older, [0x5A; FRESHNESS_LEN]).unwrap_err();
    assert!(matches!(err, BundleBindError::Rollback { .. }), "{err:?}");
    assert!(
        bind(&older, pull_freshness(&challenge)).unwrap().from_owner,
        "the owner answered"
    );
    assert_eq!(held_prekey(&store, &p), Some(stored(&older)));
}

/// TASK-170 §3.0 exception: part B carrying the challenge of this pull
/// was issued by the owner after the request, and replaces the held one
/// whatever its `valid_until` — otherwise part B from the owner's own
/// run-ahead clock (or a restore from backup) locks the real one out.
#[test]
fn part_b_with_the_pull_challenge_replaces_a_later_one() {
    let store = min_store::Store::open_in_memory().unwrap();
    let mut table = PathTable::new();
    let p = bound_peer(&store, &mut table);
    let newer = OfflinePrekeyStore::new(T0 + 3600).current();
    let older = OfflinePrekeyStore::new(T0).current();
    let challenge = [0x77; FRESHNESS_LEN];

    for (spk, freshness) in [
        (&newer, [0x5A; FRESHNESS_LEN]),
        (&older, pull_freshness(&challenge)),
    ] {
        bind_verified_part_b(
            &part_b_of(&p, spk, freshness),
            p.dest.hash,
            &challenge,
            &table,
            &store,
            NOW_MS,
        )
        .unwrap();
    }
    assert_eq!(held_prekey(&store, &p), Some(stored(&older)));
}

/// The load-bearing guarantee of A3b at node level: a bundle taken from a foreign exchange
/// is not bound to our peer — and writes nothing.
#[test]
fn bundle_of_another_peer_is_rejected_and_writes_nothing() {
    let store = min_store::Store::open_in_memory().unwrap();
    let mut table = PathTable::new();
    let victim = peer();
    let attacker = peer();
    seed_core_only(&store, &mut table, &victim, 1);

    let err = bind_verified_part_a(
        &attacker.part_a_wire(),
        victim.dest.hash,
        &mut table,
        &store,
        9_000,
    )
    .expect_err("the attacker's bundle must not bind to the victim's address");
    assert!(
        matches!(err, BundleBindError::Verify(PqBundleError::AddressMismatch)),
        "expected a refusal by address binding, got: {err}"
    );

    let row = store.known_dest_get(victim.dest.hash).unwrap().unwrap();
    assert!(
        !row.is_pq_bound(),
        "a rejected bundle must not reach the store"
    );
    assert!(row.prekey.is_none());
    assert!(!table.get(&victim.dest.hash).unwrap().is_pq_bound());
}

/// For a peer about which nothing is known, there is nothing to check the bundle against —
/// it is an honest refusal, not a silent record "on trust".
#[test]
fn unknown_peer_is_an_honest_failure() {
    let store = min_store::Store::open_in_memory().unwrap();
    let mut table = PathTable::new();
    let p = peer();
    let err = bind_verified_part_a(&p.part_a_wire(), p.dest.hash, &mut table, &store, 9_000)
        .expect_err("without core keys verification is impossible");
    assert!(matches!(err, BundleBindError::UnknownPeer { .. }));
    assert!(store.known_dest_get(p.dest.hash).unwrap().is_none());
}

/// A propagation node's identity with both of its destinations, as
/// `node_loop` holds them: `(identity, delivery, propagation)`.
fn prop_node() -> (PrivateIdentity, Destination, Destination) {
    let id = PrivateIdentity::generate();
    let delivery = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    let prop = Destination::single_input(&id.public(), "lxmf", &["propagation"]).unwrap();
    (id, delivery, prop)
}

fn core_of(id: &PrivateIdentity) -> PublicIdentity {
    PublicIdentity::from_bytes(&id.public().to_bytes()).unwrap()
}

/// Record `core` under `addr` the way a core-only announce leaves it: a
/// TOFU binding that only a bundle can confirm or refute.
fn seed_core_at(
    store: &min_store::Store,
    table: &mut PathTable,
    addr: [u8; ADDRESS_LEN],
    core: &PublicIdentity,
) {
    store
        .known_dest_upsert(&KnownDest {
            dest_hash: addr,
            identity_pub: core.stored_bytes(),
            next_hop: None,
            hops: 1,
            last_seen_ms: 1_000,
            prekey: None,
        })
        .unwrap();
    table.seed(
        addr,
        PathEntry {
            public_identity: core.clone(),
            hops: 1,
            app_data: Vec::new(),
            last_seen: std::time::Instant::now(),
            announce_wire: None,
        },
    );
}

/// `PROP-PEER-KEY-FROM-BUNDLE`, serving side: the propagation address
/// answers part A and never part B; the delivery address keeps both.
#[test]
fn propagation_address_answers_part_a_only() {
    let (_, delivery, prop) = prop_node();
    let pick = |wanted: &[u8; ADDRESS_LEN], want| {
        own_bundle_dest(wanted, want, &delivery, Some(&prop)).map(|d| d.hash)
    };
    assert_eq!(pick(&prop.hash, PqBundleWant::Verify), Some(prop.hash));
    assert_eq!(
        pick(&prop.hash, PqBundleWant::Prekey),
        None,
        "part B is never served for the propagation address"
    );
    assert_eq!(
        pick(&delivery.hash, PqBundleWant::Verify),
        Some(delivery.hash)
    );
    assert_eq!(
        pick(&delivery.hash, PqBundleWant::Prekey),
        Some(delivery.hash)
    );
    // TASK-170 §3.0: a cache answer carries part B, so it follows part B.
    assert_eq!(pick(&prop.hash, PqBundleWant::Cached), None);
    assert_eq!(
        pick(&delivery.hash, PqBundleWant::Cached),
        Some(delivery.hash)
    );
}

#[test]
fn foreign_address_and_a_node_without_propagation_answer_nothing() {
    let (_, delivery, prop) = prop_node();
    let (_, _, other_prop) = prop_node();
    for want in [
        PqBundleWant::Verify,
        PqBundleWant::Prekey,
        PqBundleWant::Cached,
    ] {
        assert!(own_bundle_dest(&other_prop.hash, want, &delivery, Some(&prop)).is_none());
        assert!(
            own_bundle_dest(&prop.hash, want, &delivery, None).is_none(),
            "a node that is not a propagation node does not answer for that address"
        );
    }
}

/// Verifying side: part A served for the propagation address binds against
/// exactly that address, where a later peer session reads it. Part A of the
/// same node's delivery address does not: it carries the delivery
/// `name_hash`, so a server that built part A with the wrong name would be
/// refused here.
#[test]
fn propagation_part_a_binds_only_against_the_propagation_address() {
    let store = min_store::Store::open_in_memory().unwrap();
    let mut table = PathTable::new();
    let (bob, bob_delivery, bob_prop) = prop_node();
    seed_core_at(&store, &mut table, bob_prop.hash, &core_of(&bob));

    let err = bind_verified_part_a(
        &build_own_part_a(&bob, &bob_delivery),
        bob_prop.hash,
        &mut table,
        &store,
        9_000,
    )
    .expect_err("part A of the delivery address must not bind to the propagation address");
    assert!(
        matches!(err, BundleBindError::Verify(PqBundleError::AddressMismatch)),
        "got: {err}"
    );
    assert!(!store
        .known_dest_get(bob_prop.hash)
        .unwrap()
        .unwrap()
        .is_pq_bound());

    let proved = bind_verified_part_a(
        &build_own_part_a(&bob, &bob_prop),
        bob_prop.hash,
        &mut table,
        &store,
        9_000,
    )
    .expect("part A of the propagation address binds to it");
    assert_eq!(proved.hash(), bob_prop.identity_hash);
    let row = store.known_dest_get(bob_prop.hash).unwrap().unwrap();
    assert!(row.is_pq_bound());
    assert_eq!(row.prekey, None);
    assert_eq!(
        bound_identity(&bob_prop.hash, &table, Some(&store)).map(|id| id.hash()),
        Some(bob_prop.identity_hash),
        "the bound key is where the node reads a peer's proved identity"
    );
}

/// F7's attack: Mallory announced Bob's propagation address with her own
/// core keys, and the TOFU slot is hers. Neither her own part A nor Bob's
/// genuine one (public bytes, replayable) binds under her core keys: the
/// address recomputes from the core keys AND the ML-DSA key together.
#[test]
fn hijacked_propagation_address_is_refuted_by_part_a() {
    let store = min_store::Store::open_in_memory().unwrap();
    let mut table = PathTable::new();
    let (bob, _, bob_prop) = prop_node();
    let (mallory, _, mallory_prop) = prop_node();
    seed_core_at(&store, &mut table, bob_prop.hash, &core_of(&mallory));

    for (label, wire) in [
        (
            "Mallory's own part A",
            build_own_part_a(&mallory, &mallory_prop),
        ),
        ("Bob's part A replayed", build_own_part_a(&bob, &bob_prop)),
    ] {
        let err =
            bind_verified_part_a(&wire, bob_prop.hash, &mut table, &store, 9_000).expect_err(label);
        assert!(
            matches!(err, BundleBindError::Verify(PqBundleError::AddressMismatch)),
            "{label}: {err}"
        );
    }
    assert!(!store
        .known_dest_get(bob_prop.hash)
        .unwrap()
        .unwrap()
        .is_pq_bound());
}

/// Requesting side: once part A of a propagation address is bound, part B
/// is not asked for — it would never be answered.
#[test]
fn part_b_is_not_asked_of_a_propagation_address() {
    let (bob, bob_delivery, bob_prop) = prop_node();
    assert!(!serves_prekey(&bob_prop.hash, &bob.public()));
    assert!(
        serves_prekey(&bob_delivery.hash, &bob.public()),
        "the delivery address keeps its part B"
    );
}

/// A4: a peer about which only the core keys are known requires the bundle — this is
/// the trigger of the lazy pull.
#[test]
fn core_only_peer_needs_bundle() {
    let store = min_store::Store::open_in_memory().unwrap();
    let mut table = PathTable::new();
    let p = peer();
    seed_core_only(&store, &mut table, &p, 2);

    match pq_readiness(&p.dest.hash, &table, &store) {
        PqReadiness::NeedsBundle(core) => {
            assert_eq!(core.to_bytes(), p.core().to_bytes());
        }
        _ => panic!("a core-only record must require a bundle"),
    }
}

/// …and stops requiring it right after binding: the pull is one-off over the
/// life of the contact, otherwise every send would cost another 6.9 KB.
#[test]
fn bound_peer_is_ready_and_pull_is_not_repeated() {
    let store = min_store::Store::open_in_memory().unwrap();
    let mut table = PathTable::new();
    let p = peer();
    seed_core_only(&store, &mut table, &p, 2);
    bind_verified_part_a(&p.part_a_wire(), p.dest.hash, &mut table, &store, 9_000).unwrap();
    bind_verified_part_b(
        &p.part_b_wire(),
        p.dest.hash,
        &NO_CHALLENGE,
        &table,
        &store,
        NOW_MS,
    )
    .unwrap();

    match pq_readiness(&p.dest.hash, &table, &store) {
        PqReadiness::Bound(id) => assert_eq!(id.hash(), p.dest.identity_hash),
        _ => panic!("after binding the bundle is no longer needed"),
    }
}

/// A verified row on disk decides even with an empty RAM table:
/// after a restart the peer must not turn back into an unverified one.
#[test]
fn bound_row_on_disk_survives_empty_path_table() {
    let store = min_store::Store::open_in_memory().unwrap();
    let mut table = PathTable::new();
    let p = peer();
    seed_core_only(&store, &mut table, &p, 2);
    bind_verified_part_a(&p.part_a_wire(), p.dest.hash, &mut table, &store, 9_000).unwrap();
    bind_verified_part_b(
        &p.part_b_wire(),
        p.dest.hash,
        &NO_CHALLENGE,
        &table,
        &store,
        NOW_MS,
    )
    .unwrap();

    let empty = PathTable::new();
    assert!(matches!(
        pq_readiness(&p.dest.hash, &empty, &store),
        PqReadiness::Bound(_)
    ));
}

#[test]
fn unknown_peer_is_unknown() {
    let store = min_store::Store::open_in_memory().unwrap();
    let table = PathTable::new();
    assert!(matches!(
        pq_readiness(&[0x77; ADDRESS_LEN], &table, &store),
        PqReadiness::Unknown
    ));
}

/// Demux of a Resource payload: the format tag AND the exact length.
///
/// The second half is not pedantry. The same Link carries a signed
/// LXMF wire starting with a random byte of `destination_hash`: on one
/// tag every 256th message would go to bundle parsing and be lost.
#[test]
fn payload_demux_needs_tag_and_exact_length() {
    let p = peer();
    let wire = p.part_a_wire();
    assert!(is_pq_bundle_part_a_payload(&wire));

    // A foreign payload that happened to start with 0xC1 does not count as a bundle.
    let mut lxmf_like = vec![0u8; 512];
    lxmf_like[0] = PQ_BUNDLE_PART_A_PREFIX;
    assert!(!is_pq_bundle_part_a_payload(&lxmf_like));
    // …and vice versa: the right length with a foreign tag is not a bundle either.
    let mut wrong_tag = wire.clone();
    wrong_tag[0] = min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX;
    assert!(!is_pq_bundle_part_a_payload(&wrong_tag));

    assert!(!is_pq_bundle_part_a_payload(&[]));
}

// -- PREKEY-ROTATION S2 -------------------------------------------------

/// TASK-170 §3.0: the owner answers `want = Cached` for its own address,
/// so an asker has one receive path whoever answers. The answer verifies
/// for the delivery address with no prior knowledge of the owner, and its
/// part B is the epoch the serve rotated to, as with plain part B.
#[test]
fn own_cached_answer_verifies_and_carries_the_rotated_spk() {
    let owner = peer();
    let store = min_store::Store::open_in_memory().unwrap();
    let mut own = OfflinePrekeyStore::new(T0);
    let wire = serve_own_cached(
        &owner.priv_id,
        &owner.dest,
        &mut own,
        &store,
        T0 + PREKEY_ROTATION_PERIOD_SECS,
        [0x5A; FRESHNESS_LEN],
    );
    assert_eq!(own.current().epoch, 2, "serve rotated before signing");

    let cached = PqBundleCached::from_bytes(&wire).expect("parse");
    assert_eq!(cached.address(), Ok(owner.dest.hash));
    let (bound, prekey) = cached.verify(&owner.dest.hash).expect("verify");
    assert!(bound.is_pq_bound());
    assert_eq!(stored_prekey(&prekey), stored(&own.current()));
}

/// T4: the key a sender binds from part B is the receiver's CURRENT rotated
/// epoch, and an envelope sealed to it still opens after the receiver has
/// rotated once more. Part B is produced by the node's own serve function,
/// which rotates first: at `T0 + T` epoch 1 is due, so what goes out is
/// epoch 2.
#[test]
fn sender_binds_the_rotated_spk_and_its_envelope_opens_after_rotation() {
    let receiver = peer();
    let receiver_store = min_store::Store::open_in_memory().unwrap();
    let mut own = OfflinePrekeyStore::new(T0);
    let served_at = T0 + PREKEY_ROTATION_PERIOD_SECS;
    let wire_b = serve_own_part_b(
        &receiver.priv_id,
        &receiver.dest,
        &mut own,
        &receiver_store,
        served_at,
        [0x5A; FRESHNESS_LEN],
    );
    let current = own.current();
    assert_eq!(
        current.epoch, 2,
        "serve rotated the due epoch before signing"
    );

    let sender_store = min_store::Store::open_in_memory().unwrap();
    let mut table = PathTable::new();
    seed_core_only(&sender_store, &mut table, &receiver, 1);
    bind_verified_part_a(
        &receiver.part_a_wire(),
        receiver.dest.hash,
        &mut table,
        &sender_store,
        9_000,
    )
    .unwrap();
    bind_verified_part_b(
        &wire_b,
        receiver.dest.hash,
        &NO_CHALLENGE,
        &table,
        &sender_store,
        (served_at * 1000) as i64,
    )
    .unwrap();

    let bound = sender_store
        .known_dest_prekey(receiver.dest.hash)
        .unwrap()
        .expect("part B bound a prekey");
    assert_eq!(bound, stored(&current), "sender holds the current epoch");

    let ek: [u8; min_ratchet::pqxdh::MLKEM1024_EK_LEN] =
        bound.mlkem_ek.as_slice().try_into().unwrap();
    let envelope = min_ratchet::offline_envelope::seal_offline_envelope(
        &receiver.dest.hash,
        &bound.x25519_pub,
        &ek,
        b"sealed to the rotated spk",
    )
    .unwrap();

    let outcome = rotate_own_prekeys(
        &mut own,
        &receiver_store,
        served_at + PREKEY_ROTATION_PERIOD_SECS,
    );
    assert_eq!(
        outcome.rotated_to,
        Some(3),
        "receiver rotated again before opening"
    );

    let (legacy_dk, _) = derive_static_mlkem_from_seed(&receiver.priv_id.mlkem_derivation_seed());
    let opened = own
        .open_offline_envelope(
            LegacyEpochZero {
                me: &receiver.priv_id,
                mlkem_dk: &legacy_dk,
            },
            &envelope,
        )
        .expect("an epoch in grace opens the envelope");
    assert_eq!(
        opened.epoch, 2,
        "opened by the served epoch, not by epoch 0"
    );
    assert_eq!(opened.body, b"sealed to the rotated spk");
}

/// DB file path for a store that really persists the sidecar.
fn file_store_path(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "min-node-own-prekeys-{tag}-{}-{:?}.db",
        std::process::id(),
        std::thread::current().id()
    ))
}

/// T7: boot finds slots whose current epoch is overdue, rotates to epoch 2
/// and persists it — re-reading the sidecar shows epoch 2, not epoch 1.
#[test]
fn boot_rotates_an_overdue_sidecar_and_persists_it() {
    let db = file_store_path("boot");
    let sidecar = min_store::own_prekeys::own_prekeys_path_for(&db);
    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(&sidecar);
    let store = min_store::Store::open(&db, None).unwrap();
    store
        .own_prekeys_save(&OfflinePrekeyStore::new(T0).to_bytes())
        .unwrap();

    let (own, unsaved) = boot_own_prekeys(&store, T0 + PREKEY_ROTATION_PERIOD_SECS + 1);
    assert!(!unsaved);
    assert_eq!(own.current().epoch, 2, "boot rotated the overdue epoch");

    let reread =
        OfflinePrekeyStore::from_bytes(&store.own_prekeys_load().unwrap().unwrap()).unwrap();
    assert_eq!(
        reread.current().epoch,
        2,
        "the rotation reached the sidecar"
    );
    assert_eq!(reread.current(), own.current());

    drop(store);
    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(&sidecar);
}

/// Step 4г (§3.0, arm (м″)): the owner's clock went back — the sidecar's
/// current epoch was issued more than the skew ahead of `now`. Boot issues
/// a fresh epoch at once and persists it, rather than waiting out the
/// drift; the old slot stays, it opens until its own `accept_until`.
#[test]
fn boot_reissues_an_epoch_from_the_future_and_persists_it() {
    let db = file_store_path("clock-back");
    let sidecar = min_store::own_prekeys::own_prekeys_path_for(&db);
    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(&sidecar);
    let store = min_store::Store::open(&db, None).unwrap();
    let ahead = T0 + min_ratchet::pair_secret::PAIR_CLOCK_SKEW_SECS + 1;
    store
        .own_prekeys_save(&OfflinePrekeyStore::new(ahead).to_bytes())
        .unwrap();

    let (own, unsaved) = boot_own_prekeys(&store, T0);
    assert!(!unsaved);
    assert_eq!(
        own.live_epochs(),
        vec![1, 2],
        "a fresh epoch, the old one kept"
    );
    let reread =
        OfflinePrekeyStore::from_bytes(&store.own_prekeys_load().unwrap().unwrap()).unwrap();
    assert_eq!(
        reread.current(),
        own.current(),
        "the reissue reached the sidecar"
    );

    drop(store);
    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(&sidecar);
}

/// Step 4г (§7.3 "dead SPK"): a node booted locked issues a fresh epoch
/// in memory and says so; on unlock the epoch is laid over the slots the
/// sidecar already held and persisted, so the slots handed out before
/// and the one handed out while locked all open after a restart.
#[test]
fn an_epoch_issued_while_locked_reaches_the_sidecar_on_unlock() {
    let db = file_store_path("locked-boot");
    let sidecar = min_store::own_prekeys::own_prekeys_path_for(&db);
    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(&sidecar);
    let dek = [0x5D; 32];
    let mut store = min_store::Store::open(&db, Some(dek)).unwrap();
    let before = OfflinePrekeyStore::new(T0);
    let before_key = before.current().mlkem_ek;
    store.own_prekeys_save(&before.to_bytes()).unwrap();
    store.lock();

    let (mut own, unsaved) = boot_own_prekeys(&store, T0 + 60);
    assert!(unsaved, "locked: the epoch lives in memory only");
    let locked_key = own.current().mlkem_ek;
    assert_ne!(locked_key, before_key, "a fresh epoch, not the disk one");
    assert!(
        !settle_own_prekeys(&mut own, &store, T0 + 60),
        "still locked: nothing to settle"
    );

    store.unlock(dek);
    assert!(settle_own_prekeys(&mut own, &store, T0 + 120));
    assert_eq!(own.live_epochs(), vec![1, 2]);
    assert_eq!(
        own.current().mlkem_ek,
        locked_key,
        "the handed-out epoch stays current"
    );
    let reread =
        OfflinePrekeyStore::from_bytes(&store.own_prekeys_load().unwrap().unwrap()).unwrap();
    assert_eq!(reread.live_epochs(), vec![1, 2]);
    assert_eq!(reread.current(), own.current(), "on disk");

    let (_, unsaved) = boot_own_prekeys(&store, T0 + 180);
    assert!(!unsaved, "an unlocked boot persists or reads the sidecar");
    drop(store);
    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(&sidecar);
}

/// TASK-221: a node locked past the life of its prekey still issues one
/// that can carry a new pair — in memory, owed to the sidecar.
#[test]
fn a_locked_node_rotates_in_memory_past_the_life_of_its_prekey() {
    use min_ratchet::pair_secret::prekey_fits_pair;
    use min_ratchet::prekey_rotation::PREKEY_GRACE_SECS;
    let db = file_store_path("locked-rotate");
    let sidecar = min_store::own_prekeys::own_prekeys_path_for(&db);
    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(&sidecar);
    let dek = [0x5E; 32];
    let mut store = min_store::Store::open(&db, Some(dek)).unwrap();
    store
        .own_prekeys_save(&OfflinePrekeyStore::new(T0).to_bytes())
        .unwrap();
    let mut own = load_own_prekeys(&store, T0).unwrap();
    store.lock();

    let late = T0 + PREKEY_ROTATION_PERIOD_SECS + PREKEY_GRACE_SECS;
    assert!(
        !prekey_fits_pair(own.current().valid_until, late),
        "scene: the loaded prekey carries no new pair"
    );
    let mut unsaved = false;
    rotate_own_prekeys_on_tick(&mut own, &store, late, &mut unsaved);
    assert!(
        prekey_fits_pair(own.current().valid_until, late),
        "a pair builds to the locked node"
    );
    assert!(unsaved, "the epoch is owed to the sidecar");

    store.unlock(dek);
    assert!(settle_own_prekeys(&mut own, &store, late));
    let reread =
        OfflinePrekeyStore::from_bytes(&store.own_prekeys_load().unwrap().unwrap()).unwrap();
    assert_eq!(reread.current(), own.current(), "on disk after unlock");
    drop(store);
    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(&sidecar);
}

/// TASK-221: slots loaded from the sidecar and rotated while locked are
/// settled once each — the loaded ones are not laid over themselves.
#[test]
fn settling_an_in_memory_rotation_does_not_double_the_loaded_slots() {
    let db = file_store_path("locked-rotate-dup");
    let sidecar = min_store::own_prekeys::own_prekeys_path_for(&db);
    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(&sidecar);
    let dek = [0x5F; 32];
    let mut store = min_store::Store::open(&db, Some(dek)).unwrap();
    store
        .own_prekeys_save(&OfflinePrekeyStore::new(T0).to_bytes())
        .unwrap();
    let mut own = load_own_prekeys(&store, T0).unwrap();
    store.lock();

    // Due, with the first slot still in its grace.
    let due = T0 + PREKEY_ROTATION_PERIOD_SECS + 1;
    let mut unsaved = false;
    rotate_own_prekeys_on_tick(&mut own, &store, due, &mut unsaved);
    assert_eq!(own.live_epochs(), vec![1, 2]);

    store.unlock(dek);
    assert!(settle_own_prekeys(&mut own, &store, due));
    assert_eq!(own.live_epochs(), vec![1, 2], "each slot once");
    drop(store);
    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(&sidecar);
}

// -- PREKEY-ROTATION S3 --------------------------------------------------

/// The race gap 4 closes: two independent `Store` handles on the same
/// path (FFI's `intro_card_export` vs. the node loop's boot) both find no
/// sidecar and both call `load_own_prekeys` — before the fix, the second
/// writer's `own_prekeys_save` would silently clobber the first writer's
/// already-handed-out epoch. Simulated by calling `load_own_prekeys`
/// twice against two separate `Store::open` handles with nothing on disk
/// yet: the second call must return the FIRST call's epoch, not its own
/// fresh one, and what is on the sidecar afterwards must match it.
#[test]
fn a_second_loader_on_an_empty_sidecar_adopts_the_first_loaders_epoch() {
    let db = file_store_path("race");
    let sidecar = min_store::own_prekeys::own_prekeys_path_for(&db);
    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(&sidecar);

    let first_store = min_store::Store::open(&db, None).unwrap();
    let first = load_own_prekeys(&first_store, T0).unwrap();

    let second_store = min_store::Store::open(&db, None).unwrap();
    let second = load_own_prekeys(&second_store, T0 + 1).unwrap();

    assert_eq!(
        second.current(),
        first.current(),
        "the loser adopts the winner's epoch instead of handing out an unpersisted one"
    );

    let on_disk =
        OfflinePrekeyStore::from_bytes(&first_store.own_prekeys_load().unwrap().unwrap()).unwrap();
    assert_eq!(
        on_disk.current(),
        first.current(),
        "exactly one epoch reached the sidecar — the first writer's"
    );

    drop(first_store);
    drop(second_store);
    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(&sidecar);
}

// -- ONBOARD-1-NFC ------------------------------------------------------

/// TASK-595: the secret every card of [`Peer::card`] carries.
const CARD_SECRET: [u8; RENDEZVOUS_SECRET_LEN] = [0x5C; RENDEZVOUS_SECRET_LEN];

impl Peer {
    fn card(&self, name: &str) -> Vec<u8> {
        self.card_with(name, &CARD_SECRET)
    }

    fn card_with(&self, name: &str, secret: &[u8; RENDEZVOUS_SECRET_LEN]) -> Vec<u8> {
        build_own_intro_card(&self.priv_id, &self.dest, &self.spk, name, secret)
    }
}

/// TASK-595: the secret is bound to the owner's signature — a card of the
/// owner carrying anyone else's secret is refused and pairs nothing.
#[test]
fn intro_card_with_a_swapped_secret_is_rejected() {
    let store = min_store::Store::open_in_memory().unwrap();
    let p = peer();
    let mut forged = p.card("");
    let at = forged.len() - 1 - RENDEZVOUS_SECRET_LEN;
    assert_eq!(forged[at..at + RENDEZVOUS_SECRET_LEN], CARD_SECRET, "scene");
    forged[at] ^= 1;
    assert!(matches!(
        bind_verified_intro_card(&forged, &store, 9_000),
        Err(IntroCardError::Malformed(_))
    ));
    assert_eq!(store.rendezvous_get(&p.dest.hash).unwrap(), None);
    assert!(store.known_dest_get(p.dest.hash).unwrap().is_none());

    assert!(bind_verified_intro_card(&p.card(""), &store, 9_000).is_ok());
}

/// TASK-584: the name is signed with the secret — the owner's real card
/// under another name, of the same length or not, is refused and writes
/// nothing; the card as its owner made it goes in under its own name.
#[test]
fn intro_card_rejects_tampered_name() {
    let store = min_store::Store::open_in_memory().unwrap();
    let p = peer();
    let card = p.card("Anna");
    let name_at = card.len() - "Anna".len();
    assert_eq!(&card[name_at..], b"Anna", "scene");

    let mut same_len = card.clone();
    same_len[name_at..].copy_from_slice(b"Mama");
    let mut longer = card[..name_at - 1].to_vec();
    longer.push(b"Mother".len() as u8);
    longer.extend_from_slice(b"Mother");
    for forged in [same_len, longer] {
        assert!(matches!(
            bind_verified_intro_card(&forged, &store, 9_000),
            Err(IntroCardError::Malformed(_))
        ));
        assert!(verify_intro_card(&forged, 9_000).is_err());
    }
    assert!(store.known_dest_get(p.dest.hash).unwrap().is_none());
    assert_eq!(store.rendezvous_get(&p.dest.hash).unwrap(), None);

    let bound = bind_verified_intro_card(&card, &store, 9_000).unwrap();
    assert_eq!(bound.display_name, "Anna");
}

/// TASK-584: what a pasted link shows before "Add" is checked in full and
/// writes nothing: the store has no parameter to write to.
#[test]
fn a_verified_card_is_not_yet_bound() {
    let store = min_store::Store::open_in_memory().unwrap();
    let p = peer();
    let card = p.card("Anna");
    let seen = verify_intro_card_of_another(&card, 9_000, &[0x5a; ADDRESS_LEN]).unwrap();
    assert_eq!(
        (seen.dest_hash, seen.display_name.as_str()),
        (p.dest.hash, "Anna")
    );
    assert!(matches!(
        verify_intro_card_of_another(&card, 9_000, &p.dest.hash),
        Err(IntroCardError::Own)
    ));
    assert!(store.known_dest_get(p.dest.hash).unwrap().is_none());
}

/// TASK-595: a part B served over the wire makes no card, even when its
/// freshness field equals the commitment of a secret the attacker holds.
/// The field is 80 bits and the attacker shapes both the secret and the
/// challenge, so such a match costs a collision search, not a preimage; the
/// scene takes the match as given by signing the commitment directly.
#[test]
fn a_part_b_pulled_for_a_chosen_challenge_makes_no_card() {
    let store = min_store::Store::open_in_memory().unwrap();
    let p = peer();
    let own_secret = [0x66; RENDEZVOUS_SECRET_LEN];
    let colliding = min_crypto::rendezvous::card_commitment(&own_secret, b"");
    let slots = OfflinePrekeyStore::new(T0);
    let pulled = build_own_part_b(&p.priv_id, &p.dest, &slots.current(), colliding);
    assert_eq!(pulled.len(), PQ_BUNDLE_PART_B_WIRE_LEN, "scene");

    let mut forged = p.card("");
    let secret_at = forged.len() - 1 - RENDEZVOUS_SECRET_LEN;
    let part_b_at = secret_at - PQ_BUNDLE_PART_B_WIRE_LEN;
    forged[part_b_at..secret_at].copy_from_slice(&pulled);
    forged[secret_at..secret_at + RENDEZVOUS_SECRET_LEN].copy_from_slice(&own_secret);
    assert!(matches!(
        bind_verified_intro_card(&forged, &store, T0 as i64 * 1000),
        Err(IntroCardError::Verify(PqBundleError::BadSignature))
    ));
    assert_eq!(store.rendezvous_get(&p.dest.hash).unwrap(), None);

    // Control: the splice itself is sound — the owner's own card with that
    // secret, built the same way, is taken.
    let genuine = p.card_with("", &own_secret);
    assert!(bind_verified_intro_card(&genuine, &store, T0 as i64 * 1000).is_ok());
}

/// A card of our own is refused before anything is written: taking it in
/// made a "pair" of the node with itself out of a secret other people hold.
#[test]
fn an_own_intro_card_is_refused_and_writes_nothing() {
    let store = min_store::Store::open_in_memory().unwrap();
    let p = peer();
    let card = p.card("me");

    let own = bind_intro_card_of_another(&card, &store, 9_000, &p.dest.hash);
    assert!(matches!(own, Err(IntroCardError::Own)), "{own:?}");
    assert_eq!(store.rendezvous_get(&p.dest.hash).unwrap(), None);

    // Control: the same card is taken in by anyone else.
    let other = [0x5a; ADDRESS_LEN];
    let bound = bind_intro_card_of_another(&card, &store, 9_000, &other).unwrap();
    assert!(bound.pair_secret_set);
}

/// TASK-595: the card's secret becomes the pair's, and a pair that has one
/// keeps it — a later card of the same owner, replayed or doctored, does not
/// move the pair.
#[test]
fn intro_card_secret_becomes_the_pairs_and_is_not_replaced() {
    let store = min_store::Store::open_in_memory().unwrap();
    let p = peer();
    assert_eq!(store.rendezvous_get(&p.dest.hash).unwrap(), None, "scene");

    let first = bind_verified_intro_card(&p.card(""), &store, 9_000).unwrap();
    assert!(first.pair_secret_set);
    let held = store.rendezvous_get(&p.dest.hash).unwrap().expect("set");
    assert_eq!(*held.current, CARD_SECRET);

    let other = [0x77; RENDEZVOUS_SECRET_LEN];
    let again = bind_verified_intro_card(&p.card_with("", &other), &store, 9_500).unwrap();
    assert!(!again.pair_secret_set);
    let held = store.rendezvous_get(&p.dest.hash).unwrap().expect("kept");
    assert_eq!(*held.current, CARD_SECRET, "a later card moved the pair");
}

/// TASK-595: a pair whose secret the card's owner refused takes the secret
/// of the owner's next card, and the mark goes with the old secret.
#[test]
fn a_refused_pair_takes_the_secret_of_the_next_card() {
    let store = min_store::Store::open_in_memory().unwrap();
    let p = peer();
    bind_verified_intro_card(&p.card(""), &store, 9_000).unwrap();
    assert!(store
        .rendezvous_mark_taken(&p.dest.hash, &CARD_SECRET, 9_100)
        .unwrap());

    let other = [0x77; RENDEZVOUS_SECRET_LEN];
    let again = bind_verified_intro_card(&p.card_with("", &other), &store, 9_500).unwrap();
    assert!(again.pair_secret_set);
    let held = store.rendezvous_get(&p.dest.hash).unwrap().expect("set");
    assert_eq!(*held.current, other);
    assert!(!store.rendezvous_is_taken(&p.dest.hash).unwrap());
}

/// A card introduces from ZERO: the peer is in neither the store nor the path-table, and after
/// reception it is at once verifiable (part A) and offline-addressable (part B).
/// Over the air this does not happen — there an announce with core keys is needed first.
#[test]
fn intro_card_binds_a_stranger_in_one_step() {
    let store = min_store::Store::open_in_memory().unwrap();
    let p = peer();
    assert!(store.known_dest_get(p.dest.hash).unwrap().is_none());

    let bound = bind_verified_intro_card(&p.card("Аня"), &store, 9_000).unwrap();
    assert_eq!(bound.dest_hash, p.dest.hash);
    assert_eq!(bound.display_name, "Аня");

    let row = store.known_dest_get(p.dest.hash).unwrap().unwrap();
    assert!(row.is_pq_bound());
    assert_eq!(row.prekey, Some(stored(&p.spk)));
    assert_eq!(row.last_seen_ms, 9_000);
}

/// A card does not overwrite an already known route — it knows nothing about routes.
#[test]
fn intro_card_keeps_known_route() {
    let store = min_store::Store::open_in_memory().unwrap();
    let mut table = PathTable::new();
    let p = peer();
    seed_core_only(&store, &mut table, &p, 3);

    bind_verified_intro_card(&p.card(""), &store, 9_000).unwrap();

    let row = store.known_dest_get(p.dest.hash).unwrap().unwrap();
    assert_eq!(row.next_hop, Some([0x42; ADDRESS_LEN]));
    assert_eq!(row.hops, 3);
}

/// The only thing the card's self-verifiability rests on: replacing
/// the core keys while keeping the address is impossible — the address is recomputed from them.
#[test]
fn intro_card_with_swapped_core_keys_is_rejected() {
    let store = min_store::Store::open_in_memory().unwrap();
    let victim = peer();
    let attacker = peer();

    let mut forged = victim.card("Аня");
    let core_at = 2 + ADDRESS_LEN;
    forged[core_at..core_at + min_identity::CORE_PUBLIC_LEN]
        .copy_from_slice(&attacker.priv_id.public().to_bytes());

    assert!(matches!(
        bind_verified_intro_card(&forged, &store, 9_000),
        Err(IntroCardError::Verify(PqBundleError::AddressMismatch))
    ));
    assert!(store.known_dest_get(victim.dest.hash).unwrap().is_none());
}

/// Part B from ANOTHER peer does not pass: the signature commits to the address.
#[test]
fn intro_card_with_foreign_prekey_is_rejected() {
    let store = min_store::Store::open_in_memory().unwrap();
    let victim = peer();
    let attacker = peer();

    let mut forged = victim.card("Аня");
    let b_at = 2 + ADDRESS_LEN + min_identity::CORE_PUBLIC_LEN + PQ_BUNDLE_PART_A_WIRE_LEN;
    forged[b_at..b_at + PQ_BUNDLE_PART_B_WIRE_LEN].copy_from_slice(&attacker.part_b_wire());

    assert!(matches!(
        bind_verified_intro_card(&forged, &store, 9_000),
        Err(IntroCardError::Verify(_))
    ));
    assert!(store.known_dest_get(victim.dest.hash).unwrap().is_none());
}

/// A break in the medium must not look like a valid card. We check
/// EVERY prefix, not just "one byte shorter": with NFC it breaks exactly so —
/// on an arbitrary chunk.
#[test]
fn every_truncation_of_a_card_is_rejected() {
    let store = min_store::Store::open_in_memory().unwrap();
    let p = peer();
    let card = p.card("Аня");

    for cut in 0..card.len() {
        assert!(
            bind_verified_intro_card(&card[..cut], &store, 9_000).is_err(),
            "length prefix {cut} accepted as a whole card"
        );
    }
    assert!(bind_verified_intro_card(&card, &store, 9_000).is_ok());
}

/// An extra tail is a refusal too: the card's length is set by its own fields.
#[test]
fn trailing_garbage_is_rejected() {
    let store = min_store::Store::open_in_memory().unwrap();
    let p = peer();
    let mut card = p.card("Аня");
    card.push(0xFF);

    assert!(matches!(
        bind_verified_intro_card(&card, &store, 9_000),
        Err(IntroCardError::Malformed(_))
    ));
}

/// The name is cut at a character boundary: a break inside UTF-8 would make the card
/// unparseable on reception, not merely ugly.
#[test]
fn long_name_is_cut_on_a_char_boundary() {
    let store = min_store::Store::open_in_memory().unwrap();
    let p = peer();
    // Cyrillic = 2 bytes per character ⇒ 40 characters = 80 B > the cap of 64.
    let long: String = "я".repeat(40);

    let card = p.card(&long);
    assert_eq!(card.len(), INTRO_CARD_FIXED_LEN + 64);

    let bound = bind_verified_intro_card(&card, &store, 9_000).unwrap();
    assert_eq!(bound.display_name, "я".repeat(32));
}

/// A foreign container is not accepted by magic/version — the card must not
/// silently swallow, for example, a bare part A.
#[test]
fn foreign_container_is_rejected_by_magic_and_version() {
    let store = min_store::Store::open_in_memory().unwrap();
    let p = peer();

    let mut wrong_magic = p.card("");
    wrong_magic[0] = PQ_BUNDLE_PART_A_PREFIX;
    assert!(matches!(
        bind_verified_intro_card(&wrong_magic, &store, 9_000),
        Err(IntroCardError::Malformed(_))
    ));

    let mut wrong_ver = p.card("");
    wrong_ver[1] = INTRO_CARD_VER + 1;
    assert!(matches!(
        bind_verified_intro_card(&wrong_ver, &store, 9_000),
        Err(IntroCardError::Malformed(_))
    ));
}

// -- ONBOARD-1: explicit degradation on an expired card ----------------------

/// The moment after which the card's pre-key `peer()` (the epoch issued in
/// `T0`) is certainly dead at the peer: `rotate_if_due` would erase this seed. It is also
/// the moment from which the card must be rejected, not silently
/// accepted with a key that no one can open the envelope with any more.
fn dead_since() -> u64 {
    T0 + PREKEY_ROTATION_PERIOD_SECS + min_ratchet::prekey_rotation::PREKEY_GRACE_SECS
}

/// Red before the fix: the old implementation accepted a card with any
/// `valid_until`, because before `PREKEY-ROTATION` S2 the pre-key never
/// expired structurally. An explicit error instead of a silent write of a dead key —
/// and that IS the degradation "expired ⇒ fetch a fresh one in the announce" from `ONBOARD-1`.
#[test]
fn intro_card_with_expired_prekey_is_rejected_and_writes_nothing() {
    let store = min_store::Store::open_in_memory().unwrap();
    let p = peer();
    let card = p.card("Аня");

    let now_ms = (dead_since() as i64 + 1) * 1000;
    let err = bind_verified_intro_card(&card, &store, now_ms)
        .expect_err("a card with a dead pre-key must not be accepted");
    assert!(
        matches!(err, IntroCardError::Expired { valid_until, .. } if valid_until == p.spk.valid_until),
        "expected Expired with a valid valid_until field, got: {err}"
    );
    assert!(
        store.known_dest_get(p.dest.hash).unwrap().is_none(),
        "a card rejected for expiry must not reach the store"
    );
}

/// Boundary: `now == dead_since` the epoch is still alive (the guard must not reject
/// a live key — a regression that was already rolled back once for
/// `ONBOARD-1-NFC`, see `PREKEY-ROTATION`).
#[test]
fn intro_card_with_prekey_still_in_grace_is_accepted() {
    let store = min_store::Store::open_in_memory().unwrap();
    let p = peer();
    let card = p.card("Аня");

    let now_ms = dead_since() as i64 * 1000;
    let bound = bind_verified_intro_card(&card, &store, now_ms)
        .expect("at the grace-window boundary the pre-key is still alive");
    assert_eq!(bound.dest_hash, p.dest.hash);
    assert!(store.known_dest_get(p.dest.hash).unwrap().is_some());
}

/// TASK-587 item 9: a contact's older card must not roll its prekey back.
/// The part-B path refuses an older `valid_until` (`Rollback`, above); the
/// card path wrote whatever the card held.
#[test]
fn an_older_card_does_not_roll_the_prekey_back() {
    let store = min_store::Store::open_in_memory().unwrap();
    let mut table = PathTable::new();
    let p = bound_peer(&store, &mut table);
    let newer = OfflinePrekeyStore::new(T0 + 3600).current();
    assert!(
        newer.valid_until > p.spk.valid_until,
        "scene: the card is older"
    );
    bind_verified_part_b(
        &part_b_of(&p, &newer, [0x5A; FRESHNESS_LEN]),
        p.dest.hash,
        &NO_CHALLENGE,
        &table,
        &store,
        NOW_MS,
    )
    .unwrap();
    assert_eq!(held_prekey(&store, &p), Some(stored(&newer)), "control");
    let _ = bind_verified_intro_card(&p.card(""), &store, NOW_MS);
    assert_eq!(
        held_prekey(&store, &p),
        Some(stored(&newer)),
        "the older card rolled the prekey back"
    );
}

/// TASK-922: a prekey issued before the held one retires means the owner
/// lost the held slot, and a letter on the node under it goes again. The
/// slot issued on time by an ordinary rotation leaves the letter there: the
/// owner still opens the old one. Part B and a scanned card alike.
#[test]
fn a_prekey_issued_early_returns_the_letters_of_the_lost_one() {
    use min_ratchet::prekey_rotation::PREKEY_ROTATION_PERIOD_SECS;
    use min_store::outbox::Status;

    for (issued_after, by_card, want) in [
        (3600, false, Status::InFlight),
        (3600, true, Status::InFlight),
        (PREKEY_ROTATION_PERIOD_SECS, false, Status::StoredOnNode),
        (PREKEY_ROTATION_PERIOD_SECS, true, Status::StoredOnNode),
    ] {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut table = PathTable::new();
        let mut p = bound_peer(&store, &mut table);
        let now_ms = NOW_MS + (issued_after * 1000) as i64;
        let bind = |p: &Peer, spk: &PrekeyPublic| {
            bind_verified_part_b(
                &part_b_of(p, spk, [0x5A; FRESHNESS_LEN]),
                p.dest.hash,
                &NO_CHALLENGE,
                &table,
                &store,
                now_ms,
            )
            .unwrap();
        };
        bind(&p, &p.spk);
        let letter = store.outbox_insert(p.dest.hash, b"hi", now_ms - 1).unwrap();
        store
            .outbox_promote_to_in_flight_until(letter, now_ms)
            .unwrap();
        assert!(store.outbox_mark_stored_on_node(letter).unwrap());
        let status = || store.outbox_get(letter).unwrap().unwrap().status;
        // The same prekey again says nothing.
        bind(&p, &p.spk);
        assert_eq!(status(), Status::StoredOnNode, "control");

        p.spk = OfflinePrekeyStore::new(T0 + issued_after).current();
        if by_card {
            bind_verified_intro_card(&p.card(""), &store, now_ms).unwrap();
        } else {
            bind(&p, &p.spk);
        }
        assert_eq!(held_prekey(&store, &p), Some(stored(&p.spk)), "scene");
        assert_eq!(status(), want, "after {issued_after} s, card {by_card}");
    }
}
