// SPDX-License-Identifier: Apache-2.0
//! ANNOUNCE-A5: receiving slim profile cards. The codec is not checked (it lives in
//! min-packet), but the **node's decision**: how it checks the address and what it does when
//! there is nothing to check it with.
use super::*;
use min_identity::Destination;
use min_packet::AnnouncePacket;
use min_store::known_dest::KnownDest;

/// TASK-262 (HND-4): a store that cannot read the slot does not free it.
/// Read as "free", the failure would let any card bind an occupied address.
#[test]
fn a_failed_slot_read_is_not_a_free_slot() {
    assert!(pinned_from_lookup(Err(min_store::StoreError::Locked)).is_err());
}

/// TASK-262: a row whose key does not parse still occupies the slot.
#[test]
fn an_unparsable_pinned_key_is_not_a_free_slot() {
    let row = KnownDest {
        dest_hash: [0x5A; ADDRESS_LEN],
        identity_pub: vec![0xFF; 3],
        next_hop: None,
        hops: 0,
        last_seen_ms: 0,
        prekey: None,
    };
    assert!(pinned_from_lookup(Ok(Some(row))).is_err());
}

/// The control: no row is the free slot TOFU relies on.
#[test]
fn no_row_is_a_free_slot() {
    assert_eq!(pinned_from_lookup(Ok(None)).unwrap(), None);
}

/// Build a card naming a FOREIGN address and honestly sign it with our own
/// key. Exactly what anyone can do after slimming: the address in the card is no longer
/// recomputed from its own contents.
fn forge_announce_for(attacker: &PrivateIdentity, victim_dest: &Destination) -> AnnouncePacket {
    let attacker_dest =
        Destination::single_input(&attacker.public(), "lxmf", &["delivery"]).unwrap();
    let mut forged = AnnouncePacket::build(
        attacker,
        &attacker_dest,
        crate::handlers::past_stamp(0x11),
        b"",
    );
    forged.destination_hash = victim_dest.hash;
    forged.name_hash = victim_dest.name_hash;
    forged.hops = 1;
    forged.transport_id = Some([0xEE; ADDRESS_LEN]);
    // Re-sign — otherwise the test would catch a broken signature, not the address.
    let rebuilt = AnnouncePacket::build(attacker, victim_dest, forged.random_hash, b"");
    forged.signature = rebuilt.signature;
    forged
}

/// **The A5 gate.** The path of a peer whose PQ bundle has already been fetched cannot be
/// intercepted: the address is recomputed from the card's core keys and the KNOWN ML-DSA key,
/// and does not match with foreign core keys.
///
/// If this test starts failing, the slim announce has stopped protecting
/// known paths, which means any neighbour could silently divert traffic to itself
/// toward a verified contact.
#[test]
fn known_peer_path_survives_forged_announce() {
    let clock = Clock::real();
    let store = min_store::Store::open_in_memory().unwrap();
    let victim = PrivateIdentity::generate();
    let attacker = PrivateIdentity::generate();
    let victim_dest = Destination::single_input(&victim.public(), "lxmf", &["delivery"]).unwrap();

    // The victim's bundle has already been fetched (A3b/A4) — a bound entry is on disk.
    store
        .known_dest_upsert(&KnownDest {
            dest_hash: victim_dest.hash,
            identity_pub: victim.public().stored_bytes(),
            next_hop: None,
            hops: 1,
            last_seen_ms: clock.unix_ms_i64(),
            prekey: None,
        })
        .unwrap();
    let mut table = PathTable::new();
    warm_up_path_table(clock, &store, &mut table);

    let forged = forge_announce_for(&attacker, &victim_dest);
    // Sanity: the forgery's signature is flawless — only the address binding
    // can reject it.
    assert!(forged.verify(None).is_ok());

    assert!(
        handle_incoming_announce(clock, &forged, &mut table, Some(&store)).is_none(),
        "a card with foreign core keys for a known peer's address must be rejected"
    );
    let entry = table
        .get(&victim_dest.hash)
        .expect("the victim's path is in place");
    assert!(entry.is_pq_bound(), "the victim's PQ key was not lost");
    assert_eq!(entry.public_identity.to_bytes(), victim.public().to_bytes());
    assert_eq!(
        entry.transport_id, None,
        "next_hop not diverted to the attacker"
    );
}

/// The other side of the same coin, and the **accepted cost of slimming**: for an
/// unknown address there is nothing to check, the card is accepted as a hint about the
/// path. Identity will close with the PQ bundle (A4); until then the entry is core-only
/// and `identity_hash` is not handed out.
#[test]
fn unknown_peer_announce_is_accepted_as_core_only_hint() {
    let clock = Clock::real();
    let store = min_store::Store::open_in_memory().unwrap();
    let peer = PrivateIdentity::generate();
    let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();
    let announce = AnnouncePacket::build(&peer, &dest, crate::handlers::past_stamp(0x22), b"");

    let mut table = PathTable::new();
    let outcome = handle_incoming_announce(clock, &announce, &mut table, Some(&store))
        .expect("a stranger's card is a valid path");
    assert_eq!(outcome.destination_hash, dest.hash);
    assert_eq!(
        outcome.identity_hash, None,
        "there is no verified identity yet — we do not expose a plausible non-address outward"
    );

    let entry = table.get(&dest.hash).expect("path written");
    assert!(!entry.is_pq_bound());
    let row = store.known_dest_get(dest.hash).unwrap().expect("persist");
    assert!(!row.is_pq_bound());
}

/// Regression A2/A4 on the live receive path: a verified peer's card
/// refreshes the path and does **not downgrade** its identity — otherwise the node would
/// fetch the 6.9 KB bundle after every announce.
#[test]
fn known_peer_announce_refreshes_path_without_losing_pq_key() {
    let clock = Clock::real();
    let store = min_store::Store::open_in_memory().unwrap();
    let peer = PrivateIdentity::generate();
    let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();
    store
        .known_dest_upsert(&KnownDest {
            dest_hash: dest.hash,
            identity_pub: peer.public().stored_bytes(),
            next_hop: None,
            hops: 0,
            last_seen_ms: clock.unix_ms_i64(),
            prekey: Some(min_store::known_dest::PeerPrekey {
                x25519_pub: [7u8; 32],
                mlkem_ek: vec![7u8; 1568],
                valid_until: 1_800_000_000,
            }),
        })
        .unwrap();
    let mut table = PathTable::new();
    warm_up_path_table(clock, &store, &mut table);

    let mut announce = AnnouncePacket::build(&peer, &dest, crate::handlers::past_stamp(0x33), b"");
    announce.hops = 2;
    let outcome = handle_incoming_announce(clock, &announce, &mut table, Some(&store))
        .expect("a genuine card from a known peer is accepted");
    assert_eq!(
        outcome.identity_hash,
        Some(dest.identity_hash),
        "a verified peer has an identity_hash and it is an address hash"
    );

    let entry = table.get(&dest.hash).expect("path");
    assert_eq!(entry.hops, 2, "path fields refreshed");
    assert!(entry.is_pq_bound(), "the PQ key survived the card");
    let row = store.known_dest_get(dest.hash).unwrap().expect("persist");
    assert!(row.is_pq_bound());
    assert_eq!(
        row.prekey.map(|p| p.mlkem_ek),
        Some(vec![7u8; 1568]),
        "the offline pre-key from the bundle was not erased by a card with prekey_len = 0"
    );
}

/// `ANNOUNCE-REBINDS-ROUTE-FOR-CORE-ONLY-PEER`. The remainder of the closed
/// `ANNOUNCE-CORE-ONLY-REBINDS-IDENTITY`: that one closed the KEYS on both
/// carriers, but the ROUTE stayed replaceable. For a peer known only by its
/// core key, `bound_identity` gives `None` ⇒ the address check in
/// `AnnouncePacket::verify` is not run at all, and a card with foreign
/// core keys for the same address reached `known_dest_upsert` and
/// `PathTable::record_at`, moving `next_hop` onto the attacker.
///
/// The cost is exactly that and no more: the keys are not substituted (test
/// `core_only_announce_never_rebinds_a_known_identity` in `min-path`),
/// so this is a route-DoS, not an identity substitution.
#[test]
fn core_only_peer_route_is_not_rebound_by_foreign_core_key() {
    let clock = Clock::real();
    let store = min_store::Store::open_in_memory().unwrap();
    let victim = PrivateIdentity::generate();
    let attacker = PrivateIdentity::generate();
    let victim_dest = Destination::single_input(&victim.public(), "lxmf", &["delivery"]).unwrap();

    // Scene: the peer is known ONLY by its core key — the PQ bundle has not been fetched yet.
    // This is the normal state after A5 slimming, not a rare corner.
    let mut honest = AnnouncePacket::build(
        &victim,
        &victim_dest,
        crate::handlers::past_stamp(0x01),
        b"honest",
    );
    honest.hops = 1;
    honest.transport_id = Some([0xAA; ADDRESS_LEN]);
    let mut table = PathTable::new();
    assert!(
        handle_incoming_announce(clock, &honest, &mut table, Some(&store)).is_some(),
        "precondition: honest card accepted, path created"
    );
    let seeded = table.get(&victim_dest.hash).expect("path created");
    assert!(
        !seeded.is_pq_bound(),
        "scene precondition: record core-only — otherwise the test measures the already \
                closed A5 gate"
    );
    assert_eq!(
        seeded.transport_id,
        Some([0xAA; ADDRESS_LEN]),
        "precondition: the route goes through an honest relay"
    );

    // Forgery: foreign core keys for the same address, an honest self-signature,
    // an emission stamp ABOVE the honest one — the replay rule will not filter it out,
    // so only the key-to-address binding can reject it.
    let forged = forge_announce_for(&attacker, &victim_dest);
    assert!(
        forged.verify(None).is_ok(),
        "the forgery's signature is flawless"
    );
    assert_eq!(
        forged.transport_id,
        Some([0xEE; ADDRESS_LEN]),
        "fixture: the forgery names ITS OWN next_hop"
    );

    assert!(
        handle_incoming_announce(clock, &forged, &mut table, Some(&store)).is_none(),
        "a card with a foreign core key for an occupied address must be rejected"
    );
    let entry = table
        .get(&victim_dest.hash)
        .expect("the victim's path is in place");
    assert_eq!(
        entry.transport_id,
        Some([0xAA; ADDRESS_LEN]),
        "route in RAM diverted to the attacker"
    );
    assert_eq!(
        entry.public_identity.to_bytes(),
        victim.public().to_bytes(),
        "victim's key in place (closed earlier — scene control)"
    );
    let row = store
        .known_dest_get(victim_dest.hash)
        .unwrap()
        .expect("persist");
    assert_eq!(
        row.next_hop,
        Some([0xAA; ADDRESS_LEN]),
        "route on disk diverted to the attacker"
    );
}

/// **Control arm** for the test above. The routine scenario for which a core-only card
/// is allowed to touch the path at all (`min-path/src/lib.rs`, comment
/// `ANNOUNCE-CORE-ONLY-REBINDS-IDENTITY`): after A5 slimming a card is ALWAYS
/// core-only, so for a peer whose bundle has not been fetched it is the only source of
/// the route. The peer moved / changed relay ⇒ `next_hop` must follow it.
/// Without this arm, the green test above cannot tell 'the substitution was closed'
/// from 'route updating was switched off entirely'.
/// This arm tells the two apart.
///
#[test]
fn core_only_peer_route_still_follows_its_own_next_announce() {
    let clock = Clock::real();
    let store = min_store::Store::open_in_memory().unwrap();
    let peer = PrivateIdentity::generate();
    let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"]).unwrap();

    let mut first = AnnouncePacket::build(&peer, &dest, crate::handlers::past_stamp(0x01), b"peer");
    first.hops = 1;
    first.transport_id = Some([0xAA; ADDRESS_LEN]);
    let mut table = PathTable::new();
    assert!(
        handle_incoming_announce(clock, &first, &mut table, Some(&store)).is_some(),
        "precondition: first card accepted"
    );
    assert!(
        !table.get(&dest.hash).unwrap().is_pq_bound(),
        "scene precondition: record core-only"
    );

    // The same peer, the same core key, an emission stamp above, a DIFFERENT relay.
    let mut moved = AnnouncePacket::build(&peer, &dest, crate::handlers::past_stamp(0x21), b"peer");
    moved.hops = 3;
    moved.transport_id = Some([0xBB; ADDRESS_LEN]);
    assert!(
        handle_incoming_announce(clock, &moved, &mut table, Some(&store)).is_some(),
        "the normal path update is broken: a peer cannot push even its own card through"
    );

    let entry = table.get(&dest.hash).expect("path");
    assert_eq!(
        entry.transport_id,
        Some([0xBB; ADDRESS_LEN]),
        "RAM: the route must follow the peer"
    );
    assert_eq!(entry.hops, 3, "RAM: hops refreshed");
    let row = store.known_dest_get(dest.hash).unwrap().expect("persist");
    assert_eq!(
        row.next_hop,
        Some([0xBB; ADDRESS_LEN]),
        "disk: the route must follow the peer"
    );
    assert_eq!(row.hops, 3, "disk: hops refreshed");
}

/// **Second control arm, aimed at the cure itself.** Binding a key to a slot
/// makes an unverified entry non-replaceable, and this was already noticed:
/// the documented way out is `ANNOUNCE-A5-COREONLY-TOFU`
/// (`Store::known_dest_forget_unverified` + `PathTable::remove` on the evidence of
/// `PqBundleError::AddressMismatch`, `node.rs`). While it clears BOTH carriers,
/// the slot opens for the next card and the network
/// converges.
///
/// If this arm turns red, the cure above has locked the peer out until the TTL expires —
/// that is, it has replaced route-DoS with address-DoS.
#[test]
fn route_pin_is_released_by_the_documented_tofu_forget() {
    let clock = Clock::real();
    let store = min_store::Store::open_in_memory().unwrap();
    let victim = PrivateIdentity::generate();
    let squatter = PrivateIdentity::generate();
    let victim_dest = Destination::single_input(&victim.public(), "lxmf", &["delivery"]).unwrap();

    // The slot was taken by NOT the address's owner (the TOFU pioneer).
    let squat = forge_announce_for(&squatter, &victim_dest);
    let mut table = PathTable::new();
    assert!(
        handle_incoming_announce(clock, &squat, &mut table, Some(&store)).is_some(),
        "precondition: nothing to check for a free address, card accepted"
    );
    assert_eq!(
        table.get(&victim_dest.hash).unwrap().transport_id,
        Some([0xEE; ADDRESS_LEN]),
        "precondition: slot occupied by the squatter"
    );

    // The real owner cannot get through at this moment — that is by design,
    // otherwise there would be no binding.
    let mut honest = AnnouncePacket::build(
        &victim,
        &victim_dest,
        crate::handlers::past_stamp(0x21),
        b"honest",
    );
    honest.transport_id = Some([0xAA; ADDRESS_LEN]);
    assert!(
        handle_incoming_announce(clock, &honest, &mut table, Some(&store)).is_none(),
        "precondition: while the slot is occupied, a foreign core key does not replace it"
    );

    // The bundle arrived and did not match the address — proof of error.
    // Exactly what `node.rs` does on `PqBundleError::AddressMismatch`.
    assert!(
        store
            .known_dest_forget_unverified(victim_dest.hash)
            .unwrap(),
        "an unverified row must be deleted — otherwise there is no convergence"
    );
    assert!(table.remove(&victim_dest.hash), "RAM mirror also cleared");

    // The slot is open: the next card registers the address anew.
    assert!(
        handle_incoming_announce(clock, &honest, &mut table, Some(&store)).is_some(),
        "after documented forgetting the slot must open"
    );
    assert_eq!(
        table.get(&victim_dest.hash).unwrap().transport_id,
        Some([0xAA; ADDRESS_LEN]),
        "the network converged on the real owner"
    );
    let row = store
        .known_dest_get(victim_dest.hash)
        .unwrap()
        .expect("persist");
    assert_eq!(row.next_hop, Some([0xAA; ADDRESS_LEN]));
    assert_eq!(
        row.identity_pub,
        victim.public().to_bytes().to_vec(),
        "and the key in the row now belongs to the address owner"
    );
}
