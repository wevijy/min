// SPDX-License-Identifier: Apache-2.0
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

/// TASK-636: the originator's budget holds no reserve for the relay. Our
/// relay changes only the header bit (TASK-625), so a frame built right at
/// [`min_packet::mtu::ORIGINATOR_WIRE_MAX`] goes through
/// [`prepare_relayed_data`] at the same length and within the relay's
/// ceiling. The frame is serialized, not added up from constants: were the
/// relay to grow it again, the lengths would part here.
#[test]
fn a_frame_at_the_originator_budget_passes_the_relay_ceiling() {
    let base = data_with_token(0).to_bytes().len();
    let own = data_with_token(min_packet::mtu::ORIGINATOR_WIRE_MAX - base);
    let own_wire = own.to_bytes();
    assert_eq!(own_wire.len(), min_packet::mtu::ORIGINATOR_WIRE_MAX);
    assert!(min_packet::mtu::ensure_relayable(&own_wire).is_ok());

    let relayed = prepare_relayed_data(&own).expect("a frame at the originator budget is relayed");
    let relayed_wire = relayed.to_bytes();
    assert_eq!(
        relayed_wire.len(),
        own_wire.len(),
        "the relay grows the frame"
    );
    assert!(min_packet::mtu::ensure_within_mtu(&relayed_wire).is_ok());
    assert_eq!(
        min_packet::mtu::ORIGINATOR_WIRE_MAX,
        min_packet::mtu::RELAYED_WIRE_MAX,
        "a reserve is left that no relay uses"
    );
}

/// Exceeding the budget is **visible** — exactly at the boundary, not "somewhere near".
///
/// Both halves are required. A frame at the ceiling must stay silent; otherwise
/// a function declaring everything oversize would pass. A frame one byte
/// larger must name the length, otherwise a function that counts
/// nothing would pass.
#[test]
fn oversize_is_seen_exactly_at_the_budget_edge() {
    let base = prepare_relayed_data(&data_with_token(0))
        .expect("an empty packet must pass")
        .wire_len();
    let room = min_packet::mtu::RELAYED_WIRE_MAX - base;

    let exact =
        prepare_relayed_data(&data_with_token(room)).expect("a frame exactly at budget passes");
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
    over.relayed = true;
    assert_eq!(
        oversize_for_relay(&over),
        Some(min_packet::mtu::RELAYED_WIRE_MAX + 1),
        "one byte over budget — oversized, and the length is named"
    );
    assert!(
        prepare_relayed_data(&data_with_token(room + 1)).is_none(),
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
    // 4040 B is not a round number: that is how much the group meta weighed in one
    // frame before segmentation. The frame class is unchanged: a length is a length.
    let welcome_sized = data_with_token(4040);
    assert!(
        prepare_relayed_data(&welcome_sized).is_none(),
        "oversized is dropped: legitimate traffic of that length is no longer carried raw by \
                the relay"
    );
    // 64 KiB — beyond any legitimate frame. Also dropped.
    assert!(prepare_relayed_data(&data_with_token(64 * 1024)).is_none());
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
    let via_r1 = prepare_relayed_announce(&original).unwrap();
    let via_r2 = prepare_relayed_announce(&original).unwrap();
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
    assert!(is_send(&relay_announce(&a, None, &mut d, t0)));
    // The same announce, returned around the loop with a larger hop count.
    let mut looped = a.clone();
    looped.hops = 3;
    assert!(matches!(
        relay_announce(&looped, None, &mut d, t0),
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
    assert!(is_send(&relay_announce(&first, None, &mut d, t0)));
    assert!(
        is_send(&relay_announce(&second, None, &mut d, t0)),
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
    match relay_announce(&fat, None, &mut d, Instant::now()) {
        AnnounceRelay::Oversize { len } => {
            assert!(len > min_packet::mtu::RELAYED_WIRE_MAX, "{len}")
        }
        other => panic!("expected Oversize, got {other:?}"),
    }
    let (slim, _) = announce_of(&id, 0);
    assert!(is_send(&relay_announce(
        &slim,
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
        relay_announce(&a, None, &mut d, Instant::now()),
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
        relay_announce(&forged, Some(&known), &mut d, Instant::now()),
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
        relay_announce(&broken, None, &mut d, t0),
        AnnounceRelay::Unverified(_)
    ));
    assert!(d.is_empty(), "the rejected card did not reach the table");
    assert!(
        is_send(&relay_announce(&genuine, None, &mut d, t0)),
        "the genuine card must pass after the rejected one"
    );
}

#[test]
fn relay_announce_drops_at_hop_limit() {
    let mut d = PacketDedup::new(ANNOUNCE_RELAY_MEMORY_TTL);
    let (a, _) = announce_of(&PrivateIdentity::generate(), MAX_HOPS);
    assert!(matches!(
        relay_announce(&a, None, &mut d, Instant::now()),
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
fn prepare_relayed_announce_increments_hops_and_marks_it_relayed() {
    let a = fake_announce(3);
    let relayed = prepare_relayed_announce(&a).expect("under MAX_HOPS");
    assert_eq!(relayed.hops, 4);
    assert!(relayed.relayed);
}

#[test]
fn prepare_relayed_announce_drops_at_max_hops() {
    let a = fake_announce(MAX_HOPS);
    assert!(prepare_relayed_announce(&a).is_none());
}

#[test]
fn relayed_announce_wire_format_is_header2_roundtrip() {
    let a = fake_announce(0);
    let relayed = prepare_relayed_announce(&a).unwrap();
    let bytes = relayed.to_bytes();
    // TASK-625: the relayed frame is the original's length — no relay identity in it.
    assert_eq!(bytes.len(), a.to_bytes().len());
    let parsed = AnnouncePacket::from_bytes(&bytes).expect("HEADER_2 parses");
    assert!(parsed.relayed);
    assert_eq!(parsed.hops, 1);
    // The signature stays valid — the router's wire bytes do not touch the signed fields.
    let _ = parsed
        .verify(None)
        .expect("the signature survives the relay: hops and the header bit are not part of it");
}

#[test]
fn relayed_data_wire_format_is_header2_roundtrip() {
    // Assembling a minimally valid DataPacket stub.
    let token: Vec<u8> = vec![0xABu8; 96];
    let mut p = DataPacket::new([0x11; ADDRESS_LEN], token, 0x00);
    p.hops = 5;
    let relayed = prepare_relayed_data(&p).unwrap();
    let bytes = relayed.to_bytes();
    assert_eq!(
        bytes.len(),
        p.to_bytes().len(),
        "TASK-625: no relay identity added"
    );
    let parsed = DataPacket::from_bytes(&bytes).expect("HEADER_2 parses");
    assert!(parsed.relayed);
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

// ---- TASK-380: the LR pass keeps both relay tables on one path ----

/// What the LP arm does to the tables once the proof is verified.
fn pass_link_proof(
    r: &mut RelayState<u8>,
    link_id: [u8; min_packet::LINK_ID_LEN],
    from: u8,
    now: Instant,
) {
    r.link_table.take(&link_id, now);
    r.link_paths.record(link_id, LinkSide::Responder, from, now);
}

/// TASK-380, seed 6 of the random graphs: the LR reached relay 4 via 6 and,
/// 36 ms later, a shorter copy via 1. The Link was confirmed in between, so
/// TASK-195 kept the initiator side on 6, while the copy laid the LP return
/// path on 1. The second LP raised the Link through 1, and every packet the
/// initiator sent through 1 was dropped as off the path.
#[test]
fn a_late_lr_copy_does_not_part_the_two_tables() {
    let mut r: RelayState<u8> = RelayState::new();
    let t0 = Instant::now();
    let lr = fake_link_request(2);
    let link_id = min_packet::compute_link_id(&lr);
    assert!(matches!(
        r.admit_link_request(&lr, 6, t0),
        LinkRequestRelay::Send { .. }
    ));
    pass_link_proof(&mut r, link_id, 7, t0 + Duration::from_millis(3));

    let t1 = t0 + Duration::from_millis(36);
    let late = r.admit_link_request(&fake_link_request(1), 1, t1);
    assert!(
        !matches!(late, LinkRequestRelay::Send { .. }),
        "the responder would answer the copy with a second LP"
    );
    assert!(
        r.link_table.peek(&link_id, t1).is_none(),
        "a second LP would go back through 1, off the Link's path"
    );
    assert_eq!(r.link_paths.next_hop(&link_id, &7, t1), Some(6));
}

/// TASK-380 control: the initiator's retry after a lost LP comes from the
/// same side and still reaches the responder, which re-sends the LP.
#[test]
fn a_retry_from_the_initiator_side_still_relays() {
    let mut r: RelayState<u8> = RelayState::new();
    let t0 = Instant::now();
    let lr = fake_link_request(2);
    let link_id = min_packet::compute_link_id(&lr);
    r.admit_link_request(&lr, 6, t0);
    pass_link_proof(&mut r, link_id, 7, t0 + Duration::from_millis(3));

    let t1 = t0 + crate::node::RATCHET_LR_RETRANSMIT_BASE;
    assert!(matches!(
        r.admit_link_request(&lr, 6, t1),
        LinkRequestRelay::Send { .. }
    ));
    assert_eq!(r.link_table.peek(&link_id, t1).map(|t| t.via), Some(6));
}

/// TASK-380: a retry that enters through another neighbour (the initiator's
/// path moved) is refused only for this `link_id` and only while the
/// record lives. The initiator gives the pending Link up within its LP
/// window and the next Link has a fresh `link_id`; a Link that stays silent
/// frees its id after [`LINK_PATH_TTL`].
#[test]
fn a_refused_retry_does_not_close_the_link_for_good() {
    let mut r: RelayState<u8> = RelayState::new();
    let t0 = Instant::now();
    let lr = fake_link_request(2);
    let link_id = min_packet::compute_link_id(&lr);
    r.admit_link_request(&lr, 6, t0);
    pass_link_proof(&mut r, link_id, 7, t0 + Duration::from_millis(3));

    let t1 = t0 + crate::node::RATCHET_LR_RETRANSMIT_BASE;
    assert!(!matches!(
        r.admit_link_request(&lr, 1, t1),
        LinkRequestRelay::Send { .. }
    ));
    let next_link = LinkRequest {
        initiator_x25519_pub: [0x77; 32],
        ..fake_link_request(2)
    };
    assert!(
        matches!(
            r.admit_link_request(&next_link, 1, t1),
            LinkRequestRelay::Send { .. }
        ),
        "a new Link from the same neighbour is not refused"
    );
    let t2 = t0 + LINK_PATH_TTL + Duration::from_secs(1);
    assert!(
        matches!(
            r.admit_link_request(&lr, 1, t2),
            LinkRequestRelay::Send { .. }
        ),
        "the refusal ends with the silent Link's record"
    );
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
    let signalling = min_packet::signalling_bytes(min_packet::RNS_MTU, min_packet::SIGNALLING_MODE);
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
    let built = crate::link::initiator::build_direct_link_request(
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
    let built = crate::link::initiator::build_direct_link_request(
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
        crate::link::initiator::complete_initiated_link(&built.pending, &lp).is_some(),
        "the endpoint must accept the same LP"
    );
}

/// TASK-469: the responder's refusal of a restore-LR is an LP whose signature
/// covers the refusal transcript. Transit must forward it (its signer is the
/// responder, as for a plain LP), the restore initiator must read it as a
/// refusal, and an initiator without the refusal code must reject it, so that
/// it falls back on its LP window instead of resuming a session the responder
/// did not resume.
#[test]
fn restore_refusal_is_forwarded_and_read_only_as_a_refusal() {
    let responder = PrivateIdentity::generate();
    let built = crate::link::initiator::build_restore_link_request(
        RESPONDER_DEST,
        responder.public().to_bytes(),
        min_ratchet::StateFingerprint {
            epoch: 1,
            fingerprint: [0x5C; 16],
        },
    );
    let mut lp = genuine_classic_lp(&built.lr, &responder);
    let signalling = lp.signalling.expect("the genuine LP carries signalling");
    lp.signature = responder.sign(&crate::link::restore::refused_proof_signed_data(
        &lp.link_id,
        &lp.responder_x25519_pub,
        &responder.public().sign_pub_bytes(),
        &signalling,
    ));
    let transit = LinkTransit {
        via: 7u8,
        dest_hash: RESPONDER_DEST,
    };
    assert!(matches!(
        relay_link_proof(&lp, Some(&transit), Some(&responder.public())),
        LinkProofRelay::Send { .. }
    ));
    assert!(
        crate::link::initiator::complete_refused_restore_link(&built.pending, &lp).is_some(),
        "the restore initiator reads the refusal"
    );
    assert!(
        crate::link::initiator::complete_initiated_link(&built.pending, &lp).is_none(),
        "a refusal must not pass as a plain proof: that initiator would resume"
    );
    let plain = genuine_classic_lp(&built.lr, &responder);
    assert!(
        crate::link::initiator::complete_refused_restore_link(&built.pending, &plain).is_none(),
        "a plain proof (a match) must not read as a refusal"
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
    let (lp, _) = crate::pq_link::respond_pq_link(&built.lr, &responder, min_packet::RNS_MTU)
        .expect("respond");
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

/// A table with the path to the announce's author, set up by the normal announce intake.
fn table_with_path(announce: &AnnouncePacket) -> min_path::PathTable {
    let mut t = min_path::PathTable::new();
    let pub_id = announce.verify(None).expect("the test card is valid");
    t.record(announce, pub_id);
    t
}

/// The core of F15: a node that is not the addressee itself returns the path from its table.
/// The answer is a re-emission of the STORED announce: `hops + 1`, marked relayed,
/// the author's signature untouched.
#[test]
fn path_answer_reemits_the_cached_card() {
    let card = fake_announce(2);
    let table = table_with_path(&card);

    let PathAnswer::Send(wire) = path_answer_from_table(table.get(&card.destination_hash), false)
    else {
        panic!("path known ⇒ must answer");
    };
    let answer = AnnouncePacket::from_bytes(&wire).expect("the response parses");
    assert_eq!(answer.destination_hash, card.destination_hash);
    assert_eq!(answer.hops, 3, "re-emission = one more hop");
    assert!(answer.relayed);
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

    let PathAnswer::Send(wire) = path_answer_from_table(table.get(&card.destination_hash), false)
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
    assert!(matches!(
        path_answer_from_table(None, false),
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
            app_data: Vec::new(),
            last_seen: Instant::now(),
            announce_wire: None,
        },
    );
    assert!(matches!(
        path_answer_from_table(table.get(&card.destination_hash), false),
        PathAnswer::NoCachedAnnounce
    ));
}

/// The asker is the one THROUGH whom our path to the target lies. Answering him with our
/// path would be telling him about himself (RNS `Transport.py:2947`).
///
/// TASK-625 AC#2: the next hop is the neighbour the card came from, as the
/// node saw it — no frame names it any more. The rule now also holds for a
/// request the neighbour sent itself (`hops` 0), which the old field-based
/// check let through: such a request carried no `transport_id`.
#[test]
fn a_path_request_from_our_next_hop_is_passed_on() {
    let card = fake_announce(1);
    let table = table_with_path(&card);
    let dest = card.destination_hash;
    let (via, other) = (7u8, 8u8);
    let mut relay: RelayState<u8> = RelayState::new();
    let t0 = Instant::now();
    assert!(!relay.next_hop_is(&dest, &via), "nothing noted yet");
    relay.note_next_hop(dest, via, t0);

    assert!(matches!(
        path_answer_from_table(table.get(&dest), relay.next_hop_is(&dest, &via)),
        PathAnswer::RequestorIsNextHop
    ));
    assert!(
        matches!(
            path_answer_from_table(table.get(&dest), relay.next_hop_is(&dest, &other)),
            PathAnswer::Send(_)
        ),
        "control: another neighbour gets the answer"
    );
    relay.note_next_hop(dest, other, t0);
    assert!(
        !relay.next_hop_is(&dest, &via),
        "a newer card from another neighbour moves the next hop"
    );
}

/// TASK-625: the next-hop memory is bounded by the path table's cap; the
/// oldest is forgotten first.
#[test]
fn next_hops_are_bounded() {
    let mut relay: RelayState<u8> = RelayState::new();
    let t0 = Instant::now();
    for i in 0..=crate::relay::NEXT_HOPS_MAX {
        let mut dest = [0u8; ADDRESS_LEN];
        dest[..8].copy_from_slice(&(i as u64).to_be_bytes());
        relay.note_next_hop(dest, 1, t0 + std::time::Duration::from_millis(i as u64));
    }
    assert!(
        !relay.next_hop_is(&[0u8; ADDRESS_LEN], &1),
        "the oldest went"
    );
    let mut newest = [0u8; ADDRESS_LEN];
    newest[..8].copy_from_slice(&(crate::relay::NEXT_HOPS_MAX as u64).to_be_bytes());
    assert!(relay.next_hop_is(&newest, &1));
}

/// A stored announce at the hop ceiling: nothing to re-emit, otherwise we
/// would ourselves create a packet beyond the counter.
#[test]
fn path_answer_refuses_at_hop_limit() {
    let card = fake_announce(MAX_HOPS);
    let table = table_with_path(&card);
    assert!(matches!(
        path_answer_from_table(table.get(&card.destination_hash), false),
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
    let PathAnswer::Send(wire) = path_answer_from_table(table.get(&card.destination_hash), false)
    else {
        panic!("path known");
    };

    // The neighbour has already seen this announce at a distance of 1 hop.
    let mut dedup = PacketDedup::new(ANNOUNCE_RELAY_MEMORY_TTL);
    let t0 = Instant::now();
    let seen = prepare_relayed_announce(&card).unwrap();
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
            relay_announce(&answer, None, &mut dedup, t0),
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
    let relayed = prepare_relayed_announce(&card).expect("hops within bounds");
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

// ---- TASK-376: DiscoveryPathRequests ----

const T1: [u8; ADDRESS_LEN] = [0xB1; ADDRESS_LEN];

/// A request as a relay keeps it: the bytes stand for the target here.
fn wire_of(n: u8) -> Vec<u8> {
    vec![n; 4]
}

/// The card for the target goes to the neighbour that asked, once.
#[test]
fn a_waiting_path_request_is_answered_once() {
    let mut d: DiscoveryPathRequests<u8> = DiscoveryPathRequests::new();
    let t0 = Instant::now();
    d.record(T1, 10, wire_of(1), t0);
    assert_eq!(d.take(&T1, t0 + Duration::from_millis(50)), vec![10]);
    assert!(d.take(&T1, t0 + Duration::from_millis(60)).is_empty());
}

/// TASK-610: an answer is not relayed, so every neighbour that asked for
/// the target waits for it, the first of them first, up to
/// [`DISCOVERY_ASKERS_PER_TARGET`]; one that asks twice waits once.
#[test]
fn every_neighbour_that_asked_waits_for_the_answer() {
    let mut d: DiscoveryPathRequests<u8> = DiscoveryPathRequests::new();
    let t0 = Instant::now();
    d.record(T1, 10, wire_of(1), t0);
    d.record(T1, 20, wire_of(1), t0 + Duration::from_secs(1));
    d.record(T1, 10, wire_of(1), t0 + Duration::from_secs(2));
    for extra in 0..DISCOVERY_ASKERS_PER_TARGET as u8 {
        d.record(T1, 30 + extra, wire_of(1), t0 + Duration::from_secs(3));
    }
    let waiting = d.take(&T1, t0 + Duration::from_secs(4));
    assert_eq!(waiting.len(), DISCOVERY_ASKERS_PER_TARGET);
    assert_eq!(waiting[..2], [10, 20]);
}

/// Past [`DISCOVERY_PATH_REQUEST_TTL`] nobody waits any more.
#[test]
fn a_waiting_path_request_expires() {
    let mut d: DiscoveryPathRequests<u8> = DiscoveryPathRequests::new();
    let t0 = Instant::now();
    d.record(T1, 10, wire_of(1), t0);
    let late = t0 + DISCOVERY_PATH_REQUEST_TTL + Duration::from_millis(1);
    assert!(d.take(&T1, late).is_empty());
}

/// TASK-610: a seeker that asks again keeps its request alive at the relay,
/// and the relay retells the newest request it passed on.
#[test]
fn a_repeated_path_request_renews_its_term() {
    let mut d: DiscoveryPathRequests<u8> = DiscoveryPathRequests::new();
    let t0 = Instant::now();
    d.record(T1, 10, wire_of(1), t0);
    let again = t0 + DISCOVERY_PATH_REQUEST_TTL - Duration::from_secs(1);
    d.record(T1, 10, wire_of(2), again);
    let later = t0 + DISCOVERY_PATH_REQUEST_TTL + Duration::from_secs(1);
    assert_eq!(d.live_for(&99, later, 8), vec![wire_of(2)]);
    assert_eq!(d.take(&T1, later), vec![10]);
}

/// A flood of requests for made-up targets stays under the cap, and the
/// oldest entry is the one that goes.
#[test]
fn waiting_path_requests_are_bounded_by_cap() {
    let cap = DISCOVERY_PATH_REQUEST_CAP;
    let mut d: DiscoveryPathRequests<u8> = DiscoveryPathRequests::with_caps(cap, cap);
    let t0 = Instant::now();
    for i in 0..(cap + 100) {
        d.record(
            nth_target(i),
            1,
            wire_of(0),
            t0 + Duration::from_micros(i as u64),
        );
    }
    assert_eq!(d.len(), cap);
    let now = t0 + Duration::from_secs(1);
    assert!(d.take(&nth_target(0), now).is_empty(), "the oldest went");
    assert_eq!(d.take(&nth_target(cap + 99), now), vec![1]);
}

fn nth_target(i: usize) -> [u8; ADDRESS_LEN] {
    let mut key = [0u8; ADDRESS_LEN];
    key[..8].copy_from_slice(&(i as u64).to_be_bytes());
    key
}

/// TASK-610: a neighbour that asks for more targets than its share pushes
/// out its own oldest request, not another neighbour's.
#[test]
fn one_neighbour_cannot_push_out_the_requests_of_another() {
    let mut d: DiscoveryPathRequests<u8> = DiscoveryPathRequests::new();
    let t0 = Instant::now();
    d.record(T1, 10, wire_of(1), t0);
    for i in 0..(DISCOVERY_PER_NEIGHBOUR_CAP + 50) {
        let at = t0 + Duration::from_millis(1 + i as u64);
        d.record(nth_target(i), 66, wire_of(0), at);
    }
    assert_eq!(d.len(), DISCOVERY_PER_NEIGHBOUR_CAP + 1);
    let now = t0 + Duration::from_secs(5);
    assert!(
        d.take(&nth_target(0), now).is_empty(),
        "its own oldest went"
    );
    assert_eq!(d.take(&T1, now), vec![10], "the other neighbour's stays");
    // A slot freed by an answer is the neighbour's again.
    d.record(nth_target(9_000), 66, wire_of(0), now);
    assert_eq!(d.len(), DISCOVERY_PER_NEIGHBOUR_CAP);
}

/// TASK-610: a neighbour that connects is told the live requests, the
/// freshest first and no more than the limit; not its own, not expired ones.
#[test]
fn a_new_neighbour_is_told_the_live_requests() {
    let mut d: DiscoveryPathRequests<u8> = DiscoveryPathRequests::new();
    let t0 = Instant::now();
    let expired = [0xC0; ADDRESS_LEN];
    d.record(expired, 10, wire_of(9), t0);
    let t1 = t0 + DISCOVERY_PATH_REQUEST_TTL;
    for n in 1..=4u8 {
        d.record(
            [n; ADDRESS_LEN],
            10,
            wire_of(n),
            t1 + Duration::from_secs(n.into()),
        );
    }
    d.record(
        [5; ADDRESS_LEN],
        77,
        wire_of(5),
        t1 + Duration::from_secs(5),
    );
    let now = t1 + Duration::from_secs(6);
    assert_eq!(
        d.live_for(&77, now, 3),
        vec![wire_of(4), wire_of(3), wire_of(2)]
    );
    assert_eq!(d.live_for(&10, now, 8), vec![wire_of(5)]);
}

/// TASK-610: the retelling is queued once per neighbour, bounded per
/// connection, and a neighbour that is gone is told nothing.
#[test]
fn a_retelling_is_bounded_and_follows_the_neighbour() {
    let mut r: RelayState<u8> = RelayState::new();
    let t0 = Instant::now();
    for i in 0..(DISCOVERY_RETELL_PER_CONNECTION + 8) {
        r.discovery.record(nth_target(i), 10, wire_of(0), t0);
    }
    r.retell_to(20, t0);
    assert_eq!(r.retell_pending(), DISCOVERY_RETELL_PER_CONNECTION);
    r.retell_to(20, t0);
    assert_eq!(
        r.retell_pending(),
        DISCOVERY_RETELL_PER_CONNECTION,
        "a flap"
    );
    r.retell_to(10, t0);
    assert_eq!(
        r.retell_pending(),
        DISCOVERY_RETELL_PER_CONNECTION,
        "the asker is not told its own requests"
    );
    assert_eq!(r.next_retell().map(|(to, _)| to), Some(20));
    r.forget_neighbour(&20);
    assert!(r.next_retell().is_none());
}

/// TASK-610: neighbours take turns, freshest request first for each, so a
/// row of connections cannot hold another neighbour's retelling back; past
/// [`DISCOVERY_RETELL_NEIGHBOURS`] a newcomer is not queued.
#[test]
fn retellings_take_turns_between_neighbours() {
    let mut r: RelayState<u8> = RelayState::new();
    let t0 = Instant::now();
    r.discovery.record([1; ADDRESS_LEN], 10, wire_of(1), t0);
    r.discovery.record(
        [2; ADDRESS_LEN],
        10,
        wire_of(2),
        t0 + Duration::from_secs(1),
    );
    let now = t0 + Duration::from_secs(2);
    r.retell_to(20, now);
    r.retell_to(21, now);
    let order: Vec<_> = std::iter::from_fn(|| r.next_retell()).collect();
    assert_eq!(
        order,
        vec![
            (20, wire_of(2)),
            (21, wire_of(2)),
            (20, wire_of(1)),
            (21, wire_of(1))
        ]
    );
    for n in 0..(DISCOVERY_RETELL_NEIGHBOURS as u8 + 3) {
        r.retell_to(100 + n, now);
    }
    assert_eq!(r.retell_pending(), 2 * DISCOVERY_RETELL_NEIGHBOURS);
}

/// TASK-487: what this node is the end of, as a fixed set.
struct Ends {
    addresses: Vec<[u8; ADDRESS_LEN]>,
    links: Vec<[u8; min_packet::LINK_ID_LEN]>,
}

impl OwnEnds for Ends {
    fn is_our_address(&self, dest: &[u8; ADDRESS_LEN]) -> bool {
        self.addresses.contains(dest)
    }
    fn is_our_link(&self, link_id: &[u8; min_packet::LINK_ID_LEN]) -> bool {
        self.links.contains(link_id)
    }
}

/// TASK-487: the relay pass `relay_packet` makes, behind the gate the
/// receive path puts in front of it: the gate, then what the relay state
/// does with a `LinkRequest`, a `LinkProof` and a Link `Data`. `true` =
/// the packet would leave this node.
fn relay_pass(
    r: &mut RelayState<u8>,
    own: &Ends,
    packet: &min_transport::IncomingPacket,
    from: u8,
    now: Instant,
) -> bool {
    use min_transport::IncomingPacket;
    if ends_here(packet, own) {
        return false;
    }
    match packet {
        IncomingPacket::LinkRequest(lr) => {
            matches!(
                r.admit_link_request(lr, from, now),
                LinkRequestRelay::Send { .. }
            )
        }
        IncomingPacket::LinkProof(lp) => {
            let Some(transit) = r.link_table.take(&lp.link_id, now) else {
                return false;
            };
            r.link_paths
                .record(lp.link_id, LinkSide::Responder, from, now);
            transit.via != from
        }
        IncomingPacket::Data(d) => match d.target.as_link() {
            Some(link_id) => r.link_paths.next_hop(link_id, &from, now).is_some(),
            None => true,
        },
        _ => true,
    }
}

/// TASK-487: a `LinkRequest` to our address, our own `LinkRequest` come back
/// round a loop, and the proof and data of our own Link lay no transit and
/// leave no copy. The same packets addressed past us still do (controls).
#[test]
fn relay_ignores_link_traffic_of_our_own_links() {
    use min_transport::IncomingPacket;
    let t0 = Instant::now();
    let to_us = LinkRequest {
        destination_hash: [0xA1; ADDRESS_LEN],
        ..fake_link_request(1)
    };
    // Our own LinkRequest to a peer, heard back from neighbour 2.
    let echo = fake_link_request(2);
    let ours = Ends {
        addresses: vec![to_us.destination_hash],
        links: vec![
            min_packet::compute_link_id(&to_us),
            min_packet::compute_link_id(&echo),
        ],
    };
    let echo_link = min_packet::compute_link_id(&echo);
    let proof = LinkProof {
        link_id: echo_link,
        ..fake_link_proof(1)
    };
    let link_data = DataPacket::new_for_link(echo_link, vec![0xAB; 64], 0x00);
    let single_to_us = DataPacket::new(to_us.destination_hash, vec![0xAB; 64], 0x00);
    let path_to_us = PathRequest {
        target_hash: to_us.destination_hash,
        tag: [7; TAG_LEN],
        hops: 1,
    };
    let scene: [(&str, IncomingPacket, u8); 6] = [
        (
            "LR to our address",
            IncomingPacket::LinkRequest(to_us.clone()),
            1,
        ),
        (
            "our own LR come back",
            IncomingPacket::LinkRequest(echo.clone()),
            2,
        ),
        (
            "LP of our own Link",
            IncomingPacket::LinkProof(proof.clone()),
            1,
        ),
        (
            "Data of our own Link",
            IncomingPacket::Data(link_data.clone()),
            1,
        ),
        (
            "single Data to our address",
            IncomingPacket::Data(single_to_us),
            1,
        ),
        (
            "path request for our address",
            IncomingPacket::PathRequest(path_to_us),
            1,
        ),
    ];
    let mut r: RelayState<u8> = RelayState::new();
    let left: Vec<&str> = scene
        .iter()
        .filter(|(_, packet, from)| relay_pass(&mut r, &ours, packet, *from, t0))
        .map(|(what, _, _)| *what)
        .collect();
    assert!(left.is_empty(), "relayed although it ends here: {left:?}");
    assert!(
        r.link_paths.is_empty(),
        "a transit path was laid for our own Link"
    );
    assert!(
        r.link_table.is_empty(),
        "an LP return path was laid for our own Link"
    );

    // Controls: the same Link traffic of a node past us is relayed.
    let past = Ends {
        addresses: vec![],
        links: vec![],
    };
    let mut r: RelayState<u8> = RelayState::new();
    assert!(
        relay_pass(&mut r, &past, &IncomingPacket::LinkRequest(echo), 2, t0),
        "control: LR"
    );
    assert!(
        relay_pass(&mut r, &past, &IncomingPacket::LinkProof(proof), 1, t0),
        "control: LP"
    );
    assert!(
        relay_pass(&mut r, &past, &IncomingPacket::Data(link_data), 1, t0),
        "control: Data"
    );
    assert_eq!(r.link_paths.len(), 1, "control: the transit path is laid");
}

/// TASK-488: a BLE neighbour's address is a one-off label of one
/// connection, so after it reconnects (label 1 → label 4) nothing the relay
/// keeps under label 1 can match again. The choice: drop it at the
/// disconnect. Moving it to label 4 would need a tie between the two labels,
/// which the radio deliberately does not give, and guessing it from traffic
/// is the unsigned path takeover TASK-195 closed. So the confirmed Link's
/// initiator slot stays refused, to label 4 as to anyone (the review arm
/// is `a_relabel_does_not_free_the_initiator_slot`): the initiator raises
/// a new Link, and that one passes. The answers waiting for label 1 are
/// not sent into a gone connection.
#[test]
fn link_path_survives_or_drops_on_ble_relabel() {
    const GONE: u8 = 1;
    const RESPONDER: u8 = 7;
    const NEW_LABEL: u8 = 4;
    let mut r: RelayState<u8> = RelayState::new();
    let t0 = Instant::now();
    let lr = fake_link_request(2);
    let link_id = min_packet::compute_link_id(&lr);
    r.admit_link_request(&lr, GONE, t0);
    pass_link_proof(&mut r, link_id, RESPONDER, t0 + Duration::from_millis(3));
    // A second Link through two other neighbours: the control that stays.
    let other = LinkRequest {
        destination_hash: [0x12; ADDRESS_LEN],
        ..fake_link_request(2)
    };
    let other_id = min_packet::compute_link_id(&other);
    r.admit_link_request(&other, 5, t0);
    pass_link_proof(&mut r, other_id, 6, t0 + Duration::from_millis(3));
    // Answers waiting for the gone label: a proof's and a path's.
    let proof_key = [0x31; TRUNCATED_HASH_LEN];
    r.reverse_table.record(
        proof_key,
        ProofTransit {
            via: GONE,
            dest_hash: [0x32; ADDRESS_LEN],
        },
        t0,
    );
    let target = [0x33; ADDRESS_LEN];
    r.discovery.record(target, GONE, Vec::new(), t0);

    r.forget_neighbour(&GONE);

    let t1 = t0 + crate::node::RATCHET_LR_RETRANSMIT_BASE;
    assert_eq!(
        r.link_paths.next_hop(&link_id, &RESPONDER, t1),
        None,
        "the responder's traffic still goes to the gone label"
    );
    assert!(
        r.reverse_table.peek(&proof_key, t0).is_none(),
        "a proof would go to the gone label"
    );
    assert!(
        r.discovery.take(&target, t0).is_empty(),
        "a path answer would go to the gone label"
    );
    assert!(
        !matches!(
            r.admit_link_request(&lr, NEW_LABEL, t1),
            LinkRequestRelay::Send { .. }
        ),
        "the confirmed Link's initiator slot went to another label"
    );
    // The initiator's new Link through its new label passes.
    let fresh = LinkRequest {
        initiator_x25519_pub: [0x23; 32],
        ..fake_link_request(2)
    };
    assert!(
        matches!(
            r.admit_link_request(&fresh, NEW_LABEL, t1),
            LinkRequestRelay::Send { .. }
        ),
        "a new Link through the new label is refused"
    );
    assert_eq!(
        r.link_paths.next_hop(&other_id, &6, t1),
        Some(5),
        "control: a Link through other neighbours is kept"
    );
}

/// TASK-488 security review: losing one side's label must not free the
/// initiator slot TASK-195 froze. `link_id` is public to anyone who heard
/// the LR, so a replay of that LR from another label would otherwise become
/// the initiator side, and a replayed (genuinely signed) LP would complete
/// a path through the replayer. Two arms: the responder's label goes, and
/// the initiator's label goes; in both the same LR from a third label is
/// refused, and in the first the initiator keeps its side.
#[test]
fn a_relabel_does_not_free_the_initiator_slot() {
    const INITIATOR: u8 = 1;
    const RESPONDER: u8 = 7;
    const REPLAYER: u8 = 9;
    let lr = fake_link_request(2);
    let link_id = min_packet::compute_link_id(&lr);
    let mut refused = Vec::new();
    for gone in [RESPONDER, INITIATOR] {
        let mut r: RelayState<u8> = RelayState::new();
        let t0 = Instant::now();
        r.admit_link_request(&lr, INITIATOR, t0);
        pass_link_proof(&mut r, link_id, RESPONDER, t0 + Duration::from_millis(3));

        r.forget_neighbour(&gone);

        let t1 = t0 + Duration::from_secs(1);
        let replay = r.admit_link_request(&lr, REPLAYER, t1);
        if matches!(replay, LinkRequestRelay::Send { .. })
            || !r.link_paths.refuses_initiator(&link_id, &REPLAYER, t1)
        {
            refused.push(gone);
        }
        if gone == RESPONDER {
            assert!(
                !r.link_paths.refuses_initiator(&link_id, &INITIATOR, t1),
                "the initiator lost its side when the responder's label went"
            );
        }
    }
    assert!(
        refused.is_empty(),
        "a replayed LR took the initiator slot after label {refused:?} went (1 = initiator, 7 = responder)"
    );
}

/// TASK-600: a relay's view of one rendezvous address of a pair: the key it
/// answers with and the address, which is the key's hash.
fn rendezvous_scene() -> (crate::clock::Clock, PrivateIdentity, [u8; ADDRESS_LEN]) {
    let clock = crate::clock::Clock::virtual_paused(3_600_000 * 500 + 17_000);
    let secret = [7u8; min_crypto::rendezvous::RENDEZVOUS_SECRET_LEN];
    let listener = [0xB2; ADDRESS_LEN];
    let period = min_crypto::rendezvous::rendezvous_period(clock.unix_secs());
    let key = min_crypto::rendezvous::rendezvous_key(&secret, &listener, period);
    let addr = min_crypto::rendezvous::rendezvous_addr(&secret, &listener, period);
    (clock, key, addr)
}

const DELIVERY_NAME: [u8; min_identity::NAME_HASH_LEN] = [0x4E; min_identity::NAME_HASH_LEN];

/// TASK-600 AC#2. A relay that never heard the listener's announce learns
/// the key of a rendezvous address from the path answer passing through,
/// and checks the `LinkProof` with it: the proof signed by that key goes on,
/// the same proof signed by the listener's permanent key is a forgery.
/// Control: without the path answer the relay knows no responder at all.
#[tokio::test(start_paused = true)]
async fn relay_verifies_link_proof_by_path_answer_key() {
    let (clock, key, addr) = rendezvous_scene();
    let mut table = min_path::PathTable::new();
    let built = crate::link::initiator::build_direct_link_request(addr, key.public_bytes());
    let transit = LinkTransit {
        via: 7u8,
        dest_hash: addr,
    };
    let responder =
        |table: &min_path::PathTable| table.get(&addr).map(|e| e.public_identity.clone());
    let lp = genuine_classic_lp(&built.lr, &key);
    assert!(
        matches!(
            relay_link_proof(&lp, Some(&transit), responder(&table).as_ref()),
            LinkProofRelay::UnknownResponder
        ),
        "control: no path answer, no responder key"
    );

    let answer = crate::handlers::build_rendezvous_path_response(
        &key,
        addr,
        DELIVERY_NAME,
        clock.unix_secs(),
    );
    crate::handlers::handle_incoming_announce(clock, &answer, &mut table, None)
        .expect("the path answer is recorded");
    assert!(matches!(
        relay_link_proof(&lp, Some(&transit), responder(&table).as_ref()),
        LinkProofRelay::Send { .. }
    ));
    let permanent = PrivateIdentity::generate();
    let by_permanent = genuine_classic_lp(&built.lr, &permanent);
    assert!(matches!(
        relay_link_proof(&by_permanent, Some(&transit), responder(&table).as_ref()),
        LinkProofRelay::Unverified
    ));
}

/// TASK-600: whoever overheard a path request for a rendezvous address and
/// answered first with a key of its own does not hold the address: the
/// address is the hash of the true key, so the true answer takes the slot
/// and the forger's next answer is refused. Control: on an address that is
/// not the hash of the later key, the first key seen keeps the slot, as it
/// does for every announce.
#[tokio::test(start_paused = true)]
async fn a_forged_answer_does_not_hold_a_rendezvous_address() {
    let (clock, key, addr) = rendezvous_scene();
    let store = min_store::Store::open_in_memory().unwrap();
    let mut table = min_path::PathTable::new();
    let stranger = PrivateIdentity::generate();
    let forged = crate::handlers::build_rendezvous_path_response(
        &stranger,
        addr,
        DELIVERY_NAME,
        clock.unix_secs(),
    );
    let genuine = crate::handlers::build_rendezvous_path_response(
        &key,
        addr,
        DELIVERY_NAME,
        clock.unix_secs(),
    );
    let held = |table: &min_path::PathTable| table.get(&addr).map(|e| e.public_identity.to_bytes());

    crate::handlers::handle_incoming_announce(clock, &forged, &mut table, Some(&store))
        .expect("scene: the forged answer is a valid announce of its own key");
    assert_eq!(held(&table), Some(stranger.public_bytes()));
    crate::handlers::handle_incoming_announce(clock, &genuine, &mut table, Some(&store))
        .expect("the true answer takes the slot");
    assert_eq!(held(&table), Some(key.public_bytes()));
    assert!(
        crate::handlers::handle_incoming_announce(clock, &forged, &mut table, Some(&store))
            .is_none(),
        "the forger's next answer is refused"
    );
    assert_eq!(held(&table), Some(key.public_bytes()));
    assert!(
        store.known_dest_get(addr).unwrap().is_none(),
        "a rendezvous address is not written to disk"
    );

    let other = [0x77; ADDRESS_LEN];
    let first = crate::handlers::build_rendezvous_path_response(
        &stranger,
        other,
        DELIVERY_NAME,
        clock.unix_secs(),
    );
    let later = crate::handlers::build_rendezvous_path_response(
        &key,
        other,
        DELIVERY_NAME,
        clock.unix_secs(),
    );
    crate::handlers::handle_incoming_announce(clock, &first, &mut table, Some(&store))
        .expect("scene: the first answer for the other address");
    assert!(
        crate::handlers::handle_incoming_announce(clock, &later, &mut table, Some(&store))
            .is_none(),
        "control: without the hash the first key holds"
    );
}

/// TASK-600: a path to a rendezvous address lives one period, a path to an
/// identity's address the full TTL; a relay answers a foreign path request
/// from its table no longer than that.
#[tokio::test(start_paused = true)]
async fn a_rendezvous_path_lives_one_period() {
    let (clock, key, addr) = rendezvous_scene();
    let mut table = min_path::PathTable::new();
    let answer = crate::handlers::build_rendezvous_path_response(
        &key,
        addr,
        DELIVERY_NAME,
        clock.unix_secs(),
    );
    crate::handlers::handle_incoming_announce(clock, &answer, &mut table, None)
        .expect("the path answer is recorded");
    let card = fake_announce(1);
    crate::handlers::handle_incoming_announce(clock, &card, &mut table, None)
        .expect("the card is recorded");
    let ttl = min_path::DEFAULT_PATH_TTL;
    let gc = |table: &mut min_path::PathTable, after: Duration| {
        table.gc_with(clock.now() + after, |dest, entry| {
            crate::rendezvous::path_ttl(dest, entry, ttl)
        })
    };
    assert_eq!(gc(&mut table, crate::rendezvous::RENDEZVOUS_PATH_TTL), 0);
    assert_eq!(
        gc(
            &mut table,
            crate::rendezvous::RENDEZVOUS_PATH_TTL + Duration::from_secs(1)
        ),
        1
    );
    assert!(table.get(&addr).is_none(), "the rendezvous path is gone");
    assert!(
        table.get(&card.destination_hash).is_some(),
        "control: the card's path stays"
    );
}

/// TASK-743: test addresses lie on BLE when odd, on TCP when even.
impl OnInterface for u8 {
    fn interface(&self) -> min_transport::InterfaceKind {
        if self % 2 == 1 {
            min_transport::InterfaceKind::Ble
        } else {
            min_transport::InterfaceKind::Tcp
        }
    }
}

/// TASK-743: an address that carried an identity's own announce is left
/// out of that identity's announces; a claim ties two addresses only when
/// they share it, and goes with its address.
#[test]
fn an_own_announce_claims_its_address_for_its_identity() {
    let mut aliases: NeighbourAliases<u8> = NeighbourAliases::default();
    let t0 = Instant::now();
    let (ble, tcp, other) = (1u8, 2u8, 3u8);
    let (a, b) = ([0xA1; 64], [0xB2; 64]);
    aliases.note_own_announce(a, ble, t0);
    assert!(aliases.others(&ble).is_empty(), "one address ties nothing");
    aliases.note_own_announce(a, tcp, t0);
    aliases.note_own_announce(b, other, t0);
    let mut of_a = aliases.addresses_of(&a);
    of_a.sort_unstable();
    assert_eq!(of_a, vec![ble, tcp]);
    assert_eq!(aliases.others(&ble), vec![tcp]);
    assert!(aliases.same(&ble, &tcp));
    assert!(!aliases.same(&ble, &other), "control: another identity");
    aliases.forget(&tcp);
    assert!(aliases.others(&ble).is_empty(), "a gone address is untied");
}

/// TASK-743 security review: a replayer that claims two identities is tied
/// to each, and the two honest addresses stay apart.
#[test]
fn a_claim_never_ties_through_a_third_address() {
    let mut aliases: NeighbourAliases<u8> = NeighbourAliases::default();
    let t0 = Instant::now();
    let (honest_a, honest_b, replayer) = (1u8, 2u8, 3u8);
    let (a, b) = ([0xA1; 64], [0xB2; 64]);
    aliases.note_own_announce(a, honest_a, t0);
    aliases.note_own_announce(b, honest_b, t0);
    aliases.note_own_announce(a, replayer, t0);
    aliases.note_own_announce(b, replayer, t0);
    assert!(!aliases.same(&honest_a, &honest_b));
    assert!(!aliases.addresses_of(&a).contains(&honest_b));
}

/// TASK-743 security review: an identity claimed by two addresses on one
/// interface ties nothing; a neighbour holds one address per interface.
#[test]
fn a_contested_claim_ties_nothing() {
    let mut aliases: NeighbourAliases<u8> = NeighbourAliases::default();
    let t0 = Instant::now();
    let (ble, tcp, replayer_tcp) = (1u8, 2u8, 4u8);
    let a = [0xA1; 64];
    aliases.note_own_announce(a, ble, t0);
    aliases.note_own_announce(a, tcp, t0);
    assert!(aliases.same(&ble, &tcp), "a dual neighbour");
    aliases.note_own_announce(a, replayer_tcp, t0);
    assert!(!aliases.same(&ble, &tcp), "contested");
    assert!(!aliases.same(&ble, &replayer_tcp), "contested");
    assert!(!aliases.same(&tcp, &replayer_tcp), "one interface");
}

/// TASK-743: a claim expires, and an address holds a bounded number.
#[test]
fn claims_expire_and_are_bounded() {
    let mut aliases: NeighbourAliases<u8> = NeighbourAliases::default();
    let t0 = Instant::now();
    aliases.note_own_announce([1; 64], 1, t0);
    aliases.note_own_announce([2; 64], 2, t0 + NEIGHBOUR_CLAIM_TTL * 2);
    assert!(aliases.addresses_of(&[1; 64]).is_empty(), "expired");
    for i in 0..=NEIGHBOUR_CLAIMS_PER_ADDR as u8 {
        aliases.note_own_announce([10 + i; 64], 9, t0 + NEIGHBOUR_CLAIM_TTL * 2);
    }
    assert!(
        aliases.addresses_of(&[10; 64]).is_empty(),
        "the oldest claim went"
    );
    assert_eq!(
        aliases.addresses_of(&[10 + NEIGHBOUR_CLAIMS_PER_ADDR as u8; 64]),
        vec![9]
    );
}

/// TASK-743 AC#2: a path request from our next hop's other interface is
/// not answered with that neighbour's own path.
#[test]
fn a_path_request_from_our_next_hops_other_interface_is_not_answered() {
    let card = fake_announce(1);
    let dest = card.destination_hash;
    let (ble, tcp, other) = (7u8, 8u8, 9u8);
    let mut relay: RelayState<u8> = RelayState::new();
    let t0 = Instant::now();
    relay.note_next_hop(dest, ble, t0);
    assert!(!relay.next_hop_is(&dest, &tcp), "untied: another neighbour");
    relay.aliases.note_own_announce([5; 64], ble, t0);
    relay.aliases.note_own_announce([5; 64], tcp, t0);
    assert!(relay.next_hop_is(&dest, &tcp));
    assert!(!relay.next_hop_is(&dest, &other), "control");
}
