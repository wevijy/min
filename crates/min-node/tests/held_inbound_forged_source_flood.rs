#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `HELD-INBOUND-KEYED-ON-UNVERIFIED-SOURCE` — a red-green pair.
//!
//! The entry was filed with the label `UNCONFIRMED`: 'filling the map by one arm was
//! not ruled out by a run'. Here it is ruled out, and by two arms, because the
//! claims in the entry are two, and they are independent.
//!
//! 1. **Reachability.** The key of the held map is `lxmf.source_hash` from the
//!    wire, whose signature could not be verified. So the key is chosen by the
//!    sender. The arm feeds `MAX_HELD_SENDERS` packets with ONE attacker key,
//!    substituting only these 24 bytes in each — the signature is not even recomputed,
//!    nobody checks it on this path — and counts how many DIFFERENT map keys came out.
//!    Execution evidence:
//!    each packet must return `needs_bundle`, and the key must match
//!    exactly what the attacker wrote.
//! 2. **Effect.** A map occupied by such a flow refuses an honest
//!    sender whose card we heard. Before the fix — `RefusedSenders`
//!    (measured: 64 squatters ⇒ refusal), after — `Held`.
//!
//! The boundary is named: a sender whose address is entirely UNKNOWN to us is not
//! protected by this fix and cannot be protected — nothing distinguishes it from an anonymous one.
//! The third arm reads exactly this second outcome, so that 'green' is not read
//! as wider than it is.

mod common;

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::handlers::handle_incoming_data_paired;
use min_node::held_inbound::{
    sender_knowledge, HeldInbound, HoldOutcome, SenderKnowledge, MAX_HELD_PER_SENDER,
    MAX_HELD_SENDERS, MAX_HELD_UNKNOWN_SENDERS,
};
use min_node::nonce_cache::NonceTracker;
use min_node::propagation::PropagationGate;
use min_node::Clock;
use min_path::PathTable;

fn no_stamp_gate() -> PropagationGate {
    PropagationGate::from_config(&min_node::config::PropagationConfig {
        enforce_stamps: false,
        ..Default::default()
    })
}

/// Wire with a SUBSTITUTED `source_hash`. The signature is deliberately not recomputed:
/// nobody checks it on this path (the sender is unknown), and the cost of
/// the forgery to the attacker is exactly zero — this is the subject of the entry.
fn wire_claiming_source(
    att: &PrivateIdentity,
    dest: [u8; ADDRESS_LEN],
    claimed: [u8; ADDRESS_LEN],
    body: &[u8],
) -> Vec<u8> {
    let mut wire = min_lxmf::build(att, dest, 1700.0, body);
    let src_at = min_lxmf::DESTINATION_LEN;
    wire[src_at..src_at + ADDRESS_LEN].copy_from_slice(&claimed);
    wire
}

/// The address of squatter number `i`. They differ only in the bytes
/// the attacker writes themselves.
fn squatter(i: usize) -> [u8; ADDRESS_LEN] {
    let mut a = [0u8; ADDRESS_LEN];
    a[0] = i as u8;
    a[1] = 0xAB;
    a
}

/// Reachability: one attacker key yields `MAX_HELD_SENDERS` different
/// map keys, and each of them is exactly what the attacker wrote in the packet.
#[test]
fn one_attacker_key_reaches_the_map_with_as_many_keys_as_it_writes() {
    let me = PrivateIdentity::generate();
    let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let store = min_store::Store::open_in_memory().unwrap();
    let att = PrivateIdentity::generate();
    let table = PathTable::new();
    let gate = no_stamp_gate();
    let mut nonce = NonceTracker::new();

    let mut keys = std::collections::HashSet::new();
    for i in 0..MAX_HELD_SENDERS {
        let claimed = squatter(i);
        let wire = wire_claiming_source(&att, my_lxmf.hash, claimed, b"squat");
        // Since TASK-170 §8 a single packet opens only under a pair whose
        // sender is the claimed source. The scene grants one per claimed
        // address, so the arm measures the map key against the strongest
        // attacker this path can meet.
        let mut pairs = common::scene_inbound_pairs(&me, &[claimed]);
        let data = common::seal_under_scene_pair(&me.public(), &claimed, &wire);
        let out = handle_incoming_data_paired(
            Clock::real(),
            &data,
            &me,
            &my_lxmf.hash,
            None,
            &table,
            Some(&store),
            true,
            &gate,
            &mut nonce,
            Some(&mut pairs),
        );
        let (key, _) = out
            .needs_bundle
            .expect("an unverifiable sender must be marked for holding");
        assert_eq!(
            key, claimed,
            "the map key is exactly what the attacker wrote"
        );
        keys.insert(key);
    }
    println!(
        "MEASURE различных ключей карты от ОДНОГО ключа атакующего: {} \
         (пакетов подано {MAX_HELD_SENDERS}, подпись не пересчитывалась ни разу)",
        keys.len()
    );
    assert_eq!(
        keys.len(),
        MAX_HELD_SENDERS,
        "proof of execution: all keys are distinct, the flood is enough to fill the map"
    );
}

/// Effect: the flow of forged `source_hash` values no longer eats the slots of those whose
/// card we heard.
///
/// BEFORE the fix the same run gave `RefusedSenders` — the map was one for everyone.
#[test]
fn a_flood_of_forged_sources_no_longer_starves_a_sender_whose_card_we_heard() {
    let mut held = HeldInbound::default();
    let now = tokio::time::Instant::now();

    let mut squatted = 0usize;
    let mut refused = 0usize;
    for i in 0..MAX_HELD_SENDERS {
        match held.hold(squatter(i), vec![0u8; 400], now, SenderKnowledge::Unknown) {
            HoldOutcome::Held => squatted += 1,
            _ => refused += 1,
        }
    }
    // Execution evidence: the flow was run in full, and its outcome is broken down.
    assert_eq!(
        squatted + refused,
        MAX_HELD_SENDERS,
        "the arm submitted the whole flood"
    );
    assert_eq!(
        squatted, MAX_HELD_UNKNOWN_SENDERS,
        "unknown senders get a share of the map, not the whole map"
    );

    let honest = [0xEEu8; ADDRESS_LEN];
    let outcome = held.hold(honest, vec![0u8; 400], now, SenderKnowledge::PathKnown);
    println!(
        "MEASURE сквоттеров легло={squatted} отказано={refused}; \
         честный с известным путём: {outcome:?}"
    );
    assert_eq!(
        outcome,
        HoldOutcome::Held,
        "a flood of forged source_hash values must not eat the slots of those whose card we heard"
    );
}

/// The second outcome, named aloud: a stranger under the flow still loses its
/// message, and this is not an omission but the boundary of the discriminator.
///
/// The arm exists so that the previous green is not read as 'holding is
/// protected': exactly the half that the path distinguishes is protected.
#[test]
fn a_wholly_unknown_stranger_is_still_starved_and_that_is_the_named_limit() {
    let mut held = HeldInbound::default();
    let now = tokio::time::Instant::now();
    for i in 0..MAX_HELD_UNKNOWN_SENDERS {
        assert_eq!(
            held.hold(squatter(i), vec![0u8; 400], now, SenderKnowledge::Unknown),
            HoldOutcome::Held,
            "squatter {i} took a slot from the unknown share"
        );
    }
    let stranger = [0xEEu8; ADDRESS_LEN];
    assert_eq!(
        held.hold(stranger, vec![0u8; 400], now, SenderKnowledge::Unknown),
        HoldOutcome::RefusedSenders,
        "an honest STRANGER under the flood still loses the message — \
         there is no way to tell them apart from an anonymous sender"
    );
}

/// The byte axis is divided the same way as the slot axis.
///
/// Without this arm the previous ones would be bypassed on the Resource leg: `hold`
/// checks the bytes FIRST, and the flow of large bodies would take the whole
/// `MAX_HELD_BYTES` before the 48 slots ran out.
#[test]
fn the_byte_budget_is_split_along_the_same_line() {
    use min_node::held_inbound::{MAX_HELD_BYTES, MAX_HELD_UNKNOWN_BYTES, MAX_HELD_WIRE};
    let mut held = HeldInbound::default();
    let now = tokio::time::Instant::now();

    // A flow of large bodies from unknown senders: 48 senders × 8 messages of 8 KB
    // = 3 MB of requests at a share cap of 768 KB.
    let mut bytes_admitted = 0usize;
    for i in 0..MAX_HELD_UNKNOWN_SENDERS {
        for _ in 0..8 {
            if held.hold(
                squatter(i),
                vec![0u8; MAX_HELD_WIRE],
                now,
                SenderKnowledge::Unknown,
            ) == HoldOutcome::Held
            {
                bytes_admitted += MAX_HELD_WIRE;
            }
        }
    }
    assert_eq!(
        bytes_admitted,
        held.bytes(),
        "the arm's counter matches the map"
    );
    assert!(
        held.bytes() <= MAX_HELD_UNKNOWN_BYTES,
        "unknown senders get a share of the bytes ({} of {MAX_HELD_BYTES})",
        held.bytes()
    );
    println!(
        "MEASURE байт занято неизвестными = {} при доле {MAX_HELD_UNKNOWN_BYTES} \
         и общем потолке {MAX_HELD_BYTES}",
        held.bytes()
    );

    let honest = [0xEEu8; ADDRESS_LEN];
    assert_eq!(
        held.hold(
            honest,
            vec![0u8; MAX_HELD_WIRE],
            now,
            SenderKnowledge::PathKnown
        ),
        HoldOutcome::Held,
        "the rest of the byte budget belongs to those whose card we heard"
    );
}

/// TASK-196: `lxmf.delivery` address of `id`.
fn lxmf_addr(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&id.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
}

/// TASK-196: `table` learns `id` by a core-only (slim) card — the state in
/// which its mail is held: path known, PQ bundle not yet.
fn hear_slim_card(table: &mut PathTable, id: &PrivateIdentity, salt: u8) {
    let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"]).unwrap();
    let core = PublicIdentity::from_bytes(&id.public().to_bytes()).unwrap();
    assert!(!core.is_pq_bound(), "scene: the card must be core-only");
    assert!(
        table.record(
            &min_packet::AnnouncePacket::build(id, &dest, [salt; 10], b""),
            core
        ),
        "scene: the card is accepted"
    );
}

/// TASK-196 red arm: the flood of the first arm, but under addresses whose
/// cards we heard. A path alone used to buy the `PathKnown` share, and the
/// map filled up against the honest first contact.
#[test]
fn a_flood_under_heard_addresses_is_refused_as_forged() {
    let me = PrivateIdentity::generate();
    let my_lxmf = lxmf_addr(&me);
    let att = PrivateIdentity::generate();
    let mut table = PathTable::new();
    let victims: Vec<PrivateIdentity> = (0..MAX_HELD_SENDERS)
        .map(|_| PrivateIdentity::generate())
        .collect();
    for (i, v) in victims.iter().enumerate() {
        hear_slim_card(&mut table, v, i as u8);
    }

    let mut held = HeldInbound::default();
    let now = tokio::time::Instant::now();
    let mut forged = 0usize;
    for v in &victims {
        let wire = wire_claiming_source(&att, my_lxmf, lxmf_addr(v), b"squat");
        let known = sender_knowledge(&table, &lxmf_addr(v), &wire);
        if held.hold(lxmf_addr(v), wire, now, known) == HoldOutcome::RefusedForged {
            forged += 1;
        }
    }
    println!("MEASURE forged under heard addresses: refused {forged} of {MAX_HELD_SENDERS}");
    assert_eq!(forged, MAX_HELD_SENDERS, "every forgery is refused");
    assert_eq!(held.len(), 0, "the flood holds no slot");

    let stranger = PrivateIdentity::generate();
    let wire = min_lxmf::build(&stranger, my_lxmf, 1700.0, b"hello");
    let known = sender_knowledge(&table, &lxmf_addr(&stranger), &wire);
    assert_eq!(known, SenderKnowledge::Unknown);
    assert_eq!(
        held.hold(lxmf_addr(&stranger), wire, now, known),
        HoldOutcome::Held,
        "the honest first contact is not starved"
    );
}

/// TASK-196: eight forgeries under X no longer spend X's queue depth.
#[test]
fn forgeries_under_a_heard_address_do_not_spend_its_depth() {
    let me = PrivateIdentity::generate();
    let my_lxmf = lxmf_addr(&me);
    let att = PrivateIdentity::generate();
    let x = PrivateIdentity::generate();
    let mut table = PathTable::new();
    hear_slim_card(&mut table, &x, 1);

    let mut held = HeldInbound::default();
    let now = tokio::time::Instant::now();
    for _ in 0..MAX_HELD_PER_SENDER {
        let wire = wire_claiming_source(&att, my_lxmf, lxmf_addr(&x), b"forged");
        let known = sender_knowledge(&table, &lxmf_addr(&x), &wire);
        assert_eq!(
            held.hold(lxmf_addr(&x), wire, now, known),
            HoldOutcome::RefusedForged
        );
    }
    for i in 0..MAX_HELD_PER_SENDER {
        let wire = min_lxmf::build(&x, my_lxmf, 1700.0 + i as f64, b"genuine");
        let known = sender_knowledge(&table, &lxmf_addr(&x), &wire);
        assert_eq!(
            held.hold(lxmf_addr(&x), wire, now, known),
            HoldOutcome::Held,
            "X's genuine message {i} is held"
        );
    }
}

/// TASK-196 control: X's own mail under its heard card is `PathKnown`, and a
/// sender without a path stays `Unknown`.
#[test]
fn a_genuine_sender_under_its_heard_card_is_path_known() {
    let me = PrivateIdentity::generate();
    let x = PrivateIdentity::generate();
    let mut table = PathTable::new();
    let wire = min_lxmf::build(&x, lxmf_addr(&me), 1700.0, b"hi");
    assert_eq!(
        sender_knowledge(&table, &lxmf_addr(&x), &wire),
        SenderKnowledge::Unknown
    );
    hear_slim_card(&mut table, &x, 1);
    assert_eq!(
        sender_knowledge(&table, &lxmf_addr(&x), &wire),
        SenderKnowledge::PathKnown
    );
}
