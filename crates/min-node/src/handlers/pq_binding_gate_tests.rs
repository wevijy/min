// SPDX-License-Identifier: Apache-2.0
//! `INBOUND-VERIFIED-DOES-NOT-REQUIRE-PQ-BINDING`: `verified` bypassed
//! the hold gate entirely, and it could be bought without a single PQ byte.
//!
//! `min_lxmf::verify` checks `lxmf_source_hash(pub) == source_hash`, and
//! `PublicIdentity::hash()` for an entry without ML-DSA is computed from the
//! core keys alone. So an address DERIVED from the core-only form of one's own
//! keys is self-consistent: a slim card for it is accepted (the address of a card is
//! not checked against its own keys — `slim_announce_tests`), and an LXMF with this
//! `source_hash` passes `verify`. Then all the verified-gated sinks opened — inbox,
//! sealed spool, the group-meta dispatcher — and we could never reply to such an
//! alias (the binding would fail: `AddressMismatch`).
//! a one-way 'verified' channel inward.
use super::*;
use min_identity::{Destination, PrivateIdentity, PublicIdentity};

/// The LXMF wire header: `dest ‖ src ‖ signature`. In `min-lxmf` it is
/// `pub(crate)`, so it is assembled here from two public constants
/// rather than written as a number.
const LXMF_HEADER_LEN: usize = min_lxmf::DESTINATION_LEN * 2 + min_lxmf::SIGNATURE_LEN;

/// Alias: the address = `lxmf.delivery` of the core-only form of the `att` keys.
/// There is exactly one private key here — the same one — so the signature under such
/// an address verifies, and the address has no PQ half by construction.
fn core_only_alias(att: &PrivateIdentity) -> (PublicIdentity, Destination) {
    let core = att.public().to_bytes();
    let core_only = PublicIdentity::from_bytes(&core[..]).expect("core-only 64B");
    assert!(
        !core_only.is_pq_bound(),
        "scene precondition: the alias must NOT be bound"
    );
    let dest = Destination::single_input(&core_only, "lxmf", &["delivery"]).unwrap();
    (core_only, dest)
}

/// A signed wire whose `source_hash` is replaced with `claimed_source`, and whose
/// signature is **honestly recomputed** with the `att` key — the same technique as
/// `forge_announce_for`: the test must catch the address binding, not a
/// broken signature.
fn wire_claiming_source(
    att: &PrivateIdentity,
    dest: [u8; ADDRESS_LEN],
    claimed_source: [u8; ADDRESS_LEN],
    ts: f64,
    body: &[u8],
) -> Vec<u8> {
    let mut wire = min_lxmf::build(att, dest, ts, body);
    let src_at = min_lxmf::DESTINATION_LEN;
    let sig_at = min_lxmf::DESTINATION_LEN * 2;
    wire[src_at..sig_at].copy_from_slice(&claimed_source);
    let payload = min_lxmf::signed_payload(&wire[LXMF_HEADER_LEN..])
        .expect("payload parses")
        .into_owned();
    let mut hashed_part = Vec::with_capacity(sig_at + payload.len());
    hashed_part.extend_from_slice(&wire[..sig_at]);
    hashed_part.extend_from_slice(&payload);
    let message_hash = min_identity::full_hash(&hashed_part);
    let mut signed_part = hashed_part;
    signed_part.extend_from_slice(&message_hash);
    wire[sig_at..LXMF_HEADER_LEN].copy_from_slice(&att.sign(&signed_part));
    wire
}

/// The whole scene: the alias's card is accepted by the node, and the letter from it
/// is self-consistent. Whether it passes is the subject of the test.
fn feed_alias_message(hold_gate_scene: bool) -> (DataOutcome, PathTable) {
    let clock = Clock::real();
    let store = min_store::Store::open_in_memory().unwrap();
    let me = PrivateIdentity::generate();
    let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();

    let att = PrivateIdentity::generate();
    let (core_only, alias_dest) = core_only_alias(&att);
    // Bound control: the same sender, but at ITS OWN (bound) address,
    // with a full card in the table.
    let bound_dest = Destination::single_input(&att.public(), "lxmf", &["delivery"]).unwrap();

    let mut table = PathTable::new();
    let (source_dest, source_pub) = if hold_gate_scene {
        let announce = min_packet::AnnouncePacket::build(
            &att,
            &alias_dest,
            crate::handlers::past_stamp(0x44),
            b"",
        );
        assert!(
            handle_incoming_announce(clock, &announce, &mut table, Some(&store)).is_some(),
            "a self-consistent slim card is accepted as a path hint"
        );
        (alias_dest.hash, core_only)
    } else {
        let announce = min_packet::AnnouncePacket::build(
            &att,
            &bound_dest,
            crate::handlers::past_stamp(0x45),
            b"",
        );
        table.record(&announce, att.public());
        (bound_dest.hash, att.public())
    };

    let entry = table.get(&source_dest).expect("sender's path raised");
    assert_eq!(
        entry.public_identity.is_pq_bound(),
        !hold_gate_scene,
        "scene precondition: the record's binding is exactly the one the scene promises"
    );

    let wire = wire_claiming_source(&att, my_lxmf.hash, source_dest, 1700.0, b"alias body");
    // **Instrument of the send**: the letter is self-consistent — the signature and the address
    // match in a separate call. Without this the test could turn green on a
    // broken signature and say nothing about the binding.
    let parsed = min_lxmf::parse(&wire).expect("wire parses");
    min_lxmf::verify(&parsed, &source_pub, &wire)
        .expect("scene precondition: min_lxmf::verify converges on this sender");

    let (data, mut pairs) = under_test_pair(&me, my_lxmf.hash, source_dest, &wire);
    let out = handle_incoming_data_paired(
        clock,
        &data,
        &me,
        &my_lxmf.hash,
        None,
        &table,
        Some(&store),
        true,
        &no_stamp_gate(),
        &mut NonceTracker::new(),
        Some(&mut pairs),
    );
    (out, table)
}

#[test]
fn self_consistent_core_only_alias_does_not_buy_verified() {
    let (out, _) = feed_alias_message(true);
    assert!(
        out.needs_bundle.is_some(),
        "a core-only alias must be held until binding: the signature converges, but the \
                address does not commit to the PQ key"
    );
    assert!(out.lxmf.is_none(), "an unverified alias is not handed up");
    assert!(
        out.proofs.is_empty(),
        "there can be no proof: the message was not accepted"
    );
}

/// A positive control on the same scene: the gate was not closed for everyone.
/// A bound sender with the same signature passes, so the red in the
/// test above is about the PQ binding, not about receive being broken altogether.
#[test]
fn pq_bound_sender_is_still_verified() {
    let (out, _) = feed_alias_message(false);
    let lxmf = out.lxmf.expect("the bound sender is accepted");
    assert!(lxmf.verified, "the bound sender's signature was verified");
    assert_eq!(lxmf.content, b"alias body");
    assert!(
        out.needs_bundle.is_none(),
        "no reason to fetch the bundle — it is already bound"
    );
    // TASK-351: one proof, the LXMF one. The transport proof used to go
    // with it for the same `packet_hash`, and a relay forwards only the first
    // proof of a hash (its reverse record is one-shot), so the pair never
    // reached a sender beyond one hop anyway.
    let kinds: Vec<_> = out
        .proofs
        .iter()
        .map(|wire| {
            min_packet::ProofPacket::from_bytes(wire)
                .expect("a proof")
                .kind
        })
        .collect();
    assert_eq!(
        kinds,
        vec![min_packet::ProofKind::Lxmf],
        "an accepted message gets one LXMF proof"
    );
}
