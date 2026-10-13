// SPDX-License-Identifier: Apache-2.0
//! `PROOF-SENT-BEFORE-SIGNATURE-CHECK`. The transport proof was sent right
//! after `min_crypto::decrypt`, that is, before `min_lxmf::parse` and before
//! the signature check. Decryption by acquaintance is not that: our
//! core public key travels in every profile card, so anyone who has heard one
//! can seal to us and get a delivery receipt back.
//! In RNS the proof decision belongs to the addressee's `proof_strategy`; the default
//! `PROVE_NONE` (`Destination.py:160`).
use super::*;
use min_identity::{Destination, PrivateIdentity};

struct Scene {
    me: PrivateIdentity,
    my_lxmf: Destination,
    sender: PrivateIdentity,
    table: PathTable,
    store: min_store::Store,
}

fn scene() -> Scene {
    let me = PrivateIdentity::generate();
    let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let sender = PrivateIdentity::generate();
    let sender_dest = Destination::single_input(&sender.public(), "lxmf", &["delivery"]).unwrap();
    let announce = min_packet::AnnouncePacket::build(
        &sender,
        &sender_dest,
        crate::handlers::past_stamp(0x51),
        b"s",
    );
    let mut table = PathTable::new();
    // The sender is known and PQ-bound — the A5 hold gate does not apply to them,
    // so the signature alone decides the question.
    assert!(table.record(&announce, sender.public()));
    assert!(table.get(&sender_dest.hash).unwrap().is_pq_bound());
    Scene {
        me,
        my_lxmf,
        sender,
        table,
        store: min_store::Store::open_in_memory().unwrap(),
    }
}

fn feed(scene: &Scene, plaintext: &[u8]) -> DataOutcome {
    let sender_lxmf =
        Destination::single_input(&scene.sender.public(), "lxmf", &["delivery"]).unwrap();
    let (data, mut pairs) =
        under_test_pair(&scene.me, scene.my_lxmf.hash, sender_lxmf.hash, plaintext);
    handle_incoming_data_paired(
        Clock::real(),
        &data,
        &scene.me,
        &scene.my_lxmf.hash,
        None,
        &scene.table,
        Some(&scene.store),
        true,
        &no_stamp_gate(),
        &mut NonceTracker::new(),
        Some(&mut pairs),
    )
}

/// Positive control of the scene: a genuine message does get a proof.
/// Without it, 'no proof' below would read as receive being broken altogether.
#[test]
fn verified_message_still_gets_its_proofs() {
    let s = scene();
    let wire = min_lxmf::build(&s.sender, s.my_lxmf.hash, 1700.0, b"real body");
    let out = feed(&s, &wire);
    assert!(
        out.lxmf.as_ref().is_some_and(|m| m.verified),
        "precondition: the scene brings the message to verified"
    );
    assert!(
        !out.proofs.is_empty(),
        "a proof is sent for the accepted message"
    );
}

/// TASK-304 HND-5: a store that refuses the pair's record of what it
/// opened drops the packet, as `spool_count` does; the nonce cache alone
/// forgets within the hour.
#[test]
fn a_refused_pair_record_drops_the_packet() {
    let s = scene();
    let wire = min_lxmf::build(&s.sender, s.my_lxmf.hash, 1700.0, b"real body");
    assert!(feed(&s, &wire).lxmf.is_some(), "control: the packet opens");
    // Only the record is refused: the inbox still writes.
    s.store
        .test_execute_batch(
            "CREATE TRIGGER hnd5 BEFORE INSERT ON pair_seen \
                 BEGIN SELECT RAISE(ABORT, 'TASK-304: staged refusal'); END;",
        )
        .unwrap();
    let out = feed(&s, &wire);
    assert!(
        out.lxmf.is_none(),
        "a packet with no record of it was opened"
    );
    assert!(
        out.proofs.is_empty(),
        "a packet with no record of it was proven"
    );
}

/// Anyone who has heard our card can seal junk to us.
/// It cannot be parsed as LXMF — and a receipt cannot be sent for it either.
#[test]
fn undecodable_payload_gets_no_proof() {
    let s = scene();
    let out = feed(&s, b"this is not an LXMF message at all");
    assert!(out.lxmf.is_none());
    assert!(
        out.proofs.is_empty(),
        "a proof for an unparsed payload — an acknowledgement of receipt to someone who delivered nothing"
    );
}

/// The sharpest arm: the sender is KNOWN and bound, so the A5 hold gate lets it through,
/// and the signature does not match. Before the fix such a packet got a transport
/// proof.
#[test]
fn known_sender_with_broken_signature_gets_no_proof() {
    let s = scene();
    let mut wire = min_lxmf::build(&s.sender, s.my_lxmf.hash, 1700.0, b"forged body");
    wire[min_lxmf::DESTINATION_LEN * 2] ^= 0xFF;
    let out = feed(&s, &wire);
    assert!(
        out.needs_bundle.is_none(),
        "precondition of the arm: the bound sender under the A5 hold does not land — otherwise the test would measure a different gate"
    );
    assert!(
        out.lxmf.as_ref().is_some_and(|m| !m.verified),
        "precondition of the arm: the path ran to the end, the signature did not match"
    );
    assert!(
        out.proofs.is_empty(),
        "acknowledging a message with a mismatched signature is not allowed"
    );
}

/// TASK-255: a group ack and a group-meta fragment are meta, not empty
/// letters: neither leaves a row in the 1-1 history.
#[test]
fn a_group_ack_and_a_fragment_leave_no_empty_letter() {
    let s = scene();
    let ack = min_lxmf::build_group_ack(&s.sender, s.my_lxmf.hash, 1700.0, &[0xA1; 32], 3);
    let frag = min_lxmf::build_group_meta_frag(
        &s.sender,
        s.my_lxmf.hash,
        1701.0,
        &[0xF7; min_lxmf::GROUP_META_FRAG_ID_LEN],
        0,
        2,
        b"chunk",
    );
    for wire in [ack, frag] {
        let out = feed(&s, &wire);
        assert!(
            out.lxmf.as_ref().is_some_and(|m| m.verified),
            "precondition: the message was taken, signature and all"
        );
    }
    assert_eq!(
        s.store.inbox_list(10).unwrap().len(),
        0,
        "group meta is not a letter"
    );
}
