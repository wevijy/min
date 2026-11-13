// SPDX-License-Identifier: Apache-2.0
use super::*;
use min_identity::{Destination, PrivateIdentity};
use min_packet::{ProofKind, ProofPacket};
use min_store::known_dest::KnownDest;

/// Whether bob's proof of a row to him marks it delivered, with bob's
/// identity on disk or nowhere, and an empty path table (a restart).
fn proven(bob_on_disk: bool) -> bool {
    let bob = PrivateIdentity::generate();
    let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let store = min_store::Store::open_in_memory().unwrap();
    if bob_on_disk {
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: bob_dest,
                identity_pub: bob.public().hybrid_bytes().unwrap(),
                next_hop: None,
                hops: 0,
                last_seen_ms: 1,
                prekey: None,
            })
            .unwrap();
    }
    let row = store.outbox_insert(bob_dest, b"wire", 1).unwrap();
    let packet_hash = [0x42; 16];
    store
        .proof_record_outgoing(packet_hash, row, bob_dest, 1)
        .unwrap();
    let proof = ProofPacket::build(packet_hash, ProofKind::Packet, &bob);
    handle_incoming_proof(
        &proof,
        &store,
        &PathTable::new(),
        &crate::rendezvous::Rendezvous::none(),
    )
    .is_some()
}

#[test]
fn a_proof_by_a_peer_bound_on_disk_is_taken() {
    assert!(
        !proven(false),
        "control: an unknown peer's proof is not taken"
    );
    assert!(proven(true), "a proof by a peer bound on disk was ignored");
}
