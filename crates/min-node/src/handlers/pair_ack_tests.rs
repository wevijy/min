// SPDX-License-Identifier: Apache-2.0
//! TASK-170 §3.3: a single pair ack travels open — it holds no secret —
//! and is surfaced and proved by nothing: the ack is the answer, and no
//! sender waits for its delivery.
use super::*;
use min_identity::{Destination, PrivateIdentity};

#[test]
fn a_single_pair_ack_is_surfaced_without_a_proof() {
    let me = PrivateIdentity::generate();
    let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let ack = min_crypto::pair_envelope::pair_ack(&[0x42u8; 32]);
    let take = |token: Vec<u8>, context: u8| {
        let data = min_packet::DataPacket::new(my_lxmf.hash, token, context);
        handle_incoming_data(
            Clock::real(),
            &data,
            &me,
            &my_lxmf.hash,
            None,
            &PathTable::new(),
            None,
            true,
            &no_stamp_gate(),
            &mut NonceTracker::new(),
        )
    };
    let out = take(ack.to_vec(), min_packet::CONTEXT_PAIR_ACK);
    assert_eq!(out.pair_ack.as_deref(), Some(&ack[..]));
    assert!(out.proofs.is_empty(), "an ack is not proved");
    assert!(out.lxmf.is_none());
    // Live control: the same bytes under another context are no ack.
    assert_eq!(take(ack.to_vec(), min_packet::CONTEXT_NONE).pair_ack, None);
    // §8: an ack inside a classic-shaped envelope is not taken.
    let sealed = classic_shaped(ack.len());
    assert_ne!(
        take(sealed, min_packet::CONTEXT_PAIR_ACK)
            .pair_ack
            .as_deref(),
        Some(&ack[..])
    );
}
