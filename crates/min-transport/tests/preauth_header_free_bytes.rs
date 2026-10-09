// SPDX-License-Identifier: Apache-2.0
//! Guard of the second half of the pre-auth fragment discriminator.
//!
//! After `IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7` the `PREAUTH_FRAG_MARKER`
//! moved from `0xFF` to `0x0A`, because bit 7 of the first byte belongs to
//! the IFAC wrapper and it does not give it back. The price of the move: the marker stopped being
//! a structurally impossible `flags` byte — `PacketFlags::pack` bijectively
//! covers all 128 values `0x00..0x7F`, none of them is free. Therefore
//! the discriminator became double: the marker AND the zero high bytes of `seq`/`total`
//! (`preauth_frag::header_high_bytes_are_free`).
//!
//! **This file guards the second half.** It holds not on an agreement,
//! but on the receiver's clamps (`MAX_FRAGMENTS` = 64, `SeqOutOfRange`,
//! `TooManyFragments`): while they stand, both values fit into the low byte, and
//! the high one cannot be occupied from outside. If any of the clamps weakens — the
//! corresponding half will turn red, and this is a signal that the `try_parse_packet` discriminator
//! has started letting foreign data through.
//!
//! In the first run these same arms served as an instrument for choosing the fix branch:
//! the pre-registration read "all zeros ⇒ there is room ⇒ go with branch C, not touching
//! IFAC". Both arms were green, the branch was chosen.
//!
//! Both arms carry a counter of what was examined: zero verified fragments must
//! read as "the instrument did not work", not as "there are no violations".

use min_transport::preauth_frag::{
    FragError, PreauthFragmenter, PreauthReassembler, HEADER_SIZE, HS_ID_LEN, MAX_FRAGMENTS,
};

/// Offsets of the high bytes of `seq` and `total` within the fragment.
const SEQ_HI: usize = HS_ID_LEN;
const TOTAL_HI: usize = HS_ID_LEN + 2;

/// The producing half: no EMITTED fragment sets the high bytes.
///
/// The enumeration runs over the number of fragments from 1 to `MAX_FRAGMENTS` inclusive —
/// that is, over the whole legal range, not over a couple of examples.
#[test]
fn every_emitted_fragment_leaves_both_header_high_bytes_zero() {
    let fragmenter = PreauthFragmenter::new(64);
    let payload_size = fragmenter.payload_size();
    let hs_id = [0xABu8; HS_ID_LEN];

    let mut examined = 0usize;
    let mut nonzero = Vec::new();

    for num_fragments in 1..=MAX_FRAGMENTS as usize {
        // Exactly `num_fragments` fragments: the last one is non-empty.
        let payload = vec![0x5Au8; (num_fragments - 1) * payload_size + 1];
        let fragments = fragmenter.fragment(hs_id, &payload);
        assert_eq!(
            fragments.len(),
            num_fragments,
            "scene built incorrectly: expected {num_fragments} fragments"
        );

        for (seq, frag) in fragments.iter().enumerate() {
            examined += 1;
            if frag[SEQ_HI] != 0 || frag[TOTAL_HI] != 0 {
                nonzero.push((num_fragments, seq, frag[SEQ_HI], frag[TOTAL_HI]));
            }
        }
    }

    // Execution proof: the sum 1+2+…+64. Without it "no violations"
    // is indistinguishable from "the loop did not spin".
    let expected = MAX_FRAGMENTS as usize * (MAX_FRAGMENTS as usize + 1) / 2;
    assert_eq!(
        examined, expected,
        "examined {examined} fragments instead of {expected} — the instrument did not cover the whole range"
    );
    assert!(
        nonzero.is_empty(),
        "high header bytes occupied in {} fragments of {examined}: {nonzero:?}",
        nonzero.len()
    );
}

/// The receiving half: a non-zero high byte cannot reach the buffer under any
/// input, because it implies `seq` or `total` ≥ 256 > 64.
///
/// This is what makes the place free **structurally**: it cannot be occupied from outside,
/// while the `TooManyFragments` and `SeqOutOfRange` clamps stand.
#[test]
fn receiver_rejects_every_fragment_that_uses_the_header_high_bytes() {
    let hs_id = [0x11u8; HS_ID_LEN];

    let mut examined = 0usize;
    let mut accepted = Vec::new();

    // Enumerate the high byte in full: 1..=255 for each of the two positions.
    for hi in 1..=u8::MAX {
        for pos in [SEQ_HI, TOTAL_HI] {
            let mut frag = vec![0u8; HEADER_SIZE + 4];
            frag[..HS_ID_LEN].copy_from_slice(&hs_id);
            // A valid base: seq = 0, total = 1 — it is accepted by itself.
            frag[HS_ID_LEN + 1] = 0;
            frag[HS_ID_LEN + 3] = 1;
            frag[pos] = hi;

            let mut reassembler = PreauthReassembler::new();
            examined += 1;
            match reassembler.receive_fragment(&frag) {
                Err(FragError::TooManyFragments { .. }) | Err(FragError::SeqOutOfRange { .. }) => {}
                other => accepted.push((pos, hi, format!("{other:?}"))),
            }
        }
    }

    assert_eq!(
        examined,
        255 * 2,
        "examined {examined} inputs instead of 510 — the enumeration is incomplete"
    );
    assert!(
        accepted.is_empty(),
        "the receiver accepted {} inputs of {examined} with an occupied high byte: {accepted:?}",
        accepted.len()
    );

    // Positive control: the instrument can also accept, otherwise "everything rejected"
    // would mean a broken input, not the guarding clamps.
    let mut control = PreauthReassembler::new();
    let mut ok = vec![0u8; HEADER_SIZE + 4];
    ok[..HS_ID_LEN].copy_from_slice(&hs_id);
    ok[HS_ID_LEN + 3] = 1;
    assert!(
        matches!(control.receive_fragment(&ok), Ok(Some(_))),
        "control did not assemble — the scene is wrong, a negative result means nothing"
    );
}
