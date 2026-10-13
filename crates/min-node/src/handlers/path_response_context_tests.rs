// SPDX-License-Identifier: Apache-2.0
//! `PATH-RESPONSE-CONTEXT`: the producer of context `0x0B`.
//!
//! Before this fix there was no producer at all: the reply to a path request was built by
//! the same `build_self_announce`, so `path_response (0x0B)` = 0 transmissions in all 27
//! scenes of the simulator with a live `path_request`, and the `is_path_response` field
//! existed only on receive.

use super::*;
use min_identity::ADDRESS_LEN;
use min_packet::announce::{CONTEXT_NONE, CONTEXT_PATH_RESPONSE};

/// Offset of the context byte in a HEADER_1 announce: flags(1) + hops(1) + address.
const CONTEXT_AT: usize = 1 + 1 + ADDRESS_LEN;

fn me_and_dest() -> (PrivateIdentity, Destination) {
    let me = PrivateIdentity::generate();
    let dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    (me, dest)
}

#[test]
fn path_request_reply_carries_path_response_context() {
    let (me, dest) = me_and_dest();
    let answer = build_path_response_announce(&me, b"name", &dest, Clock::real());
    assert!(answer.is_path_response);
    assert_eq!(answer.to_bytes()[CONTEXT_AT], CONTEXT_PATH_RESPONSE);
}

/// Control arm: the tick card MUST stay `CONTEXT_NONE`.
/// Without it, 'the context is set' would be indistinguishable from 'the context is
/// always set', and that would mark all the node's announce traffic as replies.
#[test]
fn the_periodic_card_stays_context_none() {
    let (me, dest) = me_and_dest();
    let tick = build_self_announce(&me, b"name", &dest, Clock::real());
    assert!(!tick.is_path_response);
    assert_eq!(tick.to_bytes()[CONTEXT_AT], CONTEXT_NONE);
}

/// Marking does not touch the signature: `build_signed_data` does not cover the context
/// byte. If that ever stops being true, the reply to a path request would stop verifying
/// at the receiver — that is, exactly the thing it is sent for would break.
/// it breaks exactly what it is sent for.
#[test]
fn marking_does_not_break_verification() {
    let (me, dest) = me_and_dest();
    let answer = build_path_response_announce(&me, b"name", &dest, Clock::real());
    answer.verify(None).expect("a marked response must verify");

    // And the bytes other than the context match an unmarked card from the same
    // build — that is, the marking changes EXACTLY one byte.
    let mut plain = answer.clone();
    plain.is_path_response = false;
    let (a, b) = (answer.to_bytes(), plain.to_bytes());
    assert_eq!(a.len(), b.len());
    let diff: Vec<usize> = (0..a.len()).filter(|&i| a[i] != b[i]).collect();
    assert_eq!(diff, vec![CONTEXT_AT], "the mark must change one byte");
}
