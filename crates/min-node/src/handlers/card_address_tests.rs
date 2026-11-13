// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::rendezvous::Rendezvous;
use min_crypto::rendezvous::{rendezvous_addr, rendezvous_period, RENDEZVOUS_SECRET_LEN};
use min_identity::{Destination, PrivateIdentity};

const SECRET: [u8; RENDEZVOUS_SECRET_LEN] = [0x5A; RENDEZVOUS_SECRET_LEN];

/// What an open pair ack sent to the rendezvous address of `SECRET` meets:
/// whether it is surfaced, and whether the node called the address its own.
fn ack_on(listen: impl FnOnce(&mut Rendezvous)) -> (bool, bool) {
    let me = PrivateIdentity::generate();
    let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let clock = Clock::real();
    let mut rendezvous = Rendezvous::new(my_lxmf.hash, clock);
    listen(&mut rendezvous);
    let addr = rendezvous_addr(&SECRET, &my_lxmf.hash, rendezvous_period(clock.unix_secs()));
    assert!(rendezvous.listens(&addr), "the scene does not listen");
    let ack = min_crypto::pair_envelope::pair_ack(&[0x42u8; 32]);
    let data = min_packet::DataPacket::new(addr, ack.to_vec(), min_packet::CONTEXT_PAIR_ACK);
    let out = handle_incoming_data_at(
        clock,
        &data,
        &me,
        &my_lxmf.hash,
        None,
        &PathTable::new(),
        None,
        true,
        &no_stamp_gate(),
        &mut NonceTracker::new(),
        None,
        Some(&rendezvous),
    );
    (out.pair_ack.is_some(), !out.not_our_destination)
}

/// A single packet proves nobody, so the address of an unused card takes
/// none: its first contact comes by a Link, whose upgrade proves who it is.
/// The same packet on the address of a pair is taken.
#[test]
fn a_card_address_takes_no_single_packet() {
    let secret = || zeroize::Zeroizing::new(SECRET);
    assert_eq!(
        ack_on(|r| r.set([0xB2; ADDRESS_LEN], secret())),
        (true, true),
        "control: a pair's address takes the packet"
    );
    assert_eq!(
        ack_on(|r| r.add_card(secret())),
        (false, false),
        "a card's address took a single packet"
    );
}
