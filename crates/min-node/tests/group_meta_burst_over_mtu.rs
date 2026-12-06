// SPDX-License-Identifier: Apache-2.0
//! `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` — the red arm: **the largest
//! meta packet of the project is measured and checked against the ceiling of one frame.**
//!
//! The neighboring measurement (`wire_group_meta_budget`) pins single Welcomes and Commits.
//! It does not measure what group meta actually goes out as, with
//! `GROUP-BURST-SORTS-RECIPIENTS`: a **burst** — one packet carrying a Welcome AND a
//! Commit at once (`build_mls_add_burst`: the `kp_resp` arm and the repeat in
//! `group_pending`). It is exactly this that gave `len=4040 max=499` in the night log,
//! and until this file no test measured its size.
//!
//! The arm answers one question with a number: **does the meta fit into one frame.**
//! The answer "no" is not "there is no check in the code", but a measured value against
//! [`mtu::ORIGINATOR_WIRE_MAX`].
//!
//! A control without which the numbers cannot be read: the same path on EMPTY
//! artifacts must fit. Otherwise "does not fit" would mean "the overhead paths are
//! always like that", and the subject of the record (the size of the MLS artifacts)
//! would be beside the point.

#![allow(clippy::print_stdout)]

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_packet::{mtu, DataPacket, CONTEXT_NONE};

/// The single-packet envelope a send goes under (TASK-170 §8), under a
/// fixture pair: what is measured is its length, not its key.
fn seal_under_pair(recipient: &PublicIdentity, plaintext: &[u8]) -> Vec<u8> {
    min_crypto::pair_envelope::seal(recipient, &[0x5E; 32], plaintext)
}

/// MLS artifact lengths — the input of the measurement, not its claim. Taken from
/// `wire_group_meta_budget` (measured 2026-08-06), where they are pinned.
const WELCOME_ARTIFACT_2: usize = 847;
const WELCOME_ARTIFACT_6: usize = 1803;
const COMMIT_ARTIFACT_2: usize = 743;
const COMMIT_ARTIFACT_6: usize = 1143;

fn lxmf_dest(identity: &PublicIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(identity, "lxmf", &["delivery"])
        .expect("destination")
        .hash
}

/// The full wire of the burst (`Welcome` + `Commit` + the newcomer's address in one LXMF),
/// as it goes out of `send_opportunistic`: a signed LXMF under
/// the identity envelope inside a `DataPacket`.
fn burst_wire_len(welcome_len: usize, commit_len: usize) -> usize {
    let owner = PrivateIdentity::generate();
    let recipient = PrivateIdentity::generate();
    let newcomer = PrivateIdentity::generate();
    let dest = lxmf_dest(&recipient.public());
    let target = lxmf_dest(&newcomer.public());
    let welcome = vec![0x11u8; welcome_len];
    let commit = vec![0x33u8; commit_len];

    let lxmf = min_lxmf::build_mls_add_burst(
        &owner,
        dest,
        1_700_000_000.0,
        &target,
        &welcome,
        &[0x55u8; 16],
        &commit,
        &[dest; min_lxmf::WELCOME_FORWARDERS],
    )
    .expect("fits the cap");
    // TASK-348: without the destination the packet header names.
    let envelope = seal_under_pair(&recipient.public(), min_lxmf::opportunistic_body(&lxmf));
    DataPacket::new(dest, envelope, CONTEXT_NONE)
        .to_bytes()
        .len()
}

/// The verdict of the record, taken by the instrument: the burst never fits into one frame,
/// starting from a two-member group.
#[test]
fn add_burst_never_fits_one_packet() {
    let budget = mtu::ORIGINATOR_WIRE_MAX;
    let b2 = burst_wire_len(WELCOME_ARTIFACT_2, COMMIT_ARTIFACT_2);
    let b6 = burst_wire_len(WELCOME_ARTIFACT_6, COMMIT_ARTIFACT_6);
    // Control: the same builder on empty artifacts. If it does not fit either,
    // the subject of the measurement is the overhead paths, not the size of the meta.
    let empty = burst_wire_len(0, 0);
    println!("burst wire: empty={empty} @2={b2} @6={b6}; budget={budget}");

    assert!(
        empty <= budget,
        "control arm: the empty burst of {empty} B must fit into {budget} — \
         otherwise the measurement measures overhead paths, not the meta size",
    );
    // GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: 123 B less than with the owner
    // anchor this measurement used to carry (2031 / 3387). TASK-170 step 6d:
    // sealed under a pair, as the send path is, +8 B of pair hint. TASK-234:
    // +74 B for the named forwarders (3 × 24 B in one bin). TASK-348: −24 B,
    // the LXMF destination left to the packet header (1990 / 3346 before).
    assert_eq!((b2, b6), (1966, 3322), "burst on the wire: 2 / 6 members");
    // At least four frames' worth: 1966 B against 3 × 499 (TASK-636 raised the
    // budget from 475, where it was over 4 ×).
    assert!(
        b2 > budget * 3,
        "the minimal burst of {b2} B must be a multiple over the budget {budget}",
    );
    assert!(
        b6 > budget * 6,
        "burst for 6 members {b6} B against {budget}"
    );
}

/// What the Resource slicing of the burst will cost — a number of parts, not an opinion.
#[test]
fn add_burst_takes_a_handful_of_resource_parts() {
    let sdu = min_resource::consts::SDU;
    let b2 = burst_wire_len(WELCOME_ARTIFACT_2, COMMIT_ARTIFACT_2);
    let b6 = burst_wire_len(WELCOME_ARTIFACT_6, COMMIT_ARTIFACT_6);
    assert_eq!(
        // TASK-234: the forwarders' 74 B tipped the 6-member burst over a part
        // (9 at SDU 414); TASK-636's SDU 438 takes it back to 8: 3322 / 438.
        (b2.div_ceil(sdu), b6.div_ceil(sdu)),
        (5, 8),
        "Resource parts per burst: 2 / 6 members at SDU {sdu}",
    );
}
