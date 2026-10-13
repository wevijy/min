// SPDX-License-Identifier: Apache-2.0
//! `A5-UNKNOWN-SOURCE-DROPS-GROUP-MSG`: a sender we do NOT know at all (there is
//! no entry in `path_table`) is the third receive case, and until this fix the only
//! one with neither holding nor retry.
//!
//! The two neighbouring cases are covered: known and verified ⇒ accept; known
//! only from a slim card ⇒ [`DataOutcome::needs_bundle`], the message waits for
//! binding and is parsed again. But 'not known at all' fell into
//! `verified = false`, where `LxmfOutcome::from_parsed` zeroes ALL fields,
//! including `group_msg`. A group message disappeared silently, the opportunistic
//! fan-out has no retry, and the sender had already been sent the
//! proof, so the loss looked like delivery.
//!
//! The event order in the mesh makes this ordinary, not an edge case: the packet
//! arrives over TCP/BLE from a neighbour immediately, while the sender's card comes
//! with its own tick (up to a second later). Measured on `group_member_relay_offline_owner`:
//! 3 failures out of 20 runs before the fix.
use super::*;
use min_identity::{Destination, PrivateIdentity};

#[test]
fn group_app_msg_from_unknown_source_is_held_not_destroyed() {
    let sender = PrivateIdentity::generate();
    let me = PrivateIdentity::generate();
    let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let store = min_store::Store::open_in_memory().unwrap();

    let group_id = [0x5au8; 16];
    let ciphertext = vec![0xC1u8; 64];
    let wire = min_lxmf::build_mls_app_msg(&sender, my_lxmf.hash, 1700.0, &group_id, &ciphertext);
    let sender_lxmf = Destination::single_input(&sender.public(), "lxmf", &["delivery"]).unwrap();
    let (data, mut pairs) = under_test_pair(&me, my_lxmf.hash, sender_lxmf.hash, &wire);

    // The key condition of the scene: the path table is EMPTY, the sender's card
    // has not arrived yet.
    let out = handle_incoming_data_paired(
        Clock::real(),
        &data,
        &me,
        &my_lxmf.hash,
        None,
        &PathTable::new(),
        Some(&store),
        true,
        &no_stamp_gate(),
        &mut NonceTracker::new(),
        Some(&mut pairs),
    );

    assert!(
        out.needs_bundle.is_some(),
        "a message from an unknown sender must be held until binding, not half-parsed"
    );
    assert!(
        out.proofs.is_empty(),
        "acknowledging receipt of what we did not accept means showing the sender a delivery \
                instead of a loss"
    );
    assert!(
        out.lxmf.is_none(),
        "no empty stub goes up: all fields would be zeroed by SEC-5 anyway, and group_msg is \
                lost"
    );
}

/// `GROUP-SIZE-CEILING-IS-SILENT` step 2: a payload assembled by a Resource is
/// checked against the CARRIER's ceilings.
///
/// The arm takes a Welcome between two ceilings and asserts both halves at once:
/// a single packet drops it (DoS resistance intact), while this entry point
/// passes it byte for byte. Without the second half the first would read as
/// 'ceiling raised everywhere'; without the first, the green result would tell nothing apart.
#[test]
fn resource_over_link_reads_a_welcome_past_the_single_packet_cap() {
    let sender = PrivateIdentity::generate();
    let me = PrivateIdentity::generate();
    let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let sender_lxmf = Destination::single_input(&sender.public(), "lxmf", &["delivery"]).unwrap();
    let store = min_store::Store::open_in_memory().unwrap();

    let welcome: Vec<u8> = (0..12_000u32).map(|i| (i ^ 0x5A) as u8).collect();
    assert!(
        (welcome.len() as u64) > min_lxmf::MAX_WELCOME_BYTES
            && (welcome.len() as u64) <= min_lxmf::MAX_WELCOME_CARRIED_BYTES,
        "scene precondition: the Welcome must lie BETWEEN the two caps"
    );
    let raw = min_lxmf::build_mls_welcome(&sender, my_lxmf.hash, 1700.0, &welcome)
        .expect("under the carried cap");
    assert!(
        min_lxmf::parse(&raw).expect("parse").mls_welcome.is_none(),
        "control: a single packet must stay at its own ceiling"
    );

    let mut table = PathTable::new();
    table.seed(
        sender_lxmf.hash,
        min_path::PathEntry {
            public_identity: sender.public(),
            hops: 1,
            transport_id: None,
            app_data: Vec::new(),
            last_seen: std::time::Instant::now(),
            announce_wire: None,
        },
    );

    let out = ingest_link_lxmf(Clock::real(), &raw, &table, Some(&store), &me, true, None)
        .expect("the outcome must be");
    assert!(
        out.verified,
        "execution proof: without verify, SEC-5 would cut the field for another reason"
    );
    assert_eq!(
        out.mls_welcome.as_deref(),
        Some(welcome.as_slice()),
        "the carrier payload must deliver Welcome byte-for-byte"
    );
}

/// `A5-OPPORTUNISTIC-HOLD-LIMITS`, the adjacent half of the same rule.
///
/// The Link is classic ⇒ a Resource can also deliver one from someone whose signature
/// cannot be checked. Such a letter used to come up as an ordinary outcome, but with a
/// body stripped by SEC-5: the user saw an EMPTY BUBBLE, and the message itself
/// disappeared — the Resource arm has no retries.
#[test]
fn resource_over_link_from_an_unknown_sender_is_held_not_shown_empty() {
    let sender = PrivateIdentity::generate();
    let me = PrivateIdentity::generate();
    let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let store = min_store::Store::open_in_memory().unwrap();
    let raw = min_lxmf::build(&sender, my_lxmf.hash, 1700.0, b"the body you must not show");

    // The path table is empty — we do not know the sender at all.
    let out = ingest_link_lxmf(
        Clock::real(),
        &raw,
        &PathTable::new(),
        Some(&store),
        &me,
        true,
        None,
    )
    .expect("the outcome must be — a silent drop would hide the cause");

    assert!(
        out.needs_bundle,
        "a Resource from an unverifiable sender must be marked for holding, not handed up"
    );
    assert!(!out.verified);
    assert!(
        out.content.is_empty(),
        "the body of an unverified sender is cut by SEC-5 — precisely why such an outcome must not be shown to the user"
    );
    assert_eq!(
        store.inbox_list(10).unwrap().len(),
        0,
        "an unaccepted message must not leave rows in history"
    );
}
