// SPDX-License-Identifier: Apache-2.0
//! TASK-208 `GROUP-AUTHOR-FROM-CARRIER`: the author of a group message is its
//! MLS sender, not the LXMF carrier that delivered it.
//!
//! Any member can forward another member's ciphertext. The node used to store
//! and emit the message under `lxmf.source_hash`, so a message of Alice
//! carried by Mallory showed up as Mallory's. [`GroupRegistry::author_of`]
//! resolves the author from `dest_hash_map`; both receive sites in `node.rs`
//! (direct decrypt and the buffered flush) take it from there.

use min_identity::{PrivateIdentity, ADDRESS_LEN};
use min_node::group_session::GroupRegistry;

const MALLORY: [u8; ADDRESS_LEN] = [0x4d; ADDRESS_LEN];

fn lxmf_dest(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    min_identity::Destination::single_input(&id.public(), "lxmf", &["delivery"])
        .expect("lxmf delivery destination")
        .hash
}

/// Alice owns a group, Bob joins it by Welcome; returns Bob's registry, the
/// group id and Alice's credential. Bob's map binds Alice's dest to it.
fn bob_in_alices_group(alice: &PrivateIdentity) -> (GroupRegistry, Vec<u8>, Vec<u8>) {
    let bob = PrivateIdentity::generate();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();
    let bob_source: [u8; ADDRESS_LEN] = bob.public().hash();
    let gid = alice_reg
        .create_group(alice, &[bob_source], &mut alice_store, 1_000)
        .expect("create_group");
    let kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .expect("kp_req");
    let out = alice_reg
        .handle_kp_response(bob_source, &kp, &mut alice_store)
        .expect("kp_resp")
        .expect("Some(HandleKpRespOut)");
    bob_reg
        .handle_welcome(&bob, &out.welcome_bytes, None, &mut bob_store)
        .expect("join");
    let alice_cred = alice.public().sign_pub_bytes().to_vec();
    assert_eq!(
        bob_reg.member_credential(&gid, &lxmf_dest(alice)),
        Some(alice_cred.as_slice()),
        "execution proof: Bob's map binds Alice's dest to her credential"
    );
    (bob_reg, gid, alice_cred)
}

#[test]
fn a_forwarded_message_is_attributed_to_its_mls_sender() {
    let alice = PrivateIdentity::generate();
    let (reg, gid, alice_cred) = bob_in_alices_group(&alice);
    assert_eq!(
        reg.author_of(&gid, &alice_cred, MALLORY),
        Some(lxmf_dest(&alice)),
        "Alice's ciphertext carried by Mallory is Alice's message"
    );
}

#[test]
fn a_direct_message_is_attributed_to_its_sender() {
    let alice = PrivateIdentity::generate();
    let (reg, gid, alice_cred) = bob_in_alices_group(&alice);
    let alice_dest = lxmf_dest(&alice);
    assert_eq!(
        reg.author_of(&gid, &alice_cred, alice_dest),
        Some(alice_dest)
    );
}

#[test]
fn a_carrier_the_map_contradicts_is_never_the_author() {
    // The sender's dest is unknown, and the map proves the carrier holds a
    // different credential: naming the carrier would be the misattribution.
    let alice = PrivateIdentity::generate();
    let (reg, gid, _alice_cred) = bob_in_alices_group(&alice);
    let stranger_cred = PrivateIdentity::generate()
        .public()
        .sign_pub_bytes()
        .to_vec();
    assert_eq!(reg.author_of(&gid, &stranger_cred, lxmf_dest(&alice)), None);
}

#[test]
fn an_unbound_sender_via_an_unknown_carrier_falls_back_to_the_carrier() {
    // Nothing is known about either side: the carrier is the only name there
    // is, as before TASK-208.
    let alice = PrivateIdentity::generate();
    let (reg, gid, _alice_cred) = bob_in_alices_group(&alice);
    let stranger_cred = PrivateIdentity::generate()
        .public()
        .sign_pub_bytes()
        .to_vec();
    assert_eq!(reg.author_of(&gid, &stranger_cred, MALLORY), Some(MALLORY));
    assert_eq!(
        reg.author_of(b"no such group", &stranger_cred, MALLORY),
        None
    );
}
