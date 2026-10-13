// SPDX-License-Identifier: Apache-2.0
//! TASK-208 `GROUP-AUTHOR-FROM-CARRIER`: the author of a group message is its
//! MLS sender, not the LXMF carrier that delivered it.
//!
//! Any member can forward another member's ciphertext. The node used to store
//! and emit the message under `lxmf.source_hash`, so a message of Alice
//! carried by Mallory showed up as Mallory's. [`GroupRegistry::author_of`]
//! resolves the author from `dest_hash_map` and takes no carrier at all:
//! TASK-317 removed the carrier fallback, so an unbound sender has no author
//! rather than the carrier's name. The node-level scenes are in
//! `group_live_stamp.rs`.

use min_identity::{PrivateIdentity, ADDRESS_LEN};
use min_node::group::session::GroupRegistry;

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
fn a_bound_sender_is_its_author() {
    // Whoever carried it: the carrier is not an input any more.
    let alice = PrivateIdentity::generate();
    let (reg, gid, alice_cred) = bob_in_alices_group(&alice);
    assert_eq!(reg.author_of(&gid, &alice_cred), Some(lxmf_dest(&alice)));
}

#[test]
fn an_unbound_sender_has_no_author() {
    // TASK-317, deliberately changed: this used to fall back to the carrier
    // (`an_unbound_sender_via_an_unknown_carrier_falls_back_to_the_carrier`).
    // The user rejected that — the carrier's name on a relayed message lies.
    let alice = PrivateIdentity::generate();
    let (reg, gid, _alice_cred) = bob_in_alices_group(&alice);
    let stranger_cred = PrivateIdentity::generate()
        .public()
        .sign_pub_bytes()
        .to_vec();
    assert_eq!(reg.author_of(&gid, &stranger_cred), None);
    assert_eq!(reg.author_of(b"no such group", &stranger_cred), None);
}
