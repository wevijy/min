// SPDX-License-Identifier: Apache-2.0
//! TASK-170 §5: `Session::has_member_signature_key` — is there a leaf other
//! than ours whose signature key is this one, and (when asked) whose
//! credential is the same bytes. A catch-up is accepted from a member only;
//! the leaf check holds in a group without an owner too, where R6
//! (credential = signature key) is not enforced.

mod common;

use common::{RawMember, M1_EXTENSION_TYPES};
use min_identity::PrivateIdentity;
use min_ratchet::{Identity, Session};

fn identity(private: &PrivateIdentity) -> Identity {
    Identity::from_min_identity(private).expect("identity")
}

#[test]
fn an_honest_member_is_found_and_our_own_leaf_is_not() {
    let alice = PrivateIdentity::generate();
    let alice_key = alice.public().sign_pub_bytes().to_vec();
    let bob = PrivateIdentity::generate();
    let bob_key = bob.public().sign_pub_bytes().to_vec();
    let mut a = Session::create_group(identity(&alice)).expect("group");
    assert!(
        !a.has_member_signature_key(&bob_key, Some(&bob_key)),
        "before the add"
    );

    a.add_member(&identity(&bob).keypackage().expect("kp"))
        .expect("add bob");
    assert!(a.has_member_signature_key(&bob_key, Some(&bob_key)));
    assert!(a.has_member_signature_key(&bob_key, None));
    assert!(
        !a.has_member_signature_key(&alice_key, Some(&alice_key)),
        "our own leaf is not a member we accept a catch-up from"
    );
    let stranger = PrivateIdentity::generate()
        .public()
        .sign_pub_bytes()
        .to_vec();
    assert!(!a.has_member_signature_key(&stranger, None));
}

#[test]
fn key_and_credential_are_matched_on_one_leaf() {
    // A group without an owner lets a leaf carry someone else's key as its
    // credential. Mallory claims Bob's key; Bob is a member too.
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let bob_key = bob.public().sign_pub_bytes().to_vec();
    let mut a = Session::create_group(identity(&alice)).expect("group");
    a.add_member(&identity(&bob).keypackage().expect("kp"))
        .expect("add bob");
    let mallory = RawMember::with_credential(bob_key.clone());
    a.add_member(&mallory.keypackage(&M1_EXTENSION_TYPES))
        .expect("add mallory: no R6 without an owner");
    let mallory_key = mallory.signature_key();

    assert!(
        !a.has_member_signature_key(&mallory_key, Some(&mallory_key)),
        "Mallory's credential is not her key"
    );
    assert!(
        a.has_member_signature_key(&mallory_key, Some(&bob_key)),
        "the pair as it stands on Mallory's leaf"
    );
    assert!(a.has_member_signature_key(&mallory_key, None));
    // Bob's key with Bob's credential is on Bob's leaf only.
    assert!(a.has_member_signature_key(&bob_key, Some(&bob_key)));
}
