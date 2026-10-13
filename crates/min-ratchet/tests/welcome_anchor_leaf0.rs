// SPDX-License-Identifier: Apache-2.0
//! `WELCOME-ANCHOR-LEAF0-ASSUMPTION`: a measurement of the premise, NOT its fix.
//!
//! Since `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` no production check relies on
//! leaf 0: the joiner takes the owner from the owner binding and requires the
//! Welcome signer to be that owner. The measurements below stay as a record of
//! openmls 0.8.1 leaf ordering; the paragraph that follows describes the check
//! as it was.
//!
//! `min-node/src/group/session.rs` checked "the owner who signed the Welcome anchor
//! = the group creator", taking
//! `Session::other_members_credentials().into_iter().next()` and relying on
//! the creator occupying leaf 0 and therefore coming first in the list. The check
//! is fail-closed: on mismatch the Welcome is dropped.
//!
//! The tests below pin the MEASURED behaviour of openmls 0.8.1 on both sides of
//! this premise. There is no fix here on purpose: an honest creator marker is not
//! derived from the leaf position (see the conclusion at the end of the file), and an explicit
//! accessor to
//! leaf 0 would make the check look stricter without making it stricter, and would close
//! the backlog line without closing the hole.
//!
//! **Identities are built with `from_min_identity`, as in production.** Via
//! `Identity::new(label)` the measurement comes out FALSE: there the content of the credential
//! is the label, while `credential_pubkey()` is a fresh Ed25519 key; they do not
//! match, the self-filter of `other_members_credentials` does not fire, and the member
//! sees ITSELF in the list. In production `from_min_identity` puts exactly the
//! `sign_pub_bytes()` into the credential, the same bytes that `credential_pubkey()`
//! returns, so the filter works.

use min_identity::PrivateIdentity;
use min_ratchet::{Identity, Session};

/// While the creator is in the group, the premise HOLDS: this is the control arm. Without it
/// "the check never works" would be indistinguishable from "it stops working
/// after the creator is removed".
#[test]
fn creator_is_first_while_they_are_still_in_the_group() {
    let alice_priv = PrivateIdentity::generate();
    let bob_priv = PrivateIdentity::generate();
    let alice_cred = alice_priv.public().sign_pub_bytes().to_vec();

    let alice = Identity::from_min_identity(&alice_priv).unwrap();
    let bob_id = Identity::from_min_identity(&bob_priv).unwrap();
    let bob_kp = bob_id.keypackage().unwrap();

    let mut a = Session::create_group(alice).unwrap();
    let add_b = a.add_member(&bob_kp).unwrap();
    let b = Session::join_from_welcome(bob_id, &add_b.welcome).unwrap();

    assert_eq!(
        b.other_members_credentials()[0],
        alice_cred,
        "the joiner must see the creator first, while the creator is in the group"
    );
}

/// And here is the hole. The creator was removed, leaf 0 was freed, and the first in the list
/// is an ORDINARY MEMBER.
///
/// The price: a check that must prove "the anchor is signed by the creator"
/// after this proves "the anchor is signed by whoever took the lowest leaf".
/// That is, an ordinary participant gets the ability to anchor Welcomes and to be
/// accepted by newcomers as the owner.
#[test]
fn after_the_creator_is_removed_the_first_credential_is_an_ordinary_member() {
    let alice_priv = PrivateIdentity::generate();
    let bob_priv = PrivateIdentity::generate();
    let carol_priv = PrivateIdentity::generate();
    let dave_priv = PrivateIdentity::generate();

    let alice_cred = alice_priv.public().sign_pub_bytes().to_vec();
    let bob_cred = bob_priv.public().sign_pub_bytes().to_vec();

    let alice = Identity::from_min_identity(&alice_priv).unwrap();
    let bob_id = Identity::from_min_identity(&bob_priv).unwrap();
    let carol_id = Identity::from_min_identity(&carol_priv).unwrap();
    let dave_id = Identity::from_min_identity(&dave_priv).unwrap();

    let bob_kp = bob_id.keypackage().unwrap();
    let carol_kp = carol_id.keypackage().unwrap();
    let dave_kp = dave_id.keypackage().unwrap();

    // create(A) → add(B) → add(C)
    let mut a = Session::create_group(alice).unwrap();
    let add_b = a.add_member(&bob_kp).unwrap();
    let mut b = Session::join_from_welcome(bob_id, &add_b.welcome).unwrap();
    let add_c = a.add_member(&carol_kp).unwrap();
    b.apply_commit(&add_c.commit).unwrap();
    let mut c = Session::join_from_welcome(carol_id, &add_c.welcome).unwrap();

    // remove(A) → add(D)
    let rm = b.remove_member_by_identity(&alice_cred).unwrap();
    c.apply_commit(&rm).unwrap();
    let add_d = b.add_member(&dave_kp).unwrap();
    c.apply_commit(&add_d.commit).unwrap();
    let d = Session::join_from_welcome(dave_id, &add_d.welcome).unwrap();

    let first = &d.other_members_credentials()[0];
    assert_ne!(
        first, &alice_cred,
        "the creator is no longer in the group — they cannot be first"
    );
    assert_eq!(
        first, &bob_cred,
        "the regular member who took the lower leaf comes first: MEASURED that `other_members_credentials().next()` stops meaning 'creator' as soon as the creator is removed"
    );
}
