//! `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` T7 (design R6): inside an owned
//! group every leaf's credential content must equal its own signature key.
//!
//! The node matches members by credential bytes (`CommitAuthInfo::removed`,
//! the Remove gate) while the binding and future role certificates name
//! signature keys. A leaf whose credential carries someone else's key would
//! read as that someone to the gate. `openmls` has no Authentication Service
//! of its own, so the check is ours: at join (the Welcome signer's leaf), in
//! an incoming UpdatePath, and for a KeyPackage being added — locally or by
//! an incoming commit.
//!
//! The group without a binding keeps accepting label credentials: 1:1
//! sessions and `Identity::new` tests live there.

mod common;

use common::{RawMember, M1_EXTENSION_TYPES};
use min_identity::{PrivateIdentity, ADDRESS_LEN};
use min_ratchet::{Identity, RatchetError, Session};

const ALICE_DEST: [u8; ADDRESS_LEN] = [0xA1; ADDRESS_LEN];

fn identity(private: &PrivateIdentity) -> Identity {
    Identity::from_min_identity(private).expect("identity")
}

#[test]
#[ignore = "GROUP-BURST S2: R6 at join"]
fn signer_credential_not_equal_signature_key_is_rejected() {
    // Arm: the Welcome signer's credential is a label, not its key.
    let labelled = Identity::new(b"alice").expect("label identity");
    let mut a = Session::create_owned_group(labelled, ALICE_DEST).expect("owned group");
    let bob = identity(&PrivateIdentity::generate());
    let add = a
        .add_member(&bob.keypackage().expect("kp"))
        .expect("add bob");
    let refused = Session::join_owned_group(bob, &add.welcome).err();
    assert!(
        matches!(refused, Some(RatchetError::CredentialNotSignatureKey)),
        "a Welcome signed by a leaf whose credential is not its signature key must be refused, got {refused:?}"
    );

    // Control: the same scene with a production identity joins.
    let alice = PrivateIdentity::generate();
    let mut a = Session::create_owned_group(identity(&alice), ALICE_DEST).expect("owned group");
    let bob = identity(&PrivateIdentity::generate());
    let add = a
        .add_member(&bob.keypackage().expect("kp"))
        .expect("add bob");
    Session::join_owned_group(bob, &add.welcome).expect("control: honest signer accepted");
}

#[test]
#[ignore = "GROUP-BURST S2: R6 in UpdatePath"]
fn update_path_credential_not_equal_signature_key_is_rejected() {
    let alice = PrivateIdentity::generate();
    let alice_key = alice.public().sign_pub_bytes().to_vec();
    let mut a = Session::create_owned_group(identity(&alice), ALICE_DEST).expect("owned group");
    let mut mallory = RawMember::honest();
    let add_m = a
        .add_member(&mallory.keypackage(&M1_EXTENSION_TYPES))
        .expect("add mallory");
    mallory.join(&add_m.welcome);

    // Control: the same committer's honest self-update applies.
    let honest = mallory.self_update_with_credential(mallory.signature_key());
    a.apply_commit(&honest)
        .expect("control: an honest UpdatePath applies");
    assert_eq!(a.current_epoch(), 2, "control: epoch advanced");

    // Arm: Mallory keeps her signature key but claims Alice's key as her
    // credential.
    let rebound = mallory.self_update_with_credential(alice_key.clone());
    let outcome = a.apply_commit(&rebound);
    assert!(
        matches!(outcome, Err(RatchetError::CredentialNotSignatureKey)),
        "an UpdatePath leaf whose credential is not its signature key must be refused, got {outcome:?}"
    );
    assert_eq!(a.current_epoch(), 2, "a refused commit leaves the epoch");
    assert_eq!(
        a.other_members_credentials(),
        vec![mallory.signature_key()],
        "Mallory's leaf still carries her own key"
    );
}

#[test]
#[ignore = "GROUP-BURST S2: R6 for added KeyPackages"]
fn added_keypackage_credential_not_equal_signature_key_is_rejected() {
    let alice = PrivateIdentity::generate();
    let alice_key = alice.public().sign_pub_bytes().to_vec();
    let mut a = Session::create_owned_group(identity(&alice), ALICE_DEST).expect("owned group");

    // Arm 1: the local add of a KeyPackage claiming Alice's key.
    let impostor = RawMember::with_credential(alice_key.clone());
    let refused = a
        .add_member(&impostor.keypackage(&M1_EXTENSION_TYPES))
        .err();
    assert!(
        matches!(refused, Some(RatchetError::CredentialNotSignatureKey)),
        "adding a KeyPackage whose credential is not its signature key must be refused, got {refused:?}"
    );
    assert_eq!(a.current_epoch(), 0, "a refused add leaves the epoch");

    let mut mallory = RawMember::honest();
    let add_m = a
        .add_member(&mallory.keypackage(&M1_EXTENSION_TYPES))
        .expect("add mallory");
    mallory.join(&add_m.welcome);

    // Control: Mallory's commit adding an honest KeyPackage applies.
    let (honest_add, _) = mallory.add(&RawMember::honest().keypackage(&M1_EXTENSION_TYPES));
    a.apply_commit(&honest_add)
        .expect("control: an honest incoming Add applies");
    assert_eq!(a.current_epoch(), 2, "control: epoch advanced");

    // Arm 2: Mallory's commit adding the impostor.
    let impostor = RawMember::with_credential(alice_key);
    let (forged_add, _) = mallory.add(&impostor.keypackage(&M1_EXTENSION_TYPES));
    let outcome = a.apply_commit(&forged_add);
    assert!(
        matches!(outcome, Err(RatchetError::CredentialNotSignatureKey)),
        "an incoming Add of a KeyPackage whose credential is not its signature key must be refused, got {outcome:?}"
    );
    assert_eq!(a.current_epoch(), 2, "a refused commit leaves the epoch");
}
