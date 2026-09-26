// SPDX-License-Identifier: Apache-2.0
//! `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE`, stage M1: the owner binding lives
//! in the GroupContext (`0xFF4D`), every KeyPackage advertises the binding and
//! role-certificate extension types, and a joiner reads owner and signer from
//! the verified `StagedWelcome`.
//!
//! The arms pin: the `0xFF4D` codec round-trips and rejects any other length
//! or version; a Welcome whose GroupContext lacks the binding is refused; the
//! binding survives later epochs and removals unchanged; a KeyPackage that
//! does not advertise the binding type cannot be added; and the signer
//! reported to the joiner is the committer who issued the Welcome, not the
//! member in leaf 0.
//!
//! Identities are built with `Identity::from_min_identity`, as in production:
//! `Identity::new` puts a label into the credential, which an owned group
//! rejects by construction (see `credential_is_signature_key.rs`).

mod common;

use common::RawMember;
use min_identity::{PrivateIdentity, ADDRESS_LEN, ED25519_PUB_LEN};
use min_ratchet::owner_binding::{
    OwnerBinding, OWNER_BINDING_EXTENSION_TYPE, OWNER_BINDING_LEN, OWNER_BINDING_VERSION,
};
use min_ratchet::role_registry::ROLE_REGISTRY_EXTENSION_TYPE;
use min_ratchet::{Identity, RatchetError, Session};
use openmls::prelude::{ExtensionType, KeyPackageIn, ProtocolVersion};
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use tls_codec::Deserialize as _;

const ALICE_DEST: [u8; ADDRESS_LEN] = [0xA1; ADDRESS_LEN];

fn identity(private: &PrivateIdentity) -> Identity {
    Identity::from_min_identity(private).expect("identity")
}

fn alice_binding(alice: &PrivateIdentity) -> OwnerBinding {
    OwnerBinding {
        sign_pub: alice.public().sign_pub_bytes(),
        owner_dest: ALICE_DEST,
    }
}

#[test]
fn binding_codec_round_trips_and_is_strict() {
    let binding = OwnerBinding {
        sign_pub: [7; ED25519_PUB_LEN],
        owner_dest: [9; ADDRESS_LEN],
    };
    let bytes = binding.encode();

    assert_eq!(
        OwnerBinding::decode(&bytes).ok(),
        Some(binding),
        "a valid encoding must decode back to the same binding"
    );
    assert_eq!(OWNER_BINDING_LEN, 57, "design §4.1: 1 + 32 + 24 bytes");

    let short = &bytes[..OWNER_BINDING_LEN - 1];
    let mut long = bytes.to_vec();
    long.push(0);
    let mut future = bytes;
    future[0] = OWNER_BINDING_VERSION + 1;
    for (arm, candidate) in [
        ("short", short),
        ("long", long.as_slice()),
        ("version", &future[..]),
    ] {
        assert!(
            matches!(
                OwnerBinding::decode(candidate),
                Err(RatchetError::MalformedOwnerBinding(_))
            ),
            "{arm}: a binding that is not exactly v1/57 B must be rejected"
        );
    }
}

#[test]
fn keypackage_advertises_the_binding_and_registry_types_only() {
    let me = PrivateIdentity::generate();
    let kp_bytes = identity(&me).keypackage().expect("keypackage");
    let provider = OpenMlsRustCrypto::default();
    let kp = KeyPackageIn::tls_deserialize_exact(&kp_bytes)
        .expect("keypackage bytes")
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .expect("keypackage validates");
    let advertised = kp.leaf_node().capabilities().extensions();

    for ext in [OWNER_BINDING_EXTENSION_TYPE, ROLE_REGISTRY_EXTENSION_TYPE] {
        assert!(
            advertised.contains(&ExtensionType::Unknown(ext)),
            "KeyPackage must advertise extension type {ext:#06X}, advertised {advertised:?}"
        );
    }
    // C4: the retired role-certificate type is not advertised, so a leaf of
    // this build cannot carry it at all.
    assert!(
        !advertised.contains(&ExtensionType::Unknown(0xFF4E)),
        "advertised {advertised:?}"
    );
}

/// T4: fail-closed. Arm first — a Welcome for a group without binding is
/// refused; then the control — an owned group's Welcome is accepted and
/// names the creator.
#[test]
fn welcome_without_owner_binding_is_rejected() {
    let alice = PrivateIdentity::generate();

    let carol = identity(&PrivateIdentity::generate());
    let mut plain = Session::create_group(identity(&alice)).expect("plain group");
    let add = plain
        .add_member(&carol.keypackage().expect("kp"))
        .expect("plain add");
    let refused = Session::join_owned_group(carol, &add.welcome).err();
    assert!(
        matches!(refused, Some(RatchetError::MissingOwnerBinding)),
        "a Welcome whose GroupContext carries no owner binding must fail closed, got {refused:?}"
    );

    let bob = identity(&PrivateIdentity::generate());
    let mut owned = Session::create_owned_group(identity(&alice), ALICE_DEST).expect("owned group");
    let add = owned
        .add_member(&bob.keypackage().expect("kp"))
        .expect("owned add");
    let (_bob, provenance) =
        Session::join_owned_group(bob, &add.welcome).expect("control: owned Welcome accepted");
    assert_eq!(
        provenance.binding,
        alice_binding(&alice),
        "control: the binding names the creator"
    );
}

#[test]
fn binding_survives_epochs_and_removals() {
    let alice = PrivateIdentity::generate();
    let expected = alice_binding(&alice);
    let bob = identity(&PrivateIdentity::generate());
    let carol = identity(&PrivateIdentity::generate());
    let dave = identity(&PrivateIdentity::generate());

    let mut a = Session::create_owned_group(identity(&alice), ALICE_DEST).expect("owned group");
    assert_eq!(
        a.owner_binding(),
        Some(expected),
        "epoch 0: creator's binding"
    );

    let add_b = a
        .add_member(&bob.keypackage().expect("kp"))
        .expect("add bob");
    let (mut b, _) = Session::join_owned_group(bob, &add_b.welcome).expect("bob joins");
    let add_c = a
        .add_member(&carol.keypackage().expect("kp"))
        .expect("add carol");
    b.apply_commit(&add_c.commit)
        .expect("bob applies add carol");
    let (mut c, _) = Session::join_owned_group(carol, &add_c.welcome).expect("carol joins");

    // The creator leaves the tree; the binding must not drift to leaf 0's
    // next occupant (R2). She goes by her own proposal: since C2 the owner's
    // leaf is nobody else's to remove (design §5.2, V7a), and the scene here
    // is about the binding outliving the leaf, not about who may pull it.
    let leave = a
        .propose_self_leave()
        .expect("the creator proposes her exit");
    for member in [&mut b, &mut c] {
        member
            .apply_self_leave_proposal(&leave)
            .expect("member queues the creator's exit");
    }
    let rm = b
        .commit_pending_proposals()
        .expect("bob covers the creator's exit")
        .expect("the exit produced a commit");
    c.apply_commit(&rm).expect("carol applies removal");
    let add_d = c
        .add_member(&dave.keypackage().expect("kp"))
        .expect("add dave");
    b.apply_commit(&add_d.commit).expect("bob applies add dave");
    let (d, provenance) = Session::join_owned_group(dave, &add_d.welcome).expect("dave joins");

    assert_eq!(d.current_epoch(), 4, "scene: four commits happened");
    assert_eq!(
        provenance.binding, expected,
        "a joiner after the creator's removal still reads the creator's binding"
    );
    for (who, session) in [("bob", &b), ("carol", &c), ("dave", &d)] {
        assert_eq!(
            session.owner_binding(),
            Some(expected),
            "{who}: binding unchanged at epoch 4"
        );
    }
}

/// valn0502 (`openmls public_group/validation.rs:392-405`): once the binding
/// sits in the GroupContext, a KeyPackage that does not advertise its type
/// cannot be added.
#[test]
fn keypackage_without_capability_cannot_be_added() {
    let alice = PrivateIdentity::generate();
    let mut a = Session::create_owned_group(identity(&alice), ALICE_DEST).expect("owned group");

    let bare = RawMember::honest().keypackage(&[]);
    let refused = a.add_member(&bare).err();
    // `ProposalValidationError::InsufficientCapabilities`
    // (`openmls group/errors.rs:499-501`).
    assert!(
        matches!(&refused, Some(RatchetError::Library(m)) if m.contains("capabilities of the add proposal are insufficient")),
        "a KeyPackage without the 0xFF4D capability must not be added to an owned group, got {refused:?}"
    );
    assert_eq!(
        a.current_epoch(),
        0,
        "a refused add does not advance the epoch"
    );

    let bob = identity(&PrivateIdentity::generate());
    a.add_member(&bob.keypackage().expect("kp"))
        .expect("control: a production KeyPackage is added");
    assert_eq!(a.current_epoch(), 1, "control: the add advanced the epoch");

    let mut plain = Session::create_group(identity(&alice)).expect("plain group");
    plain
        .add_member(&RawMember::honest().keypackage(&[]))
        .expect("control: without a binding the same KeyPackage is added");
}

/// The Welcome signer is the committer that produced it, read from the
/// verified tree — not leaf 0 and not the binding.
#[test]
fn welcome_sender_is_the_committer_not_leaf_zero() {
    let alice = PrivateIdentity::generate();
    let bob_priv = PrivateIdentity::generate();
    let bob_key = bob_priv.public().sign_pub_bytes().to_vec();
    let alice_key = alice.public().sign_pub_bytes().to_vec();
    let bob = identity(&bob_priv);
    let carol = identity(&PrivateIdentity::generate());

    let mut a = Session::create_owned_group(identity(&alice), ALICE_DEST).expect("owned group");
    let add_b = a
        .add_member(&bob.keypackage().expect("kp"))
        .expect("add bob");
    let (mut b, bob_provenance) =
        Session::join_owned_group(bob, &add_b.welcome).expect("bob joins");

    let add_c = b
        .add_member(&carol.keypackage().expect("kp"))
        .expect("bob adds carol");
    a.apply_commit(&add_c.commit).expect("alice applies");
    let (_c, carol_provenance) =
        Session::join_owned_group(carol, &add_c.welcome).expect("carol joins");

    assert_eq!(
        carol_provenance.signer_signature_key, bob_key,
        "Carol's Welcome was signed by Bob, the committer"
    );
    assert_eq!(
        carol_provenance.binding.sign_pub.to_vec(),
        alice_key,
        "the binding still names Alice"
    );
    assert_eq!(
        bob_provenance.signer_signature_key, alice_key,
        "control: Bob's Welcome was signed by Alice"
    );
}
