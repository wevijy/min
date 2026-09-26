// SPDX-License-Identifier: Apache-2.0
//! Design V0: a leaf of an owned group carries no extension at all — the
//! allowed list is empty. Roles live in the GroupContext registry, so a leaf
//! has nothing to carry, and a leaf that carries something inflates every
//! later Welcome.
//!
//! The retired role-certificate type `0xFF4E` gets no exemption: an old
//! build's certificate is refused like any foreign type. Arms cover every
//! path a leaf enters the tree by — the UpdatePath, an added KeyPackage
//! (local and incoming) and the tree of a Welcome — each against a control
//! that lands on the same scene.

mod common;

use common::{RawMember, M1_EXTENSION_TYPES};
use min_identity::{PrivateIdentity, ADDRESS_LEN};
use min_ratchet::{Identity, RatchetError, Session};
use openmls::prelude::{Extension, UnknownExtension};

const ALICE_DEST: [u8; ADDRESS_LEN] = [0xA1; ADDRESS_LEN];

/// The leaf type role certificates rode in before C4.
const RETIRED_ROLE_CERT_TYPE: u16 = 0xFF4E;
/// A leaf type no build ever used.
const FOREIGN_LEAF_EXTENSION_TYPE: u16 = 0xFF4F;

fn identity(private: &PrivateIdentity) -> Identity {
    Identity::from_min_identity(private).expect("identity")
}

fn owned_group() -> Session {
    Session::create_owned_group(identity(&PrivateIdentity::generate()), ALICE_DEST)
        .expect("owned group")
}

/// The owned group's types plus `kind`, advertised by the raw leaf itself so
/// that openmls lets the extension through to our check.
fn advertising(kind: u16) -> Vec<u16> {
    let mut types = M1_EXTENSION_TYPES.to_vec();
    types.push(kind);
    types
}

fn leaf_extension(kind: u16) -> Vec<Extension> {
    vec![Extension::Unknown(kind, UnknownExtension(vec![0; 64]))]
}

/// A raw member joins through the owner's Add, advertising `kind`.
fn join_raw(owner: &mut Session, kind: u16) -> RawMember {
    let mut raw = RawMember::honest();
    let add = owner
        .add_member(&raw.keypackage(&advertising(kind)))
        .expect("owner adds raw member");
    raw.join(&add.welcome);
    raw
}

/// Applies `commit` at the owner and returns the error with the epoch
/// check: a refused commit must leave the group where it was.
fn refused_by_owner(alice: &mut Session, commit: &[u8]) -> RatchetError {
    let epoch_before = alice.current_epoch();
    let err = alice
        .apply_commit_gated(commit, |_| true)
        .expect_err("the commit must be refused");
    assert_eq!(alice.current_epoch(), epoch_before, "refusal before merge");
    err
}

#[test]
fn a_leaf_extension_in_an_update_path_is_refused() {
    for kind in [RETIRED_ROLE_CERT_TYPE, FOREIGN_LEAF_EXTENSION_TYPE] {
        let mut alice = owned_group();
        let mut rob = join_raw(&mut alice, kind);
        let commit = rob.self_update_with_leaf_extensions(&advertising(kind), leaf_extension(kind));
        let err = refused_by_owner(&mut alice, &commit);
        assert!(
            matches!(err, RatchetError::ForbiddenLeafExtension(found) if found == kind),
            "{kind:#06x}: got {err:?}"
        );

        // Control on a fresh scene: rob merged his refused commit himself.
        let mut alice = owned_group();
        let mut rob = join_raw(&mut alice, kind);
        let clean = rob.self_update_with_leaf_extensions(&advertising(kind), vec![]);
        alice
            .apply_commit_gated(&clean, |_| true)
            .expect("control: a bare self-update lands");
    }
}

#[test]
fn a_keypackage_carrying_a_leaf_extension_is_not_added() {
    let kind = RETIRED_ROLE_CERT_TYPE;

    // Local add.
    let mut alice = owned_group();
    let newcomer = RawMember::honest();
    let refused = alice.add_member(
        &newcomer.keypackage_with_leaf_extensions(&advertising(kind), leaf_extension(kind)),
    );
    assert!(
        matches!(refused, Err(RatchetError::ForbiddenLeafExtension(found)) if found == kind),
        "got {:?}",
        refused.err()
    );
    alice
        .add_member(&newcomer.keypackage(&advertising(kind)))
        .expect("control: the same newcomer without the extension is added");

    // Incoming Add.
    let mut alice = owned_group();
    let mut rob = join_raw(&mut alice, kind);
    let newcomer = RawMember::honest();
    let (commit, _) = rob
        .add(&newcomer.keypackage_with_leaf_extensions(&advertising(kind), leaf_extension(kind)));
    let err = refused_by_owner(&mut alice, &commit);
    assert!(
        matches!(err, RatchetError::ForbiddenLeafExtension(found) if found == kind),
        "got {err:?}"
    );
}

#[test]
fn a_welcome_whose_tree_holds_a_leaf_extension_is_refused() {
    let kind = RETIRED_ROLE_CERT_TYPE;
    let mut alice = owned_group();
    let mut rob = join_raw(&mut alice, kind);
    // The owner refuses this, but rob's own state keeps the leaf.
    let _ = rob.self_update_with_leaf_extensions(&advertising(kind), leaf_extension(kind));
    let dave = identity(&PrivateIdentity::generate());
    let (_, welcome) = rob.add(&dave.keypackage().expect("kp"));
    let refused = Session::join_owned_group(dave, &welcome).err();
    assert!(
        matches!(refused, Some(RatchetError::ForbiddenLeafExtension(found)) if found == kind),
        "the joiner checks every leaf of the tree, got {refused:?}"
    );

    // Control: the same adder with a bare leaf is joined through.
    let mut alice = owned_group();
    let mut rob = join_raw(&mut alice, kind);
    let dave = identity(&PrivateIdentity::generate());
    let (_, welcome) = rob.add(&dave.keypackage().expect("kp"));
    Session::join_owned_group(dave, &welcome).expect("control: a bare tree joins");
}
