//! `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` T5: a member who rewrites the owner
//! binding with a GroupContextExtensions commit must not reach merge.
//!
//! The policy "GCE is refused for every role" belongs to the node's commit
//! gate (stage S3); `min-node` has no `openmls` dependency and no API that
//! emits a GCE commit, so the attack cannot be built there. This file pins
//! the half `min-ratchet` owns: `CommitAuthInfo` tells the gate that a commit
//! touches the GroupContext extensions and who signed it, and a gate that
//! refuses such commits leaves the group untouched. The closure below is the
//! S3 rule written out; roles do not exist at this layer, so "admin" and
//! "member" are the same arm here.
//!
//! The attacker is a raw `openmls` client (`common::RawMember`): a modified
//! client does not go through our API.

mod common;

use common::{binding_extensions, RawMember, M1_EXTENSION_TYPES};
use min_identity::{PrivateIdentity, ADDRESS_LEN};
use min_ratchet::owner_binding::OwnerBinding;
use min_ratchet::{CommitAuthInfo, Identity, RatchetError, Session};

const ALICE_DEST: [u8; ADDRESS_LEN] = [0xA1; ADDRESS_LEN];
const MALLORY_DEST: [u8; ADDRESS_LEN] = [0x3D; ADDRESS_LEN];

fn identity(private: &PrivateIdentity) -> Identity {
    Identity::from_min_identity(private).expect("identity")
}

/// What the gate saw: `(touches_gce, committer_signature_key)`.
type Seen = Option<(bool, Vec<u8>)>;

/// The S3 rule: a GroupContextExtensions commit is refused whoever signed it.
fn refuse_gce(seen: &mut Seen) -> impl FnOnce(&CommitAuthInfo) -> bool + '_ {
    move |info| {
        *seen = Some((info.touches_gce, info.committer_signature_key.clone()));
        !info.touches_gce
    }
}

#[test]
#[ignore = "GROUP-BURST S2: CommitAuthInfo::touches_gce"]
fn member_gce_commit_rewriting_binding_is_unauthorized() {
    // Arm: Mallory, a member, rewrites the binding to name herself.
    let alice = PrivateIdentity::generate();
    let mut a = Session::create_owned_group(identity(&alice), ALICE_DEST).expect("owned group");
    let mut mallory = RawMember::honest();
    let add_m = a
        .add_member(&mallory.keypackage(&M1_EXTENSION_TYPES))
        .expect("add mallory");
    mallory.join(&add_m.welcome);
    let epoch_before = a.current_epoch();
    let binding_before = a.owner_binding();

    let forged = OwnerBinding {
        sign_pub: mallory
            .signature_key()
            .try_into()
            .expect("Ed25519 key is 32 bytes"),
        owner_dest: MALLORY_DEST,
    };
    let gce = mallory.commit_group_context_extensions(binding_extensions(forged.encode().to_vec()));

    let mut seen: Seen = None;
    let outcome = a.apply_commit_gated(&gce, refuse_gce(&mut seen));
    let (touches_gce, committer_key) =
        seen.expect("scene: openmls staged the GCE commit and handed it to the gate");

    assert!(
        touches_gce,
        "a GroupContextExtensions commit must be reported to the gate (outcome {outcome:?})"
    );
    assert_eq!(
        committer_key,
        mallory.signature_key(),
        "the gate must see the committer's signature key"
    );
    assert!(
        matches!(outcome, Err(RatchetError::Unauthorized)),
        "the refused GCE commit must come back Unauthorized, got {outcome:?}"
    );
    assert_eq!(
        a.current_epoch(),
        epoch_before,
        "a refused commit leaves the epoch"
    );
    assert_eq!(
        a.owner_binding(),
        binding_before,
        "a refused commit leaves the binding"
    );

    // Control: the owner's ordinary Add passes the same gate at a member.
    let bob = identity(&PrivateIdentity::generate());
    let carol = identity(&PrivateIdentity::generate());
    let mut a = Session::create_owned_group(identity(&alice), ALICE_DEST).expect("owned group");
    let add_b = a
        .add_member(&bob.keypackage().expect("kp"))
        .expect("add bob");
    let (mut b, _) = Session::join_owned_group(bob, &add_b.welcome).expect("bob joins");
    let add_c = a
        .add_member(&carol.keypackage().expect("kp"))
        .expect("add carol");

    let mut seen: Seen = None;
    let outcome = b.apply_commit_gated(&add_c.commit, refuse_gce(&mut seen));
    let (touches_gce, committer_key) = seen.expect("control: the Add reached the gate");
    assert!(
        outcome.is_ok(),
        "control: the owner's Add passes, got {outcome:?}"
    );
    assert!(!touches_gce, "control: an Add does not touch GCE");
    assert_eq!(
        committer_key,
        alice.public().sign_pub_bytes().to_vec(),
        "control: the gate sees Alice's signature key"
    );
    assert_eq!(
        b.current_epoch(),
        2,
        "control: the Add advanced Bob's epoch"
    );
}
