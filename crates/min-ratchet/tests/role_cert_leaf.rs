//! `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` M2: owner-signed role certificates
//! in the admin's own leaf.
//!
//! An admin's right to invite has to be checkable by a newcomer who knows no
//! roles yet, and by members who may have missed the promotion. Both read it
//! from the same place: the certificate the admin placed in his leaf with the
//! commit that adds someone. So the tests follow the certificate through
//! every path the tree gives it:
//!
//! - into the UpdatePath leaf of the admin's Add, seen by a member applying
//!   the commit and by the newcomer joining through its Welcome;
//! - through the admin's later commits, which keep the leaf's extensions;
//! - out of the committer's current leaf when a commit has no UpdatePath —
//!   the newcomer reads the tree, not the path, so members must too.
//!
//! Design R7b closes the other direction: an owned group's leaf carries no
//! extension but a certificate, and a carried certificate must verify for
//! that leaf. Arms cover the UpdatePath, an added KeyPackage (local and
//! incoming) and the tree of a Welcome, each against a control that lands.

mod common;

use common::{role_cert_extension, RawMember, M1_EXTENSION_TYPES};
use min_identity::{PrivateIdentity, ADDRESS_LEN};
use min_ratchet::role_cert::{CertRole, RoleCert, ROLE_CERT_NO_EXPIRY};
use min_ratchet::{Identity, LeafRoleCert, RatchetError, Session};
use openmls::prelude::{Extension, UnknownExtension};

const ALICE_DEST: [u8; ADDRESS_LEN] = [0xA1; ADDRESS_LEN];
const BOB_DEST: [u8; ADDRESS_LEN] = [0xB0; ADDRESS_LEN];
const ROB_DEST: [u8; ADDRESS_LEN] = [0x0B; ADDRESS_LEN];

/// A leaf extension type outside the allowlist, advertised by the leaf
/// itself so that openmls lets it through to our check.
const FOREIGN_LEAF_EXTENSION_TYPE: u16 = 0xFF4F;

fn identity(private: &PrivateIdentity) -> Identity {
    Identity::from_min_identity(private).expect("identity")
}

fn key(private: &PrivateIdentity) -> Vec<u8> {
    private.public().sign_pub_bytes().to_vec()
}

fn owned_group() -> Session {
    Session::create_owned_group(identity(&PrivateIdentity::generate()), ALICE_DEST)
        .expect("owned group")
}

/// A production member joins through the owner's Add.
fn join_production(owner: &mut Session) -> (PrivateIdentity, Session) {
    let private = PrivateIdentity::generate();
    let id = identity(&private);
    let add = owner
        .add_member(&id.keypackage().expect("kp"))
        .expect("owner adds");
    let (session, _) = Session::join_owned_group(id, &add.welcome).expect("joins");
    (private, session)
}

/// A raw member joins through the owner's Add.
fn join_raw(owner: &mut Session) -> RawMember {
    let mut raw = RawMember::honest();
    let add = owner
        .add_member(&raw.keypackage(&M1_EXTENSION_TYPES))
        .expect("owner adds raw member");
    raw.join(&add.welcome);
    raw
}

/// Applies `commit` and returns the certificate the gate saw.
fn committer_cert(session: &mut Session, commit: &[u8]) -> Result<Option<RoleCert>, RatchetError> {
    let mut seen = None;
    session.apply_commit_gated(commit, |info| {
        seen = Some(info.committer_cert);
        true
    })?;
    Ok(seen.expect("the gate ran"))
}

#[test]
fn only_the_owner_signs_role_certificates() {
    let mut alice = owned_group();
    let (bob_private, bob) = join_production(&mut alice);
    let bob_key = key(&bob_private);
    let binding = alice.owner_binding().expect("binding");

    let cert = alice
        .sign_role_cert(&bob_key, BOB_DEST, CertRole::Admin, 10.0)
        .expect("control: the owner signs");
    assert_eq!(cert.not_after, ROLE_CERT_NO_EXPIRY);
    cert.verify(&alice.group_id_bytes(), &bob_key, &binding)
        .expect("control: the owner's certificate verifies");

    let refused = bob.sign_role_cert(&bob_key, BOB_DEST, CertRole::Admin, 10.0);
    assert!(
        matches!(refused, Err(RatchetError::NotGroupOwner)),
        "a member must not sign certificates, got {refused:?}"
    );
}

#[test]
fn an_admin_add_carries_the_certificate_to_members_and_to_the_newcomer() {
    let mut alice = owned_group();
    let (bob_private, mut bob) = join_production(&mut alice);
    let bob_key = key(&bob_private);
    let cert = alice
        .sign_role_cert(&bob_key, BOB_DEST, CertRole::Admin, 10.0)
        .expect("owner signs");

    let dave = identity(&PrivateIdentity::generate());
    let add = bob
        .add_member_with_role_cert(&dave.keypackage().expect("kp"), &cert)
        .expect("admin adds with his certificate");

    assert_eq!(
        committer_cert(&mut alice, &add.commit).expect("member applies"),
        Some(cert),
        "the member applying the Add must see the admin's certificate"
    );
    let (_, provenance) = Session::join_owned_group(dave, &add.welcome).expect("newcomer joins");
    assert_eq!(provenance.signer_signature_key, bob_key);
    assert_eq!(
        provenance.leaf_certs,
        vec![LeafRoleCert {
            signature_key: bob_key,
            cert
        }],
        "the newcomer must find the same certificate in the signer's leaf"
    );
    assert_eq!(alice.current_epoch(), bob.current_epoch());
}

/// `GROUP-OWNERSHIP-CONTINUITY`: the owner grants Bob co-ownership; Bob
/// activates it on-chain (same lazy-placement rule as an admin cert) and,
/// without the owner taking any further part, delegates admin rights to
/// Rob, who then invites a newcomer under that delegated certificate
/// himself. Members and the newcomer must both resolve it through pass B.
#[test]
fn a_co_owner_delegates_an_admin_certificate_that_others_verify_in_pass_b() {
    let mut alice = owned_group();
    let (bob_private, mut bob) = join_production(&mut alice);
    let bob_key = key(&bob_private);
    let bob_owner_cert = alice
        .sign_role_cert(&bob_key, BOB_DEST, CertRole::Owner, 10.0)
        .expect("owner grants co-ownership");

    // Bob activates his co-owner certificate on-chain the first time he
    // invites, carrying it in his own leaf exactly as an admin would.
    let rob_private = PrivateIdentity::generate();
    let rob_id = identity(&rob_private);
    let rob_key = key(&rob_private);
    let add_rob = bob
        .add_member_with_role_cert(&rob_id.keypackage().expect("kp"), &bob_owner_cert)
        .expect("co-owner adds with his own certificate");
    alice
        .apply_commit(&add_rob.commit)
        .expect("owner applies the co-owner's add");
    let (mut rob, _) = Session::join_owned_group(rob_id, &add_rob.welcome).expect("rob joins");

    // The owner takes no further part from here: Bob, a verified co-owner,
    // delegates admin rights to Rob.
    let delegated = bob
        .sign_delegated_role_cert(
            &bob_owner_cert,
            &rob_key,
            ROB_DEST,
            20.0,
            ROLE_CERT_NO_EXPIRY,
        )
        .expect("a verified co-owner delegates an admin certificate");
    assert_eq!(delegated.role, CertRole::Admin);
    let binding = bob.owner_binding().expect("binding");
    assert!(
        delegated
            .verify(&bob.group_id_bytes(), &rob_key, &binding)
            .is_err(),
        "control: pass A alone does not see a co-owner's signature",
    );

    let eve = identity(&PrivateIdentity::generate());
    let add_eve = rob
        .add_member_with_role_cert(&eve.keypackage().expect("kp"), &delegated)
        .expect("the delegate invites under his certificate");

    assert_eq!(
        committer_cert(&mut alice, &add_eve.commit).expect("owner applies the delegate's add"),
        Some(delegated),
        "the owner must resolve the delegate's certificate through pass B",
    );

    let (_, provenance) = Session::join_owned_group(eve, &add_eve.welcome).expect("eve joins");
    assert_eq!(provenance.signer_signature_key, rob_key);
    let mut certs = provenance.leaf_certs.clone();
    certs.sort_by_key(|c| c.signature_key.clone());
    let mut expected = vec![
        LeafRoleCert {
            signature_key: bob_key,
            cert: bob_owner_cert,
        },
        LeafRoleCert {
            signature_key: rob_key,
            cert: delegated,
        },
    ];
    expected.sort_by_key(|c| c.signature_key.clone());
    assert_eq!(
        certs, expected,
        "the newcomer must find both the co-owner's and the delegate's certificates"
    );
}

/// Counterfactual: a co-owner may never delegate `role: Owner` — the depth
/// rule is structural in [`Session::sign_delegated_role_cert`], which always
/// signs `Admin` regardless of what the caller might want.
#[test]
fn a_co_owner_cannot_sign_a_delegated_owner_certificate() {
    let mut alice = owned_group();
    let (bob_private, bob) = join_production(&mut alice);
    let bob_key = key(&bob_private);
    let bob_owner_cert = alice
        .sign_role_cert(&bob_key, BOB_DEST, CertRole::Owner, 10.0)
        .expect("owner grants co-ownership");
    let rob_key = key(&PrivateIdentity::generate());
    let delegated = bob
        .sign_delegated_role_cert(
            &bob_owner_cert,
            &rob_key,
            ROB_DEST,
            20.0,
            ROLE_CERT_NO_EXPIRY,
        )
        .expect("a verified co-owner delegates");
    assert_eq!(
        delegated.role,
        CertRole::Admin,
        "sign_delegated_role_cert must never grant Owner"
    );
}

/// Counterfactual: an ordinary member (no accepted `RoleCert{Owner}`) cannot
/// delegate, even by presenting someone else's certificate — the proof is
/// checked against the presenter's own signing key, not just decoded.
#[test]
fn presenting_someone_elses_owner_certificate_does_not_grant_delegation() {
    let mut alice = owned_group();
    let (bob_private, _bob) = join_production(&mut alice);
    let bob_key = key(&bob_private);
    let bob_owner_cert = alice
        .sign_role_cert(&bob_key, BOB_DEST, CertRole::Owner, 10.0)
        .expect("owner grants Bob co-ownership");
    let (_carol_private, carol) = join_production(&mut alice);
    let rob_key = key(&PrivateIdentity::generate());
    let refused = carol.sign_delegated_role_cert(
        &bob_owner_cert,
        &rob_key,
        ROB_DEST,
        20.0,
        ROLE_CERT_NO_EXPIRY,
    );
    assert!(
        matches!(refused, Err(RatchetError::NotGroupOwner)),
        "carol delegated by presenting bob's certificate: {refused:?}"
    );
}

/// `GROUP-DELEGATED-CERT-DANGLES-AFTER-CO-OWNER-KICK` scene, after the kick.
struct CoOwnerKicked {
    alice: Session,
    rob: Session,
    delegated: Option<RoleCert>,
}

/// Bob holds an owner-issued co-owner certificate and places it in his leaf
/// by adding Rob. With `delegate`, Bob then delegates Rob an Admin
/// certificate, which Rob places in his own leaf by adding Eve. Alice, the
/// owner, applies everything, then kicks Bob; Rob applies the kick.
fn co_owner_kicked(delegate: bool) -> CoOwnerKicked {
    let mut alice = owned_group();
    let (bob_private, mut bob) = join_production(&mut alice);
    let bob_key = key(&bob_private);
    let bob_owner_cert = alice
        .sign_role_cert(&bob_key, BOB_DEST, CertRole::Owner, 10.0)
        .expect("owner grants co-ownership");
    let rob_private = PrivateIdentity::generate();
    let rob_id = identity(&rob_private);
    let add_rob = bob
        .add_member_with_role_cert(&rob_id.keypackage().expect("kp"), &bob_owner_cert)
        .expect("the co-owner places his certificate by adding rob");
    alice
        .apply_commit(&add_rob.commit)
        .expect("owner applies the co-owner's add");
    let (mut rob, _) = Session::join_owned_group(rob_id, &add_rob.welcome).expect("rob joins");
    let delegated = if delegate {
        let delegated = bob
            .sign_delegated_role_cert(
                &bob_owner_cert,
                &key(&rob_private),
                ROB_DEST,
                20.0,
                ROLE_CERT_NO_EXPIRY,
            )
            .expect("the co-owner delegates an admin certificate");
        let eve = identity(&PrivateIdentity::generate());
        let add_eve = rob
            .add_member_with_role_cert(&eve.keypackage().expect("kp"), &delegated)
            .expect("rob places the delegated certificate by adding eve");
        alice
            .apply_commit(&add_eve.commit)
            .expect("owner applies the delegate's add");
        Some(delegated)
    } else {
        None
    };
    let kick = alice
        .remove_member_by_identity(&bob_key)
        .expect("the owner kicks the co-owner");
    rob.apply_commit(&kick).expect("rob applies the kick");
    CoOwnerKicked {
        alice,
        rob,
        delegated,
    }
}

/// The owner adds a newcomer after the kick, Rob applies the Add, and the
/// newcomer joins; returns the certificates the newcomer's join read.
fn newcomer_after_kick(scene: &mut CoOwnerKicked) -> Result<Vec<LeafRoleCert>, RatchetError> {
    let frank = identity(&PrivateIdentity::generate());
    let add = scene
        .alice
        .add_member(&frank.keypackage().expect("kp"))
        .expect("the owner adds a newcomer");
    scene
        .rob
        .apply_commit(&add.commit)
        .expect("rob applies the owner's add");
    Session::join_owned_group(frank, &add.welcome).map(|(_, provenance)| provenance.leaf_certs)
}

/// Control for the arm below: a kicked co-owner's own certificate leaves
/// the tree with his leaf, so a kick by itself keeps the group open.
#[test]
fn kicking_a_co_owner_who_delegated_nothing_leaves_joins_open() {
    let mut scene = co_owner_kicked(false);
    let leaf_certs = newcomer_after_kick(&mut scene).expect("a newcomer joins after the kick");
    assert!(
        leaf_certs.is_empty(),
        "the co-owner's certificate left with his leaf: {leaf_certs:?}"
    );
}

/// `GROUP-DELEGATED-CERT-DANGLES-AFTER-CO-OWNER-KICK`: the kick takes the
/// co-owner's key out of pass A, and the certificate he delegated stays in
/// Rob's leaf. A newcomer the owner invites afterwards must still join, and
/// the dangling certificate must grant him nothing.
///
/// Measured red on this branch: the join fails whole with
/// `InvalidRoleCert` — `tree_role_certs` is fail-closed per leaf, so one
/// unverifiable certificate anywhere in the tree refuses every Welcome, and
/// the owner's Add has already moved the members' epoch by then. The
/// control above differs only in the delegation and joins. Closing it needs
/// a decision on the delegated certificate's fate after the kick (skip it in
/// the tree scan, remove the delegate with the co-owner, gate the kick on a
/// re-issue, ...), which `plans/group-ownership-cert.md` §4/U-CO5 leaves open.
#[test]
#[ignore = "open fork: a certificate delegated by a kicked co-owner refuses every later join"]
fn a_newcomer_joins_after_the_owner_kicks_a_co_owner_who_delegated() {
    let mut scene = co_owner_kicked(true);
    let delegated = scene.delegated.expect("the scene delegates");
    let leaf_certs = newcomer_after_kick(&mut scene)
        .unwrap_or_else(|e| panic!("a newcomer invited by the owner was refused: {e:?}"));
    assert!(
        !leaf_certs.iter().any(|leaf| leaf.cert == delegated),
        "a certificate delegated by a kicked co-owner granted the newcomer a role"
    );
}

#[test]
fn a_welcome_from_the_owner_carries_no_certificate_until_one_is_placed() {
    // Control for the test above: certificates exist in the tree only once
    // an admin has placed one.
    let mut alice = owned_group();
    let dave = identity(&PrivateIdentity::generate());
    let add = alice
        .add_member(&dave.keypackage().expect("kp"))
        .expect("owner adds");
    let (_, provenance) = Session::join_owned_group(dave, &add.welcome).expect("joins");
    assert!(provenance.leaf_certs.is_empty());
}

#[test]
fn the_certificate_stays_in_the_leaf_through_the_admins_later_commits() {
    let mut alice = owned_group();
    let (bob_private, mut bob) = join_production(&mut alice);
    let bob_key = key(&bob_private);
    let cert = alice
        .sign_role_cert(&bob_key, BOB_DEST, CertRole::Admin, 10.0)
        .expect("owner signs");
    let dave_private = PrivateIdentity::generate();
    let dave = identity(&dave_private);
    let add = bob
        .add_member_with_role_cert(&dave.keypackage().expect("kp"), &cert)
        .expect("admin adds");
    committer_cert(&mut alice, &add.commit).expect("member applies the Add");

    // The admin's next commit sets no leaf extensions of its own.
    let remove = bob
        .remove_member_by_identity(&key(&dave_private))
        .expect("admin removes");
    assert_eq!(
        committer_cert(&mut alice, &remove).expect("member applies the Remove"),
        Some(cert),
        "a later commit of the admin must keep the certificate in his leaf"
    );

    // A newcomer invited by the owner still sees it in the tree.
    let erin = identity(&PrivateIdentity::generate());
    let add_erin = alice
        .add_member(&erin.keypackage().expect("kp"))
        .expect("owner adds");
    let (_, provenance) = Session::join_owned_group(erin, &add_erin.welcome).expect("joins");
    assert_eq!(
        provenance.leaf_certs,
        vec![LeafRoleCert {
            signature_key: bob_key,
            cert
        }]
    );
}

#[test]
fn a_commit_without_update_path_reads_the_certificate_from_the_committers_leaf() {
    let mut alice = owned_group();
    let mut rob = join_raw(&mut alice);

    // Control: a path-less Add before any certificate carries none.
    let carol = identity(&PrivateIdentity::generate());
    let (commit, _) = rob.add_without_update(&carol.keypackage().expect("kp"));
    assert_eq!(
        committer_cert(&mut alice, &commit).expect("member applies"),
        None
    );

    let cert = alice
        .sign_role_cert(&rob.signature_key(), ROB_DEST, CertRole::Admin, 5.0)
        .expect("owner signs");
    let placed = rob.self_update_with_leaf_extensions(
        &M1_EXTENSION_TYPES,
        vec![role_cert_extension(cert.encode().to_vec())],
    );
    assert_eq!(
        committer_cert(&mut alice, &placed).expect("member applies the placement"),
        Some(cert),
        "control: the certificate arrives in the UpdatePath leaf"
    );

    let dave = identity(&PrivateIdentity::generate());
    let (commit, welcome) = rob.add_without_update(&dave.keypackage().expect("kp"));
    assert_eq!(
        committer_cert(&mut alice, &commit).expect("member applies"),
        Some(cert),
        "without an UpdatePath the certificate comes from the committer's current leaf"
    );
    let (_, provenance) = Session::join_owned_group(dave, &welcome).expect("newcomer joins");
    assert_eq!(provenance.signer_signature_key, rob.signature_key());
    assert!(
        provenance
            .leaf_certs
            .iter()
            .any(|leaf| leaf.signature_key == rob.signature_key() && leaf.cert == cert),
        "the newcomer reads the same leaf"
    );
}

#[test]
fn an_admin_cannot_place_a_certificate_that_is_not_his() {
    let mut alice = owned_group();
    let (_, mut bob) = join_production(&mut alice);
    let (carol_private, _) = join_production(&mut alice);
    let carols_cert = alice
        .sign_role_cert(&key(&carol_private), BOB_DEST, CertRole::Admin, 10.0)
        .expect("owner signs for carol");
    let dave = identity(&PrivateIdentity::generate());
    let epoch_before = bob.current_epoch();
    let refused = bob.add_member_with_role_cert(&dave.keypackage().expect("kp"), &carols_cert);
    assert!(
        matches!(refused, Err(RatchetError::InvalidRoleCert)),
        "a certificate for another leaf must be refused before any commit, got {:?}",
        refused.err()
    );
    assert_eq!(bob.current_epoch(), epoch_before);
}

/// Applies `commit` at the owner and returns the error with the epoch
/// check: a refused commit must leave the group where it was.
fn refused_by_owner(alice: &mut Session, commit: &[u8]) -> RatchetError {
    let epoch_before = alice.current_epoch();
    let err = committer_cert(alice, commit).expect_err("the commit must be refused");
    assert_eq!(alice.current_epoch(), epoch_before, "refusal before merge");
    err
}

#[test]
fn a_garbage_certificate_in_an_update_path_is_rejected() {
    let mut alice = owned_group();
    let mut rob = join_raw(&mut alice);
    let commit = rob.self_update_with_leaf_extensions(
        &M1_EXTENSION_TYPES,
        vec![role_cert_extension(vec![1, 2, 3])],
    );
    let err = refused_by_owner(&mut alice, &commit);
    assert!(
        matches!(err, RatchetError::MalformedRoleCert("length")),
        "got {err:?}"
    );
}

#[test]
fn a_certificate_for_another_leaf_in_an_update_path_is_rejected() {
    let mut alice = owned_group();
    let (bob_private, _) = join_production(&mut alice);
    let mut rob = join_raw(&mut alice);
    let bobs_cert = alice
        .sign_role_cert(&key(&bob_private), ROB_DEST, CertRole::Admin, 10.0)
        .expect("owner signs for bob");
    let commit = rob.self_update_with_leaf_extensions(
        &M1_EXTENSION_TYPES,
        vec![role_cert_extension(bobs_cert.encode().to_vec())],
    );
    let err = refused_by_owner(&mut alice, &commit);
    assert!(matches!(err, RatchetError::InvalidRoleCert), "got {err:?}");
}

#[test]
fn a_leaf_extension_of_another_type_is_rejected() {
    let mut alice = owned_group();
    let mut rob = join_raw(&mut alice);
    let mut types = M1_EXTENSION_TYPES.to_vec();
    types.push(FOREIGN_LEAF_EXTENSION_TYPE);
    let commit = rob.self_update_with_leaf_extensions(
        &types,
        vec![Extension::Unknown(
            FOREIGN_LEAF_EXTENSION_TYPE,
            UnknownExtension(vec![0; 64]),
        )],
    );
    let err = refused_by_owner(&mut alice, &commit);
    assert!(
        matches!(
            err,
            RatchetError::ForbiddenLeafExtension(FOREIGN_LEAF_EXTENSION_TYPE)
        ),
        "got {err:?}"
    );
}

#[test]
fn a_valid_own_certificate_in_an_update_path_lands() {
    // Control for the three arms above.
    let mut alice = owned_group();
    let mut rob = join_raw(&mut alice);
    let cert = alice
        .sign_role_cert(&rob.signature_key(), ROB_DEST, CertRole::Admin, 5.0)
        .expect("owner signs");
    let commit = rob.self_update_with_leaf_extensions(
        &M1_EXTENSION_TYPES,
        vec![role_cert_extension(cert.encode().to_vec())],
    );
    assert_eq!(
        committer_cert(&mut alice, &commit).expect("lands"),
        Some(cert)
    );
}

#[test]
fn a_keypackage_carrying_a_garbage_certificate_is_not_added() {
    let garbage = || vec![role_cert_extension(vec![1, 2, 3])];

    // Local add.
    let mut alice = owned_group();
    let newcomer = RawMember::honest();
    let refused =
        alice.add_member(&newcomer.keypackage_with_leaf_extensions(&M1_EXTENSION_TYPES, garbage()));
    assert!(
        matches!(refused, Err(RatchetError::MalformedRoleCert("length"))),
        "got {:?}",
        refused.err()
    );
    alice
        .add_member(&newcomer.keypackage(&M1_EXTENSION_TYPES))
        .expect("control: the same newcomer without the extension is added");

    // Incoming Add.
    let mut alice = owned_group();
    let mut rob = join_raw(&mut alice);
    let newcomer = RawMember::honest();
    let (commit, _) =
        rob.add(&newcomer.keypackage_with_leaf_extensions(&M1_EXTENSION_TYPES, garbage()));
    let err = refused_by_owner(&mut alice, &commit);
    assert!(
        matches!(err, RatchetError::MalformedRoleCert("length")),
        "got {err:?}"
    );
}

#[test]
fn a_welcome_whose_tree_holds_a_garbage_certificate_is_refused() {
    let mut alice = owned_group();
    let mut rob = join_raw(&mut alice);
    // The owner refuses this, but rob's own state keeps the leaf.
    let _ = rob.self_update_with_leaf_extensions(
        &M1_EXTENSION_TYPES,
        vec![role_cert_extension(vec![1, 2, 3])],
    );
    let dave = identity(&PrivateIdentity::generate());
    let (_, welcome) = rob.add(&dave.keypackage().expect("kp"));
    let refused = Session::join_owned_group(dave, &welcome).err();
    assert!(
        matches!(refused, Some(RatchetError::MalformedRoleCert("length"))),
        "the joiner checks every leaf of the tree, got {refused:?}"
    );
    // Control: a Welcome whose tree holds a valid certificate joins —
    // `a_commit_without_update_path_reads_the_certificate_from_the_committers_leaf`.
}
