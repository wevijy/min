//! C2 (`plans/group-role-certs-v2.md` §10, TASK-135): the arms that put the
//! role registry on a real MLS group.
//!
//! C1 built `F` and `V` against facts handed to them directly, so nothing in
//! the tree witnessed that openmls actually yields those facts. These arms
//! are that witness. The first one is the instrument for the extraction
//! itself — it applies each shape of commit and compares the extracted
//! `keys_post` with the keys of the merged tree — and the rest exercise the
//! rules over scenes built by a modified client (`common::RawMember`), never
//! through our own API: the adversary does not call it.
//!
//! Every negative arm carries a positive control on the same scene, so that a
//! rule written on the wrong field is visible as a control that went red too.

mod common;

use std::collections::BTreeSet;

use common::{extensions_with_registry, role_cert_extension, RawMember, M1_EXTENSION_TYPES};
use min_identity::{PrivateIdentity, ADDRESS_LEN};
use min_ratchet::owner_binding::{
    OwnerBinding, OWNER_BINDING_EXTENSION_TYPE, ROLE_CERT_EXTENSION_TYPE,
};
use min_ratchet::role_cert::CertRole;
use min_ratchet::role_registry::{CommitFacts, Denial, EffectiveRole, Entry, Registry, SigningKey};
use min_ratchet::{CommitAuthInfo, Identity, RatchetError, Session};
use openmls::prelude::{Extension, ExtensionType, RequiredCapabilitiesExtension};

const ALICE_DEST: [u8; ADDRESS_LEN] = [0xA1; ADDRESS_LEN];
const BOB_DEST: [u8; ADDRESS_LEN] = [0xB0; ADDRESS_LEN];
const CAROL_DEST: [u8; ADDRESS_LEN] = [0xCA; ADDRESS_LEN];
const DAVE_DEST: [u8; ADDRESS_LEN] = [0xDA; ADDRESS_LEN];
const ERIN_DEST: [u8; ADDRESS_LEN] = [0xE1; ADDRESS_LEN];
const ROB_DEST: [u8; ADDRESS_LEN] = [0x0B; ADDRESS_LEN];

fn identity(private: &PrivateIdentity) -> Identity {
    Identity::from_min_identity(private).expect("identity")
}

fn key_of(private: &PrivateIdentity) -> SigningKey {
    private.public().sign_pub_bytes()
}

fn as_key(bytes: &[u8]) -> SigningKey {
    SigningKey::try_from(bytes).expect("Ed25519 key is 32 bytes")
}

/// A gate that lets everything through and keeps what `min-ratchet` extracted.
fn open(seen: &mut Option<CommitFacts>) -> impl FnOnce(&CommitAuthInfo) -> bool + '_ {
    move |info| {
        seen.clone_from(&info.facts);
        true
    }
}

/// Applies a commit at every member, asserting each one accepted it, and
/// returns how many members moved.
fn all_apply(members: &mut [&mut Session], commit: &[u8]) -> usize {
    let mut moved = 0;
    for member in members.iter_mut() {
        let before = member.current_epoch();
        member
            .apply_commit_gated(commit, |_| true)
            .expect("honest member applies the commit");
        assert_eq!(
            member.current_epoch(),
            before + 1,
            "the accepted commit must move this member's epoch"
        );
        moved += 1;
    }
    moved
}

/// Offers a commit to every member, asserting each one refused it with the
/// named denial and that no epoch moved. Returns how many refused.
fn all_refuse(members: &mut [&mut Session], commit: &[u8], expected: Denial) -> usize {
    let mut refused = 0;
    for member in members.iter_mut() {
        let before = member.current_epoch();
        let outcome = member.apply_commit_gated(commit, |_| true);
        match outcome {
            Err(RatchetError::RegistryDenied(got)) => assert_eq!(
                got, expected,
                "the rule that fired must be the rule under test"
            ),
            other => panic!("expected {expected:?}, got {other:?}"),
        }
        assert_eq!(
            member.current_epoch(),
            before,
            "a refused commit leaves the epoch where it was"
        );
        refused += 1;
    }
    refused
}

/// Alice's owned group plus `count` members joined through it. Returns the
/// owner session, the joined sessions and their identities.
fn owned_group(alice: &PrivateIdentity, others: &[&PrivateIdentity]) -> (Session, Vec<Session>) {
    let mut owner = Session::create_owned_group(identity(alice), ALICE_DEST).expect("owned group");
    let mut joined: Vec<Session> = Vec::new();
    for private in others {
        let member = identity(private);
        let add = owner
            .add_member(&member.keypackage().expect("kp"))
            .expect("add member");
        for existing in joined.iter_mut() {
            existing
                .apply_commit_gated(&add.commit, |_| true)
                .expect("existing member applies the Add");
        }
        let (session, _) = Session::join_owned_group(member, &add.welcome).expect("joins");
        joined.push(session);
    }
    (owner, joined)
}

// ── The instrument: what openmls actually hands over ────────────────────────

/// The `UNCONFIRMED` C1 could not close: does the extraction from
/// `StagedCommit` really say what the commit did?
///
/// Proof of execution: five shapes of commit, each applied, each compared
/// against the tree that came out. `keys_post` is not deduced from the
/// proposal list here — it is checked against the merged tree, which is the
/// only thing that can disagree with it.
#[test]
fn commit_facts_match_the_merged_tree() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let (mut owner, mut joined) = owned_group(&alice, &[&bob, &carol]);
    let mut bob_session = joined.remove(0);
    let mut carol_session = joined.remove(0);

    let mut shapes = 0;

    // Shape 1: an Add. The newcomer's key is in `added` and in `keys_post`.
    let dave = PrivateIdentity::generate();
    let dave_identity = identity(&dave);
    let add = owner
        .add_member(&dave_identity.keypackage().expect("kp"))
        .expect("add dave");
    let mut seen: Option<CommitFacts> = None;
    bob_session
        .apply_commit_gated(&add.commit, open(&mut seen))
        .expect("bob applies the Add");
    let facts = seen.expect("the gate saw the Add");
    assert_eq!(facts.added, vec![key_of(&dave)], "Add: added");
    assert!(facts.removed.is_empty(), "Add: nothing removed");
    assert!(!facts.committer_key_changed, "Add: the owner kept his key");
    assert_eq!(facts.committer_key, key_of(&alice), "Add: committer key");
    assert_eq!(
        facts.keys_post,
        tree_keys(&bob_session),
        "Add: keys_post must be the tree the commit left behind"
    );
    carol_session
        .apply_commit_gated(&add.commit, |_| true)
        .expect("carol applies the Add");
    let (dave_session, _) =
        Session::join_owned_group(dave_identity, &add.welcome).expect("dave joins");
    shapes += 1;

    // Shape 2: a Remove. The removed key is out of `keys_post`.
    let remove = owner
        .remove_member_by_identity(&key_of(&dave))
        .expect("remove dave");
    let mut seen: Option<CommitFacts> = None;
    bob_session
        .apply_commit_gated(&remove, open(&mut seen))
        .expect("bob applies the Remove");
    let facts = seen.expect("the gate saw the Remove");
    assert_eq!(facts.removed, vec![key_of(&dave)], "Remove: removed");
    assert!(
        facts.self_removed.is_empty(),
        "Remove: a kick is not a voluntary exit"
    );
    assert_eq!(
        facts.keys_post,
        tree_keys(&bob_session),
        "Remove: keys_post must be the tree the commit left behind"
    );
    carol_session
        .apply_commit_gated(&remove, |_| true)
        .expect("carol applies the Remove");
    drop(dave_session);
    shapes += 1;

    // Shape 3: a GroupContextExtensions commit with a path.
    let registry = Registry::new(vec![Entry::co_owner(
        key_of(&bob),
        BOB_DEST,
        owner.current_epoch(),
        key_of(&alice),
    )])
    .expect("registry");
    let gce = owner
        .commit_role_registry(&registry)
        .expect("owner installs the registry");
    let mut seen: Option<CommitFacts> = None;
    carol_session
        .apply_commit_gated(&gce, open(&mut seen))
        .expect("carol applies the GCE commit");
    let facts = seen.expect("the gate saw the GCE commit");
    let gce_facts = facts
        .gce
        .as_ref()
        .expect("a GCE commit reports its proposal");
    assert!(
        gce_facts.proposed_by_committer,
        "the owner proposed his own GroupContextExtensions by value"
    );
    assert!(
        !facts.committer_key_changed,
        "GCE: a path does not change the signature key"
    );
    assert_eq!(
        facts.keys_post,
        tree_keys(&carol_session),
        "GCE: keys_post must be the tree the commit left behind"
    );
    bob_session
        .apply_commit_gated(&gce, |_| true)
        .expect("bob applies the GCE commit");
    shapes += 1;

    // Shape 4: a voluntary exit covered by someone else's commit.
    let erin = PrivateIdentity::generate();
    let mut erin_raw = RawMember::honest();
    let add_erin = owner
        .add_member(&erin_raw.keypackage(&M1_EXTENSION_TYPES))
        .expect("add erin");
    all_apply(
        &mut [&mut bob_session, &mut carol_session],
        &add_erin.commit,
    );
    erin_raw.join(&add_erin.welcome);
    let _ = erin;
    let leave = erin_raw.propose_self_leave();
    for judge in [&mut owner, &mut bob_session, &mut carol_session] {
        judge
            .apply_self_leave_proposal(&leave)
            .expect("every member queues erin's exit, as the node does");
    }
    let cover = owner
        .commit_pending_proposals()
        .expect("owner covers the exit")
        .expect("the exit produced a commit");
    let mut seen: Option<CommitFacts> = None;
    bob_session
        .apply_commit_gated(&cover, open(&mut seen))
        .expect("bob applies the covering commit");
    let facts = seen.expect("the gate saw the covering commit");
    let erin_key = as_key(&erin_raw.signature_key());
    assert_eq!(facts.removed, vec![erin_key], "exit: removed");
    assert_eq!(
        facts.self_removed,
        vec![erin_key],
        "exit: a self-leave is reported as one"
    );
    assert_eq!(
        facts.keys_post,
        tree_keys(&bob_session),
        "exit: keys_post must be the tree the commit left behind"
    );
    carol_session
        .apply_commit_gated(&cover, |_| true)
        .expect("carol applies the covering commit");
    shapes += 1;

    // Shape 5: a plain member rotating his own leaf key. This is the field
    // C1 could not witness at all: nothing else in the tree changes a
    // signature key.
    let mut frank = RawMember::honest();
    let add_frank = owner
        .add_member(&frank.keypackage(&M1_EXTENSION_TYPES))
        .expect("add frank");
    all_apply(
        &mut [&mut bob_session, &mut carol_session],
        &add_frank.commit,
    );
    frank.join(&add_frank.welcome);
    let old_key = as_key(&frank.signature_key());
    let rotation = frank.rotate_and_merge(None);
    let new_key = as_key(&frank.signature_key());
    assert_ne!(old_key, new_key, "the rotation must change the key");
    let mut seen: Option<CommitFacts> = None;
    bob_session
        .apply_commit_gated(&rotation, open(&mut seen))
        .expect("bob applies the rotation");
    let facts = seen.expect("the gate saw the rotation");
    assert!(
        facts.committer_key_changed,
        "a rotation must be reported as one"
    );
    assert_eq!(
        facts.committer_key, old_key,
        "the committer is named by the key the commit found, not the fresh one"
    );
    assert!(
        !facts.keys_post.contains(&old_key),
        "the rotated-away key must be gone from keys_post"
    );
    assert_eq!(
        facts.keys_post,
        tree_keys(&bob_session),
        "rotation: keys_post must be the tree the commit left behind"
    );
    shapes += 1;

    assert_eq!(shapes, 5, "five shapes of commit were executed, not fewer");
}

/// Signature keys of the tree a session holds right now.
fn tree_keys(session: &Session) -> BTreeSet<SigningKey> {
    session.leaf_signature_keys()
}

// ── P1, P1': what a leaf may carry, and what a newcomer reads ───────────────

/// P1: a leaf blob and a registry entry from someone who may not issue one
/// give nothing. The newcomer reads `F(post)` and sees the same `Member`
/// every old member sees.
#[test]
fn a_leaf_blob_and_an_unissued_entry_give_no_role() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let (mut owner, mut joined) = owned_group(&alice, &[&bob]);
    let mut bob_session = joined.remove(0);

    // Rob is a modified client: he puts a certificate blob in his own leaf.
    let mut rob = RawMember::honest();
    let add_rob = owner
        .add_member(&rob.keypackage(&M1_EXTENSION_TYPES))
        .expect("add rob");
    all_apply(&mut [&mut bob_session], &add_rob.commit);
    rob.join(&add_rob.welcome);
    let blob = rob.self_update_with_leaf_extensions(
        &M1_EXTENSION_TYPES,
        vec![role_cert_extension(vec![0xFF; 97])],
    );
    let mut refused = 0;
    for member in [&mut owner, &mut bob_session] {
        let before = member.current_epoch();
        assert!(
            member.apply_commit_gated(&blob, |_| true).is_err(),
            "a leaf carrying an unverifiable blob is refused"
        );
        assert_eq!(member.current_epoch(), before, "no epoch moved");
        refused += 1;
    }
    assert_eq!(refused, 2, "2 of 2 members refused the blob commit");

    // (b) A registry the owner never wrote: a second Rob names himself a
    // co-owner with his own key as issuer. `F` drops it, and so the newcomer
    // he invites reads exactly what the members read.
    let mut rob = RawMember::honest();
    let add_rob = owner
        .add_member(&rob.keypackage(&M1_EXTENSION_TYPES))
        .expect("add the second rob");
    all_apply(&mut [&mut bob_session], &add_rob.commit);
    rob.join(&add_rob.welcome);
    let binding = owner.owner_binding().expect("binding");
    let forged = Registry::new(vec![Entry::co_owner(
        as_key(&rob.signature_key()),
        ROB_DEST,
        rob.epoch(),
        as_key(&rob.signature_key()),
    )])
    .expect("registry");
    let forged_gce = rob.commit_and_merge(
        &[],
        &[],
        Some(extensions_with_registry(binding.encode().to_vec(), &forged)),
    );
    assert_eq!(
        all_refuse(
            &mut [&mut owner, &mut bob_session],
            &forged_gce,
            Denial::UnauthorizedAddition
        ),
        2,
        "2 of 2 members refused Rob's self-appointment"
    );

    // Rob's own state now holds the forged entry: he merged it himself. The
    // newcomer he invites reads `F(post)` over that state and still gets
    // `Member`, because the entry's issuer is not the root.
    let dave = identity(&PrivateIdentity::generate());
    let (_, welcome) = rob.add(&dave.keypackage().expect("kp"));
    let (dave_session, _) = Session::join_owned_group(dave, &welcome).expect("dave joins");
    let roles = dave_session.group_roles().expect("owned group");
    assert_eq!(
        roles.role_of_key(&as_key(&rob.signature_key())),
        EffectiveRole::Member,
        "the newcomer reads Rob as a plain member"
    );
    assert_eq!(
        roles.dest_of_key(&as_key(&rob.signature_key())),
        None,
        "an entry that does not hold gives no dest either"
    );
    assert_eq!(
        roles.role_of_key(&key_of(&alice)),
        EffectiveRole::Owner,
        "control: the newcomer does read the root out of the binding"
    );
}

/// P1': a leaf of an UpdatePath carrying an extension type nobody allows is
/// refused at every member.
#[test]
fn an_update_path_leaf_with_an_unknown_extension_is_refused() {
    let alice = PrivateIdentity::generate();
    let (mut owner, _) = owned_group(&alice, &[]);
    let mut mallory = RawMember::honest();
    let add = owner
        .add_member(&mallory.keypackage(&M1_EXTENSION_TYPES))
        .expect("add mallory");
    mallory.join(&add.welcome);

    let unknown = Extension::Unknown(0xFF51, openmls::prelude::UnknownExtension(vec![1, 2, 3]));
    let commit =
        mallory.self_update_with_leaf_extensions(&[0xFF4D, 0xFF4E, 0xFF50, 0xFF51], vec![unknown]);
    let before = owner.current_epoch();
    let outcome = owner.apply_commit_gated(&commit, |_| true);
    assert!(
        matches!(outcome, Err(RatchetError::ForbiddenLeafExtension(0xFF51))),
        "an unknown leaf extension is refused, got {outcome:?}"
    );
    assert_eq!(owner.current_epoch(), before, "no epoch moved");

    // Control on the same scene: the same self-update without the extension
    // lands. Without this the arm could be passing because the whole shape is
    // refused, not because of the extension.
    let mut mallory = RawMember::honest();
    let add = owner
        .add_member(&mallory.keypackage(&M1_EXTENSION_TYPES))
        .expect("add mallory again");
    mallory.join(&add.welcome);
    let clean = mallory.self_update_with_leaf_extensions(&M1_EXTENSION_TYPES, vec![]);
    let before = owner.current_epoch();
    owner
        .apply_commit_gated(&clean, |_| true)
        .expect("control: a clean self-update lands");
    assert_eq!(
        owner.current_epoch(),
        before + 1,
        "control: the epoch moved"
    );
}

/// V0 "as today": the v1 certificate the node still places keeps working.
///
/// This is the only leaf extension a commit may carry until C4, and it is the
/// only one that reaches the registry rules at all — every other type is
/// refused earlier, by the certificate check `require_commit_leaves_valid`
/// runs. So `new_leaf_extensions` must come out EMPTY here, and the commit
/// must land: a build that emptied the transitional allow list early would
/// break the path the node is still on.
#[test]
fn a_leaf_carrying_the_v1_certificate_still_lands() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let (mut owner, mut joined) = owned_group(&alice, &[&bob, &carol]);
    let mut bob_session = joined.remove(0);
    let mut carol_session = joined.remove(0);

    let cert = owner
        .sign_role_cert(&key_of(&bob), BOB_DEST, CertRole::Admin, 10.0)
        .expect("the owner signs Bob's certificate");
    let dave = identity(&PrivateIdentity::generate());
    let add = bob_session
        .add_member_with_role_cert(&dave.keypackage().expect("kp"), &cert)
        .expect("bob adds with his certificate in his leaf");

    let mut seen: Option<CommitFacts> = None;
    let before = owner.current_epoch();
    owner
        .apply_commit_gated(&add.commit, open(&mut seen))
        .expect("a leaf carrying the v1 certificate lands");
    assert_eq!(owner.current_epoch(), before + 1, "the epoch moved");
    let facts = seen.expect("the gate saw the commit");
    assert!(
        facts.new_leaf_extensions.is_empty(),
        "0xFF4E is the one type C2 tolerates, so V0 must see nothing: {:?}",
        facts.new_leaf_extensions
    );
    carol_session
        .apply_commit_gated(&add.commit, |_| true)
        .expect("carol applies it too");
    let (_, provenance) = Session::join_owned_group(dave, &add.welcome).expect("dave joins");
    assert_eq!(
        provenance.leaf_certs.len(),
        1,
        "control: the certificate really is in the tree, so the scan had something to find"
    );
}

// ── P2, P3, P4: a role does not outlive its holder ──────────────────────────

/// P2 and P3: removing a co-owner takes his entry and his admins with it, and
/// re-appointing him later does not revive the admin he once issued.
#[test]
fn removing_a_co_owner_cascades_and_a_later_reappointment_revives_nothing() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let rob = PrivateIdentity::generate();
    let (mut owner, mut joined) = owned_group(&alice, &[&bob, &rob]);
    let mut bob_session = joined.remove(0);
    let mut rob_session = joined.remove(0);

    // Alice makes Bob a co-owner; Bob makes Rob an admin.
    let bob_entry = Entry::co_owner(
        key_of(&bob),
        BOB_DEST,
        owner.current_epoch(),
        key_of(&alice),
    );
    let gce = owner
        .commit_role_registry(&Registry::new(vec![bob_entry]).expect("registry"))
        .expect("alice appoints bob");
    all_apply(&mut [&mut bob_session, &mut rob_session], &gce);
    let rob_entry = Entry::admin(
        key_of(&rob),
        ROB_DEST,
        bob_session.current_epoch(),
        key_of(&bob),
    );
    let gce = bob_session
        .commit_role_registry(&Registry::new(vec![bob_entry, rob_entry]).expect("registry"))
        .expect("bob appoints rob");
    all_apply(&mut [&mut owner, &mut rob_session], &gce);
    assert_eq!(
        owner
            .group_roles()
            .expect("roles")
            .role_of_key(&key_of(&rob)),
        EffectiveRole::Admin,
        "scene: Rob is an admin before the removal"
    );

    // P2: Alice removes Bob. The cleanup rides in the same commit.
    let remove = owner
        .remove_member_by_identity(&key_of(&bob))
        .expect("alice removes bob");
    assert_eq!(
        all_apply(&mut [&mut rob_session], &remove),
        1,
        "1 of 1 remaining member applied the removal"
    );
    for (who, session) in [("alice", &owner), ("rob", &rob_session)] {
        let registry = session.role_registry().expect("registry");
        assert!(
            registry.entries().is_empty(),
            "{who}: the registry must hold neither Bob's entry nor Rob's, got {registry:?}"
        );
        assert_eq!(
            session
                .group_roles()
                .expect("roles")
                .role_of_key(&key_of(&rob)),
            EffectiveRole::Member,
            "{who}: Rob falls back to Member"
        );
    }

    // P3: Bob comes back and is appointed again. Rob's old delegation is not
    // revived — its issuer entry is a different one, with a later `since`.
    let bob_again = identity(&bob);
    let add = owner
        .add_member(&bob_again.keypackage().expect("kp"))
        .expect("add bob again");
    all_apply(&mut [&mut rob_session], &add.commit);
    let (mut bob_session, _) =
        Session::join_owned_group(bob_again, &add.welcome).expect("bob joins");
    let fresh = Entry::co_owner(
        key_of(&bob),
        BOB_DEST,
        owner.current_epoch(),
        key_of(&alice),
    );
    let gce = owner
        .commit_role_registry(&Registry::new(vec![fresh]).expect("registry"))
        .expect("alice re-appoints bob");
    all_apply(&mut [&mut rob_session, &mut bob_session], &gce);
    for (who, session) in [
        ("alice", &owner),
        ("rob", &rob_session),
        ("bob", &bob_session),
    ] {
        assert_eq!(
            session
                .group_roles()
                .expect("roles")
                .role_of_key(&key_of(&rob)),
            EffectiveRole::Member,
            "{who}: the re-appointment must not revive Rob"
        );
        assert_eq!(
            session
                .group_roles()
                .expect("roles")
                .role_of_key(&key_of(&bob)),
            EffectiveRole::Owner,
            "{who}: Bob is a co-owner again"
        );
    }
}

/// P4 (V4): a commit that takes a role holder out without cleaning the
/// registry after him is refused. The committer here is a co-owner removing
/// the admin he issued himself, so V7d has nothing to say and V4 is the rule
/// under test.
#[test]
fn a_removal_without_the_cleanup_is_refused() {
    let alice = PrivateIdentity::generate();
    let dave = PrivateIdentity::generate();
    let (mut owner, mut joined) = owned_group(&alice, &[&dave]);
    let mut dave_session = joined.remove(0);
    let mut bob = RawMember::honest();
    let add = owner
        .add_member(&bob.keypackage(&M1_EXTENSION_TYPES))
        .expect("add bob");
    all_apply(&mut [&mut dave_session], &add.commit);
    bob.join(&add.welcome);
    let bob_key = as_key(&bob.signature_key());

    // Alice makes Bob a co-owner; Bob makes Dave his own admin.
    let bob_entry = Entry::co_owner(bob_key, BOB_DEST, owner.current_epoch(), key_of(&alice));
    let gce = owner
        .commit_role_registry(&Registry::new(vec![bob_entry]).expect("registry"))
        .expect("alice appoints bob");
    all_apply(&mut [&mut dave_session], &gce);
    bob.apply(&gce);
    let dave_entry = Entry::admin(key_of(&dave), DAVE_DEST, bob.epoch(), bob_key);
    let binding = owner.owner_binding().expect("binding");
    let with_dave = Registry::new(vec![bob_entry, dave_entry]).expect("registry");
    let appoint = bob.commit_and_merge(
        &[],
        &[],
        Some(extensions_with_registry(
            binding.encode().to_vec(),
            &with_dave,
        )),
    );
    assert_eq!(
        all_apply(&mut [&mut owner, &mut dave_session], &appoint),
        2,
        "2 of 2 members accepted Bob appointing his own admin"
    );

    // Bob kicks Dave and leaves his entry standing.
    let dave_index = bob.index_of(&key_of(&dave));
    let dirty = bob.commit(&[dave_index], &[], None);
    assert_eq!(
        all_refuse(&mut [&mut owner], &dirty, Denial::RegistryNotCleaned),
        1,
        "1 of 1 member refused the uncleaned removal"
    );

    // Control on the same scene: the same Remove WITH the cleanup lands.
    let cleaned = bob.commit(
        &[dave_index],
        &[],
        Some(extensions_with_registry(
            binding.encode().to_vec(),
            &Registry::new(vec![bob_entry]).expect("registry"),
        )),
    );
    let before = owner.current_epoch();
    owner
        .apply_commit_gated(&cleaned, |_| true)
        .expect("control: the cleaned removal lands");
    assert_eq!(
        owner.current_epoch(),
        before + 1,
        "control: the epoch moved"
    );
    assert_eq!(
        owner.role_registry().expect("registry").entries().len(),
        1,
        "control: only Bob's own entry is left"
    );
}

// ── P5, P6: exits and key changes ───────────────────────────────────────────

/// P5: a voluntary exit is nobody's business but the leaver's — but the
/// registry still has to be cleaned after him.
///
/// The judge queues the leaver's proposal first, exactly as the node does
/// (`lib:1287-1300`). Measured, and it matters: a modified client that inlines
/// someone else's self-leave **by value** instead has it attributed to
/// himself, and it then reads as a kick, not as an exit.
#[test]
fn a_voluntary_exit_still_needs_the_cleanup() {
    let alice = PrivateIdentity::generate();
    let (mut owner, _) = owned_group(&alice, &[]);
    let mut bob = RawMember::honest();
    let add_bob = owner
        .add_member(&bob.keypackage(&M1_EXTENSION_TYPES))
        .expect("add bob");
    bob.join(&add_bob.welcome);
    let mut carol = RawMember::honest();
    let add_carol = owner
        .add_member(&carol.keypackage(&M1_EXTENSION_TYPES))
        .expect("add carol");
    bob.apply(&add_carol.commit);
    carol.join(&add_carol.welcome);

    let bob_key = as_key(&bob.signature_key());
    let entry = Entry::co_owner(bob_key, BOB_DEST, owner.current_epoch(), key_of(&alice));
    let gce = owner
        .commit_role_registry(&Registry::new(vec![entry]).expect("registry"))
        .expect("alice appoints bob");
    bob.apply(&gce);
    carol.apply(&gce);

    // Bob asks to leave; everyone queues his proposal; Carol covers it
    // without cleaning up.
    let leave = bob.propose_self_leave();
    carol.store_proposal(&leave);
    owner
        .apply_self_leave_proposal(&leave)
        .expect("the judge queues the exit");
    let dirty = carol.commit(&[], &[], None);
    let mut seen: Option<CommitFacts> = None;
    let before = owner.current_epoch();
    let outcome = owner.apply_commit_gated(&dirty, open(&mut seen));
    assert!(
        matches!(
            outcome,
            Err(RatchetError::RegistryDenied(Denial::RegistryNotCleaned))
        ),
        "the uncleaned exit is refused by V4, got {outcome:?}"
    );
    assert_eq!(owner.current_epoch(), before, "no epoch moved");
    let facts = seen.expect("the gate saw the covering commit");
    assert_eq!(
        facts.self_removed,
        vec![bob_key],
        "an exit carried by reference keeps its attribution"
    );
    assert_eq!(facts.removed, vec![bob_key], "and it is a removal too");

    // Control on the same scene: the same exit WITH the cleanup lands, and
    // the exit needed no authority — Carol is a plain member.
    let binding = owner.owner_binding().expect("binding");
    let clean = carol.commit(
        &[],
        &[],
        Some(extensions_with_registry(
            binding.encode().to_vec(),
            &Registry::default(),
        )),
    );
    let before = owner.current_epoch();
    owner
        .apply_commit_gated(&clean, |_| true)
        .expect("control: a cleaned exit lands");
    assert_eq!(
        owner.current_epoch(),
        before + 1,
        "control: the epoch moved"
    );
    assert_eq!(
        owner.group_roles().expect("roles").role_of_key(&bob_key),
        EffectiveRole::Member,
        "control: the leaver holds no role afterwards"
    );
}

/// P6: a co-owner changing his own leaf key drops the role with the key,
/// because V2 is a set difference over the tree — and the commit that does
/// not say so is refused.
#[test]
fn a_key_change_drops_the_role_with_the_key() {
    let alice = PrivateIdentity::generate();
    let (mut owner, _) = owned_group(&alice, &[]);
    let mut bob = RawMember::honest();
    let add = owner
        .add_member(&bob.keypackage(&M1_EXTENSION_TYPES))
        .expect("add bob");
    bob.join(&add.welcome);
    let old_key = as_key(&bob.signature_key());
    let entry = Entry::co_owner(old_key, BOB_DEST, owner.current_epoch(), key_of(&alice));
    let gce = owner
        .commit_role_registry(&Registry::new(vec![entry]).expect("registry"))
        .expect("alice appoints bob");
    bob.apply(&gce);
    assert_eq!(
        owner.group_roles().expect("roles").role_of_key(&old_key),
        EffectiveRole::Owner,
        "scene: Bob is a co-owner before the rotation"
    );

    // Without the cleanup the commit leaves an entry whose subject is gone.
    let dirty = bob.rotate_signature_key(None);
    assert_eq!(
        all_refuse(&mut [&mut owner], &dirty, Denial::RegistryNotCleaned),
        1,
        "1 of 1 member refused the uncleaned rotation"
    );

    // Control on the same scene: the rotation that carries the cleanup lands,
    // and neither key carries a role afterwards.
    let binding = owner.owner_binding().expect("binding");
    let clean = bob.rotate_and_merge(Some(extensions_with_registry(
        binding.encode().to_vec(),
        &Registry::default(),
    )));
    let new_key = as_key(&bob.signature_key());
    assert_ne!(old_key, new_key, "the rotation changed the key");
    let before = owner.current_epoch();
    owner
        .apply_commit_gated(&clean, |_| true)
        .expect("control: a cleaned rotation lands");
    assert_eq!(
        owner.current_epoch(),
        before + 1,
        "control: the epoch moved"
    );
    let roles = owner.group_roles().expect("roles");
    assert_eq!(
        roles.role_of_key(&new_key),
        EffectiveRole::Member,
        "control: the fresh key carries no role"
    );
    assert_eq!(
        roles.role_of_key(&old_key),
        EffectiveRole::Member,
        "control: the old key carries none either"
    );
}

// ── R2, R4: the GroupContext is the registry's only door ────────────────────

/// R2: a GroupContextExtensions commit may change the registry and nothing
/// else. Three shapes, each from a plain member.
#[test]
fn a_gce_commit_touching_anything_but_the_registry_is_refused() {
    let alice = PrivateIdentity::generate();
    let (mut owner, _) = owned_group(&alice, &[]);
    let mut mallory = RawMember::honest();
    let add = owner
        .add_member(&mallory.keypackage(&M1_EXTENSION_TYPES))
        .expect("add mallory");
    mallory.join(&add.welcome);
    let binding = owner.owner_binding().expect("binding");

    // (a) drop every extension but the registry.
    let stripped = mallory.commit(
        &[],
        &[],
        Some(vec![
            Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
                &[ExtensionType::Unknown(0xFF50)],
                &[],
                &[],
            )),
            Extension::Unknown(
                0xFF50,
                openmls::prelude::UnknownExtension(Registry::default().encode()),
            ),
        ]),
    );
    assert_eq!(
        all_refuse(&mut [&mut owner], &stripped, Denial::GroupContextChanged),
        1,
        "(a) 1 of 1 member refused the stripped GroupContext"
    );

    // (b) widen the required capabilities.
    let mut widened = extensions_with_registry(binding.encode().to_vec(), &Registry::default());
    widened[0] = Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
        &[
            ExtensionType::Unknown(OWNER_BINDING_EXTENSION_TYPE),
            ExtensionType::Unknown(ROLE_CERT_EXTENSION_TYPE),
            ExtensionType::Unknown(0xFF50),
        ],
        &[],
        &[],
    ));
    let widened = mallory.commit(&[], &[], Some(widened));
    assert_eq!(
        all_refuse(&mut [&mut owner], &widened, Denial::GroupContextChanged),
        1,
        "(b) 1 of 1 member refused the widened required capabilities"
    );

    // (c) rewrite the binding.
    let forged = OwnerBinding {
        sign_pub: as_key(&mallory.signature_key()),
        owner_dest: CAROL_DEST,
    };
    let rewritten = mallory.commit(
        &[],
        &[],
        Some(extensions_with_registry(
            forged.encode().to_vec(),
            &Registry::default(),
        )),
    );
    assert_eq!(
        all_refuse(&mut [&mut owner], &rewritten, Denial::GroupContextChanged),
        1,
        "(c) 1 of 1 member refused the rewritten binding"
    );
    assert_eq!(
        owner.owner_binding(),
        Some(binding),
        "the owner binding is where it was"
    );

    // Control on the same scene: the very same shape with the registry as
    // the only difference reaches V5 instead — the GroupContext guard is not
    // simply refusing every GCE commit.
    let entry = Entry::admin(
        as_key(&mallory.signature_key()),
        CAROL_DEST,
        mallory.epoch(),
        as_key(&mallory.signature_key()),
    );
    let registry_only = mallory.commit(
        &[],
        &[],
        Some(extensions_with_registry(
            binding.encode().to_vec(),
            &Registry::new(vec![entry]).expect("registry"),
        )),
    );
    assert_eq!(
        all_refuse(
            &mut [&mut owner],
            &registry_only,
            Denial::UnauthorizedAddition
        ),
        1,
        "control: a registry-only GCE commit is judged by V5, not by V1"
    );
}

/// R4: a KeyPackage that does not advertise the registry extension cannot
/// join an owned group at all — openmls refuses it at the adder.
#[test]
fn a_keypackage_without_the_registry_capability_is_refused_at_the_adder() {
    let alice = PrivateIdentity::generate();
    let (mut owner, _) = owned_group(&alice, &[]);
    let stranger = RawMember::honest();

    let outcome = owner.add_member(
        &stranger.keypackage(&[OWNER_BINDING_EXTENSION_TYPE, ROLE_CERT_EXTENSION_TYPE]),
    );
    let refusal = outcome.err().map(|e| e.to_string());
    assert!(
        refusal.is_some(),
        "a KeyPackage without 0xFF50 must not be addable"
    );
    let refusal = refusal.expect("checked above");
    assert!(
        refusal.to_lowercase().contains("capabilit"),
        "the refusal must name the missing capability, got {refusal}"
    );

    // Control on the same scene: the same client with the registry type in
    // its capabilities joins.
    let welcomed = RawMember::honest();
    owner
        .add_member(&welcomed.keypackage(&M1_EXTENSION_TYPES))
        .expect("control: a KeyPackage with 0xFF50 is added");
}

// ── R7, R8: who may send, and what they may send ────────────────────────────

/// R7 (VS1): an external commit is refused before any role is read.
///
/// Behind `test-utils`, because building one needs the modified-client
/// instruments that live behind that feature (`Session::export_group_info_
/// for_test`). `cargo test --workspace` turns it on through `min-node`'s
/// dev-dependency; `cargo test -p min-ratchet` alone does not.
#[cfg(feature = "test-utils")]
#[test]
fn an_external_commit_is_refused() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let (mut owner, mut joined) = owned_group(&alice, &[&bob]);
    let mut bob_session = joined.remove(0);

    let group_info = bob_session
        .export_group_info_for_test()
        .expect("bob's modified client exports a GroupInfo");
    let outsider = identity(&PrivateIdentity::generate());
    let (_, commit) = Session::join_by_external_commit_for_test(outsider, &group_info)
        .expect("the outsider builds an external commit");

    assert_eq!(
        all_refuse(
            &mut [&mut owner, &mut bob_session],
            &commit,
            Denial::SenderNotMember
        ),
        2,
        "2 of 2 members refused the external commit"
    );
}

/// R8 (VS2): a proposal outside {Add, Remove, GroupContextExtensions} is
/// refused.
///
/// Measured while writing this arm: an off-list proposal carried **by
/// reference** never reaches VS2 at all, because the receiver queues nothing
/// but a self-leave (`Session::apply_self_leave_proposal` is fail-closed) and
/// openmls then cannot resolve the reference. So the only way an off-list
/// proposal gets in front of the rule is a modified client inlining it by
/// value, and that is what this arm builds.
#[test]
fn a_proposal_outside_the_allow_list_is_refused() {
    let alice = PrivateIdentity::generate();
    // The PSK is registered with the owner's identity BEFORE the group, so
    // both stores hold it and the proposal survives long enough to be judged.
    let owner_identity = identity(&alice);
    let secret = [7u8; 32];
    let handle = owner_identity
        .register_new_external_psk(b"c2-vs2-probe".to_vec(), &secret)
        .expect("register the psk");
    let psk_id_bytes = handle.id_bytes().expect("psk id bytes");
    let mut owner = Session::create_owned_group(owner_identity, ALICE_DEST).expect("owned group");
    let mut carol = RawMember::honest();
    let add = owner
        .add_member(&carol.keypackage(&M1_EXTENSION_TYPES))
        .expect("add carol");
    carol.join(&add.welcome);

    let psk = carol.external_psk_proposal(&psk_id_bytes, &secret);
    let off_list = carol.commit_with_extra_proposal(psk);
    assert_eq!(
        all_refuse(&mut [&mut owner], &off_list, Denial::ProposalNotAllowed),
        1,
        "1 of 1 member refused the commit carrying an off-list proposal"
    );

    // Control on the same scene: Carol's bare commit, with no off-list
    // proposal in it, lands.
    let bare = carol.commit(&[], &[], None);
    let before = owner.current_epoch();
    owner
        .apply_commit_gated(&bare, |_| true)
        .expect("control: a commit with no off-list proposal lands");
    assert_eq!(
        owner.current_epoch(),
        before + 1,
        "control: the epoch moved"
    );
}

// ── R11, R12, R13: decision 9, the root's key, and the re-add ───────────────

/// R11 (decision 9): a co-owner touches his own admins and the owner's, never
/// another co-owner's — in the registry (V5) and in the tree (V7d) alike.
#[test]
fn a_co_owner_may_not_touch_another_co_owners_admin() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let dave = PrivateIdentity::generate();
    let erin = PrivateIdentity::generate();
    let (mut owner, mut joined) = owned_group(&alice, &[&bob, &dave, &erin]);
    let mut bob_session = joined.remove(0);
    let mut dave_session = joined.remove(0);
    let mut erin_session = joined.remove(0);
    let mut carol = RawMember::honest();
    let add = owner
        .add_member(&carol.keypackage(&M1_EXTENSION_TYPES))
        .expect("add carol");
    all_apply(
        &mut [&mut bob_session, &mut dave_session, &mut erin_session],
        &add.commit,
    );
    carol.join(&add.welcome);
    let carol_key = as_key(&carol.signature_key());

    // Alice appoints Bob and Carol co-owners, and Erin her own admin.
    let bob_entry = Entry::co_owner(
        key_of(&bob),
        BOB_DEST,
        owner.current_epoch(),
        key_of(&alice),
    );
    let carol_entry = Entry::co_owner(carol_key, CAROL_DEST, owner.current_epoch(), key_of(&alice));
    let erin_entry = Entry::admin(
        key_of(&erin),
        ERIN_DEST,
        owner.current_epoch(),
        key_of(&alice),
    );
    let gce = owner
        .commit_role_registry(
            &Registry::new(vec![bob_entry, carol_entry, erin_entry]).expect("registry"),
        )
        .expect("alice appoints");
    all_apply(
        &mut [&mut bob_session, &mut dave_session, &mut erin_session],
        &gce,
    );
    carol.apply(&gce);

    // Bob appoints Dave his own admin.
    let dave_entry = Entry::admin(
        key_of(&dave),
        DAVE_DEST,
        bob_session.current_epoch(),
        key_of(&bob),
    );
    let with_dave =
        Registry::new(vec![bob_entry, carol_entry, erin_entry, dave_entry]).expect("registry");
    let gce = bob_session
        .commit_role_registry(&with_dave)
        .expect("bob appoints dave");
    all_apply(
        &mut [&mut owner, &mut dave_session, &mut erin_session],
        &gce,
    );
    carol.apply(&gce);
    let binding = owner.owner_binding().expect("binding");

    // (a) Carol drops Bob's admin from the registry.
    let without_dave = Registry::new(vec![bob_entry, carol_entry, erin_entry]).expect("registry");
    let drop_dave = carol.commit(
        &[],
        &[],
        Some(extensions_with_registry(
            binding.encode().to_vec(),
            &without_dave,
        )),
    );
    assert_eq!(
        all_refuse(
            &mut [&mut owner, &mut bob_session],
            &drop_dave,
            Denial::UnauthorizedRemoval
        ),
        2,
        "(a) 2 of 2 members refused Carol dropping Bob's admin"
    );

    // (b) Carol kicks Bob's admin out of the tree, cleanup and all.
    let dave_index = carol.index_of(&key_of(&dave));
    let kick_dave = carol.commit(
        &[dave_index],
        &[],
        Some(extensions_with_registry(
            binding.encode().to_vec(),
            &without_dave,
        )),
    );
    assert_eq!(
        all_refuse(
            &mut [&mut owner, &mut bob_session],
            &kick_dave,
            Denial::ForeignAdminRemoval
        ),
        2,
        "(b) 2 of 2 members refused Carol kicking Bob's admin"
    );

    // Positive control 1: Carol drops Erin, whom the owner appointed.
    let without_erin = Registry::new(vec![bob_entry, carol_entry, dave_entry]).expect("registry");
    let drop_erin = carol.commit(
        &[],
        &[],
        Some(extensions_with_registry(
            binding.encode().to_vec(),
            &without_erin,
        )),
    );
    let before = owner.current_epoch();
    owner
        .apply_commit_gated(&drop_erin, |_| true)
        .expect("control: Carol may drop the owner's admin");
    assert_eq!(
        owner.current_epoch(),
        before + 1,
        "control: the epoch moved"
    );
    assert_eq!(
        owner
            .group_roles()
            .expect("roles")
            .role_of_key(&key_of(&erin)),
        EffectiveRole::Member,
        "control: Erin lost the role"
    );

    // Positive control 2: Bob drops his own Dave.
    bob_session
        .apply_commit_gated(&drop_erin, |_| true)
        .expect("bob applies the control commit");
    let bobs_view = Registry::new(vec![bob_entry, carol_entry]).expect("registry");
    let drop_own = bob_session
        .commit_role_registry(&bobs_view)
        .expect("control: Bob drops his own admin");
    let before = owner.current_epoch();
    owner
        .apply_commit_gated(&drop_own, |_| true)
        .expect("control: Bob's own admin is his to drop");
    assert_eq!(
        owner.current_epoch(),
        before + 1,
        "control: the epoch moved"
    );
}

/// R12 (V8a): the root does not change his own leaf key, with the cleanup or
/// without it. The predicate the heir rests on holds only because of this.
///
/// The owner here is a modified client from the start: our own API has no
/// path that rotates a leaf key, which is exactly why the rule is cheap.
#[test]
fn the_root_may_not_rotate_his_own_key() {
    let mut alice = RawMember::honest();
    let root_key = as_key(&alice.signature_key());
    let binding = OwnerBinding {
        sign_pub: root_key,
        owner_dest: ALICE_DEST,
    };
    alice.create_owned(binding.encode().to_vec());
    let judge = identity(&PrivateIdentity::generate());
    let (_, welcome) = alice.add(&judge.keypackage().expect("kp"));
    let (mut judge, _) = Session::join_owned_group(judge, &welcome).expect("the judge joins");
    assert_eq!(
        judge.group_roles().expect("roles").root(),
        Some(root_key),
        "scene: the raw owner is the root"
    );

    // Without the cleanup, and with it: both are the root's rotation.
    let dirty = alice.rotate_signature_key(None);
    assert_eq!(
        all_refuse(&mut [&mut judge], &dirty, Denial::RootKeyChanged),
        1,
        "1 of 1 member refused the root's bare rotation"
    );
    let cleaned = alice.rotate_signature_key(Some(extensions_with_registry(
        binding.encode().to_vec(),
        &Registry::default(),
    )));
    assert_eq!(
        all_refuse(&mut [&mut judge], &cleaned, Denial::RootKeyChanged),
        1,
        "1 of 1 member refused the root's rotation with a cleanup"
    );
    assert!(
        judge.leaf_signature_keys().contains(&root_key),
        "the binding's key is still in the tree after the refusal"
    );

    // Control on the same scene: a plain member's rotation lands, so the rule
    // is about the root and not about rotations.
    let mut bob = RawMember::honest();
    let (commit, welcome) = alice.add(&bob.keypackage(&M1_EXTENSION_TYPES));
    judge
        .apply_commit_gated(&commit, |_| true)
        .expect("the judge applies the Add");
    bob.join(&welcome);
    let rotation = bob.rotate_signature_key(None);
    let before = judge.current_epoch();
    judge
        .apply_commit_gated(&rotation, |_| true)
        .expect("control: a member's rotation lands");
    assert_eq!(
        judge.current_epoch(),
        before + 1,
        "control: the epoch moved"
    );
}

/// R13 (V6a): a commit that adds the very key it removes is refused.
///
/// The committer is a co-owner removing an admin the owner issued, so V7d
/// lets him through and V6a is the rule under test.
#[test]
fn adding_a_key_the_same_commit_removes_is_refused() {
    let alice = PrivateIdentity::generate();
    let (mut owner, _) = owned_group(&alice, &[]);
    let mut dave = RawMember::honest();
    let add = owner
        .add_member(&dave.keypackage(&M1_EXTENSION_TYPES))
        .expect("add dave");
    dave.join(&add.welcome);
    let mut erin = RawMember::honest();
    let add_erin = owner
        .add_member(&erin.keypackage(&M1_EXTENSION_TYPES))
        .expect("add erin");
    dave.apply(&add_erin.commit);
    erin.join(&add_erin.welcome);

    let dave_key = as_key(&dave.signature_key());
    let erin_key = as_key(&erin.signature_key());
    let erin_entry = Entry::co_owner(erin_key, ERIN_DEST, owner.current_epoch(), key_of(&alice));
    let dave_entry = Entry::admin(dave_key, DAVE_DEST, owner.current_epoch(), key_of(&alice));
    let gce = owner
        .commit_role_registry(&Registry::new(vec![erin_entry, dave_entry]).expect("registry"))
        .expect("alice appoints erin and dave");
    dave.apply(&gce);
    erin.apply(&gce);
    let binding = owner.owner_binding().expect("binding");
    let after_kick = Registry::new(vec![erin_entry]).expect("registry");

    // A second KeyPackage from Dave, with the same signature key.
    let dave_kp_again = dave.keypackage(&M1_EXTENSION_TYPES);
    let dave_index = erin.index_of(&dave.signature_key());
    let re_added = erin.commit(
        &[dave_index],
        &[dave_kp_again],
        Some(extensions_with_registry(
            binding.encode().to_vec(),
            &after_kick,
        )),
    );
    assert_eq!(
        all_refuse(&mut [&mut owner], &re_added, Denial::ReAddedRemovedKey),
        1,
        "1 of 1 member refused Remove(L) + Add(key of L)"
    );

    // Control on the same scene: Remove of Dave plus Add of ANOTHER key is
    // accepted, and the cleanup went through.
    let frank = RawMember::honest();
    let control = erin.commit(
        &[dave_index],
        &[frank.keypackage(&M1_EXTENSION_TYPES)],
        Some(extensions_with_registry(
            binding.encode().to_vec(),
            &after_kick,
        )),
    );
    let before = owner.current_epoch();
    owner
        .apply_commit_gated(&control, |_| true)
        .expect("control: Remove of one key plus Add of another lands");
    assert_eq!(
        owner.current_epoch(),
        before + 1,
        "control: the epoch moved"
    );
    assert_eq!(
        owner.role_registry().expect("registry").entries(),
        &[erin_entry],
        "control: the cleanup took Dave's entry and left Erin's"
    );
    assert!(
        !owner.leaf_signature_keys().contains(&dave_key),
        "control: Dave is out of the tree"
    );
}

/// R13-4 (MF-2 of the third round): the fourth form — a voluntary exit
/// committed together with an Add of the leaver's own key. `removed_others()`
/// subtracts exactly this case, which is why V6a reads `removed` whole.
#[test]
fn a_voluntary_exit_re_added_in_the_same_commit_is_refused() {
    let alice = PrivateIdentity::generate();
    let (mut owner, _) = owned_group(&alice, &[]);
    let mut dave = RawMember::honest();
    let add = owner
        .add_member(&dave.keypackage(&M1_EXTENSION_TYPES))
        .expect("add dave");
    dave.join(&add.welcome);
    let mut erin = RawMember::honest();
    let add_erin = owner
        .add_member(&erin.keypackage(&M1_EXTENSION_TYPES))
        .expect("add erin");
    dave.apply(&add_erin.commit);
    erin.join(&add_erin.welcome);

    let dave_key = as_key(&dave.signature_key());
    let entry = Entry::admin(dave_key, DAVE_DEST, owner.current_epoch(), key_of(&alice));
    let gce = owner
        .commit_role_registry(&Registry::new(vec![entry]).expect("registry"))
        .expect("alice appoints dave");
    dave.apply(&gce);
    erin.apply(&gce);
    let binding = owner.owner_binding().expect("binding");

    // Dave asks to leave; Erin holds a KeyPackage of his and commits both.
    let dave_kp = dave.keypackage(&M1_EXTENSION_TYPES);
    let leave = dave.propose_self_leave();
    erin.store_proposal(&leave);
    owner
        .apply_self_leave_proposal(&leave)
        .expect("the judge queues the exit");
    let back_in = erin.commit(
        &[],
        &[dave_kp],
        Some(extensions_with_registry(
            binding.encode().to_vec(),
            &Registry::default(),
        )),
    );
    let mut seen: Option<CommitFacts> = None;
    let before = owner.current_epoch();
    let outcome = owner.apply_commit_gated(&back_in, open(&mut seen));
    assert!(
        matches!(
            outcome,
            Err(RatchetError::RegistryDenied(Denial::ReAddedRemovedKey))
        ),
        "the exit re-added in the same commit is refused by V6a, got {outcome:?}"
    );
    assert_eq!(owner.current_epoch(), before, "no epoch moved");
    let facts = seen.expect("the gate saw the commit");
    assert_eq!(
        facts.self_removed,
        vec![dave_key],
        "the scene is the fourth form: the removal IS a voluntary exit, so a \
         rule reading `removed_others()` would have subtracted it"
    );
    assert_eq!(
        facts.added,
        vec![dave_key],
        "and the Add brings the same key"
    );

    // Control on the same scene: the same exit plus an Add of another key is
    // accepted, Dave is out of the tree, and his entry is gone.
    let frank = RawMember::honest();
    let control = erin.commit(
        &[],
        &[frank.keypackage(&M1_EXTENSION_TYPES)],
        Some(extensions_with_registry(
            binding.encode().to_vec(),
            &Registry::default(),
        )),
    );
    let before = owner.current_epoch();
    owner
        .apply_commit_gated(&control, |_| true)
        .expect("control: the exit with another key's Add lands");
    assert_eq!(
        owner.current_epoch(),
        before + 1,
        "control: the epoch moved"
    );
    assert!(
        !owner.leaf_signature_keys().contains(&dave_key),
        "control: the leaver is out of the tree"
    );
    assert!(
        owner
            .role_registry()
            .expect("registry")
            .entries()
            .is_empty(),
        "control: his entry went with him"
    );
}
