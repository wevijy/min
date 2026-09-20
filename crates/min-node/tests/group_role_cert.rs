//! `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE`, stage M2: an admin invites with
//! an owner-signed role certificate in his MLS leaf, and members and the
//! newcomer read the same certificate from the same tree bytes
//! (`INVITE-AUTHORITY-ONE-PREDICATE`).
//!
//! Scenes are built on registries directly: the rule lives in
//! `group_session`. The certificate's delivery (`min:role_cert`) is node
//! wiring, measured in `node::tests::role_cert_delivery`.
//!
//! Arms, by the design's test ids:
//! - T10: a certified admin adds a member; the owner, a member who missed
//!   the promotion and the newcomer all land on one epoch. Counterfactuals:
//!   an uncertified admin cannot start the invite
//!   (`group_local_authz::an_admin_without_a_certificate_does_not_start_an_invite`),
//!   and a commit he forces anyway is refused by members and newcomer alike.
//! - T3: forged authority. A member without a certificate is the forced
//!   commit above with a weaker actor. A certificate of another leaf and a
//!   certificate signed by anyone but the owner cannot be placed or issued
//!   through the node API; receivers of crafted commits carrying them are
//!   covered in `min-ratchet/tests/role_cert_leaf.rs`. A group fabricated
//!   with a binding that names Alice is an open fork (ignored arm below).
//! - T11, the half that exists: a demoted admin with a modified client
//!   invites with his old certificate. Informed members refuse, a member who
//!   missed the demotion applies, the newcomer joins and is stuck.
//!   **T11's "after not_after" half and T12 are not applicable:** under the
//!   decision U1 a certificate carries no expiry
//!   (`ROLE_CERT_NO_EXPIRY`), and revocation is Kick.
//! - T13: a newcomer pinned on an admin accepts that admin's Welcome only.
//! - U2: an admin appointed by an admin gets a certificate only after the
//!   owner confirms explicitly.
//! - `GROUP-OWNERSHIP-CONTINUITY`: a co-owner keeps the group running after
//!   the binding owner goes dark (continuity scenario), the U-CO4 fix
//!   (a co-owner cannot mint a second one — `role_table` marks both `Owner`,
//!   so the plain rank check alone does not catch it), and the U-CO1 cap
//!   (at most two co-owners, reassignment allowed).
//! - `GROUP-DELEGATED-CERT-DANGLES-AFTER-CO-OWNER-KICK`: after the owner
//!   kicks a co-owner who delegated, an owner-invited newcomer is refused
//!   (open fork, ignored arm below).
//!
//! Run: `cargo test -p min-node --test group_role_cert`.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN, ED25519_PUB_LEN};
use min_node::group_session::{
    GroupRegistry, GroupRegistryError, HandleCommitOut, HandleKpRespOut, RoleChangeReject,
    MAX_LWW_TABLE_ENTRIES,
};
use min_node::roles::{Action, Role};
use min_ratchet::role_cert::{CertRole, RoleCert};

const T0: i64 = 1_000;
const PROMOTION_TS: f64 = 100.0;
const DEMOTION_TS: f64 = 200.0;

struct Node {
    id: PrivateIdentity,
    dest: [u8; ADDRESS_LEN],
    reg: GroupRegistry,
    store: min_store::Store,
}

impl Node {
    fn new() -> Self {
        let id = PrivateIdentity::generate();
        let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"])
            .expect("lxmf delivery destination")
            .hash;
        Self {
            id,
            dest,
            reg: GroupRegistry::new(),
            store: min_store::Store::open_in_memory().expect("store"),
        }
    }

    fn epoch(&mut self, gid: &[u8]) -> u64 {
        self.reg
            .session_mut(gid)
            .expect("group is known")
            .current_epoch()
    }

    /// A fresh registry restored from this node's store, as after a restart.
    fn restarted(&self) -> GroupRegistry {
        let mut reg = GroupRegistry::new();
        reg.restore_from_store(&self.id, &self.store)
            .expect("restore_from_store");
        reg
    }
}

/// The two addresses a received packet names its sender by.
#[derive(Clone, Copy)]
struct Actor {
    dest: [u8; ADDRESS_LEN],
    identity: [u8; ADDRESS_LEN],
    /// The announce-verified Ed25519 key the sender signs the packet with.
    sign_pub: [u8; ED25519_PUB_LEN],
}

impl Node {
    fn actor(&self) -> Actor {
        Actor {
            dest: self.dest,
            identity: self.id.public().hash(),
            sign_pub: self.id.public().sign_pub_bytes(),
        }
    }
}

struct Scene {
    alice: Node,
    bob: Node,
    carol: Node,
    gid: Vec<u8>,
}

/// Alice owns the group; Bob and Carol joined by her Welcomes.
fn scene() -> Scene {
    let mut alice = Node::new();
    let mut bob = Node::new();
    let mut carol = Node::new();
    let gid = alice
        .reg
        .create_group(&alice.id, &[bob.dest, carol.dest], &mut alice.store, T0)
        .expect("create_group");
    let add_bob = kp_round(&mut alice, &mut bob);
    join(&mut bob, &add_bob);
    let add_carol = kp_round(&mut alice, &mut carol);
    apply(&mut bob, &add_carol.commit_bytes, alice.actor()).expect("bob applies add-carol");
    join(&mut carol, &add_carol);
    Scene {
        alice,
        bob,
        carol,
        gid,
    }
}

/// The KeyPackage exchange of an already registered pending invite.
fn kp_round(inviter: &mut Node, newcomer: &mut Node) -> HandleKpRespOut {
    let kp = newcomer
        .reg
        .handle_kp_request(&newcomer.id, inviter.dest, T0)
        .expect("kp_req");
    inviter
        .reg
        .handle_kp_response(newcomer.dest, &kp, &mut inviter.store)
        .expect("kp_resp")
        .expect("pending invite matched")
}

/// A registered invite plus its KeyPackage exchange.
fn invite(inviter: &mut Node, newcomer: &mut Node, gid: &[u8]) -> HandleKpRespOut {
    inviter
        .reg
        .register_pending_invite(&inviter.id, gid, newcomer.dest, T0)
        .expect("the inviter may invite");
    kp_round(inviter, newcomer)
}

fn join(newcomer: &mut Node, out: &HandleKpRespOut) {
    newcomer
        .reg
        .handle_welcome(&newcomer.id, &out.welcome_bytes, None, &mut newcomer.store)
        .expect("newcomer joins");
}

fn apply(member: &mut Node, commit: &[u8], actor: Actor) -> Option<HandleCommitOut> {
    member
        .reg
        .apply_commit_for_group(
            &member.id,
            commit,
            &actor.dest,
            &actor.identity,
            &actor.sign_pub,
            &mut member.store,
        )
        .expect("apply_commit_for_group does not fail")
}

fn change_role(
    on: &mut Node,
    gid: &[u8],
    actor: Actor,
    target: [u8; ADDRESS_LEN],
    role: Role,
    ts: f64,
) {
    on.reg
        .apply_role_change(
            gid,
            &actor.dest,
            &actor.identity,
            &target,
            role.to_u8(),
            ts,
            &mut on.store,
        )
        .expect("role change accepted");
}

/// Alice issues Bob's certificate for his current role; Bob accepts it.
fn certify(owner: &Node, subject: &mut Node, gid: &[u8]) -> Vec<u8> {
    let bytes = owner
        .reg
        .issue_role_cert(gid, subject.dest)
        .expect("the owner certifies a current admin");
    let stored = subject
        .reg
        .accept_role_cert(&subject.id, gid, &bytes, &mut subject.store)
        .expect("the subject accepts his certificate");
    assert!(stored, "a first certificate is stored");
    bytes
}

/// T10: Carol missed Bob's promotion, and the certificate in Bob's leaf is
/// all she needs. Dave, who knows no roles at all, reads the same leaf.
#[test]
fn a_certified_admin_adds_a_member_and_everyone_lands_on_one_epoch() {
    let Scene {
        mut alice,
        mut bob,
        mut carol,
        gid,
    } = scene();
    let mut dave = Node::new();
    let owner = alice.actor();
    let bob_dest = bob.dest;
    change_role(&mut alice, &gid, owner, bob_dest, Role::Admin, PROMOTION_TS);
    change_role(&mut bob, &gid, owner, bob_dest, Role::Admin, PROMOTION_TS);
    certify(&alice, &mut bob, &gid);
    assert_eq!(
        carol.reg.role_of(&gid, &bob.dest),
        Some(Role::Member),
        "scene control: Carol missed the promotion",
    );

    let add_dave = invite(&mut bob, &mut dave, &gid);
    let bob_epoch = bob.epoch(&gid);
    assert!(
        apply(&mut alice, &add_dave.commit_bytes, bob.actor()).is_some(),
        "the owner applies a certified admin's Add",
    );
    assert!(
        apply(&mut carol, &add_dave.commit_bytes, bob.actor()).is_some(),
        "a member who missed the promotion applies it at once",
    );
    join(&mut dave, &add_dave);

    let epochs = [
        alice.epoch(&gid),
        bob_epoch,
        carol.epoch(&gid),
        dave.epoch(&gid),
    ];
    assert!(
        epochs.iter().all(|e| *e == bob_epoch),
        "alice, bob, carol, dave epochs: {epochs:?}",
    );
    assert_eq!(dave.reg.role_of(&gid, &bob.dest), Some(Role::Admin));
    assert_eq!(
        carol.reg.role_of(&gid, &bob.dest),
        Some(Role::Admin),
        "Carol learned Bob's role from the certificate she applied",
    );
    assert_eq!(dave.reg.group_owner_dest_hash(&gid), Some(alice.dest));
}

/// T10 counterfactual: every member knows Bob is an admin, and still none
/// of them, nor the newcomer, accepts an Add without a certificate — the
/// role alone would leave the newcomer refusing what members applied.
#[test]
fn an_add_forced_by_an_uncertified_admin_is_refused_by_members_and_newcomer() {
    let Scene {
        mut alice,
        mut bob,
        mut carol,
        gid,
    } = scene();
    let mut dave = Node::new();
    let owner = alice.actor();
    let bob_dest = bob.dest;
    for node in [&mut alice, &mut bob, &mut carol] {
        change_role(node, &gid, owner, bob_dest, Role::Admin, PROMOTION_TS);
    }
    let alice_epoch = alice.epoch(&gid);
    let carol_epoch = carol.epoch(&gid);

    let dave_kp = dave
        .reg
        .handle_kp_request(&dave.id, bob.dest, T0)
        .expect("kp_req");
    let forced = bob
        .reg
        .session_mut(&gid)
        .expect("bob's session")
        .add_member(&dave_kp)
        .expect("the session builds the commit");

    assert!(apply(&mut alice, &forced.commit, bob.actor()).is_none());
    assert!(apply(&mut carol, &forced.commit, bob.actor()).is_none());
    assert_eq!(alice.epoch(&gid), alice_epoch);
    assert_eq!(carol.epoch(&gid), carol_epoch);
    let joined = dave
        .reg
        .handle_welcome(&dave.id, &forced.welcome, None, &mut dave.store);
    assert!(
        joined.is_err(),
        "the newcomer refuses an uncertified admin's Welcome"
    );
    assert!(!dave.reg.am_member_of(&gid));
}

/// T3: a certificate is bound to its subject's leaf key and to the owner's
/// signature. Nobody but the subject accepts it, nobody but the owner issues
/// one, and nobody can place another leaf's certificate in his own.
#[test]
fn a_certificate_serves_only_its_subject_and_only_the_owner_issues_one() {
    let Scene {
        mut alice,
        mut bob,
        mut carol,
        gid,
    } = scene();
    let mut dave = Node::new();
    let owner = alice.actor();
    let (bob_dest, carol_dest) = (bob.dest, carol.dest);
    for node in [&mut alice, &mut bob, &mut carol] {
        change_role(node, &gid, owner, bob_dest, Role::Admin, PROMOTION_TS);
        change_role(node, &gid, owner, carol_dest, Role::Admin, PROMOTION_TS);
    }
    let bob_cert = alice
        .reg
        .issue_role_cert(&gid, bob.dest)
        .expect("control: the owner certifies Bob");

    let taken = carol
        .reg
        .accept_role_cert(&carol.id, &gid, &bob_cert, &mut carol.store);
    assert!(
        taken.is_err(),
        "Carol accepted Bob's certificate: {taken:?}"
    );

    let mut garbled = bob_cert.clone();
    *garbled.last_mut().expect("non-empty") ^= 1;
    let garbled_taken = bob
        .reg
        .accept_role_cert(&bob.id, &gid, &garbled, &mut bob.store);
    assert!(garbled_taken.is_err(), "a garbled certificate was accepted");

    assert!(
        bob.reg.issue_role_cert(&gid, carol.dest).is_err(),
        "an admin issued a certificate",
    );

    let dave_kp = dave
        .reg
        .handle_kp_request(&dave.id, carol.dest, T0)
        .expect("kp_req");
    let carol_epoch = carol.epoch(&gid);
    let placed = carol
        .reg
        .session_mut(&gid)
        .expect("carol's session")
        .add_member_with_role_cert(
            &dave_kp,
            &RoleCert::decode(&bob_cert).expect("the owner's certificate decodes"),
        );
    assert!(
        placed.is_err(),
        "Carol placed Bob's certificate in her leaf"
    );
    assert_eq!(
        carol.epoch(&gid),
        carol_epoch,
        "a refused placement moves no epoch"
    );

    let misnamed = alice
        .reg
        .session_mut(&gid)
        .expect("alice's session")
        .sign_role_cert(
            &bob.id.public().sign_pub_bytes(),
            carol.dest,
            CertRole::Admin,
            PROMOTION_TS,
        )
        .expect("the owner's session signs");
    assert!(
        bob.reg
            .accept_role_cert(&bob.id, &gid, &misnamed.encode(), &mut bob.store)
            .is_err(),
        "Bob accepted a certificate for his key that names Carol's address",
    );

    assert!(
        bob.reg
            .accept_role_cert(&bob.id, &gid, &bob_cert, &mut bob.store)
            .expect("control: Bob accepts his own certificate"),
        "control: a first certificate is stored",
    );
    assert!(
        !bob.reg
            .accept_role_cert(&bob.id, &gid, &bob_cert, &mut bob.store)
            .expect("a repeat is not an error"),
        "a repeat of the stored certificate stores nothing",
    );
}

/// T3 / arm Q1, fabricated group: Mallory holds Dave's KeyPackage and makes a
/// group whose binding pairs his own key with Alice's address. Dave scanned
/// Alice's QR.
///
/// Was red under `#[ignore]` since `93ce984f`: the binding's address is not
/// tied to its key, and the pin was the address alone, so it converged on
/// Mallory's group. `GROUP-FABRICATED-IN-OWNERS-NAME` pins the signing key
/// read off Alice's screen instead, and the GroupInfo signer here is
/// Mallory's key.
///
/// The pin deliberately carries **Mallory's** `group_id`, so the only thing
/// left to refuse on is the key: an arm that also disagreed on the group id
/// would pass for the wrong reason.
///
/// Proof of execution: the fabricated group exists (its `group_id` is read
/// off the session), Dave's KeyPackage was consumed by `add_member`, and the
/// counterfactual below shows the address-only predicate accepting the same
/// bytes.
#[test]
fn a_newcomer_pinned_on_alice_refuses_a_group_fabricated_in_her_name() {
    let alice = Node::new();
    let mallory = Node::new();
    let mut dave = Node::new();
    let identity = min_ratchet::Identity::from_min_identity(&mallory.id).expect("identity");
    let mut fabricated =
        min_ratchet::Session::create_owned_group(identity, alice.dest).expect("fabricated group");
    let fabricated_gid = fabricated.group_id_bytes();
    let dave_kp = dave
        .reg
        .handle_kp_request(&dave.id, mallory.dest, T0)
        .expect("kp_req");
    let arts = fabricated.add_member(&dave_kp).expect("add dave");
    dave.reg.expect_welcome_owner(
        alice.dest,
        alice.id.public().sign_pub_bytes(),
        fabricated_gid.clone(),
        T0,
    );

    // The scene is the one the bug needs: the binding names Alice's address
    // while the signer is Mallory. Read it off the pin's own predicate, so a
    // green run cannot be a run that built a different group.
    assert!(
        !dave.reg.welcome_owner_allowed(
            &alice.dest,
            &mallory.id.public().sign_pub_bytes(),
            &fabricated_gid
        ),
        "scene check: the pinned address with Mallory's key must not pass",
    );
    assert!(
        dave.reg.welcome_owner_allowed(
            &alice.dest,
            &alice.id.public().sign_pub_bytes(),
            &fabricated_gid
        ),
        "control: the same address with Alice's key passes — the arm is about the key",
    );

    let joined = dave
        .reg
        .handle_welcome(&dave.id, &arts.welcome, None, &mut dave.store);
    assert!(
        joined.is_err(),
        "a newcomer pinned on Alice joined Mallory's group as Alice's",
    );
    assert_eq!(dave.reg.group_count(), 0, "the refusal creates no group");
    assert_eq!(
        dave.reg.expected_welcome_owner_count(),
        1,
        "the refused Welcome must not consume the pin",
    );
}

/// `GROUP-FABRICATED-IN-OWNERS-NAME`, arm Q_gid (NIT N-b): the pin binds
/// **where**, not only **who**. Alice owns two groups; Dave scanned the QR of
/// one of them. Her Welcome into the other is refused, hers into the scanned
/// one is accepted.
///
/// Proof of execution: `group_count()` and the pin counter are read on both
/// sides of both transitions, and the two Welcomes carry two different
/// `group_id`s (asserted distinct).
///
/// Two newcomers, not one, and that is forced by the scene rather than
/// chosen: a refused Welcome still spends the KeyPackage it was built on
/// (`join_welcome` calls `forget_welcome_keypackages` before it judges the
/// group), and `handle_kp_request` hands the same source the KeyPackage it
/// already minted. One node would therefore fail its positive control for a
/// reason that has nothing to do with the pin.
#[test]
fn a_newcomer_pinned_on_one_group_refuses_the_same_inviters_other_group() {
    let mut alice = Node::new();
    let mut refuser = Node::new();
    let mut joiner = Node::new();
    // No initial members: `create_group` registers a pending invite for each
    // one, and a newcomer with a pending invite in BOTH groups would get
    // whichever `handle_kp_response` matched first. The arm would then be
    // about map order, not about the pin — it read green once for exactly
    // that reason before the counterfactual caught it.
    let scanned = alice
        .reg
        .create_group(&alice.id, &[], &mut alice.store, T0)
        .expect("create scanned group");
    let other = alice
        .reg
        .create_group(&alice.id, &[], &mut alice.store, T0)
        .expect("create other group");
    assert_ne!(scanned, other, "scene check: two distinct groups");

    let alice_key = alice.id.public().sign_pub_bytes();
    for node in [&mut refuser, &mut joiner] {
        node.reg
            .expect_welcome_owner(alice.dest, alice_key, scanned.clone(), T0);
        assert_eq!(node.reg.expected_welcome_owner_count(), 1);
        assert_eq!(node.reg.group_count(), 0);
    }

    // Alice invites into the group whose QR was NOT scanned. Same inviter,
    // same signing key — only the group differs.
    let into_other = invite(&mut alice, &mut refuser, &other);
    assert_eq!(
        into_other.group_id, other,
        "scene check: the Welcome under test must be for the group NOT scanned",
    );
    let refused = refuser.reg.handle_welcome(
        &refuser.id,
        &into_other.welcome_bytes,
        None,
        &mut refuser.store,
    );
    assert!(
        refused.is_err(),
        "a newcomer pinned on one group joined the same inviter's other group",
    );
    assert_eq!(refuser.reg.group_count(), 0, "the refusal creates no group");
    assert_eq!(
        refuser.reg.expected_welcome_owner_count(),
        1,
        "the refusal keeps the pin",
    );

    // Positive control on the same predicate: the scanned group is accepted.
    let into_scanned = invite(&mut alice, &mut joiner, &scanned);
    let joined = joiner
        .reg
        .handle_welcome(
            &joiner.id,
            &into_scanned.welcome_bytes,
            None,
            &mut joiner.store,
        )
        .expect("the pinned group's Welcome is accepted");
    assert_eq!(joined.group_id, scanned);
    assert_eq!(joiner.reg.group_count(), 1, "exactly the scanned group");
    assert_eq!(
        joiner.reg.expected_welcome_owner_count(),
        0,
        "the join consumes the pin",
    );
}

/// `GROUP-FABRICATED-IN-OWNERS-NAME`, arm Q5: the pin survives a restart with
/// its key and its group id, and the fabricated group is refused afterwards.
///
/// Proof of execution: the restored registry reports the pin (count 1) before
/// the Welcome, which is what distinguishes "survived" from "the map is empty
/// so everything passes".
#[test]
fn the_pinned_key_survives_a_restart() {
    let alice = Node::new();
    let mallory = Node::new();
    let mut dave = Node::new();
    let identity = min_ratchet::Identity::from_min_identity(&mallory.id).expect("identity");
    let mut fabricated =
        min_ratchet::Session::create_owned_group(identity, alice.dest).expect("fabricated group");
    let fabricated_gid = fabricated.group_id_bytes();
    let dave_kp = dave
        .reg
        .handle_kp_request(&dave.id, mallory.dest, T0)
        .expect("kp_req");
    let arts = fabricated.add_member(&dave_kp).expect("add dave");
    dave.reg.expect_welcome_owner(
        alice.dest,
        alice.id.public().sign_pub_bytes(),
        fabricated_gid.clone(),
        T0,
    );
    assert!(
        dave.reg.persist_prejoin(&dave.id, &mut dave.store),
        "the pin is written to the pre-join snapshot",
    );

    let mut restarted = dave.restarted();
    assert_eq!(
        restarted.expected_welcome_owner_count(),
        1,
        "the pin did not survive the restart — an empty map passes everything",
    );
    assert!(
        restarted.welcome_owner_allowed(
            &alice.dest,
            &alice.id.public().sign_pub_bytes(),
            &fabricated_gid
        ),
        "control: the restored pin still matches Alice's key",
    );
    let joined = restarted.handle_welcome(&dave.id, &arts.welcome, None, &mut dave.store);
    assert!(
        joined.is_err(),
        "after a restart the restored pin accepted Mallory's fabricated group",
    );
}

/// T11 (the half that exists under U1): Alice demotes Bob, Carol misses the
/// demotion, and Bob's modified client invites Dave with the certificate he
/// kept. The honest client refuses first.
#[test]
fn a_demoted_admin_forking_with_his_old_certificate_strands_the_newcomer() {
    let Scene {
        mut alice,
        mut bob,
        mut carol,
        gid,
    } = scene();
    let mut dave = Node::new();
    let owner = alice.actor();
    let bob_dest = bob.dest;
    for node in [&mut alice, &mut bob, &mut carol] {
        change_role(node, &gid, owner, bob_dest, Role::Admin, PROMOTION_TS);
    }
    let old_cert = certify(&alice, &mut bob, &gid);
    for node in [&mut alice, &mut bob] {
        change_role(node, &gid, owner, bob_dest, Role::Member, DEMOTION_TS);
    }
    assert!(
        alice.reg.issue_role_cert(&gid, bob.dest).is_err(),
        "the owner no longer certifies Bob",
    );

    let honest = bob
        .reg
        .register_pending_invite(&bob.id, &gid, dave.dest, T0)
        .expect_err("the honest client refuses a demoted admin");
    assert!(
        matches!(
            honest,
            GroupRegistryError::NotAuthorized {
                action: Action::Invite,
                actor_role: Role::Member,
                ..
            }
        ),
        "{honest:?}",
    );

    let dave_kp = dave
        .reg
        .handle_kp_request(&dave.id, bob.dest, T0)
        .expect("kp_req");
    let forced = bob
        .reg
        .session_mut(&gid)
        .expect("bob's session")
        .add_member_with_role_cert(
            &dave_kp,
            &RoleCert::decode(&old_cert).expect("certificate decodes"),
        )
        .expect("the session still places a certificate for its own key");
    let alice_epoch = alice.epoch(&gid);

    assert!(
        apply(&mut alice, &forced.commit, bob.actor()).is_none(),
        "the owner, who demoted Bob, refuses",
    );
    assert!(
        apply(&mut carol, &forced.commit, bob.actor()).is_some(),
        "a member who missed the demotion applies: the existing fork class",
    );
    dave.reg
        .handle_welcome(&dave.id, &forced.welcome, None, &mut dave.store)
        .expect("the newcomer, who knows no demotion, joins");
    assert_eq!(alice.epoch(&gid), alice_epoch);
    assert_eq!(dave.epoch(&gid), carol.epoch(&gid));
    assert!(
        dave.epoch(&gid) > alice_epoch,
        "the newcomer is stranded ahead of the owner",
    );
}

/// T13: Dave scanned Bob's QR. Carol, a certified admin too, invites him
/// first and is refused; Bob's Welcome is accepted. Erin, unpinned, takes
/// Carol's Welcome, so the refusal is the pin and not the Welcome.
#[test]
fn a_newcomer_pinned_on_an_admin_accepts_only_that_admins_welcome() {
    let Scene {
        mut alice,
        mut bob,
        mut carol,
        gid,
    } = scene();
    let mut dave = Node::new();
    let mut erin = Node::new();
    let owner = alice.actor();
    let (bob_dest, carol_dest) = (bob.dest, carol.dest);
    for node in [&mut alice, &mut bob, &mut carol] {
        change_role(node, &gid, owner, bob_dest, Role::Admin, PROMOTION_TS);
        change_role(node, &gid, owner, carol_dest, Role::Admin, PROMOTION_TS);
    }
    certify(&alice, &mut bob, &gid);
    certify(&alice, &mut carol, &gid);

    let add_erin = invite(&mut carol, &mut erin, &gid);
    join(&mut erin, &add_erin);

    dave.reg
        .expect_welcome_owner(bob.dest, bob.id.public().sign_pub_bytes(), gid.clone(), T0);
    let from_carol = invite(&mut carol, &mut dave, &gid);
    let refused =
        dave.reg
            .handle_welcome(&dave.id, &from_carol.welcome_bytes, None, &mut dave.store);
    assert!(
        refused.is_err(),
        "a Welcome from an admin other than the pinned one was accepted"
    );
    assert_eq!(
        dave.reg.expected_welcome_owner_count(),
        1,
        "the refusal keeps the pin"
    );

    let from_bob = invite(&mut bob, &mut dave, &gid);
    join(&mut dave, &from_bob);
    assert_eq!(
        dave.reg.expected_welcome_owner_count(),
        0,
        "the join consumes the pin"
    );
    assert_eq!(dave.reg.group_owner_dest_hash(&gid), Some(alice.dest));
}

/// U2: Bob, an admin, appoints Carol. Alice's node records Carol as waiting
/// for confirmation and issues nothing until Alice confirms; the waiting
/// state survives a restart.
#[test]
fn an_admin_appointed_by_an_admin_is_certified_only_after_the_owner_confirms() {
    let Scene {
        mut alice,
        mut bob,
        mut carol,
        gid,
    } = scene();
    let owner = alice.actor();
    let (bob_dest, carol_dest) = (bob.dest, carol.dest);
    for node in [&mut alice, &mut bob, &mut carol] {
        change_role(node, &gid, owner, bob_dest, Role::Admin, PROMOTION_TS);
    }
    assert!(
        alice.reg.pending_admin_certs(&gid).is_empty(),
        "the owner's own promotion waits for nothing",
    );
    certify(&alice, &mut bob, &gid);

    let appointer = bob.actor();
    for node in [&mut alice, &mut bob, &mut carol] {
        change_role(
            node,
            &gid,
            appointer,
            carol_dest,
            Role::Admin,
            PROMOTION_TS + 1.0,
        );
    }
    assert_eq!(alice.reg.pending_admin_certs(&gid), vec![carol.dest]);
    assert!(
        bob.reg.pending_admin_certs(&gid).is_empty(),
        "only the owner's node records confirmations",
    );
    assert!(
        alice.reg.issue_role_cert(&gid, carol.dest).is_err(),
        "a certificate was issued without confirmation",
    );
    let not_yet = carol
        .reg
        .register_pending_invite(&carol.id, &gid, [0x44; ADDRESS_LEN], T0)
        .expect_err("an unconfirmed admin cannot invite");
    assert!(
        matches!(not_yet, GroupRegistryError::InviteCertMissing { .. }),
        "{not_yet:?}",
    );
    assert_eq!(
        alice.restarted().pending_admin_certs(&gid),
        vec![carol.dest],
        "the waiting state survives a restart",
    );

    let cert = alice
        .reg
        .confirm_admin_cert(&gid, carol.dest, &mut alice.store)
        .expect("the owner confirms");
    assert!(alice.reg.pending_admin_certs(&gid).is_empty());
    assert!(alice.restarted().pending_admin_certs(&gid).is_empty());
    assert!(
        alice
            .reg
            .confirm_admin_cert(&gid, carol.dest, &mut alice.store)
            .is_err(),
        "nothing is left to confirm",
    );
    assert!(
        alice.reg.issue_role_cert(&gid, carol.dest).is_ok(),
        "a confirmed admin's certificate can be issued again",
    );

    assert!(carol
        .reg
        .accept_role_cert(&carol.id, &gid, &cert, &mut carol.store)
        .expect("carol accepts"));
    carol
        .reg
        .register_pending_invite(&carol.id, &gid, [0x44; ADDRESS_LEN], T0)
        .expect("a confirmed admin invites");
    carol
        .restarted()
        .register_pending_invite(&carol.id, &gid, [0x45; ADDRESS_LEN], T0)
        .expect("the accepted certificate survives a restart");
}

/// The owner certifies current admins only, and a later role change or a
/// removal withdraws a pending confirmation.
#[test]
fn the_owner_certifies_current_admins_only() {
    let Scene {
        mut alice,
        mut bob,
        carol,
        gid,
    } = scene();
    assert!(
        alice.reg.issue_role_cert(&gid, carol.dest).is_err(),
        "a member"
    );
    assert!(
        alice.reg.issue_role_cert(&gid, alice.dest).is_err(),
        "the owner herself"
    );

    let owner = alice.actor();
    let (bob_dest, carol_dest) = (bob.dest, carol.dest);
    for node in [&mut alice, &mut bob] {
        change_role(node, &gid, owner, bob_dest, Role::Admin, PROMOTION_TS);
    }
    assert!(
        alice.reg.issue_role_cert(&gid, bob.dest).is_ok(),
        "control: an admin"
    );

    let appointer = bob.actor();
    change_role(
        &mut alice,
        &gid,
        appointer,
        carol_dest,
        Role::Admin,
        PROMOTION_TS + 1.0,
    );
    assert_eq!(alice.reg.pending_admin_certs(&gid), vec![carol.dest]);
    change_role(
        &mut alice,
        &gid,
        owner,
        carol_dest,
        Role::Member,
        DEMOTION_TS,
    );
    assert!(
        alice.reg.pending_admin_certs(&gid).is_empty(),
        "a demotion withdraws the pending confirmation",
    );
    change_role(
        &mut alice,
        &gid,
        appointer,
        carol_dest,
        Role::Admin,
        DEMOTION_TS + 1.0,
    );
    assert_eq!(
        alice.reg.pending_admin_certs(&gid),
        vec![carol.dest],
        "control: a second appointment waits",
    );
    alice
        .reg
        .remove_member(&alice.id, &gid, carol.dest, &mut alice.store)
        .expect("the owner removes Carol");
    assert!(
        alice.reg.pending_admin_certs(&gid).is_empty(),
        "a removal withdraws the pending confirmation",
    );

    change_role(&mut alice, &gid, owner, bob_dest, Role::Member, DEMOTION_TS);
    assert!(
        alice.reg.issue_role_cert(&gid, bob.dest).is_err(),
        "a demoted admin"
    );
}

/// The role table is capped at `MAX_LWW_TABLE_ENTRIES`; a pending
/// confirmation whose role record is evicted leaves with it.
#[test]
fn an_evicted_role_record_takes_its_pending_confirmation_along() {
    let Scene {
        mut alice,
        bob,
        carol,
        gid,
    } = scene();
    let owner = alice.actor();
    change_role(&mut alice, &gid, owner, bob.dest, Role::Admin, PROMOTION_TS);
    change_role(&mut alice, &gid, bob.actor(), carol.dest, Role::Admin, 1.0);
    assert_eq!(
        alice.reg.pending_admin_certs(&gid),
        vec![carol.dest],
        "control: Carol waits"
    );

    // Newer records push the oldest out; Carol's, at ts 1.0, goes first.
    for i in 0..MAX_LWW_TABLE_ENTRIES {
        let mut target = [0xEE; ADDRESS_LEN];
        target[..8].copy_from_slice(&(i as u64).to_be_bytes());
        change_role(
            &mut alice,
            &gid,
            owner,
            target,
            Role::Member,
            PROMOTION_TS + 1.0 + i as f64,
        );
    }
    assert_eq!(
        alice.reg.role_of(&gid, &carol.dest),
        Some(Role::Member),
        "control: Carol's admin record was evicted",
    );
    assert!(
        alice.reg.pending_admin_certs(&gid).is_empty(),
        "an evicted record left its pending confirmation behind",
    );
}

/// The initiator's check repeats when the KeyPackage arrives: a demotion
/// that lands between the invite and the response stops the Add before our
/// epoch moves.
#[test]
fn a_demotion_before_the_keypackage_arrives_stops_the_add() {
    let Scene {
        mut alice,
        mut bob,
        carol: _,
        gid,
    } = scene();
    let mut dave = Node::new();
    let owner = alice.actor();
    let bob_dest = bob.dest;
    for node in [&mut alice, &mut bob] {
        change_role(node, &gid, owner, bob_dest, Role::Admin, PROMOTION_TS);
    }
    certify(&alice, &mut bob, &gid);
    bob.reg
        .register_pending_invite(&bob.id, &gid, dave.dest, T0)
        .expect("a certified admin invites");
    change_role(&mut bob, &gid, owner, bob_dest, Role::Member, DEMOTION_TS);
    let bob_epoch = bob.epoch(&gid);

    let kp = dave
        .reg
        .handle_kp_request(&dave.id, bob.dest, T0)
        .expect("kp_req");
    let refused = bob
        .reg
        .handle_kp_response(dave.dest, &kp, &mut bob.store)
        .expect_err("a demoted admin builds no Add");
    assert!(
        matches!(
            refused,
            GroupRegistryError::NotAuthorized {
                action: Action::Invite,
                actor_role: Role::Member,
                ..
            }
        ),
        "{refused:?}",
    );
    assert_eq!(bob.epoch(&gid), bob_epoch, "no epoch moved");
}

/// `GROUP-OWNERSHIP-CONTINUITY` continuity scenario: Alice mints Bob a
/// co-owner, then goes dark — no call below touches `alice.reg` again. Bob
/// alone keeps the group running: he invites Dave, delegates him an Admin
/// certificate himself (U-CO2: a co-owner-issued certificate, not an
/// owner-issued one), and Dave, in turn, invites a newcomer. Carol, who
/// never learns Bob's or Dave's roles locally (she is never sent a single
/// `change_role`, same as the "member who missed the promotion" arm of T10),
/// still accepts every commit on the certificate chain carried in the tree
/// alone (`INVITE-AUTHORITY-ONE-PREDICATE`), and the final newcomer's Welcome
/// names both Bob and Dave from that same chain.
#[test]
fn a_co_owner_keeps_the_group_running_after_the_owner_goes_dark() {
    let Scene {
        mut alice,
        mut bob,
        mut carol,
        gid,
    } = scene();
    let owner = alice.actor();
    let bob_dest = bob.dest;

    // Alice mints Bob a co-owner while she is still around.
    for node in [&mut alice, &mut bob] {
        change_role(node, &gid, owner, bob_dest, Role::Owner, PROMOTION_TS);
    }
    let owner_cert = alice
        .reg
        .issue_owner_cert(&gid, bob_dest)
        .expect("the binding owner mints a co-owner certificate");
    assert!(bob
        .reg
        .accept_role_cert(&bob.id, &gid, &owner_cert, &mut bob.store)
        .expect("bob accepts his co-owner certificate"),);

    // A member's own certificate is only lazily embedded on his leaf on his
    // next self-committing invite (`add_member_with_role_cert`) — Bob's
    // invite of Dave plants it, and also teaches bob's own registry Dave's
    // credential (needed below to delegate him a certificate). This apply is
    // the last thing Alice's node ever does here.
    let mut dave = Node::new();
    let dave_dest = dave.dest;
    let add_dave = invite(&mut bob, &mut dave, &gid);
    assert!(
        apply(&mut alice, &add_dave.commit_bytes, bob.actor()).is_some(),
        "alice applies bob's co-owner-carrying add — her last act",
    );
    assert!(
        apply(&mut carol, &add_dave.commit_bytes, bob.actor()).is_some(),
        "carol applies it too, without ever learning bob's role locally",
    );
    join(&mut dave, &add_dave);

    // Alice is dark from here on: no further call touches `alice.reg`.

    // Bob — a co-owner, not the binding owner — promotes Dave to Admin and
    // delegates him a certificate himself.
    let co_owner = bob.actor();
    change_role(
        &mut bob,
        &gid,
        co_owner,
        dave_dest,
        Role::Admin,
        DEMOTION_TS,
    );
    change_role(
        &mut dave,
        &gid,
        co_owner,
        dave_dest,
        Role::Admin,
        DEMOTION_TS,
    );
    let delegated_cert = bob
        .reg
        .issue_role_cert(&gid, dave_dest)
        .expect("a co-owner delegates an admin certificate");
    assert!(dave
        .reg
        .accept_role_cert(&dave.id, &gid, &delegated_cert, &mut dave.store)
        .expect("dave accepts it — pass B verifies against bob's tree-visible co-owner key"),);

    // Dave, now a delegated admin, invites Eve. Carol — who has no local
    // role record for bob or dave at all — must accept on the certificates
    // alone.
    let mut eve = Node::new();
    let add_eve = invite(&mut dave, &mut eve, &gid);
    assert!(
        apply(&mut carol, &add_eve.commit_bytes, dave.actor()).is_some(),
        "carol, with no local role record for dave, accepts on his delegated certificate",
    );
    assert!(
        apply(&mut bob, &add_eve.commit_bytes, dave.actor()).is_some(),
        "bob, the delegating co-owner, applies dave's add",
    );
    join(&mut eve, &add_eve);

    assert_eq!(
        eve.reg.role_of(&gid, &bob_dest),
        Some(Role::Owner),
        "eve learns bob is a co-owner from the certificate chain in the welcome tree",
    );
    assert_eq!(
        eve.reg.role_of(&gid, &dave_dest),
        Some(Role::Admin),
        "eve learns dave's delegated role the same way",
    );
    assert_eq!(
        eve.reg.group_owner_dest_hash(&gid),
        Some(alice.dest),
        "the binding owner is still alice — bob remains a co-owner, not a replacement root",
    );
}

/// `GROUP-DELEGATED-CERT-DANGLES-AFTER-CO-OWNER-KICK`: Bob, a co-owner,
/// delegates Dave an Admin certificate; Dave places it by inviting Eve, and
/// Carol merges it into her role table from that Add. Then Alice kicks Bob
/// and invites Frank. The old member and the newcomer must agree on Dave.
///
/// Measured red on this branch before the agreement is ever compared:
/// Frank's `handle_welcome` fails (`InvalidRoleCert` from the tree scan),
/// while Carol, Dave and Eve have applied Alice's Add. Which way they should
/// agree — Dave kept (owner re-issue), Dave demoted or removed with Bob — is
/// the open decision (`plans/group-ownership-cert.md` §4, U-CO5).
#[test]
#[ignore = "open fork: a certificate delegated by a kicked co-owner refuses every later join"]
fn old_and_new_members_agree_on_a_delegated_admin_after_the_co_owner_kick() {
    let Scene {
        mut alice,
        mut bob,
        mut carol,
        gid,
    } = scene();
    let owner = alice.actor();
    let bob_dest = bob.dest;
    for node in [&mut alice, &mut bob] {
        change_role(node, &gid, owner, bob_dest, Role::Owner, PROMOTION_TS);
    }
    let owner_cert = alice
        .reg
        .issue_owner_cert(&gid, bob_dest)
        .expect("the binding owner mints a co-owner certificate");
    assert!(bob
        .reg
        .accept_role_cert(&bob.id, &gid, &owner_cert, &mut bob.store)
        .expect("bob accepts his co-owner certificate"));

    let mut dave = Node::new();
    let dave_dest = dave.dest;
    let add_dave = invite(&mut bob, &mut dave, &gid);
    for member in [&mut alice, &mut carol] {
        apply(member, &add_dave.commit_bytes, bob.actor()).expect("members apply bob's add");
    }
    join(&mut dave, &add_dave);

    let co_owner = bob.actor();
    for node in [&mut bob, &mut dave] {
        change_role(node, &gid, co_owner, dave_dest, Role::Admin, DEMOTION_TS);
    }
    let delegated_cert = bob
        .reg
        .issue_role_cert(&gid, dave_dest)
        .expect("a co-owner delegates an admin certificate");
    assert!(dave
        .reg
        .accept_role_cert(&dave.id, &gid, &delegated_cert, &mut dave.store)
        .expect("dave accepts his delegated certificate"));
    let mut eve = Node::new();
    let add_eve = invite(&mut dave, &mut eve, &gid);
    for member in [&mut alice, &mut bob, &mut carol] {
        apply(member, &add_eve.commit_bytes, dave.actor()).expect("members apply dave's add");
    }
    join(&mut eve, &add_eve);
    assert_eq!(
        carol.reg.role_of(&gid, &dave_dest),
        Some(Role::Admin),
        "control: carol merged dave's delegated certificate from his add",
    );

    let kick = alice
        .reg
        .remove_member(&alice.id, &gid, bob_dest, &mut alice.store)
        .expect("the owner kicks the co-owner");
    for member in [&mut carol, &mut dave, &mut eve] {
        apply(member, &kick.commit_bytes, owner).expect("members apply the kick");
    }

    let mut frank = Node::new();
    let add_frank = invite(&mut alice, &mut frank, &gid);
    for member in [&mut carol, &mut dave, &mut eve] {
        apply(member, &add_frank.commit_bytes, owner).expect("members apply the owner's add");
    }
    let joined =
        frank
            .reg
            .handle_welcome(&frank.id, &add_frank.welcome_bytes, None, &mut frank.store);
    assert!(
        joined.is_ok(),
        "a newcomer invited by the owner was refused after the co-owner kick: {:?}",
        joined.err(),
    );
    assert_eq!(
        frank.reg.role_of(&gid, &dave_dest),
        carol.reg.role_of(&gid, &dave_dest),
        "the old member and the newcomer disagree on the delegated admin",
    );
}

/// `GROUP-OWNERSHIP-CONTINUITY` U-CO4 guardrail: `role_table` marks a
/// co-owner with the same `Role::Owner` as the binding owner, so the plain
/// rank check in `apply_role_change` (`new_role.rank() > actor_role.rank()`)
/// does not catch a co-owner trying to mint a second one — `2 > 2` is false
/// for both. Only the binding owner may grant `Owner`.
#[test]
fn a_co_owner_cannot_grant_ownership_to_a_third_party() {
    let Scene {
        mut alice,
        mut bob,
        carol,
        gid,
    } = scene();
    let owner = alice.actor();
    let bob_dest = bob.dest;
    for node in [&mut alice, &mut bob] {
        change_role(node, &gid, owner, bob_dest, Role::Owner, PROMOTION_TS);
    }

    let co_owner = bob.actor();
    let rejected = bob
        .reg
        .apply_role_change(
            &gid,
            &co_owner.dest,
            &co_owner.identity,
            &carol.dest,
            Role::Owner.to_u8(),
            PROMOTION_TS + 1.0,
            &mut bob.store,
        )
        .expect_err("a co-owner may not mint a second co-owner");
    assert!(
        matches!(rejected, RoleChangeReject::OwnerGrantRequiresBindingOwner),
        "{rejected:?}",
    );
    assert_eq!(
        bob.reg.role_of(&gid, &carol.dest),
        Some(Role::Member),
        "the rejected grant left carol's role untouched",
    );
}

/// `GROUP-OWNERSHIP-CONTINUITY` U-CO1: at most two co-owners at once. The
/// owner may reassign (demote the old, promote a new one) without ever
/// exceeding the cap at any single step, but may not grow past it.
#[test]
fn the_owner_may_reassign_a_co_owner_but_not_exceed_the_cap() {
    let Scene {
        mut alice,
        bob,
        carol,
        gid,
    } = scene();
    let dave = Node::new();
    let owner = alice.actor();
    let (bob_dest, carol_dest, dave_dest) = (bob.dest, carol.dest, dave.dest);

    change_role(&mut alice, &gid, owner, bob_dest, Role::Owner, PROMOTION_TS);
    change_role(
        &mut alice,
        &gid,
        owner,
        carol_dest,
        Role::Owner,
        PROMOTION_TS + 1.0,
    );

    let rejected = alice
        .reg
        .apply_role_change(
            &gid,
            &owner.dest,
            &owner.identity,
            &dave_dest,
            Role::Owner.to_u8(),
            PROMOTION_TS + 2.0,
            &mut alice.store,
        )
        .expect_err("a third simultaneous co-owner exceeds the cap");
    assert!(
        matches!(rejected, RoleChangeReject::CoOwnerCapReached),
        "{rejected:?}",
    );

    // Reassignment: demote Bob, then promote Dave into the freed slot.
    change_role(
        &mut alice,
        &gid,
        owner,
        bob_dest,
        Role::Admin,
        PROMOTION_TS + 3.0,
    );
    alice
        .reg
        .apply_role_change(
            &gid,
            &owner.dest,
            &owner.identity,
            &dave_dest,
            Role::Owner.to_u8(),
            PROMOTION_TS + 4.0,
            &mut alice.store,
        )
        .expect("reassigning a freed co-owner slot is allowed");
    assert_eq!(alice.reg.role_of(&gid, &dave_dest), Some(Role::Owner));
    assert_eq!(alice.reg.role_of(&gid, &carol_dest), Some(Role::Owner));
    assert_eq!(alice.reg.role_of(&gid, &bob_dest), Some(Role::Admin));
}

/// `GROUP-OWNERSHIP-CONTINUITY`: `issue_owner_cert` is refused on any node
/// but the binding owner's — the depth rule (a co-owner cannot mint another
/// co-owner) holds at the app layer here, on top of the cryptographic proof
/// `Session::sign_delegated_role_cert` requires.
#[test]
fn a_co_owner_cannot_issue_another_co_owner_certificate() {
    let Scene {
        mut alice,
        mut bob,
        carol,
        gid,
    } = scene();
    let owner = alice.actor();
    let bob_dest = bob.dest;
    for node in [&mut alice, &mut bob] {
        change_role(node, &gid, owner, bob_dest, Role::Owner, PROMOTION_TS);
    }
    let owner_cert = alice
        .reg
        .issue_owner_cert(&gid, bob_dest)
        .expect("the binding owner mints a co-owner certificate");
    bob.reg
        .accept_role_cert(&bob.id, &gid, &owner_cert, &mut bob.store)
        .expect("bob accepts his co-owner certificate");

    assert!(
        bob.reg.issue_owner_cert(&gid, carol.dest).is_err(),
        "a co-owner may not issue an owner certificate for anyone",
    );
}
