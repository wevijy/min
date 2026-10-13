// SPDX-License-Identifier: Apache-2.0
//! `GROUP-ROLE-IS-A-FUNCTION-OF-STATE` (stage C3): a role is what
//! `F` reads off the group's MLS state, and it changes only by a commit that
//! installs a new role registry. Every member, old or new, reads the same
//! registry from the same GroupContext, so nobody can "miss a promotion" and
//! still sit on the same epoch as those who saw it: a commit from a later
//! epoch waits for the chain link it needs.
//!
//! Scenes are built on registries directly: the rule lives in
//! `group::session`, the registry arithmetic (`V`) in `min-ratchet`, where its
//! arms are (`role_registry.rs`, `role_registry_mls.rs`).
//!
//! Arms:
//! - T10: an admin promoted by commit adds a member; a member who got the
//!   Add before the promotion waits for it and lands on the same epoch.
//!   Counterfactual: a plain member's forced Add is refused by members and
//!   by the newcomer.
//! - T11a (characterizing, the fork class that remains): a demoted admin's
//!   modified client commits from the state before his demotion. A member
//!   who missed the demotion applies it and the newcomer is stranded with
//!   him; the owner refuses.
//! - T11b: the same client committing from the state after the demotion is
//!   refused by members and by the newcomer.
//! - T13: a newcomer pinned on an admin accepts that admin's Welcome only.
//! - T4: a newcomer applies a block by an admin appointed before he joined;
//!   an admin cannot block the owner.
//! - R3: a demoted admin's role change is refused locally, and the registry
//!   commit his session would build is refused by `V` before it moves his
//!   epoch. Members refusing such a commit is `V5` in `min-ratchet`.
//! - `GROUP-OWNERSHIP-CONTINUITY`: a co-owner keeps the group running after
//!   the owner goes dark; a co-owner cannot grant ownership; the co-owner cap
//!   holds and a seat can be reassigned.
//! - N2: removing a co-owner leaves no registry entry for his key, and the
//!   admins he appointed go with him. The re-appointment half (P3) is
//!   `removing_a_co_owner_cascades_and_a_later_reappointment_revives_nothing`
//!   in `min-ratchet`.
//! - `GROUP-DELEGATED-CERT-DANGLES-AFTER-CO-OWNER-KICK`: the old member and a
//!   newcomer agree on a delegated admin after the co-owner kick.
//! - `GROUP-FABRICATED-IN-OWNERS-NAME`: the newcomer's pin (key and group),
//!   carried over from the certificate-era file unchanged.
//! - N4: five observers read one registry after the co-owner kick; N4b: an
//!   admin the root appointed outlives it, and his removal lands everywhere.
//! - T11c (characterizing): an Add carrying a self-appointment is refused by
//!   members and strands the newcomer, who reads the forged registry.
//! - R10: a co-owner resigns and the admins he appointed go with him.
//! - N1/N1b/R9: for every actor, target and role change or kick, the local
//!   gate agrees with the members; a refused change committed with the gate
//!   bypassed is refused by members too. Red without the R10 resign branch.
//! - R5: along random histories every member reads one epoch, one registry
//!   and one `F`, and every entry holds under `F` (I1).
//!
//! Run: `cargo test -p min-node --test group_roles_are_state`.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN, ED25519_PUB_LEN};
use min_node::group::session::{
    GroupRegistry, GroupRegistryError, HandleCommitOut, HandleKpRespOut, MemberBlockReject,
};
use min_node::roles::{Action, Role};
use min_ratchet::role_registry::{Denial, Entry, EntryRole, Registry};
use min_ratchet::RatchetError;

const T0: i64 = 1_000;
const BLOCK_TS: f64 = 300.0;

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

    /// The signature key of this node's leaf.
    fn key(&self) -> [u8; ED25519_PUB_LEN] {
        self.id.public().sign_pub_bytes()
    }

    /// A fresh registry restored from this node's store, as after a restart.
    fn restarted(&self) -> GroupRegistry {
        let mut reg = GroupRegistry::new();
        reg.restore_from_store(&self.id, &self.store)
            .expect("restore_from_store");
        reg
    }

    fn actor(&self) -> Actor {
        Actor {
            dest: self.dest,
            identity: self.id.public().hash(),
            sign_pub: self.key(),
        }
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
            T0,
        )
        .expect("apply_commit_for_group does not fail")
}

/// `actor` changes `target`'s role; returns the registry commit.
fn change_role(actor: &mut Node, gid: &[u8], target: [u8; ADDRESS_LEN], role: Role) -> Vec<u8> {
    actor
        .reg
        .change_role(gid, target, role, &mut actor.store)
        .expect("the role change is allowed")
        .expect("the role changed")
        .commit_bytes
}

/// T10: Bob's promotion is a commit. Carol receives Bob's Add before the
/// promotion: it waits for the link it needs, and the promotion drives it.
/// Dave, who knows no roles at all, reads Bob's role from the Welcome's
/// GroupContext.
#[test]
fn an_admin_promoted_by_commit_adds_a_member_and_everyone_lands_on_one_epoch() {
    let Scene {
        mut alice,
        mut bob,
        mut carol,
        gid,
    } = scene();
    let mut dave = Node::new();
    let promotion = change_role(&mut alice, &gid, bob.dest, Role::Admin);
    apply(&mut bob, &promotion, alice.actor()).expect("bob applies his promotion");

    let add_dave = invite(&mut bob, &mut dave, &gid);
    let bob_epoch = bob.epoch(&gid);
    assert!(
        apply(&mut alice, &add_dave.commit_bytes, bob.actor()).is_some(),
        "the owner applies the admin's Add",
    );
    let carol_before = carol.epoch(&gid);
    assert!(
        apply(&mut carol, &add_dave.commit_bytes, bob.actor()).is_none(),
        "an Add from a later epoch waits",
    );
    assert_eq!(carol.epoch(&gid), carol_before);
    assert_eq!(
        carol.reg.deferred_count_for_group(&gid),
        1,
        "the Add waits in the queue, not dropped",
    );
    assert_eq!(
        carol.reg.role_of(&gid, &bob.dest),
        Some(Role::Member),
        "scene control: Carol has not seen the promotion",
    );
    apply(&mut carol, &promotion, alice.actor()).expect("the promotion lands");
    assert_eq!(carol.reg.deferred_count_for_group(&gid), 0, "the queue ran");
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
    for reader in [&alice, &carol, &dave] {
        assert_eq!(reader.reg.role_of(&gid, &bob.dest), Some(Role::Admin));
    }
    assert_eq!(dave.reg.group_owner_dest_hash(&gid), Some(alice.dest));
}

/// T10 counterfactual: Bob was never promoted, and an Add his modified client
/// forces is refused by the members and by the newcomer.
#[test]
fn an_add_forced_by_a_plain_member_is_refused_by_members_and_newcomer() {
    let Scene {
        mut alice,
        mut bob,
        mut carol,
        gid,
    } = scene();
    let mut dave = Node::new();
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
    assert!(joined.is_err(), "the newcomer refuses a member's Welcome");
    assert!(!dave.reg.am_member_of(&gid));
}

/// T11a, characterizing: the fork class the state model does not remove.
/// Bob's modified client keeps the session from before his demotion and
/// commits an Add from it. Alice, past that epoch, refuses; Carol, who
/// missed the demotion, applies, and Dave joins with her on a branch the
/// owner never sees. A member cannot tell an unseen commit from none.
#[test]
fn a_demoted_admin_committing_from_the_state_before_his_demotion_strands_the_newcomer() {
    let Scene {
        mut alice,
        mut bob,
        mut carol,
        gid,
    } = scene();
    let mut dave = Node::new();
    let promotion = change_role(&mut alice, &gid, bob.dest, Role::Admin);
    for member in [&mut bob, &mut carol] {
        apply(member, &promotion, alice.actor()).expect("the promotion lands");
    }
    let before_demotion = bob
        .reg
        .session_mut(&gid)
        .expect("bob's session")
        .snapshot()
        .expect("snapshot");
    let demotion = change_role(&mut alice, &gid, bob.dest, Role::Member);
    apply(&mut bob, &demotion, alice.actor()).expect("bob applies his demotion");
    assert_eq!(bob.reg.role_of(&gid, &bob.dest), Some(Role::Member));

    let dave_kp = dave
        .reg
        .handle_kp_request(&dave.id, bob.dest, T0)
        .expect("kp_req");
    let forced = min_ratchet::Session::from_snapshot(&before_demotion)
        .expect("the kept session restores")
        .add_member(&dave_kp)
        .expect("the kept session still builds an Add");
    let alice_epoch = alice.epoch(&gid);

    let stale = bob.actor();
    let refused = alice.reg.apply_commit_for_group(
        &alice.id,
        &forced.commit,
        &stale.dest,
        &stale.identity,
        &stale.sign_pub,
        &mut alice.store,
        T0,
    );
    assert!(
        refused.is_err(),
        "the owner, past that epoch, refuses: {refused:?}",
    );
    assert!(
        apply(&mut carol, &forced.commit, bob.actor()).is_some(),
        "a member who missed the demotion applies: the existing fork class",
    );
    dave.reg
        .handle_welcome(&dave.id, &forced.welcome, None, &mut dave.store)
        .expect("the newcomer, who sees the state Bob kept, joins");
    assert_eq!(alice.epoch(&gid), alice_epoch);
    assert_eq!(dave.epoch(&gid), carol.epoch(&gid));
    assert_eq!(
        dave.reg.role_of(&gid, &bob.dest),
        Some(Role::Admin),
        "the newcomer reads the state Bob kept",
    );
}

/// T11b: the demoted admin commits from the state after his demotion — the
/// state every member shares. Members and the newcomer read him as a member
/// there, and refuse.
#[test]
fn an_add_by_a_demoted_admin_from_the_current_state_is_refused() {
    let Scene {
        mut alice,
        mut bob,
        mut carol,
        gid,
    } = scene();
    let mut dave = Node::new();
    let promotion = change_role(&mut alice, &gid, bob.dest, Role::Admin);
    let demotion = change_role(&mut alice, &gid, bob.dest, Role::Member);
    for member in [&mut bob, &mut carol] {
        apply(member, &promotion, alice.actor()).expect("the promotion lands");
        apply(member, &demotion, alice.actor()).expect("the demotion lands");
    }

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
        .add_member(&dave_kp)
        .expect("the session builds the commit");
    let (alice_epoch, carol_epoch) = (alice.epoch(&gid), carol.epoch(&gid));
    assert!(apply(&mut alice, &forced.commit, bob.actor()).is_none());
    assert!(apply(&mut carol, &forced.commit, bob.actor()).is_none());
    assert_eq!(alice.epoch(&gid), alice_epoch);
    assert_eq!(carol.epoch(&gid), carol_epoch);
    let joined = dave
        .reg
        .handle_welcome(&dave.id, &forced.welcome, None, &mut dave.store);
    assert!(joined.is_err(), "the newcomer refuses a demoted admin");
}

/// T11c, characterizing, and not a defect: Bob's modified client puts the
/// Add of Dave and a registry naming himself co-owner — "issued" by Alice's
/// key, which no entry but the heir's is signed with — into one commit.
/// Members refuse it (V6: no GCE beside an Add) and do not move. Dave cannot
/// tell: he reads Bob as `Owner` off the Welcome and joins a branch where
/// nobody but Bob is. What the state model promises the newcomer is the
/// registry of the state he joins, not that the state is the group's.
#[test]
fn an_add_carrying_a_self_appointment_is_refused_by_members_and_strands_the_newcomer() {
    let Scene {
        mut alice,
        mut bob,
        mut carol,
        gid,
    } = scene();
    // Bob is an admin, so the Add alone is his to make: the only thing the
    // members can refuse on is the registry rewrite riding with it.
    let promotion = change_role(&mut alice, &gid, bob.dest, Role::Admin);
    for member in [&mut bob, &mut carol] {
        apply(member, &promotion, alice.actor()).expect("the promotion lands");
    }
    let mut dave = Node::new();
    let epoch = bob.epoch(&gid);
    let alice_key = alice.key();
    let bob_key = bob.key();
    let mut entries: Vec<Entry> = registry_of(&mut bob, &gid)
        .entries()
        .iter()
        .filter(|entry| entry.subject_key != bob_key)
        .copied()
        .collect();
    entries.push(Entry {
        subject_key: bob_key,
        subject_dest: bob.dest,
        role: EntryRole::Owner.to_u8(),
        since: epoch,
        issuer_key: alice_key,
        signature: None,
    });
    let forged = Registry::new(entries).expect("a well-formed registry");
    let dave_kp = dave
        .reg
        .handle_kp_request(&dave.id, bob.dest, T0)
        .expect("kp_req");
    let combo = bob
        .reg
        .session_mut(&gid)
        .expect("bob's session")
        .add_member_with_registry_for_test(&dave_kp, &forged)
        .expect("the modified client builds the commit");

    let bob_actor = bob.actor();
    for (name, member) in [("alice", &mut alice), ("carol", &mut carol)] {
        let applied = member.reg.apply_commit_for_group(
            &member.id,
            &combo.commit,
            &bob_actor.dest,
            &bob_actor.identity,
            &bob_actor.sign_pub,
            &mut member.store,
            T0,
        );
        assert!(
            !matches!(applied, Ok(Some(_))),
            "{name} applied the combined commit"
        );
        assert_eq!(member.epoch(&gid), epoch, "{name} moved");
        assert_eq!(member.reg.role_of(&gid, &bob.dest), Some(Role::Admin));
    }

    dave.reg
        .handle_welcome(&dave.id, &combo.welcome, None, &mut dave.store)
        .expect("the newcomer cannot tell and joins");
    assert_eq!(dave.reg.role_of(&gid, &bob.dest), Some(Role::Owner));
    assert_eq!(
        dave.epoch(&gid),
        epoch + 1,
        "a branch the members are not on"
    );
}

/// T13: Dave scanned Bob's QR. Carol, an admin too, invites him first and is
/// refused; Bob's Welcome is accepted. Erin, unpinned, takes Carol's Welcome,
/// so the refusal is the pin and not the Welcome.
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
    for target in [bob.dest, carol.dest] {
        let promotion = change_role(&mut alice, &gid, target, Role::Admin);
        for member in [&mut bob, &mut carol] {
            apply(member, &promotion, alice.actor()).expect("the promotion lands");
        }
    }

    let add_erin = invite(&mut carol, &mut erin, &gid);
    for member in [&mut alice, &mut bob] {
        apply(member, &add_erin.commit_bytes, carol.actor()).expect("members apply carol's add");
    }
    join(&mut erin, &add_erin);

    dave.reg
        .expect_welcome_owner(bob.dest, bob.key(), gid.clone(), T0);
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
    let promotion = change_role(&mut alice, &gid, bob.dest, Role::Admin);
    apply(&mut bob, &promotion, alice.actor()).expect("the promotion lands");
    bob.reg
        .register_pending_invite(&bob.id, &gid, dave.dest, T0)
        .expect("an admin invites");
    let demotion = change_role(&mut alice, &gid, bob.dest, Role::Member);
    apply(&mut bob, &demotion, alice.actor()).expect("the demotion lands");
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

/// T4: Bob was made an admin before Dave joined. Dave learns it from the
/// Welcome's GroupContext alone and applies Bob's block; Bob's block of the
/// owner is refused on the same reading.
#[test]
fn a_newcomer_applies_a_block_by_an_admin_appointed_before_he_joined() {
    let Scene {
        mut alice,
        mut bob,
        mut carol,
        gid,
    } = scene();
    let mut dave = Node::new();
    let promotion = change_role(&mut alice, &gid, bob.dest, Role::Admin);
    for member in [&mut bob, &mut carol] {
        apply(member, &promotion, alice.actor()).expect("the promotion lands");
    }
    let add_dave = invite(&mut alice, &mut dave, &gid);
    join(&mut dave, &add_dave);

    let admin = bob.actor();
    let applied = dave
        .reg
        .apply_member_block(
            &gid,
            &admin.dest,
            &admin.identity,
            &carol.dest,
            true,
            BLOCK_TS,
            &mut dave.store,
        )
        .expect("the newcomer reads Bob as an admin");
    assert_eq!(applied, Some(true));
    assert!(dave.reg.is_blocked(&gid, &carol.dest));

    let refused = dave.reg.apply_member_block(
        &gid,
        &admin.dest,
        &admin.identity,
        &alice.dest,
        true,
        BLOCK_TS + 1.0,
        &mut dave.store,
    );
    assert!(
        matches!(refused, Err(MemberBlockReject::NotAuthorized)),
        "an admin blocked the owner: {refused:?}",
    );
    assert!(!dave.reg.is_blocked(&gid, &alice.dest));
}

/// R3: once demoted, Bob's role change is refused by his own node, and the
/// registry commit his session would build is refused by `V` before it moves
/// his epoch.
#[test]
fn a_demoted_admin_cannot_appoint_anyone() {
    let Scene {
        mut alice,
        mut bob,
        carol,
        gid,
    } = scene();
    let promotion = change_role(&mut alice, &gid, bob.dest, Role::Admin);
    let demotion = change_role(&mut alice, &gid, bob.dest, Role::Member);
    for commit in [&promotion, &demotion] {
        apply(&mut bob, commit, alice.actor()).expect("bob applies");
    }
    let bob_epoch = bob.epoch(&gid);

    let refused = bob
        .reg
        .change_role(&gid, carol.dest, Role::Admin, &mut bob.store)
        .expect_err("a member appoints nobody");
    assert!(
        matches!(
            refused,
            GroupRegistryError::NotAuthorized {
                action: Action::PromoteDemote,
                actor_role: Role::Member,
                ..
            }
        ),
        "{refused:?}",
    );

    let bob_key = bob.key();
    let session = bob.reg.session_mut(&gid).expect("bob's session");
    let current = session.role_registry().expect("an owned group");
    let mut entries = current.entries().to_vec();
    entries.push(Entry::admin(carol.key(), carol.dest, bob_epoch, bob_key));
    let forged = Registry::new(entries).expect("syntax holds");
    let denied = session
        .commit_role_registry(&forged)
        .expect_err("V refuses before the merge");
    assert!(
        matches!(
            denied,
            RatchetError::RegistryDenied(Denial::UnauthorizedAddition)
        ),
        "{denied:?}",
    );
    assert_eq!(
        bob.epoch(&gid),
        bob_epoch,
        "the refused commit moved nothing"
    );
}

/// `GROUP-OWNERSHIP-CONTINUITY`: Alice makes Bob a co-owner, then goes dark —
/// no call below touches `alice.reg` again. Bob invites Dave, promotes him to
/// admin, and Dave invites Eve. Eve reads every role from her Welcome.
#[test]
fn a_co_owner_keeps_the_group_running_after_the_owner_goes_dark() {
    let Scene {
        mut alice,
        mut bob,
        mut carol,
        gid,
    } = scene();
    let promotion = change_role(&mut alice, &gid, bob.dest, Role::Owner);
    for member in [&mut bob, &mut carol] {
        apply(member, &promotion, alice.actor()).expect("the co-owner seat lands");
    }
    let mut dave = Node::new();
    let add_dave = invite(&mut bob, &mut dave, &gid);
    for member in [&mut alice, &mut carol] {
        apply(member, &add_dave.commit_bytes, bob.actor()).expect("members apply bob's add");
    }
    join(&mut dave, &add_dave);

    // Alice is dark from here on.
    let delegation = change_role(&mut bob, &gid, dave.dest, Role::Admin);
    for member in [&mut carol, &mut dave] {
        apply(member, &delegation, bob.actor()).expect("the co-owner's appointment lands");
    }
    let mut eve = Node::new();
    let add_eve = invite(&mut dave, &mut eve, &gid);
    for member in [&mut bob, &mut carol] {
        apply(member, &add_eve.commit_bytes, dave.actor()).expect("members apply dave's add");
    }
    join(&mut eve, &add_eve);

    for reader in [&carol, &eve] {
        assert_eq!(reader.reg.role_of(&gid, &bob.dest), Some(Role::Owner));
        assert_eq!(reader.reg.role_of(&gid, &dave.dest), Some(Role::Admin));
    }
    assert_eq!(
        eve.reg.group_owner_dest_hash(&gid),
        Some(alice.dest),
        "the binding owner is still Alice — Bob is a co-owner, not a new root",
    );
    let epochs = [
        bob.epoch(&gid),
        carol.epoch(&gid),
        dave.epoch(&gid),
        eve.epoch(&gid),
    ];
    assert!(epochs.iter().all(|e| *e == epochs[0]), "{epochs:?}");
}

/// Only the binding owner grants a co-owner seat: `Owner` is not above a
/// co-owner's own rank, so the rank check alone would let it through.
#[test]
fn a_co_owner_cannot_grant_ownership_to_a_third_party() {
    let Scene {
        mut alice,
        mut bob,
        carol,
        gid,
    } = scene();
    let promotion = change_role(&mut alice, &gid, bob.dest, Role::Owner);
    apply(&mut bob, &promotion, alice.actor()).expect("the co-owner seat lands");
    let bob_epoch = bob.epoch(&gid);

    let refused = bob
        .reg
        .change_role(&gid, carol.dest, Role::Owner, &mut bob.store)
        .expect_err("a co-owner may not mint a second co-owner");
    assert!(
        matches!(
            refused,
            GroupRegistryError::NotAuthorized {
                action: Action::PromoteDemote,
                actor_role: Role::Owner,
                ..
            }
        ),
        "{refused:?}",
    );
    assert_eq!(bob.epoch(&gid), bob_epoch);
    assert_eq!(bob.reg.role_of(&gid, &carol.dest), Some(Role::Member));
}

/// At most two co-owners at once: a third seat is refused by `V` with the
/// epoch unmoved, and a freed seat can be handed to someone else.
#[test]
fn the_owner_may_reassign_a_co_owner_but_not_exceed_the_cap() {
    let Scene {
        mut alice,
        bob,
        carol,
        gid,
    } = scene();
    let mut dave = Node::new();
    let add_dave = invite(&mut alice, &mut dave, &gid);
    join(&mut dave, &add_dave);
    change_role(&mut alice, &gid, bob.dest, Role::Owner);
    change_role(&mut alice, &gid, carol.dest, Role::Owner);
    let alice_epoch = alice.epoch(&gid);

    let refused = alice
        .reg
        .change_role(&gid, dave.dest, Role::Owner, &mut alice.store)
        .expect_err("a third co-owner exceeds the cap");
    assert!(
        matches!(
            refused,
            GroupRegistryError::Ratchet(RatchetError::RegistryDenied(Denial::TooManyCoOwners))
        ),
        "{refused:?}",
    );
    assert_eq!(alice.epoch(&gid), alice_epoch, "the refusal moved nothing");

    change_role(&mut alice, &gid, bob.dest, Role::Admin);
    change_role(&mut alice, &gid, dave.dest, Role::Owner);
    assert_eq!(alice.reg.role_of(&gid, &dave.dest), Some(Role::Owner));
    assert_eq!(alice.reg.role_of(&gid, &carol.dest), Some(Role::Owner));
    assert_eq!(alice.reg.role_of(&gid, &bob.dest), Some(Role::Admin));
}

/// Shared scene of the co-owner kick: Bob is a co-owner, Dave is the admin
/// Bob appointed, Eve joined through Dave, and Alice then removes Bob.
struct Kicked {
    alice: Node,
    bob: Node,
    carol: Node,
    dave: Node,
    eve: Node,
    gid: Vec<u8>,
}

fn co_owner_kicked() -> Kicked {
    kicked_with_dave_appointed_by(Appointer::CoOwner)
}

/// Who appoints Dave in the kick scene: Bob, the co-owner who is then
/// removed (N4), or Alice, the root (N4b).
#[derive(Clone, Copy)]
enum Appointer {
    CoOwner,
    Root,
}

fn kicked_with_dave_appointed_by(appointer: Appointer) -> Kicked {
    let Scene {
        mut alice,
        mut bob,
        mut carol,
        gid,
    } = scene();
    let promotion = change_role(&mut alice, &gid, bob.dest, Role::Owner);
    for member in [&mut bob, &mut carol] {
        apply(member, &promotion, alice.actor()).expect("the co-owner seat lands");
    }
    let mut dave = Node::new();
    let add_dave = invite(&mut bob, &mut dave, &gid);
    for member in [&mut alice, &mut carol] {
        apply(member, &add_dave.commit_bytes, bob.actor()).expect("members apply bob's add");
    }
    join(&mut dave, &add_dave);
    match appointer {
        Appointer::CoOwner => {
            let delegation = change_role(&mut bob, &gid, dave.dest, Role::Admin);
            for member in [&mut alice, &mut carol, &mut dave] {
                apply(member, &delegation, bob.actor()).expect("the appointment lands");
            }
        }
        Appointer::Root => {
            // What an announce of Dave's teaches Alice's node in production.
            let dave_key = dave.key().to_vec();
            alice
                .reg
                .learn_member_credentials(&gid, &[(dave.dest, dave_key)], &mut alice.store)
                .expect("learn_member_credentials");
            let delegation = change_role(&mut alice, &gid, dave.dest, Role::Admin);
            for member in [&mut bob, &mut carol, &mut dave] {
                apply(member, &delegation, alice.actor()).expect("the appointment lands");
            }
        }
    }
    let mut eve = Node::new();
    let add_eve = invite(&mut dave, &mut eve, &gid);
    for member in [&mut alice, &mut bob, &mut carol] {
        apply(member, &add_eve.commit_bytes, dave.actor()).expect("members apply dave's add");
    }
    join(&mut eve, &add_eve);
    assert_eq!(
        carol.reg.role_of(&gid, &dave.dest),
        Some(Role::Admin),
        "scene control: Dave is an admin",
    );

    let kick = alice
        .reg
        .remove_member(&alice.id, &gid, bob.dest, &mut alice.store)
        .expect("the owner removes the co-owner");
    for member in [&mut carol, &mut dave, &mut eve] {
        apply(member, &kick.commit_bytes, alice.actor()).expect("members apply the kick");
    }
    Kicked {
        alice,
        bob,
        carol,
        dave,
        eve,
        gid,
    }
}

/// N2: the kick leaves no registry entry for Bob's key, and the admin he
/// appointed goes with him — at every member alike.
#[test]
fn removing_a_co_owner_takes_his_entry_and_his_admins_along() {
    let Kicked {
        mut alice,
        bob,
        mut carol,
        dave,
        mut eve,
        gid,
    } = co_owner_kicked();
    for member in [&mut alice, &mut carol, &mut eve] {
        let registry = member
            .reg
            .session_mut(&gid)
            .expect("session")
            .role_registry()
            .expect("an owned group");
        assert!(registry.get(&bob.key()).is_none(), "Bob's entry survived");
        assert!(registry.get(&dave.key()).is_none(), "Bob's admin survived");
        assert_eq!(member.reg.role_of(&gid, &dave.dest), Some(Role::Member));
    }
}

/// `GROUP-DELEGATED-CERT-DANGLES-AFTER-CO-OWNER-KICK`: after the kick, a
/// newcomer the owner invites joins, and he and an old member agree on the
/// admin Bob once appointed. Under certificates this arm was red: Frank's
/// Welcome carried a certificate whose issuer had left the tree.
#[test]
fn old_and_new_members_agree_on_a_delegated_admin_after_the_co_owner_kick() {
    let Kicked {
        mut alice,
        bob: _,
        mut carol,
        mut dave,
        mut eve,
        gid,
    } = co_owner_kicked();
    let mut frank = Node::new();
    let add_frank = invite(&mut alice, &mut frank, &gid);
    for member in [&mut carol, &mut dave, &mut eve] {
        apply(member, &add_frank.commit_bytes, alice.actor())
            .expect("members apply the owner's add");
    }
    join(&mut frank, &add_frank);
    assert_eq!(
        frank.reg.role_of(&gid, &dave.dest),
        carol.reg.role_of(&gid, &dave.dest),
        "the old member and the newcomer disagree on the delegated admin",
    );
    assert_eq!(frank.epoch(&gid), carol.epoch(&gid));
}

/// Frank joins by the owner's Welcome after the kick; the kick scene's four
/// members plus him are the five observers of N4 and N4b.
fn five_observers_after_the_kick(kicked: Kicked) -> ([Node; 5], Vec<u8>) {
    let Kicked {
        mut alice,
        bob: _,
        mut carol,
        mut dave,
        mut eve,
        gid,
    } = kicked;
    let mut frank = Node::new();
    let add_frank = invite(&mut alice, &mut frank, &gid);
    for member in [&mut carol, &mut dave, &mut eve] {
        apply(member, &add_frank.commit_bytes, alice.actor())
            .expect("members apply the owner's add");
    }
    join(&mut frank, &add_frank);
    ([alice, carol, dave, eve, frank], gid)
}

fn registry_of(node: &mut Node, gid: &[u8]) -> Registry {
    node.reg
        .session_mut(gid)
        .expect("session")
        .role_registry()
        .expect("an owned group")
}

/// N4: after the co-owner kick, five observers — the remover, an old member,
/// the delegate himself, a member who joined through the delegate and a
/// newcomer after the kick — read one registry, and in it Dave is a Member.
/// Under certificates these were 4 against 1.
#[test]
fn five_observers_read_one_registry_after_the_co_owner_kick() {
    let (mut observers, gid) =
        five_observers_after_the_kick(kicked_with_dave_appointed_by(Appointer::CoOwner));
    let dave = observers[2].dest;
    let reference = registry_of(&mut observers[0], &gid);
    let epoch = observers[0].epoch(&gid);
    for (index, node) in observers.iter_mut().enumerate() {
        assert_eq!(registry_of(node, &gid), reference, "observer {index}");
        assert_eq!(node.epoch(&gid), epoch, "observer {index}");
        assert_eq!(
            node.reg.role_of(&gid, &dave),
            Some(Role::Member),
            "observer {index}"
        );
    }
}

/// N4b: Dave appointed by the root outlives the co-owner's kick at all five
/// observers, the newcomer included, and his Remove of Eve is applied by
/// every one of them. Under certificates Carol read Dave `Admin`, Frank
/// `Member`, and the Remove forked the newcomer.
#[test]
fn an_admin_appointed_by_the_root_outlives_the_co_owner_kick_everywhere() {
    let (observers, gid) =
        five_observers_after_the_kick(kicked_with_dave_appointed_by(Appointer::Root));
    let [mut alice, mut carol, mut dave, eve, mut frank] = observers;
    let dave_dest = dave.dest;
    for (name, node) in [
        ("alice", &mut alice),
        ("carol", &mut carol),
        ("dave", &mut dave),
        ("frank", &mut frank),
    ] {
        assert_eq!(
            node.reg.role_of(&gid, &dave_dest),
            Some(Role::Admin),
            "{name}"
        );
    }
    let removal = dave
        .reg
        .remove_member(&dave.id, &gid, eve.dest, &mut dave.store)
        .expect("an admin removes a member");
    let epoch = dave.epoch(&gid);
    for (name, node) in [
        ("alice", &mut alice),
        ("carol", &mut carol),
        ("frank", &mut frank),
    ] {
        apply(node, &removal.commit_bytes, dave.actor())
            .unwrap_or_else(|| panic!("{name} applies the admin's remove"));
        assert_eq!(node.epoch(&gid), epoch, "{name}");
    }
}

/// R10: a co-owner resigns — his own registry entry goes by a commit of
/// his own, and the admin he appointed goes with it. Every member applies
/// it, and Bob and Dave are `Member` at every one.
#[test]
fn a_co_owner_resigns_and_takes_his_admins_along() {
    let Scene {
        mut alice,
        mut bob,
        mut carol,
        gid,
    } = scene();
    let promotion = change_role(&mut alice, &gid, bob.dest, Role::Owner);
    for member in [&mut bob, &mut carol] {
        apply(member, &promotion, alice.actor()).expect("the co-owner seat lands");
    }
    let mut dave = Node::new();
    let add_dave = invite(&mut bob, &mut dave, &gid);
    for member in [&mut alice, &mut carol] {
        apply(member, &add_dave.commit_bytes, bob.actor()).expect("members apply bob's add");
    }
    join(&mut dave, &add_dave);
    let delegation = change_role(&mut bob, &gid, dave.dest, Role::Admin);
    for member in [&mut alice, &mut carol, &mut dave] {
        apply(member, &delegation, bob.actor()).expect("the appointment lands");
    }

    let bob_dest = bob.dest;
    let dave_dest = dave.dest;
    let resignation = change_role(&mut bob, &gid, bob_dest, Role::Member);
    for member in [&mut alice, &mut carol, &mut dave] {
        apply(member, &resignation, bob.actor()).expect("members apply the resignation");
    }
    let epoch = bob.epoch(&gid);
    for (name, node) in [
        ("alice", &mut alice),
        ("bob", &mut bob),
        ("carol", &mut carol),
        ("dave", &mut dave),
    ] {
        assert_eq!(node.epoch(&gid), epoch, "{name}");
        assert_eq!(
            node.reg.role_of(&gid, &bob_dest),
            Some(Role::Member),
            "{name}"
        );
        assert_eq!(
            node.reg.role_of(&gid, &dave_dest),
            Some(Role::Member),
            "{name}"
        );
    }
}

/// R5 scale, fixed before the run (plan §11): seeds × steps.
const R5_SEEDS: u64 = 200;
const R5_STEPS: usize = 30;
/// Members at most, so that the scene stays at the plan's five-ish nodes.
const R5_MAX_MEMBERS: usize = 6;
/// Threads the R5 seeds are dealt over. Scale only: every seed still runs.
const R5_WORKERS: u64 = 4;

/// xorshift64: deterministic per seed, no dependency.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }
}

/// Every member learns every member's address-to-key pair, as announces
/// teach a node in production.
fn announce_all(members: &mut [Node], gid: &[u8]) {
    let pairs: Vec<([u8; ADDRESS_LEN], Vec<u8>)> = members
        .iter()
        .map(|node| (node.dest, node.key().to_vec()))
        .collect();
    for node in members.iter_mut() {
        node.reg
            .learn_member_credentials(gid, &pairs, &mut node.store)
            .expect("learn_member_credentials");
    }
}

/// Apply `commit` by `actor_index` at every other member; each must take it.
fn apply_everywhere(members: &mut [Node], actor_index: usize, commit: &[u8], at: &str) {
    let actor = members[actor_index].actor();
    for (index, node) in members.iter_mut().enumerate() {
        if index != actor_index {
            assert!(
                apply(node, commit, actor).is_some(),
                "{at}: member {index} refused a commit its author's V accepted"
            );
        }
    }
}

/// The R5 invariant: one epoch, one registry and one `F` at every member,
/// and every entry of the registry holds (I1).
fn assert_one_state(members: &mut [Node], gid: &[u8], at: &str) {
    let dests: Vec<[u8; ADDRESS_LEN]> = members.iter().map(|node| node.dest).collect();
    let epoch = members[0].epoch(gid);
    let registry = registry_of(&mut members[0], gid);
    let roles: Vec<Option<Role>> = dests
        .iter()
        .map(|dest| members[0].reg.role_of(gid, dest))
        .collect();
    for (index, node) in members.iter_mut().enumerate() {
        assert_eq!(node.epoch(gid), epoch, "{at}: epoch at member {index}");
        assert_eq!(
            registry_of(node, gid),
            registry,
            "{at}: registry at member {index}"
        );
        let mine: Vec<Option<Role>> = dests
            .iter()
            .map(|dest| node.reg.role_of(gid, dest))
            .collect();
        assert_eq!(mine, roles, "{at}: F at member {index}");
    }
    for entry in registry.entries() {
        assert_ne!(
            members[0].reg.role_of(gid, &entry.subject_dest),
            Some(Role::Member),
            "{at}: I1, an entry that does not hold: {entry:?}"
        );
    }
}

/// The N1 scene: Alice is the root; Bob and Carol are co-owners, Dave an
/// admin Bob appointed, Eve an admin Alice appointed, Frank a member.
fn n1_scene() -> (Vec<Node>, Vec<u8>) {
    let Scene {
        alice,
        bob,
        carol,
        gid,
    } = scene();
    let mut members = vec![alice, bob, carol];
    for _ in 0..3 {
        let mut newcomer = Node::new();
        let out = invite(&mut members[0], &mut newcomer, &gid);
        apply_everywhere(&mut members, 0, &out.commit_bytes, "n1 scene");
        join(&mut newcomer, &out);
        members.push(newcomer);
    }
    announce_all(&mut members, &gid);
    for (actor, target, role) in [
        (0, 1, Role::Owner),
        (0, 2, Role::Owner),
        (1, 3, Role::Admin),
        (0, 4, Role::Admin),
    ] {
        let target_dest = members[target].dest;
        let commit = change_role(&mut members[actor], &gid, target_dest, role);
        apply_everywhere(&mut members, actor, &commit, "n1 scene");
    }
    (members, gid)
}

/// The registry `actor` would install to give `target` the role `role`,
/// built the way `change_role` builds it, with no gate in front.
fn wanted_registry(
    members: &mut [Node],
    gid: &[u8],
    actor: usize,
    target: usize,
    role: Role,
) -> Registry {
    let (actor_key, target_key, target_dest) = (
        members[actor].key(),
        members[target].key(),
        members[target].dest,
    );
    let since = members[actor].epoch(gid);
    let current = registry_of(&mut members[actor], gid);
    let was_co_owner = current
        .get(&target_key)
        .is_some_and(|held| held.role_kind() == Some(EntryRole::Owner));
    let mut entries: Vec<Entry> = current
        .entries()
        .iter()
        .filter(|kept| kept.subject_key != target_key)
        .filter(|kept| {
            !(was_co_owner
                && kept.role_kind() == Some(EntryRole::Admin)
                && kept.issuer_key == target_key)
        })
        .copied()
        .collect();
    match role {
        Role::Owner => entries.push(Entry::co_owner(target_key, target_dest, since, actor_key)),
        Role::Admin => entries.push(Entry::admin(target_key, target_dest, since, actor_key)),
        Role::Member => {}
    }
    Registry::new(entries).expect("syntax holds")
}

/// Each member other than `actor` and `skip` applies `commit`: `Some(true)`
/// when all take it, `Some(false)` when all refuse, `None` when they split.
fn members_verdict(members: &mut [Node], actor: usize, skip: usize, commit: &[u8]) -> Option<bool> {
    let author = members[actor].actor();
    let verdicts: Vec<bool> = members
        .iter_mut()
        .enumerate()
        .filter(|(index, _)| *index != actor && *index != skip)
        .map(|(_, node)| apply(node, commit, author).is_some())
        .collect();
    if verdicts.iter().all(|taken| *taken) {
        Some(true)
    } else if verdicts.iter().all(|taken| !*taken) {
        Some(false)
    } else {
        None
    }
}

/// N1, N1b and R9 as one matrix: for every actor, target and requested
/// role, and for every kick, the node's local gate agrees with the members.
/// A change the gate lets out must land everywhere (else a fork), and a
/// change the gate refuses is committed with the gate bypassed: members
/// taking it means the gate refuses what the group allows — the class R10
/// found. `V`'s own refusal of the committer's commit is not a divergence;
/// it is counted. Threshold: zero divergences of either kind.
#[test]
#[allow(clippy::print_stderr)] // the cell counts are the reading, printed on green too
fn the_local_gate_agrees_with_the_members_on_every_role_change_and_kick() {
    const NAMES: [&str; 6] = [
        "root",
        "co-owner",
        "co-owner",
        "bob's admin",
        "root's admin",
        "member",
    ];
    // [gate lets out, gate refuses and members refuse, V refuses the author, no-op]
    let mut cells = [0usize; 4];
    let mut divergences: Vec<String> = Vec::new();
    for actor in 0..NAMES.len() {
        for target in 0..NAMES.len() {
            for action in [
                Some(Role::Owner),
                Some(Role::Admin),
                Some(Role::Member),
                None,
            ] {
                if action.is_none() && actor == target {
                    continue;
                }
                let cell = format!("{} -> {} {action:?}", NAMES[actor], NAMES[target]);
                let (mut members, gid) = n1_scene();
                let target_dest = members[target].dest;
                let node = &mut members[actor];
                let gated = match action {
                    Some(role) => node
                        .reg
                        .change_role(&gid, target_dest, role, &mut node.store)
                        .map(|out| out.map(|out| out.commit_bytes)),
                    None => node
                        .reg
                        .remove_member(&node.id, &gid, target_dest, &mut node.store)
                        .map(|out| Some(out.commit_bytes)),
                };
                let skip = if action.is_none() { target } else { actor };
                match gated {
                    Ok(None) => cells[3] += 1,
                    Ok(Some(commit)) => {
                        cells[0] += 1;
                        if members_verdict(&mut members, actor, skip, &commit) != Some(true) {
                            divergences
                                .push(format!("{cell}: the gate let out what members refuse"));
                        }
                    }
                    Err(GroupRegistryError::Ratchet(RatchetError::RegistryDenied(_))) => {
                        cells[2] += 1;
                    }
                    Err(refused) => {
                        let bypassed = match action {
                            Some(role) => {
                                let wanted =
                                    wanted_registry(&mut members, &gid, actor, target, role);
                                if wanted == registry_of(&mut members[actor], &gid) {
                                    cells[3] += 1;
                                    continue;
                                }
                                members[actor]
                                    .reg
                                    .session_mut(&gid)
                                    .expect("session")
                                    .commit_role_registry(&wanted)
                            }
                            None => {
                                let target_key = members[target].key();
                                members[actor]
                                    .reg
                                    .session_mut(&gid)
                                    .expect("session")
                                    .remove_member_by_identity(&target_key)
                            }
                        };
                        let Ok(commit) = bypassed else {
                            cells[1] += 1;
                            continue;
                        };
                        match members_verdict(&mut members, actor, skip, &commit) {
                            Some(false) => cells[1] += 1,
                            taken => divergences.push(format!(
                                "{cell}: the gate refused ({refused:?}) what members take ({taken:?})"
                            )),
                        }
                    }
                }
            }
        }
    }
    eprintln!("N1: [let out, refused by both, V refused author, no-op] = {cells:?}");
    assert!(
        cells[0] > 0 && cells[1] > 0,
        "proof of execution: both sides of the gate ran"
    );
    assert!(divergences.is_empty(), "{divergences:#?}");
}

/// R5: random sequences of appoint, demote, resign, remove and invite over
/// one group. After every commit all members, the latest newcomer among
/// them, read one `F`, and I1 holds. Threshold: zero divergences; one means
/// the design or the instrument is wrong, to be taken apart before any fix.
/// Key change with cleanup is not a node command; its `V` arms are
/// `k3_v8_*` in `min-ratchet`.
///
/// Seeds share nothing, so they run on [`R5_WORKERS`] threads to keep the
/// long pole of the test run short;
/// the counts are summed before the proof of execution reads them.
#[test]
#[allow(clippy::print_stderr)] // the step counts are the reading, printed on green too
fn every_member_reads_one_role_state_along_random_histories() {
    let (mut done, mut refused) = ([0usize; R5_KINDS.len()], 0usize);
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..R5_WORKERS)
            .map(|w| {
                scope.spawn(move || {
                    let (mut done, mut refused) = ([0usize; R5_KINDS.len()], 0usize);
                    for seed in (w..R5_SEEDS).step_by(R5_WORKERS as usize) {
                        r5_history(seed, &mut done, &mut refused);
                    }
                    (done, refused)
                })
            })
            .collect();
        for worker in workers {
            let (d, r) = worker.join().expect("an R5 worker panicked");
            for (total, n) in done.iter_mut().zip(d) {
                *total += n;
            }
            refused += r;
        }
    });
    // Proof of execution: every kind of step committed at least once, and
    // the refusals are counted rather than read as nothing having run.
    eprintln!("R5: committed {done:?} of {R5_KINDS:?}, refused or skipped {refused}");
    for (kind, count) in R5_KINDS.iter().zip(done) {
        assert!(count > 0, "R5: no {kind} step ever committed");
    }
}

/// Step kinds of R5, in the order its counts are printed.
const R5_KINDS: [&str; 6] = ["admin", "co-owner", "demote", "resign", "remove", "invite"];

/// One R5 history: `seed`'s scene and steps, its commits and refusals added
/// to `done` and `refused`.
fn r5_history(seed: u64, done: &mut [usize; R5_KINDS.len()], refused: &mut usize) {
    let mut rng = Rng::new(seed);
    let Scene {
        alice,
        bob,
        carol,
        gid,
    } = scene();
    let mut members = vec![alice, bob, carol];
    announce_all(&mut members, &gid);
    for step in 0..R5_STEPS {
        let at = format!("seed {seed} step {step}");
        let kind = rng.below(R5_KINDS.len());
        let actor = rng.below(members.len());
        let target = rng.below(members.len());
        let target_dest = members[target].dest;
        let commit = match R5_KINDS[kind] {
            "admin" | "co-owner" | "demote" | "resign" => {
                let (target_dest, role) = match R5_KINDS[kind] {
                    "admin" => (target_dest, Role::Admin),
                    "co-owner" => (target_dest, Role::Owner),
                    "demote" => (target_dest, Role::Member),
                    _ => (members[actor].dest, Role::Member),
                };
                let node = &mut members[actor];
                match node
                    .reg
                    .change_role(&gid, target_dest, role, &mut node.store)
                {
                    Ok(Some(outcome)) => Some(outcome.commit_bytes),
                    _ => None,
                }
            }
            "remove" if members.len() > 2 && actor != target => {
                let node = &mut members[actor];
                match node
                    .reg
                    .remove_member(&node.id, &gid, target_dest, &mut node.store)
                {
                    Ok(outcome) => {
                        let commit = outcome.commit_bytes;
                        let removed = members.remove(target);
                        let actor = if target < actor { actor - 1 } else { actor };
                        apply_everywhere(&mut members, actor, &commit, &at);
                        drop(removed);
                        done[kind] += 1;
                        assert_one_state(&mut members, &gid, &at);
                        continue;
                    }
                    Err(_) => None,
                }
            }
            "invite" if members.len() < R5_MAX_MEMBERS => {
                let mut newcomer = Node::new();
                let inviter = &mut members[actor];
                if inviter
                    .reg
                    .register_pending_invite(&inviter.id, &gid, newcomer.dest, T0)
                    .is_err()
                {
                    None
                } else {
                    let out = kp_round(inviter, &mut newcomer);
                    apply_everywhere(&mut members, actor, &out.commit_bytes, &at);
                    join(&mut newcomer, &out);
                    members.push(newcomer);
                    announce_all(&mut members, &gid);
                    done[kind] += 1;
                    assert_one_state(&mut members, &gid, &at);
                    continue;
                }
            }
            _ => None,
        };
        let Some(commit) = commit else {
            *refused += 1;
            continue;
        };
        apply_everywhere(&mut members, actor, &commit, &at);
        done[kind] += 1;
        assert_one_state(&mut members, &gid, &at);
    }
}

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
