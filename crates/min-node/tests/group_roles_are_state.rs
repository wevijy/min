//! `GROUP-ROLE-IS-A-FUNCTION-OF-STATE` (TASK-139, stage C3): a role is what
//! `F` reads off the group's MLS state, and it changes only by a commit that
//! installs a new role registry. Every member, old or new, reads the same
//! registry from the same GroupContext, so nobody can "miss a promotion" and
//! still sit on the same epoch as those who saw it: a commit from a later
//! epoch waits for the chain link it needs.
//!
//! Scenes are built on registries directly: the rule lives in
//! `group_session`, the registry arithmetic (`V`) in `min-ratchet`, where its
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
//!
//! Run: `cargo test -p min-node --test group_roles_are_state`.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN, ED25519_PUB_LEN};
use min_node::group_session::{
    GroupRegistry, GroupRegistryError, HandleCommitOut, HandleKpRespOut, MemberBlockReject,
};
use min_node::roles::{Action, Role};
use min_ratchet::role_registry::{Denial, Entry, Registry};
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
    let mut eve = Node::new();
    let add_eve = invite(&mut dave, &mut eve, &gid);
    for member in [&mut alice, &mut bob, &mut carol] {
        apply(member, &add_eve.commit_bytes, dave.actor()).expect("members apply dave's add");
    }
    join(&mut eve, &add_eve);
    assert_eq!(
        carol.reg.role_of(&gid, &dave.dest),
        Some(Role::Admin),
        "scene control: Dave is Bob's admin",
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
