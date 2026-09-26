// SPDX-License-Identifier: Apache-2.0
//! `GROUP-NEWCOMER-STUCK-IN-REVOKED-INVITE` (TASK-3): a newcomer cannot tell
//! a group from a fork only his inviter shares, so until a member other than
//! the inviter confirms the epoch he joined at, the chat shows a banner.
//! The first confirmation — a group message or a commit from another leaf —
//! clears it for good. No timer: silence for days is normal in a mesh.
//!
//! Arms:
//! - T11c: Bob's modified client adds Dave with a forged registry. Members
//!   refuse; Dave joins a branch only Bob is on. Bob's own message does not
//!   clear the banner, and it survives a restart.
//! - Control: Alice, honest, adds Dave. Alice's message does not clear the
//!   banner; Carol's first message does, once, and that survives a restart.
//! - Commit: a commit by a member other than the inviter clears it and
//!   reports `vouched` once; the inviter's own commit does not.
//! - A group of the inviter and the newcomer has nobody else to confirm it,
//!   so no banner.
//!
//! Run: `cargo test -p min-node --test group_newcomer_liveness`.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN, ED25519_PUB_LEN};
use min_node::group_session::{GroupRegistry, HandleCommitOut, HandleKpRespOut};
use min_node::roles::Role;
use min_ratchet::role_registry::{Entry, EntryRole, Registry};

const T0: i64 = 1_000;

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

    fn key(&self) -> [u8; ED25519_PUB_LEN] {
        self.id.public().sign_pub_bytes()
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

    fn say(&mut self, gid: &[u8], text: &[u8]) -> Vec<u8> {
        self.reg
            .session_mut(gid)
            .expect("session")
            .encrypt(text)
            .expect("encrypt")
    }

    /// Decrypts `ct` and notes its sender, as the node's app-message path
    /// does; returns whether this message confirmed the group.
    fn hear(&mut self, gid: &[u8], ct: &[u8]) -> bool {
        let (_, sender) = self
            .reg
            .session_mut(gid)
            .expect("session")
            .decrypt_with_sender(ct)
            .expect("decrypt");
        self.reg
            .note_app_sender(gid, &sender, &mut self.store)
            .expect("note_app_sender")
    }

    fn apply(&mut self, commit: &[u8], actor: &Node) -> Option<HandleCommitOut> {
        let identity = actor.id.public().hash();
        self.reg
            .apply_commit_for_group(
                &self.id,
                commit,
                &actor.dest,
                &identity,
                &actor.key(),
                &mut self.store,
                T0,
            )
            .expect("apply_commit_for_group does not fail")
    }
}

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

fn invite(inviter: &mut Node, newcomer: &mut Node, gid: &[u8]) -> HandleKpRespOut {
    inviter
        .reg
        .register_pending_invite(&inviter.id, gid, newcomer.dest, T0)
        .expect("the inviter may invite");
    kp_round(inviter, newcomer)
}

fn join(newcomer: &mut Node, welcome: &[u8]) {
    newcomer
        .reg
        .handle_welcome(&newcomer.id, welcome, None, &mut newcomer.store)
        .expect("newcomer joins");
}

fn change_role(actor: &mut Node, gid: &[u8], target: [u8; ADDRESS_LEN], role: Role) -> Vec<u8> {
    actor
        .reg
        .change_role(gid, target, role, &mut actor.store)
        .expect("the role change is allowed")
        .expect("the role changed")
        .commit_bytes
}

/// Alice owns the group; Bob and Carol joined by her Welcomes.
fn scene() -> (Node, Node, Node, Vec<u8>) {
    let mut alice = Node::new();
    let mut bob = Node::new();
    let mut carol = Node::new();
    let gid = alice
        .reg
        .create_group(&alice.id, &[bob.dest, carol.dest], &mut alice.store, T0)
        .expect("create_group");
    let add_bob = kp_round(&mut alice, &mut bob);
    join(&mut bob, &add_bob.welcome_bytes);
    let add_carol = kp_round(&mut alice, &mut carol);
    bob.apply(&add_carol.commit_bytes, &alice)
        .expect("bob applies add-carol");
    join(&mut carol, &add_carol.welcome_bytes);
    (alice, bob, carol, gid)
}

/// T11c: the forged branch keeps the banner — Bob's own messages do not
/// count, and a restart does not forget it.
#[test]
fn a_newcomer_on_a_branch_only_the_inviter_shares_keeps_the_banner() {
    let (mut alice, mut bob, mut carol, gid) = scene();
    let promotion = change_role(&mut alice, &gid, bob.dest, Role::Admin);
    for member in [&mut bob, &mut carol] {
        member
            .apply(&promotion, &alice)
            .expect("the promotion lands");
    }
    let mut dave = Node::new();
    let epoch = bob.epoch(&gid);
    let bob_key = bob.key();
    let mut entries: Vec<Entry> = bob
        .reg
        .session_mut(&gid)
        .expect("session")
        .role_registry()
        .expect("an owned group")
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
        issuer_key: alice.key(),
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
    for member in [&mut alice, &mut carol] {
        let identity = bob.id.public().hash();
        let applied = member.reg.apply_commit_for_group(
            &member.id,
            &combo.commit,
            &bob.dest,
            &identity,
            &bob_key,
            &mut member.store,
            T0,
        );
        assert!(!matches!(applied, Ok(Some(_))), "a member applied the fork");
    }
    join(&mut dave, &combo.welcome);
    assert!(
        dave.reg.only_inviter_vouches(&gid),
        "joined: only Bob vouches"
    );

    let from_bob = bob.say(&gid, b"welcome, it's just us");
    assert!(!dave.hear(&gid, &from_bob), "the inviter cannot confirm");
    assert!(dave.reg.only_inviter_vouches(&gid));
    assert!(
        dave.restarted().only_inviter_vouches(&gid),
        "the banner survives a restart",
    );
}

/// Control: an honest inviter's group clears the banner on the first
/// message from a third member, once, and for good.
#[test]
fn a_third_members_message_clears_the_banner_for_good() {
    let (mut alice, mut bob, mut carol, gid) = scene();
    let mut dave = Node::new();
    let add_dave = invite(&mut alice, &mut dave, &gid);
    for member in [&mut bob, &mut carol] {
        member
            .apply(&add_dave.commit_bytes, &alice)
            .expect("the add lands");
    }
    join(&mut dave, &add_dave.welcome_bytes);
    assert!(dave.reg.only_inviter_vouches(&gid));
    assert!(
        !alice.reg.only_inviter_vouches(&gid),
        "the creator has no banner"
    );
    assert!(
        carol.reg.only_inviter_vouches(&gid),
        "Carol joined beside Bob, who has not spoken yet",
    );
    assert!(
        !bob.reg.only_inviter_vouches(&gid),
        "Bob joined a group of Alice alone",
    );

    let from_alice = alice.say(&gid, b"hi dave");
    assert!(!dave.hear(&gid, &from_alice), "the inviter cannot confirm");
    assert!(dave.reg.only_inviter_vouches(&gid));

    let from_carol = carol.say(&gid, b"hi from carol");
    assert!(dave.hear(&gid, &from_carol), "a third member confirms");
    assert!(!dave.reg.only_inviter_vouches(&gid));
    let again = carol.say(&gid, b"again");
    assert!(!dave.hear(&gid, &again), "confirmed once");
    assert!(
        !dave.restarted().only_inviter_vouches(&gid),
        "the confirmation survives a restart",
    );
}

/// A commit by a member other than the inviter confirms the group and says
/// so once; the inviter's own commit does not.
#[test]
fn a_commit_by_a_third_member_clears_the_banner() {
    let (mut alice, mut bob, mut carol, gid) = scene();
    let mut dave = Node::new();
    let add_dave = invite(&mut alice, &mut dave, &gid);
    for member in [&mut bob, &mut carol] {
        member
            .apply(&add_dave.commit_bytes, &alice)
            .expect("the add lands");
    }
    join(&mut dave, &add_dave.welcome_bytes);

    let promotion = change_role(&mut alice, &gid, bob.dest, Role::Admin);
    let out = dave.apply(&promotion, &alice).expect("the promotion lands");
    assert!(!out.vouched, "the inviter's commit does not confirm");
    assert!(dave.reg.only_inviter_vouches(&gid));
    for member in [&mut bob, &mut carol] {
        member
            .apply(&promotion, &alice)
            .expect("the promotion lands");
    }

    let mut erin = Node::new();
    let add_erin = invite(&mut bob, &mut erin, &gid);
    let out = dave
        .apply(&add_erin.commit_bytes, &bob)
        .expect("bob's add lands");
    assert!(out.vouched, "a third member's commit confirms");
    assert!(!dave.reg.only_inviter_vouches(&gid));
    assert!(!dave.restarted().only_inviter_vouches(&gid));
}

/// A group of the inviter and the newcomer: nobody else could confirm it.
#[test]
fn a_group_of_two_shows_no_banner() {
    let mut alice = Node::new();
    let mut bob = Node::new();
    let gid = alice
        .reg
        .create_group(&alice.id, &[bob.dest], &mut alice.store, T0)
        .expect("create_group");
    let add_bob = kp_round(&mut alice, &mut bob);
    join(&mut bob, &add_bob.welcome_bytes);
    assert!(!bob.reg.only_inviter_vouches(&gid));
}
