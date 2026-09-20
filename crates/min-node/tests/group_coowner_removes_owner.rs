//! TASK-121 `GROUP-COOWNER-REMOVES-OWNER`: a co-owner must not remove the
//! owner the binding names.
//!
//! The refusal used to live only at the sender (`GroupRegistry::remove_member`,
//! `MemberIsOwner`). A receiver resolved the actor from its `role_table`, where
//! a co-owner is `Owner`, mapped the removed owner to `Owner` as well, and
//! `can(Owner, Kick, Owner)` holds — so every honest node applied the removal.
//!
//! The bypass is one call below the node API: the co-owner's node calls
//! `Session::remove_member_by_identity` on the owner's credential directly,
//! i.e. `remove_member` minus its guard. Receivers go through the real gate,
//! `GroupRegistry::apply_commit_for_group`, with the LXMF sender as the actor,
//! exactly as `node.rs` calls it.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::group_session::{
    GroupRegistry, GroupRegistryError, HandleCommitOut, HandleKpRespOut,
};
use min_node::roles::Role;

const T0: i64 = 1_000;
const PROMOTION_TS: f64 = 100.0;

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
        self.reg.session_mut(gid).expect("group").current_epoch()
    }

    /// The credential this node holds in every group: its Ed25519 key.
    fn credential(&self) -> Vec<u8> {
        self.id.public().sign_pub_bytes().to_vec()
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

fn join(newcomer: &mut Node, out: &HandleKpRespOut) {
    newcomer
        .reg
        .handle_welcome(&newcomer.id, &out.welcome_bytes, None, &mut newcomer.store)
        .expect("newcomer joins");
}

/// `sender` is the LXMF sender, as `node.rs` passes it to the gate.
fn apply(member: &mut Node, commit: &[u8], sender: &Node) -> Option<HandleCommitOut> {
    member
        .reg
        .apply_commit_for_group(
            &member.id,
            commit,
            &sender.dest,
            &sender.id.public().hash(),
            &sender.id.public().sign_pub_bytes(),
            &mut member.store,
        )
        .expect("apply_commit_for_group does not fail")
}

/// A commit built one call below `remove_member`'s guards.
fn bypassed_remove(author: &mut Node, gid: &[u8], removed_credential: &[u8]) -> Vec<u8> {
    author
        .reg
        .session_mut(gid)
        .expect("group")
        .remove_member_by_identity(removed_credential)
        .expect("openmls builds the Remove")
}

struct Scene {
    alice: Node,
    bob: Node,
    carol: Node,
    erin: Node,
    gid: Vec<u8>,
}

/// Alice owns; Bob, Carol, Erin joined by her Welcomes; every member applied
/// every commit. With `promote_bob_as`, Bob's role reaches all four nodes and
/// Alice certifies him, as `ChangeGroupRole` does.
fn scene(promote_bob_as: Option<Role>) -> Scene {
    let mut alice = Node::new();
    let mut bob = Node::new();
    let mut carol = Node::new();
    let mut erin = Node::new();
    let gid = alice
        .reg
        .create_group(
            &alice.id,
            &[bob.dest, carol.dest, erin.dest],
            &mut alice.store,
            T0,
        )
        .expect("create_group");
    let add_bob = kp_round(&mut alice, &mut bob);
    join(&mut bob, &add_bob);
    let add_carol = kp_round(&mut alice, &mut carol);
    apply(&mut bob, &add_carol.commit_bytes, &alice).expect("bob applies add-carol");
    join(&mut carol, &add_carol);
    let add_erin = kp_round(&mut alice, &mut erin);
    apply(&mut bob, &add_erin.commit_bytes, &alice).expect("bob applies add-erin");
    apply(&mut carol, &add_erin.commit_bytes, &alice).expect("carol applies add-erin");
    join(&mut erin, &add_erin);
    if let Some(role) = promote_bob_as {
        let (alice_dest, alice_identity) = (alice.dest, alice.id.public().hash());
        let bob_dest = bob.dest;
        for node in [&mut alice, &mut bob, &mut carol, &mut erin] {
            node.reg
                .apply_role_change(
                    &gid,
                    &alice_dest,
                    &alice_identity,
                    &bob_dest,
                    role.to_u8(),
                    PROMOTION_TS,
                    &mut node.store,
                )
                .expect("role change accepted");
        }
        let cert = if role == Role::Owner {
            alice.reg.issue_owner_cert(&gid, bob_dest)
        } else {
            alice.reg.issue_role_cert(&gid, bob_dest)
        }
        .expect("the owner certifies bob");
        assert!(bob
            .reg
            .accept_role_cert(&bob.id, &gid, &cert, &mut bob.store)
            .expect("bob accepts his certificate"));
    }
    Scene {
        alice,
        bob,
        carol,
        erin,
        gid,
    }
}

/// The owner's credential as a member holds it: design R6 makes it the
/// binding's signature key.
fn binding_owner_credential(node: &mut Node, gid: &[u8]) -> Vec<u8> {
    node.reg
        .session_mut(gid)
        .expect("group")
        .owner_binding()
        .expect("owned group")
        .sign_pub
        .to_vec()
}

/// One honest receiver's verdict on a commit.
struct Verdict {
    name: &'static str,
    applied: bool,
    epoch_before: u64,
    epoch_after: u64,
    deferred: usize,
}

impl std::fmt::Debug for Verdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: applied={} epoch {}->{} deferred={}",
            self.name, self.applied, self.epoch_before, self.epoch_after, self.deferred
        )
    }
}

fn deliver(
    receiver: &mut Node,
    name: &'static str,
    gid: &[u8],
    commit: &[u8],
    sender: &Node,
) -> Verdict {
    let epoch_before = receiver.epoch(gid);
    let applied = apply(receiver, commit, sender).is_some();
    Verdict {
        name,
        applied,
        epoch_before,
        epoch_after: receiver.epoch(gid),
        deferred: receiver.reg.deferred_count_for_group(gid),
    }
}

fn applied_count(verdicts: &[Verdict]) -> usize {
    verdicts.iter().filter(|v| v.applied).count()
}

#[allow(clippy::print_stderr)] // the receivers' verdicts are the reading, printed on green too
fn assert_refused_everywhere(arm: &str, verdicts: &[Verdict]) {
    eprintln!("PROBE-121 [{arm}] {verdicts:?}");
    let applied = applied_count(verdicts);
    assert_eq!(
        applied,
        0,
        "[{arm}] applied at {applied} of {} honest receivers: {verdicts:?}",
        verdicts.len()
    );
    assert!(
        verdicts.iter().all(|v| v.epoch_before == v.epoch_after),
        "[{arm}] a refused commit moved an epoch: {verdicts:?}"
    );
}

#[allow(clippy::print_stderr)] // the receivers' verdicts are the reading, printed on green too
fn assert_applied_everywhere(arm: &str, verdicts: &[Verdict]) {
    eprintln!("PROBE-121 [{arm}] {verdicts:?}");
    let applied = applied_count(verdicts);
    assert_eq!(
        applied,
        verdicts.len(),
        "[{arm}] control: applied at {applied} of {} honest receivers: {verdicts:?}",
        verdicts.len()
    );
}

/// R1: the co-owner removes the binding owner and delivers the commit himself.
#[test]
#[allow(clippy::print_stderr)] // the receivers' verdicts are the reading, printed on green too
fn r1_a_co_owner_removes_the_binding_owner() {
    let mut s = scene(Some(Role::Owner));
    let gid = s.gid.clone();
    // Control: the unmodified sender refuses.
    let refused = s
        .bob
        .reg
        .remove_member(&s.bob.id, &gid, s.alice.dest, &mut s.bob.store)
        .expect_err("the sender-side guard refuses");
    assert!(
        matches!(refused, GroupRegistryError::MemberIsOwner { .. }),
        "{refused:?}"
    );
    let alice_cred = binding_owner_credential(&mut s.bob, &gid);
    assert_eq!(
        alice_cred,
        s.alice.credential(),
        "R6: owner credential = binding key"
    );
    let commit = bypassed_remove(&mut s.bob, &gid, &alice_cred);
    let verdicts = [
        deliver(&mut s.carol, "carol", &gid, &commit, &s.bob),
        deliver(&mut s.erin, "erin", &gid, &commit, &s.bob),
    ];
    // A modified client may hand the owner her own removal too.
    let alice_verdict = deliver(&mut s.alice, "alice", &gid, &commit, &s.bob);
    eprintln!("PROBE-121 [r1 owner herself] {alice_verdict:?}");
    assert_refused_everywhere("r1 co-owner removes the owner", &verdicts);
    // TASK-125: the reading used to be `deferred == 1`. This refusal reads no
    // role record — it compares the removed credential with the key the owner
    // binding names, and the binding is fixed for the group (a commit that
    // touches the GroupContext extensions is refused whoever signs it). So no
    // role arriving later overturns it, and it takes no place in a queue whose
    // eight slots hold links that are irreplaceable.
    assert!(
        verdicts.iter().all(|v| v.deferred == 0),
        "a refusal nothing can overturn took a queue slot at {} of {}: {verdicts:?}",
        verdicts.iter().filter(|v| v.deferred != 0).count(),
        verdicts.len()
    );
}

/// Control: an admin sends the same bypassed Remove.
#[test]
fn r1_control_an_admin_cannot_remove_the_owner() {
    let mut s = scene(Some(Role::Admin));
    let gid = s.gid.clone();
    let alice_cred = binding_owner_credential(&mut s.bob, &gid);
    let commit = bypassed_remove(&mut s.bob, &gid, &alice_cred);
    let verdicts = [
        deliver(&mut s.carol, "carol", &gid, &commit, &s.bob),
        deliver(&mut s.erin, "erin", &gid, &commit, &s.bob),
    ];
    assert_refused_everywhere("admin removes the owner", &verdicts);
}

/// Control: a plain member sends the same bypassed Remove.
#[test]
fn r1_control_a_member_cannot_remove_the_owner() {
    let mut s = scene(None);
    let gid = s.gid.clone();
    let alice_cred = binding_owner_credential(&mut s.bob, &gid);
    let commit = bypassed_remove(&mut s.bob, &gid, &alice_cred);
    let verdicts = [
        deliver(&mut s.carol, "carol", &gid, &commit, &s.bob),
        deliver(&mut s.erin, "erin", &gid, &commit, &s.bob),
    ];
    assert_refused_everywhere("member removes the owner", &verdicts);
}

/// Control: the rule protects the binding owner only — the co-owner still
/// kicks a plain member.
#[test]
fn r1_control_a_co_owner_still_kicks_a_member() {
    let mut s = scene(Some(Role::Owner));
    let gid = s.gid.clone();
    let erin_cred = s.erin.credential();
    let commit = bypassed_remove(&mut s.bob, &gid, &erin_cred);
    let verdicts = [
        deliver(&mut s.alice, "alice", &gid, &commit, &s.bob),
        deliver(&mut s.carol, "carol", &gid, &commit, &s.bob),
    ];
    assert_applied_everywhere("co-owner kicks a member", &verdicts);
}

/// Control: the owner's own leave — her own Remove proposal, covered by
/// another member's commit — is not a removal by someone else.
#[test]
fn r1_control_the_owner_may_leave_by_her_own_proposal() {
    let mut s = scene(None);
    let gid = s.gid.clone();
    let proposal = s
        .alice
        .reg
        .session_mut(&gid)
        .expect("alice's group")
        .propose_self_leave()
        .expect("alice proposes her own leave");
    for node in [&mut s.bob, &mut s.carol, &mut s.erin] {
        node.reg
            .session_mut(&gid)
            .expect("group")
            .apply_self_leave_proposal(&proposal)
            .expect("the leave proposal is queued");
    }
    let commit = s
        .bob
        .reg
        .session_mut(&gid)
        .expect("bob's group")
        .commit_pending_proposals()
        .expect("bob commits")
        .expect("a proposal was pending");
    let verdicts = [
        deliver(&mut s.carol, "carol", &gid, &commit, &s.bob),
        deliver(&mut s.erin, "erin", &gid, &commit, &s.bob),
    ];
    assert_applied_everywhere("owner leaves by her own proposal", &verdicts);
}

/// Relay arm: a plain member's Remove of the owner, delivered with the
/// co-owner as the LXMF sender. The gate reads the role of whoever delivered
/// the bytes, not of whoever signed them.
#[test]
fn r1_relay_a_members_remove_of_the_owner_delivered_by_the_co_owner() {
    let mut s = scene(Some(Role::Owner));
    let gid = s.gid.clone();
    let alice_cred = binding_owner_credential(&mut s.erin, &gid);
    let commit = bypassed_remove(&mut s.erin, &gid, &alice_cred);
    let verdicts = [deliver(&mut s.carol, "carol", &gid, &commit, &s.bob)];
    assert_refused_everywhere("member's Remove of the owner, co-owner delivers", &verdicts);
}

/// Relay arm that isolates the committer binding: a plain member's kick of
/// another plain member, delivered by the co-owner. The binding-owner rule
/// has nothing to say here; only binding the actor to the MLS committer
/// refuses it.
#[test]
fn r1_relay_a_members_kick_delivered_by_the_co_owner() {
    let mut s = scene(Some(Role::Owner));
    let gid = s.gid.clone();
    let carol_cred = s.carol.credential();
    let commit = bypassed_remove(&mut s.erin, &gid, &carol_cred);
    let verdicts = [
        deliver(&mut s.alice, "alice", &gid, &commit, &s.bob),
        deliver(&mut s.carol, "carol", &gid, &commit, &s.bob),
    ];
    assert_refused_everywhere("member's kick, co-owner delivers", &verdicts);
}
