// SPDX-License-Identifier: Apache-2.0
//! TASK-127 `GROUP-REFUSAL-OUTSIDE-THE-GATE-EATS-THE-EPOCH`: a commit refused
//! by something other than the authorization gate must leave the session where
//! it found it.
//!
//! `apply_commit_gated` hands `process_message` the bytes before it can decide
//! anything, and `process_message` eats the epoch secret to preserve forward
//! secrecy. The rollback to the pre-gate snapshot used to stand in the
//! `Err(RatchetError::Unauthorized)` arm alone, so every other refusal left the
//! secret gone and the same bytes unappliable for good — including a commit
//! that covers a by-reference proposal the node has simply not received yet,
//! which is recoverable by construction (the proposal is on its way).
//!
//! The scene is the refuter's Q5 probe (round 3, `e4bd999e`) driven through
//! `GroupRegistry` instead of `min-ratchet` directly, so that what it measures
//! is the node's behaviour and not openmls's.
//!
//! Pre-registration (written before the run, both readings named for each arm):
//! * **control** — a member who holds Dave's leave proposal applies the commit
//!   that covers it. Expected on both trees: Bob's epoch E → E+1.
//! * **step 1** — Carol, who does not hold the proposal, is handed the same
//!   commit. Expected on both trees: `Err`, her epoch stays E, and the queue of
//!   deferred commits stays empty — this refusal never reached the gate, so the
//!   §6.5 taxonomy does not see it and must not start deferring it.
//! * **step 3** — the proposal arrives, then the very same commit bytes arrive
//!   again (a repeat fan-out is a routine event, `tick_outstanding`).
//!   Expected on the base tree: `Err` — "The requested secret was deleted to
//!   preserve forward secrecy" — and Carol stays at E for good.
//!   Expected after the treatment: `Ok`, Carol E → E+1.
//!
//! Прогон: `cargo test -p min-node --test group_refusal_outside_the_gate`.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN, ED25519_PUB_LEN};
use min_node::group_session::{GroupRegistry, GroupRegistryError, HandleCommitOut};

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

    fn epoch(&mut self, gid: &[u8]) -> u64 {
        self.reg.session_mut(gid).expect("group").current_epoch()
    }
}

/// A commit on the wire together with the LXMF sender `node.rs` reads off the
/// envelope — the gate decides on the pair, so the pair travels together.
#[derive(Clone)]
struct Wire {
    commit: Vec<u8>,
    sender_dest: [u8; ADDRESS_LEN],
    sender_identity: [u8; ADDRESS_LEN],
    sender_sign_pub: [u8; ED25519_PUB_LEN],
}

fn wire(commit: Vec<u8>, sender: &Node) -> Wire {
    Wire {
        commit,
        sender_dest: sender.dest,
        sender_identity: sender.id.public().hash(),
        sender_sign_pub: sender.id.public().sign_pub_bytes(),
    }
}

fn deliver(to: &mut Node, w: &Wire) -> Result<Option<HandleCommitOut>, GroupRegistryError> {
    to.reg.apply_commit_for_group(
        &to.id,
        &w.commit,
        &w.sender_dest,
        &w.sender_identity,
        &w.sender_sign_pub,
        &mut to.store,
        T0,
    )
}

/// The owner adds `newcomer`; every node in `appliers` applies the commit and
/// the newcomer joins by the Welcome.
fn owner_adds(owner: &mut Node, newcomer: &mut Node, appliers: &mut [&mut Node]) {
    let kp = newcomer
        .reg
        .handle_kp_request(&newcomer.id, owner.dest, T0)
        .expect("kp_req");
    let out = owner
        .reg
        .handle_kp_response(newcomer.dest, &kp, &mut owner.store)
        .expect("kp_resp")
        .expect("pending invite matched");
    let w = wire(out.commit_bytes.clone(), owner);
    for m in appliers.iter_mut() {
        deliver(m, &w)
            .expect("apply_commit_for_group does not fail")
            .expect("a member applies the owner's add");
    }
    newcomer
        .reg
        .handle_welcome(&newcomer.id, &out.welcome_bytes, None, &mut newcomer.store)
        .expect("the newcomer joins");
}

/// Alice owns the group; Bob and Carol are members; Dave leaves by his own
/// Remove proposal, and Alice covers it with a commit. Carol never saw the
/// proposal, Bob did.
struct Scene {
    bob: Node,
    carol: Node,
    gid: Vec<u8>,
    /// Dave's standalone self-leave proposal — the knowledge Carol is missing.
    leave_bytes: Vec<u8>,
    /// Alice's commit covering that proposal, by reference.
    cover: Wire,
    /// The epoch Bob and Carol sit on before the cover commit.
    epoch_before: u64,
}

fn build_scene() -> Scene {
    let mut alice = Node::new(); // owner, commits the cover
    let mut bob = Node::new(); // control: holds the proposal
    let mut carol = Node::new(); // the victim: does not hold the proposal
    let mut dave = Node::new(); // leaves by his own proposal

    let gid = alice
        .reg
        .create_group(
            &alice.id,
            &[bob.dest, carol.dest, dave.dest],
            &mut alice.store,
            T0,
        )
        .expect("create_group");
    owner_adds(&mut alice, &mut bob, &mut []);
    owner_adds(&mut alice, &mut carol, &mut [&mut bob]);
    owner_adds(&mut alice, &mut dave, &mut [&mut bob, &mut carol]);

    let epoch_before = alice.epoch(&gid);
    for (who, node) in [("bob", &mut bob), ("carol", &mut carol)] {
        assert_eq!(
            node.epoch(&gid),
            epoch_before,
            "scene control: {who} is in step with the owner",
        );
    }

    // Dave leaves. `GROUP-SELF-REMOVE-NO-PROPOSAL`: the proposal travels on
    // its own and the epoch moves only when someone covers it.
    let leave_bytes = dave
        .reg
        .session_mut(&gid)
        .expect("dave's group")
        .propose_self_leave()
        .expect("dave proposes his own removal");

    // Alice — and Bob — receive the proposal. Carol's copy is lost.
    for node in [&mut alice, &mut bob] {
        node.reg
            .session_mut(&gid)
            .expect("group")
            .apply_self_leave_proposal(&leave_bytes)
            .expect("a standalone self-leave proposal is accepted");
    }
    let cover_bytes = alice
        .reg
        .session_mut(&gid)
        .expect("alice's group")
        .commit_pending_proposals()
        .expect("the owner covers the pending proposal")
        .expect("the queue was not empty");
    assert_eq!(
        alice.epoch(&gid),
        epoch_before + 1,
        "proof of execution: the cover commit moved the committer's own epoch",
    );

    let cover = wire(cover_bytes, &alice);
    Scene {
        bob,
        carol,
        gid,
        leave_bytes,
        cover,
        epoch_before,
    }
}

/// Control. The commit is sound: a member who holds the proposal applies it.
#[test]
fn a_member_who_holds_the_proposal_applies_the_cover_commit() {
    let mut s = build_scene();
    let out = deliver(&mut s.bob, &s.cover)
        .expect("apply_commit_for_group does not fail")
        .expect("the cover commit applies");
    assert_eq!(
        out.new_epoch,
        s.epoch_before + 1,
        "control: Bob {} → {}",
        s.epoch_before,
        out.new_epoch,
    );
}

/// The defect. Carol is missing the proposal the commit covers by reference,
/// so `process_message` refuses it — after eating the epoch secret, and without
/// ever reaching the gate. The same bytes must still land once the proposal
/// arrives.
#[test]
fn a_refusal_outside_the_gate_leaves_the_bytes_appliable() {
    let mut s = build_scene();

    // Step 1: the commit arrives before the proposal it covers.
    let first = deliver(&mut s.carol, &s.cover);
    let refusal = match first {
        Ok(applied) => panic!(
            "a commit covering an unknown proposal applied anyway: {applied:?}; \
             the scene no longer reproduces the defect"
        ),
        Err(e) => format!("{e}"),
    };
    assert_eq!(
        s.carol.epoch(&s.gid),
        s.epoch_before,
        "the refused commit must not move Carol's epoch (refusal: {refusal})",
    );
    // The §6.5 taxonomy is defined over the reason the GATE refused. This
    // refusal never reached the gate, so it is outside that taxonomy by
    // construction — the treatment is the rollback, not a queue slot.
    assert_eq!(
        s.carol.reg.deferred_count_for_group(&s.gid),
        0,
        "a refusal outside the gate must not take a deferred-queue slot \
         (refusal: {refusal})",
    );

    // Step 2: the missing knowledge arrives.
    s.carol
        .reg
        .session_mut(&s.gid)
        .expect("carol's group")
        .apply_self_leave_proposal(&s.leave_bytes)
        .expect("the late self-leave proposal is accepted");

    // Step 3: the same bytes again — a repeat fan-out is a routine event.
    let second = deliver(&mut s.carol, &s.cover)
        .unwrap_or_else(|e| {
            panic!(
                "the same bytes no longer apply after the proposal arrived: {e}\n\
                 step 1 refused with: {refusal}\n\
                 this is the defect: the refusal outside the gate ate the epoch secret"
            )
        })
        .expect("the cover commit applies once the proposal is known");
    assert_eq!(
        second.new_epoch,
        s.epoch_before + 1,
        "Carol caught up: {} → {}",
        s.epoch_before,
        second.new_epoch,
    );
    assert_eq!(
        s.carol.epoch(&s.gid),
        s.epoch_before + 1,
        "Carol's session is on the new epoch",
    );
}
