//! TASK-125 `GROUP-DEFERRED-QUEUE-EVICTED-BY-REFUSED-COMMITS`: a refused
//! commit must not cost an honest one its place in the deferred queue.
//!
//! The queue (`ROLE-CHANGE-FANOUT-NO-RESYNC`) exists because a commit that
//! the gate refuses may still be honest — the committer's promotion travels
//! in its own packet and can arrive late. A deferred link is irreplaceable:
//! `process_message` has already eaten the epoch secret, so the bytes in the
//! queue are the only copy. `DEFERRED_COMMITS_PER_GROUP_MAX` is 8 and the
//! queue used to evict the oldest entry, whoever sent it; dedup is by exact
//! bytes. Eight refused commits therefore pushed every honest link out.
//!
//! Pre-registration (written before the run, both readings named):
//! * **control** — an honest chain of three deferred links reaches the group
//!   once the role arrives. Expected on both trees: Carol 4 → 7.
//! * **the defect** — the same chain plus eight refused commits from Mallory.
//!   Expected on the base tree: Carol stays at 4 (the chain is gone).
//!   Expected after the treatment: Carol 4 → 7, the chain survives.
//! * **classification** — a refusal that read no role record (LXMF sender ≠
//!   MLS committer, TASK-121; an external commit, TASK-122) takes no queue
//!   slot. Expected on the base tree: 1 entry each. After: 0 each.
//!
//! The attacker is a **removed** participant: Mallory was in the group, never
//! applied the commit that moved it on, and was removed while offline. She
//! keeps a session at the victim's epoch, so her commits are cryptographically
//! valid for the victim and reach the gate — where her role (Member) refuses
//! them. Her client is modified only in that it builds a commit it has no
//! right to build; `min-ratchet` is driven directly, the way
//! `role_change_fanout_resync` drives Bob's uncertified Add.
//!
//! Прогон: `cargo test -p min-node --test group_deferred_queue_eviction`.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN, ED25519_PUB_LEN};
use min_node::group_session::{GroupRegistry, HandleCommitOut};
use min_node::roles::Role;

const T0: i64 = 1_000;
/// LXMF timestamp of Bob's promotion — one number for both sides of the LWW
/// register `apply_role_change` compares.
const PROMOTION_TS: f64 = 100.0;
/// How many refused commits the attacker sends. Equal to
/// `DEFERRED_COMMITS_PER_GROUP_MAX`, which is what made the queue turn over
/// completely.
const BURST: usize = 8;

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

    fn credential(&self) -> Vec<u8> {
        min_ratchet::Identity::from_min_identity(&self.id)
            .expect("mls identity")
            .credential_pubkey()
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

fn deliver(to: &mut Node, w: &Wire) -> Option<HandleCommitOut> {
    to.reg
        .apply_commit_for_group(
            &to.id,
            &w.commit,
            &w.sender_dest,
            &w.sender_identity,
            &w.sender_sign_pub,
            &mut to.store,
        )
        .expect("apply_commit_for_group does not fail")
}

/// The owner adds `newcomer`; every node in `appliers` applies the commit and
/// the newcomer joins by the Welcome.
fn owner_adds(owner: &mut Node, newcomer: &mut Node, appliers: &mut [&mut Node]) -> Vec<u8> {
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
        deliver(m, &w).expect("a member applies the owner's add");
    }
    newcomer
        .reg
        .handle_welcome(&newcomer.id, &out.welcome_bytes, None, &mut newcomer.store)
        .expect("the newcomer joins");
    out.commit_bytes
}

/// Alice owns the group; Bob is promoted to Admin behind Carol's back; Carol
/// falls three links behind; Mallory is removed while offline and keeps a
/// session at Carol's epoch.
struct Scene {
    alice: Node,
    bob: Node,
    carol: Node,
    dave: Node,
    mallory: Node,
    gid: Vec<u8>,
    /// The three links Carol is missing, in chain order.
    honest: Vec<Wire>,
    /// Carol's epoch while she is behind.
    epoch_behind: u64,
    /// The group's epoch after the third link.
    epoch_ahead: u64,
}

fn build_scene() -> Scene {
    let mut alice = Node::new(); // owner
    let mut bob = Node::new(); // promoted to Admin, Carol misses it
    let mut carol = Node::new(); // the victim: falls behind, holds the queue
    let mut dave = Node::new(); // Bob removes him — honest link 1
    let mut mallory = Node::new(); // removed while offline; the attacker
    let mut erin = Node::new(); // Alice adds her — honest link 3

    let gid = alice
        .reg
        .create_group(
            &alice.id,
            &[bob.dest, carol.dest, dave.dest, mallory.dest, erin.dest],
            &mut alice.store,
            T0,
        )
        .expect("create_group");

    owner_adds(&mut alice, &mut bob, &mut []);
    owner_adds(&mut alice, &mut carol, &mut [&mut bob]);
    owner_adds(&mut alice, &mut dave, &mut [&mut bob, &mut carol]);
    owner_adds(
        &mut alice,
        &mut mallory,
        &mut [&mut bob, &mut carol, &mut dave],
    );

    let epoch_behind = alice.epoch(&gid);
    for (who, node) in [
        ("bob", &mut bob),
        ("carol", &mut carol),
        ("mallory", &mut mallory),
    ] {
        assert_eq!(
            node.epoch(&gid),
            epoch_behind,
            "scene control: {who} is in step with the owner",
        );
    }

    // Alice promotes Bob. Carol's copy of the `min:role_change` is lost — the
    // fan-out is one-shot and opportunistic.
    let alice_dest = alice.dest;
    let alice_identity = alice.id.public().hash();
    let bob_dest = bob.dest;
    for node in [&mut alice, &mut bob] {
        node.reg
            .apply_role_change(
                &gid,
                &alice_dest,
                &alice_identity,
                &bob_dest,
                Role::Admin.to_u8(),
                PROMOTION_TS,
                &mut node.store,
            )
            .expect("role_change accepted");
    }
    assert_eq!(
        carol.reg.role_of(&gid, &bob_dest),
        Some(Role::Member),
        "scene control: Carol still takes Bob for a plain member",
    );

    // Link 1: Admin Bob removes Dave. Carol refuses it — she does not know
    // Bob's role. Mallory never applies it either, which is what leaves her
    // session at Carol's epoch.
    bob.reg
        .learn_member_credentials(&gid, &[(dave.dest, dave.credential())], &mut bob.store)
        .expect("bob learns dave's credential");
    let remove_dave = bob
        .reg
        .remove_member(&bob.id, &gid, dave.dest, &mut bob.store)
        .expect("an admin may remove a member");
    let link1 = wire(remove_dave.commit_bytes, &bob);
    deliver(&mut alice, &link1).expect("the owner knows Bob's role and applies");

    // Link 2: Alice removes Mallory while Mallory is offline.
    let remove_mallory = alice
        .reg
        .remove_member(&alice.id, &gid, mallory.dest, &mut alice.store)
        .expect("the owner removes a member");
    let link2 = wire(remove_mallory.commit_bytes, &alice);
    deliver(&mut bob, &link2).expect("bob applies the owner's remove");

    // Link 3: Alice adds Erin.
    let add_erin = owner_adds(&mut alice, &mut erin, &mut [&mut bob]);
    let link3 = wire(add_erin, &alice);

    let epoch_ahead = alice.epoch(&gid);
    assert_eq!(
        epoch_ahead - epoch_behind,
        3,
        "proof of execution: the group moved three links, {epoch_behind} → {epoch_ahead}",
    );
    assert_eq!(
        mallory.epoch(&gid),
        epoch_behind,
        "proof of execution: the removed member's session sits at Carol's epoch",
    );

    Scene {
        alice,
        bob,
        carol,
        dave,
        mallory,
        gid,
        honest: vec![link1, link2, link3],
        epoch_behind,
        epoch_ahead,
    }
}

/// Carol receives the three links she is missing. None of them applies yet.
fn carol_falls_behind(s: &mut Scene) {
    for (n, link) in s.honest.clone().iter().enumerate() {
        assert!(
            deliver(&mut s.carol, link).is_none(),
            "link {} applied before the role arrived",
            n + 1,
        );
    }
    assert_eq!(
        s.carol.epoch(&s.gid),
        s.epoch_behind,
        "Carol's epoch did not move",
    );
    assert_eq!(
        s.carol.reg.deferred_count_for_group(&s.gid),
        s.honest.len(),
        "proof of execution: all three links are in the queue, not in the bin",
    );
}

/// The promotion finally reaches Carol, and one more copy of the last link
/// (a repeat fan-out — a routine event) drives the queue.
fn the_role_arrives_and_the_queue_is_driven(s: &mut Scene) {
    let alice_identity = s.alice.id.public().hash();
    s.carol
        .reg
        .apply_role_change(
            &s.gid,
            &s.alice.dest,
            &alice_identity,
            &s.bob.dest,
            Role::Admin.to_u8(),
            PROMOTION_TS,
            &mut s.carol.store,
        )
        .expect("the late role_change is accepted");
    assert_eq!(
        s.carol.reg.role_of(&s.gid, &s.bob.dest),
        Some(Role::Admin),
        "control: the knowledge did arrive",
    );
    let last = s.honest.last().expect("three links").clone();
    deliver(&mut s.carol, &last);
}

/// The attacker mints `n` distinct commits she has no right to build, each at
/// the epoch her session sits on. Snapshot/restore keeps every one of them on
/// that same epoch: `remove_member_by_identity` merges its own commit.
fn forged_burst(mallory: &mut Node, gid: &[u8], victim: &Node, n: usize) -> Vec<Wire> {
    let snapshot = mallory
        .reg
        .session_mut(gid)
        .expect("the removed member's session")
        .snapshot()
        .expect("snapshot");
    let label = victim.id.public().sign_pub_bytes();
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let commit = mallory
            .reg
            .session_mut(gid)
            .expect("session")
            .remove_member_by_identity(label.as_slice())
            .expect("a modified client builds the remove it has no right to");
        out.push(wire(commit, mallory));
        *mallory.reg.session_mut(gid).expect("session") =
            min_ratchet::Session::from_snapshot(&snapshot).expect("restore to the same epoch");
    }
    let distinct: std::collections::BTreeSet<&Vec<u8>> = out.iter().map(|w| &w.commit).collect();
    assert_eq!(
        distinct.len(),
        n,
        "proof of execution: {n} forgeries are byte-distinct, so the queue's \
         byte-dedup cannot collapse them",
    );
    out
}

/// Control. Nothing but the honest chain: the late role unwinds all three
/// links in one call.
#[test]
fn an_honest_chain_of_three_reaches_the_group_once_the_role_arrives() {
    let mut s = build_scene();
    carol_falls_behind(&mut s);
    the_role_arrives_and_the_queue_is_driven(&mut s);

    assert_eq!(
        s.carol.epoch(&s.gid),
        s.epoch_ahead,
        "Carol caught up: {} → {}",
        s.epoch_behind,
        s.epoch_ahead,
    );
    assert_eq!(
        s.carol.reg.deferred_count_for_group(&s.gid),
        0,
        "the queue unwound completely",
    );
}

/// The defect. The same chain, plus a burst of refused commits from a member
/// the group has already removed.
#[test]
fn a_burst_of_refused_commits_does_not_evict_the_honest_chain() {
    let mut s = build_scene();
    carol_falls_behind(&mut s);

    let burst = forged_burst(&mut s.mallory, &s.gid, &s.dave, BURST);
    let mut refused = 0;
    for w in &burst {
        if deliver(&mut s.carol, w).is_none() {
            refused += 1;
        }
    }
    assert_eq!(
        refused, BURST,
        "proof of execution: every forgery reached the gate and was refused, \
         {refused} of {BURST}",
    );
    assert_eq!(
        s.carol.epoch(&s.gid),
        s.epoch_behind,
        "no forgery moved Carol's epoch",
    );
    assert!(
        s.carol.reg.deferred_count_for_group(&s.gid) >= s.honest.len(),
        "the queue holds at most {} entries and at least the honest three: got {}",
        BURST,
        s.carol.reg.deferred_count_for_group(&s.gid),
    );

    the_role_arrives_and_the_queue_is_driven(&mut s);

    assert_eq!(
        s.carol.epoch(&s.gid),
        s.epoch_ahead,
        "the honest chain survived the burst: Carol {} → {} (expected {})",
        s.epoch_behind,
        s.carol.epoch(&s.gid),
        s.epoch_ahead,
    );
}

/// The other half of the treatment: a refusal that read no role record at all
/// cannot be overturned by knowledge arriving later, so it takes no slot.
#[test]
fn a_refusal_that_read_no_role_record_takes_no_queue_slot() {
    let mut alice = Node::new();
    let mut bob = Node::new();
    let mut carol = Node::new();
    let mut dave = Node::new();
    let mallory = Node::new();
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

    // TASK-121: the LXMF sender is not the MLS committer. The gate reads no
    // role to refuse it, and the deferred entry keeps its sender, so the
    // verdict is the same however long it waits.
    let kp = dave
        .reg
        .handle_kp_request(&dave.id, alice.dest, T0)
        .expect("kp_req");
    let add_dave = alice
        .reg
        .handle_kp_response(dave.dest, &kp, &mut alice.store)
        .expect("kp_resp")
        .expect("pending invite matched");
    let relayed = wire(add_dave.commit_bytes.clone(), &bob);
    assert!(
        deliver(&mut carol, &relayed).is_none(),
        "a commit whose sender is not its committer must not apply",
    );
    assert_eq!(
        carol.reg.deferred_count_for_group(&gid),
        0,
        "a sender/committer mismatch took a queue slot",
    );

    // TASK-122: an external commit. Its signer is no member, so again no role
    // record is read.
    let group_info = bob
        .reg
        .session_mut(&gid)
        .expect("bob's group")
        .export_group_info_for_test()
        .expect("a modified client exports a GroupInfo");
    let identity = min_ratchet::Identity::from_min_identity(&mallory.id).expect("mallory identity");
    let (_session, external) =
        min_ratchet::Session::join_by_external_commit_for_test(identity, &group_info)
            .expect("openmls builds the external commit");
    assert!(
        deliver(&mut carol, &wire(external, &mallory)).is_none(),
        "an external commit must not apply",
    );
    assert_eq!(
        carol.reg.deferred_count_for_group(&gid),
        0,
        "an external commit took a queue slot",
    );

    // Live control on the same scene: the honest copy of the very same commit
    // still applies, so the two zeros above are not a dead code path.
    assert!(
        deliver(&mut carol, &wire(add_dave.commit_bytes, &alice)).is_some(),
        "control: the owner's own add still applies",
    );
}
