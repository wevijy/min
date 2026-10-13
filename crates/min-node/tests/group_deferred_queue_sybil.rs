// SPDX-License-Identifier: Apache-2.0
//! `GROUP-DEFERRED-QUEUE-STILL-LOSES-THE-CHAIN`: the two forms in
//! which a flood still costs an honest chain its place in the deferred queue.
//!
//! An earlier fix replaced FIFO eviction with "take from the busiest actor", which
//! stops one loud attacker. Two forms survive it, and both are measured here.
//!
//! **Form 1 — many quiet actors, the gate branch.** An honest chain is by
//! construction the longest run by one committer: one node commits several
//! links in a row. "The busiest actor" therefore points straight at it as soon
//! as the attackers are many and each holds a single entry. Each of them has to
//! be a leaf of the victim's (stale) tree — only a gate refusal with reason
//! `Role` took a slot — but the number of distinct members is free to whoever
//! was in the group before the victim fell behind.
//!
//! **Since roles became group state, form 1 has no producer.** A promotion is itself a
//! commit, so a refusal can no longer be overturned by knowledge arriving
//! later and is dropped outright; the promotion Carol lost is link 0 of the
//! chain, and every link after it waits on the epoch branch. The form-1 arm
//! and the boundary arm stay, re-registered: the crowd takes no slot at all.
//!
//! **Form 2 — Sybil on the epoch branch.** The other producer of `Deferred` is
//! a commit from a future epoch, and the epoch is read from the public header
//! before any check runs: the gate never starts, and the committer check never ties the
//! LXMF sender to a leaf. So the entries carry whatever sender identity the
//! attacker likes, the per-actor rule sees N distinct actors, and
//! announce-verified identities cost nothing.
//!
//! **Since TASK-290 form 2 has no producer either:** a deferred slot needs a
//! sender with a leaf in the victim's tree, and a member holds one slot per
//! epoch. The form-2 arms stay as they are — the burst now takes no slot —
//! and the boundary arm fills the bucket with two members.
//!
//! Pre-registration (written before the run, both readings named for each arm):
//! * **control** — the quiet members stay quiet. Expected on both trees: Carol
//!   catches up, `epoch_behind` → `epoch_ahead`, three links.
//! * **form 1** — the same chain plus one refused commit from each of
//!   `QUIET_ACTORS` distinct members. Expected on the base tree: Carol's
//!   surviving prefix is 0 links, she stays at `epoch_behind`. Expected after
//!   the treatment: 3 links, `epoch_behind` → `epoch_ahead`.
//! * **form 2** — the same chain plus `SYBIL` forged future-epoch entries, one
//!   per fresh identity. Expected on the base tree: Carol stays at
//!   `epoch_behind`. Expected after the treatment: `epoch_behind` →
//!   `epoch_ahead`.
//! * **the boundary** — the attacker fills Carol's current epoch *before* the
//!   chain arrives. Expected on the base tree: all three links evict their way
//!   in and the queue stays at its cap. Expected after the treatment: the
//!   attacker holds one epoch's quota and no more, the two links above that
//!   epoch get in, link 1 does not, and the chain unwinds when link 1 lands by
//!   another route.
//!
//! Readings (`git checkout` of `group/session.rs` against the treated tree,
//! same four arms, `--no-fail-fast`): base 1 passed / 3 failed, treated
//! 4 passed / 0 failed. The three arms of the earlier fix in
//! `group_deferred_queue_eviction` are green on both.
//!
//! The control for the attack arms is the first test: the scene is large
//! enough that "the chain never unwound" has to be told apart from "the scene
//! never worked".
//!
//! Run: `cargo test -p min-node --test group_deferred_queue_sybil`.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN, ED25519_PUB_LEN};
use min_node::group::session::{
    GroupRegistry, HandleCommitOut, DEFERRED_COMMITS_PER_EPOCH_MAX, DEFERRED_COMMITS_PER_GROUP_MAX,
    DEFERRED_COMMIT_HOLD_MS,
};
use min_node::roles::Role;

const T0: i64 = 1_000;
/// How many distinct members each push a single refused commit. maintainer measured
/// form 1 with eleven; eight is already enough for the arithmetic of a
/// `DEFERRED_COMMITS_PER_GROUP_MAX` queue, so eleven leaves margin.
const QUIET_ACTORS: usize = 11;
/// How many forged future-epoch entries, each under its own fresh identity.
const SYBIL: usize = 8;
/// Links in the honest chain after the promotion Carol is missing.
const CHAIN: u64 = 3;
/// How far Carol moves once she catches up: the promotion, then the chain.
const CAUGHT_UP: u64 = CHAIN + 1;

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

    fn label(&self) -> Vec<u8> {
        self.id.public().sign_pub_bytes().to_vec()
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
    deliver_at(to, w, T0)
}

/// [`deliver`] at a named moment: the deferred queue's hold window
/// is the one thing here that reads the clock.
fn deliver_at(to: &mut Node, w: &Wire, now_ms: i64) -> Option<HandleCommitOut> {
    to.reg
        .apply_commit_for_group(
            &to.id,
            &w.commit,
            &w.sender_dest,
            &w.sender_identity,
            &w.sender_sign_pub,
            &mut to.store,
            now_ms,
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
/// falls three links behind. `quiet` are ordinary members who were in the group
/// before Carol fell behind and hold a session at her epoch.
struct Scene {
    bob: Node,
    carol: Node,
    dave: Node,
    quiet: Vec<Node>,
    gid: Vec<u8>,
    /// Link 0: the owner's promotion of Bob, which Carol lost.
    promotion: Wire,
    /// The three links after it, in chain order.
    honest: Vec<Wire>,
    /// Bob's session at link 1's epoch, before he builds link 1: whatever is
    /// minted from it sits in the very bucket link 1 needs.
    bob_at_link1: Vec<u8>,
    /// Carol's epoch while she is behind.
    epoch_behind: u64,
    /// The group's epoch after the last link.
    epoch_ahead: u64,
}

fn build_scene(quiet_count: usize) -> Scene {
    let mut alice = Node::new(); // owner
    let mut bob = Node::new(); // promoted to Admin, Carol misses it
    let mut carol = Node::new(); // the victim: falls behind, holds the queue
    let mut dave = Node::new(); // Bob removes him — honest link 1
    let mut mallory = Node::new(); // Alice removes her — honest link 2
    let mut erin = Node::new(); // Alice adds her — honest link 3
    let mut quiet: Vec<Node> = (0..quiet_count).map(|_| Node::new()).collect();

    let mut initial = vec![bob.dest, carol.dest, dave.dest, mallory.dest, erin.dest];
    initial.extend(quiet.iter().map(|q| q.dest));
    let gid = alice
        .reg
        .create_group(&alice.id, &initial, &mut alice.store, T0)
        .expect("create_group");

    owner_adds(&mut alice, &mut bob, &mut []);
    owner_adds(&mut alice, &mut carol, &mut [&mut bob]);
    owner_adds(&mut alice, &mut dave, &mut [&mut bob, &mut carol]);
    for i in 0..quiet_count {
        let (added, rest) = quiet.split_at_mut(i);
        let newcomer = &mut rest[0];
        let mut appliers: Vec<&mut Node> = vec![&mut bob, &mut carol, &mut dave];
        appliers.extend(added.iter_mut());
        owner_adds(&mut alice, newcomer, appliers.as_mut_slice());
    }
    {
        let mut appliers: Vec<&mut Node> = vec![&mut bob, &mut carol, &mut dave];
        appliers.extend(quiet.iter_mut());
        owner_adds(&mut alice, &mut mallory, appliers.as_mut_slice());
    }

    let epoch_behind = alice.epoch(&gid);
    for (who, node) in [("bob", &mut bob), ("carol", &mut carol)] {
        assert_eq!(
            node.epoch(&gid),
            epoch_behind,
            "scene control: {who} is in step with the owner",
        );
    }
    for (n, q) in quiet.iter_mut().enumerate() {
        assert_eq!(
            q.epoch(&gid),
            epoch_behind,
            "scene control: quiet member {n} is in step with the owner",
        );
    }

    // Alice promotes Bob by commit. Carol's copy is lost, and so are the
    // quiet members' — the fan-out is one-shot and opportunistic.
    let bob_dest = bob.dest;
    let promotion = alice
        .reg
        .change_role(&gid, bob_dest, Role::Admin, &mut alice.store)
        .expect("the owner changes a role")
        .expect("the role changed");
    let promotion = wire(promotion.commit_bytes, &alice);
    deliver(&mut bob, &promotion).expect("bob applies his promotion");
    assert_eq!(
        carol.reg.role_of(&gid, &bob_dest),
        Some(Role::Member),
        "scene control: Carol still takes Bob for a plain member",
    );

    let bob_at_link1 = bob
        .reg
        .session_mut(&gid)
        .expect("bob's session")
        .snapshot()
        .expect("snapshot");

    // Link 1: Admin Bob removes Dave. It sits one epoch above Carol's.
    bob.reg
        .learn_member_credentials(&gid, &[(dave.dest, dave.credential())], &mut bob.store)
        .expect("bob learns dave's credential");
    let remove_dave = bob
        .reg
        .remove_member(&bob.id, &gid, dave.dest, &mut bob.store)
        .expect("an admin may remove a member");
    let link1 = wire(remove_dave.commit_bytes, &bob);
    deliver(&mut alice, &link1).expect("the owner knows Bob's role and applies");

    // Links 2 and 3 sit higher still. Every link reaches the queue through
    // the EPOCH branch — since C3 the only one.
    let remove_mallory = alice
        .reg
        .remove_member(&alice.id, &gid, mallory.dest, &mut alice.store)
        .expect("the owner removes a member");
    let link2 = wire(remove_mallory.commit_bytes, &alice);
    deliver(&mut bob, &link2).expect("bob applies the owner's remove");

    let add_erin = owner_adds(&mut alice, &mut erin, &mut [&mut bob]);
    let link3 = wire(add_erin, &alice);

    let epoch_ahead = alice.epoch(&gid);
    assert_eq!(
        epoch_ahead - epoch_behind,
        CAUGHT_UP,
        "proof of execution: the group moved four links, {epoch_behind} → {epoch_ahead}",
    );

    Scene {
        bob,
        carol,
        dave,
        quiet,
        gid,
        promotion,
        honest: vec![link1, link2, link3],
        bob_at_link1,
        epoch_behind,
        epoch_ahead,
    }
}

/// Carol receives the three links after the promotion. None of them applies
/// yet.
fn carol_falls_behind(s: &mut Scene) {
    for (n, link) in s.honest.clone().iter().enumerate() {
        assert!(
            deliver(&mut s.carol, link).is_none(),
            "link {} applied before the promotion arrived",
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

/// How far Carol got: the chain is linear, so she advances by exactly as many
/// links as are still there from the first one on.
fn prefix(s: &mut Scene) -> u64 {
    s.carol.epoch(&s.gid) - s.epoch_behind
}

/// The promotion finally reaches Carol, and applying it drives the queue.
fn the_role_arrives(s: &mut Scene) {
    let promotion = s.promotion.clone();
    deliver(&mut s.carol, &promotion).expect("the late promotion applies");
    assert_eq!(
        s.carol.reg.role_of(&s.gid, &s.bob.dest),
        Some(Role::Admin),
        "control: the knowledge did arrive",
    );
}

/// The promotion arrives; how far the queue carried Carol.
fn surviving_prefix(s: &mut Scene) -> u64 {
    the_role_arrives(s);
    prefix(s)
}

/// Form 1. Each quiet member mints one commit it has no right to build, at the
/// epoch its session sits on — the victim's. Every one of them reaches the gate
/// and is refused by role; before C3 every one of them took a queue slot.
fn quiet_burst(s: &mut Scene) -> Vec<Wire> {
    let label = s.dave.label();
    let mut out = Vec::with_capacity(s.quiet.len());
    for q in s.quiet.iter_mut() {
        let commit = q
            .reg
            .session_mut(&s.gid)
            .expect("a member's session")
            .remove_member_by_identity(label.as_slice())
            .expect("a modified client builds the remove it has no right to");
        out.push(wire(commit, q));
    }
    let distinct: std::collections::BTreeSet<&Vec<u8>> = out.iter().map(|w| &w.commit).collect();
    assert_eq!(
        distinct.len(),
        out.len(),
        "proof of execution: the forgeries are byte-distinct, so the queue's \
         byte-dedup cannot collapse them",
    );
    let senders: std::collections::BTreeSet<[u8; ADDRESS_LEN]> =
        out.iter().map(|w| w.sender_dest).collect();
    assert_eq!(
        senders.len(),
        out.len(),
        "proof of execution: each forgery comes from a DIFFERENT member",
    );
    out
}

/// Form 2. Byte-distinct commits from an epoch above Carol's, each handed a
/// fresh LXMF identity. The epoch branch reads the public header before any
/// check, so the sender beside the bytes is never tied to a leaf — an attacker
/// who can name the group_id supplies as many "actors" as he likes.
fn sybil_burst(s: &mut Scene, n: usize) -> Vec<Wire> {
    let snapshot = s
        .bob
        .reg
        .session_mut(&s.gid)
        .expect("bob's session")
        .snapshot()
        .expect("snapshot");
    let label = s.carol.label();
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let commit = s
            .bob
            .reg
            .session_mut(&s.gid)
            .expect("session")
            .remove_member_by_identity(label.as_slice())
            .expect("a commit from an epoch above Carol's");
        // A fresh identity per entry — announce-verified and unrelated to any
        // leaf, which is exactly what the epoch branch never checks.
        out.push(wire(commit, &Node::new()));
        *s.bob.reg.session_mut(&s.gid).expect("session") =
            min_ratchet::Session::from_snapshot(&snapshot).expect("restore to the same epoch");
    }
    let distinct: std::collections::BTreeSet<&Vec<u8>> = out.iter().map(|w| &w.commit).collect();
    assert_eq!(
        distinct.len(),
        n,
        "proof of execution: {n} distinct strings"
    );
    let senders: std::collections::BTreeSet<[u8; ADDRESS_LEN]> =
        out.iter().map(|w| w.sender_dest).collect();
    assert_eq!(senders.len(), n, "proof of execution: {n} distinct senders");
    let behind = s.epoch_behind;
    for (i, w) in out.iter().enumerate() {
        let epoch = min_ratchet::peek_epoch(&w.commit).expect("epoch is in the public header");
        assert!(
            epoch > behind,
            "proof of execution: entry {i} is at epoch {epoch}, above Carol's {behind}, \
             so it takes the epoch branch and the gate never runs",
        );
    }
    out
}

/// Control. The quiet members are in the group and say nothing: the late role
/// unwinds all three links in one call.
#[test]
fn an_honest_chain_of_three_survives_a_crowded_but_silent_group() {
    let mut s = build_scene(QUIET_ACTORS);
    carol_falls_behind(&mut s);
    assert_eq!(
        surviving_prefix(&mut s),
        CAUGHT_UP,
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

/// Form 1: many quiet actors, one entry each, against a chain that is by
/// construction a run by one committer. Re-registered at C3: every refusal is
/// dropped, the queue holds the chain and nothing else.
#[test]
fn many_quiet_actors_do_not_evict_the_honest_chain() {
    let mut s = build_scene(QUIET_ACTORS);
    carol_falls_behind(&mut s);

    let burst = quiet_burst(&mut s);
    let mut refused = 0;
    for w in &burst {
        if deliver(&mut s.carol, w).is_none() {
            refused += 1;
        }
    }
    assert_eq!(
        refused, QUIET_ACTORS,
        "proof of execution: every forgery reached the gate and was refused, \
         {refused} of {QUIET_ACTORS}",
    );
    assert_eq!(
        s.carol.reg.deferred_future_epoch_count(),
        CHAIN,
        "TASK-139 D5: the three links deferred by epoch, no forgery deferred at all",
    );
    assert_eq!(
        s.carol.epoch(&s.gid),
        s.epoch_behind,
        "no forgery moved Carol's epoch",
    );
    assert_eq!(
        s.carol.reg.deferred_count_for_group(&s.gid),
        CHAIN as usize,
        "the three links are still there, and the crowd holds no slot",
    );

    assert_eq!(
        surviving_prefix(&mut s),
        CAUGHT_UP,
        "the honest chain survived {QUIET_ACTORS} quiet actors: Carol {} → {} (expected {})",
        s.epoch_behind,
        s.carol.epoch(&s.gid),
        s.epoch_ahead,
    );
}

/// The other order, and it is where the treatment's boundary lies: the
/// attacker is already spamming when the honest chain arrives. Nothing expires
/// a deferred entry, so whoever fills an epoch's bucket first holds it.
///
/// What the treatment does buy is that he holds **one epoch**, not the queue:
/// the links above the contested epoch still get in, and the chain unwinds the
/// moment the contested link lands by another route — here, the role arriving
/// and the link being re-sent, which is what the queue exists for.
///
/// Pre-registration: on the base tree the eviction rule lets all three links
/// in, so `got_in` is 3 and the queue stays at its cap; after the treatment
/// `got_in` is 2 — link 1 is refused at the contested epoch (the named tail) —
/// and the chain still reaches the group.
///
/// Re-registered at C3: the attacker's refusals are dropped, so he holds
/// nothing, all three links get in, and the promotion alone unwinds them.
///
/// The tail named above moved to the epoch branch, where a forgery still takes
/// a slot; the queue has since got a clock, and that tail is measured and
/// closed by `an_attacker_holding_a_link_bucket_yields_it_after_the_window`.
#[test]
fn an_attacker_who_fills_one_epoch_first_does_not_hold_the_whole_queue() {
    let mut s = build_scene(DEFERRED_COMMITS_PER_GROUP_MAX);
    let burst = quiet_burst(&mut s);
    for w in &burst {
        assert!(
            deliver(&mut s.carol, w).is_none(),
            "a forgery applied at the victim",
        );
    }
    assert_eq!(
        burst.len(),
        DEFERRED_COMMITS_PER_GROUP_MAX,
        "proof of execution: a full queue's worth of forgeries reached the gate",
    );
    assert_eq!(
        s.carol.reg.deferred_count_for_group(&s.gid),
        0,
        "the refused forgeries hold no slot at Carol's epoch",
    );

    for link in s.honest.clone().iter() {
        assert!(
            deliver(&mut s.carol, link).is_none(),
            "a link applied before the promotion arrived",
        );
    }
    let got_in = s.carol.reg.deferred_count_for_group(&s.gid);
    assert_eq!(
        got_in, CHAIN as usize,
        "every link got in: {got_in} of {CHAIN}",
    );

    assert_eq!(
        surviving_prefix(&mut s),
        CAUGHT_UP,
        "the chain unwound once the contested link landed: Carol {} → {} (expected {})",
        s.epoch_behind,
        s.carol.epoch(&s.gid),
        s.epoch_ahead,
    );
    assert_eq!(
        s.carol.reg.deferred_count_for_group(&s.gid),
        0,
        "the queue unwound completely",
    );
}

/// Form 2: Sybil identities on the epoch branch, where nothing ties the sender
/// beside the bytes to a leaf of the tree.
#[test]
fn sybil_identities_on_the_epoch_branch_do_not_evict_the_honest_chain() {
    let mut s = build_scene(0);
    carol_falls_behind(&mut s);

    let burst = sybil_burst(&mut s, SYBIL);
    let mut deferred_or_dropped = 0;
    for w in &burst {
        if deliver(&mut s.carol, w).is_none() {
            deferred_or_dropped += 1;
        }
    }
    assert_eq!(
        deferred_or_dropped, SYBIL,
        "proof of execution: no forged entry applied, {deferred_or_dropped} of {SYBIL}",
    );
    assert_eq!(
        s.carol.reg.deferred_future_epoch_count(),
        CHAIN + SYBIL as u64,
        "TASK-139 D5: the links and the burst deferred by epoch, the only reason left",
    );
    assert_eq!(
        s.carol.epoch(&s.gid),
        s.epoch_behind,
        "no forged entry moved Carol's epoch",
    );

    assert_eq!(
        surviving_prefix(&mut s),
        CAUGHT_UP,
        "the honest chain survived {SYBIL} Sybil entries: Carol {} → {} (expected {})",
        s.epoch_behind,
        s.carol.epoch(&s.gid),
        s.epoch_ahead,
    );
}

/// Form 2 with the burst spread over several epochs above the
/// victim's, sent BEFORE the honest chain. The per-epoch quota bounds each
/// bucket, but the epoch is read from the public header unchecked, so
/// `DEFERRED_COMMITS_PER_GROUP_MAX / DEFERRED_COMMITS_PER_EPOCH_MAX` distinct
/// epochs are enough to take the group's whole cap.
///
/// The forged epochs start one above the chain's end: Bob advances privately
/// before minting each level, so none of the entries ever applies at Carol and
/// `prefix` reads the chain alone.
///
/// Pre-registration: the chain unwinds after the promotion arrives (`prefix ==
/// CAUGHT_UP`) — the hole is closed; it does not (`prefix < CAUGHT_UP`) — open.
#[test]
fn sybil_entries_spread_across_epochs_do_not_lock_the_honest_chain_out() {
    let levels = DEFERRED_COMMITS_PER_GROUP_MAX / DEFERRED_COMMITS_PER_EPOCH_MAX;
    let mut s = build_scene(levels);
    let label = s.carol.label();
    let advance_labels: Vec<Vec<u8>> = s.quiet.iter().map(Node::label).collect();
    let mut burst = Vec::new();
    for advance in &advance_labels {
        let session = s.bob.reg.session_mut(&s.gid).expect("bob's session");
        session
            .remove_member_by_identity(advance.as_slice())
            .expect("a private step Carol never sees");
        let snapshot = session.snapshot().expect("snapshot");
        for _ in 0..DEFERRED_COMMITS_PER_EPOCH_MAX {
            let session = s.bob.reg.session_mut(&s.gid).expect("session");
            let commit = session
                .remove_member_by_identity(label.as_slice())
                .expect("a commit from an epoch above Carol's");
            burst.push(wire(commit, &Node::new()));
            *s.bob.reg.session_mut(&s.gid).expect("session") =
                min_ratchet::Session::from_snapshot(&snapshot).expect("restore the level");
        }
    }
    let epochs: std::collections::BTreeSet<u64> = burst
        .iter()
        .map(|w| min_ratchet::peek_epoch(&w.commit).expect("public header"))
        .collect();
    assert_eq!(
        epochs.len(),
        levels,
        "proof of execution: the burst sits on {levels} distinct epochs: {epochs:?}",
    );
    assert!(
        epochs.iter().all(|&e| e > s.epoch_ahead),
        "proof of execution: every forged epoch is above the chain's end {}: {epochs:?}",
        s.epoch_ahead,
    );

    for w in &burst {
        assert!(deliver(&mut s.carol, w).is_none(), "a forgery applied");
    }
    let held = s.carol.reg.deferred_count_for_group(&s.gid);
    for link in s.honest.clone().iter() {
        assert!(
            deliver(&mut s.carol, link).is_none(),
            "a link applied before the promotion arrived",
        );
    }
    let got_in = s.carol.reg.deferred_count_for_group(&s.gid) - held;

    assert_eq!(
        surviving_prefix(&mut s),
        CAUGHT_UP,
        "the chain unwound despite {} entries on {levels} epochs held first \
         ({held} of them queued, {got_in} links got in): Carol {} → {} (expected {})",
        burst.len(),
        s.epoch_behind,
        s.carol.epoch(&s.gid),
        s.epoch_ahead,
    );
}

/// The attacker fills the bucket of link 1's epoch BEFORE the chain
/// arrives, on the epoch branch, where the header is read unchecked. Link 1 is
/// refused at the full bucket; links 2 and 3 get in above it.
///
/// Before the queue had a clock nothing expired a deferred entry, so the attacker held the
/// bucket until Carol reached its epoch by another route, and every re-send of
/// link 1 was refused for as long as he did. Now an entry that has held its
/// slot for [`DEFERRED_COMMIT_HOLD_MS`] yields it to a newcomer that finds no
/// room.
///
/// Pre-registration: base tree (clock threaded, never read) — the re-send past
/// the window is refused and the promotion unwinds only itself, `prefix == 1`;
/// treated tree — the re-send takes a forgery's slot, `prefix == CAUGHT_UP`.
/// The re-send inside the window is refused on both: the window is a hold,
/// not a free-for-all.
///
/// Since TASK-290 a slot needs a sender with a leaf in Carol's tree and holds
/// one per sender, so the bucket is filled by two members, Dave and a quiet
/// one.
#[test]
fn an_attacker_holding_a_link_bucket_yields_it_after_the_window() {
    let mut s = build_scene(1);
    let link1_epoch = s.epoch_behind + 1;
    assert_eq!(
        min_ratchet::peek_epoch(&s.honest[0].commit).expect("public header"),
        link1_epoch,
        "proof of execution: link 1 sits one epoch above Carol",
    );

    let attackers = [&s.dave, &s.quiet[0]];
    assert_eq!(attackers.len(), DEFERRED_COMMITS_PER_EPOCH_MAX);
    let burst: Vec<Wire> = attackers
        .iter()
        .map(|attacker| forgery_at_link1(&s, attacker))
        .collect();
    let distinct: std::collections::BTreeSet<&Vec<u8>> = burst.iter().map(|w| &w.commit).collect();
    assert_eq!(
        distinct.len(),
        burst.len(),
        "proof of execution: the forgeries are byte-distinct",
    );
    for w in &burst {
        assert_eq!(
            min_ratchet::peek_epoch(&w.commit).expect("public header"),
            link1_epoch,
            "proof of execution: every forgery is in link 1's bucket",
        );
        assert!(
            deliver_at(&mut s.carol, w, T0).is_none(),
            "a forgery applied"
        );
    }
    assert_eq!(
        s.carol.reg.deferred_count_for_group(&s.gid),
        DEFERRED_COMMITS_PER_EPOCH_MAX,
        "the attacker holds link 1's bucket",
    );

    for link in s.honest.clone().iter() {
        assert!(
            deliver_at(&mut s.carol, link, T0).is_none(),
            "a link applied before the promotion arrived",
        );
    }
    let held = DEFERRED_COMMITS_PER_EPOCH_MAX + CHAIN as usize - 1;
    assert_eq!(
        s.carol.reg.deferred_count_for_group(&s.gid),
        held,
        "link 1 is refused at the full bucket, links 2 and 3 get in",
    );

    // Inside the window the hold stands: the fan-out re-sends link 1 and the
    // bucket still refuses it.
    let link1 = s.honest[0].clone();
    let inside = T0 + DEFERRED_COMMIT_HOLD_MS - 1;
    assert!(deliver_at(&mut s.carol, &link1, inside).is_none());
    assert_eq!(
        s.carol.reg.deferred_count_for_group(&s.gid),
        held,
        "control: inside the window the re-sent link 1 is still refused",
    );

    // Past the window the oldest forgery yields its slot to the re-send.
    let past = T0 + DEFERRED_COMMIT_HOLD_MS;
    assert!(deliver_at(&mut s.carol, &link1, past).is_none());

    let promotion = s.promotion.clone();
    deliver_at(&mut s.carol, &promotion, past).expect("the late promotion applies");
    assert_eq!(
        prefix(&mut s),
        CAUGHT_UP,
        "the chain unwound once the forgery's hold ran out: Carol {} → {} (expected {})",
        s.epoch_behind,
        s.carol.epoch(&s.gid),
        s.epoch_ahead,
    );
    assert_eq!(
        s.carol.reg.deferred_count_for_group(&s.gid),
        0,
        "the queue unwound completely, the remaining forgery refused at its epoch",
    );
}

/// A commit in link 1's bucket, sent by `sender`. Minted from Bob's session,
/// so the committer check refuses it once Carol reaches the epoch unless
/// `sender` is Bob: the forgery never applies, it only holds a slot.
fn forgery_at_link1(s: &Scene, sender: &Node) -> Wire {
    let mut session = min_ratchet::Session::from_snapshot(&s.bob_at_link1)
        .expect("bob's session at link 1's epoch");
    let commit = session
        .remove_member_by_identity(s.carol.label().as_slice())
        .expect("a commit at link 1's epoch");
    let w = wire(commit, sender);
    assert_eq!(
        min_ratchet::peek_epoch(&w.commit).expect("public header"),
        s.epoch_behind + 1,
        "proof of execution: the forgery is in link 1's bucket",
    );
    w
}

/// TASK-290: two forgeries in link 1's bucket, then link 1 at the same
/// moment. Before the fix one sender filled the bucket and link 1 waited out
/// [`DEFERRED_COMMIT_HOLD_MS`]; now link 1 gets in at once and the chain
/// unwinds. Both forgeries in `burst` come from one sender.
fn link1_gets_in_past_two_forgeries(mut s: Scene, burst: [Wire; 2], held_by_sender: usize) {
    assert_eq!(
        burst[0].sender_sign_pub, burst[1].sender_sign_pub,
        "one sender"
    );
    assert_ne!(burst[0].commit, burst[1].commit, "byte-distinct forgeries");
    for w in &burst {
        assert!(deliver(&mut s.carol, w).is_none(), "a forgery applied");
    }
    assert_eq!(
        s.carol.reg.deferred_count_for_group(&s.gid),
        held_by_sender,
        "the slots the sender holds in link 1's bucket",
    );

    let link1 = s.honest[0].clone();
    assert!(deliver(&mut s.carol, &link1).is_none());
    assert_eq!(
        s.carol.reg.deferred_count_for_group(&s.gid),
        held_by_sender + 1,
        "link 1 got in without waiting out the hold window",
    );
    for link in s.honest[1..].to_vec().iter() {
        assert!(deliver(&mut s.carol, link).is_none());
    }
    assert_eq!(
        surviving_prefix(&mut s),
        CAUGHT_UP,
        "the chain unwound: Carol {} → {} (expected {})",
        s.epoch_behind,
        s.carol.epoch(&s.gid),
        s.epoch_ahead,
    );
}

/// TASK-290, a member: Dave holds a leaf in Carol's tree, so one forgery of
/// his takes a slot, and his second replaces it instead of taking the other.
#[test]
fn one_member_holds_one_slot_of_a_bucket() {
    let s = build_scene(0);
    let burst = [forgery_at_link1(&s, &s.dave), forgery_at_link1(&s, &s.dave)];
    link1_gets_in_past_two_forgeries(s, burst, 1);
}

/// TASK-290, a stranger: a linked node with no leaf in Carol's tree takes no
/// slot at all.
#[test]
fn a_sender_outside_the_tree_takes_no_slot() {
    let s = build_scene(0);
    let stranger = Node::new();
    let burst = [
        forgery_at_link1(&s, &stranger),
        forgery_at_link1(&s, &stranger),
    ];
    link1_gets_in_past_two_forgeries(s, burst, 0);
}
