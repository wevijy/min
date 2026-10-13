#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `GROUP-SIZE-CEILING-IS-SILENT`: how many members a group holds before its
//! Welcome outgrows the field that carries it.
//!
//! The number is walked, not extrapolated. The owner adds members one at a
//! time and the Welcome handed to the n-th newcomer is measured; the ceiling
//! is the largest n whose Welcome still fits the cap offered to it. Design
//! §7.2 walked the same scene by hand and named 35 members at 8152 B against
//! `MAX_WELCOME_BYTES` = 8192; this file is that hand, in the tree.
//!
//! Slow by construction (one MLS Add per member, each with its own provider),
//! so it is `#[ignore]`d and run by name.

use min_identity::PrivateIdentity;
use min_node::group::session::GroupRegistry;
use min_ratchet::role_registry::{Entry, Registry, MAX_HEIR_CHAIN_DEPTH};

/// How many additions the run goes through. More than both caps of the wearable form:
/// the arm MUST pass each of them, otherwise "cap not reached" and
/// "no cap" look identical.
const MEMBERS_WALKED: usize = 700;

/// One walk of the scene: `welcome[i]` / `commit[i]` are the artifacts the
/// owner produced when adding the (i + 2)-th member (owner included).
struct Walk {
    welcome: Vec<usize>,
    commit: Vec<usize>,
}

/// Add `members` members to a fresh owned group, one at a time, and record
/// the artifact sizes. Newcomers do **not** join: the probe measures what the
/// owner emits, which is what the field has to carry.
///
/// With `heir_chain`, a chain of [`MAX_HEIR_CHAIN_DEPTH`] links ending at the
/// first member is installed before the walk, so every Welcome carries it.
fn walk_group(members: usize, heir_chain: bool) -> Walk {
    let owner = PrivateIdentity::generate();
    let mut owner_store = min_store::Store::open_in_memory().expect("store");
    let mut owner_reg = GroupRegistry::new();

    let joiners: Vec<PrivateIdentity> = (0..members).map(|_| PrivateIdentity::generate()).collect();
    let gid = owner_reg
        .create_group(
            &owner,
            &[joiners[0].public().hash()],
            &mut owner_store,
            1_000,
        )
        .expect("create_group");

    if heir_chain {
        install_heir_chain(&owner, &joiners[0], &mut owner_reg, gid.as_ref());
    }

    let mut walk = Walk {
        welcome: Vec::with_capacity(members),
        commit: Vec::with_capacity(members),
    };
    for (i, m) in joiners.iter().enumerate() {
        let src = m.public().hash();
        if i > 0 {
            owner_reg
                .register_pending_invite(&owner, &gid, src, 2_000)
                .expect("pending invite");
        }
        let mut reg = GroupRegistry::new();
        let kp = reg
            .handle_kp_request(m, owner.public().hash(), 1_000)
            .expect("kp_req");
        let out = owner_reg
            .handle_kp_response(src, &kp, &mut owner_store)
            .expect("kp_resp")
            .expect("Some");
        walk.welcome.push(out.welcome_bytes.len());
        walk.commit.push(out.commit_bytes.len());
    }
    if heir_chain {
        let session = owner_reg.session_mut(&gid).expect("group");
        let roles = session.group_roles().expect("owned group");
        // Proof of execution: all additions carried the chain, and F reads it.
        assert_eq!(
            roles.chain().len(),
            MAX_HEIR_CHAIN_DEPTH,
            "the chain survived the walk"
        );
        assert_eq!(
            roles.heir().map(|link| link.subject_key),
            Some(joiners[0].public().sign_pub_bytes()),
        );
    }
    walk
}

/// Owner → seven successors who never join → `tail`: each link signed by the
/// key before it, as eight handovers of the root would leave them.
fn install_heir_chain(
    owner: &PrivateIdentity,
    tail: &PrivateIdentity,
    owner_reg: &mut GroupRegistry,
    gid: &[u8],
) {
    let session = owner_reg.session_mut(gid).expect("group");
    let group_id = session.group_id_bytes();
    let since = session.current_epoch();
    let successors: Vec<PrivateIdentity> = (1..MAX_HEIR_CHAIN_DEPTH)
        .map(|_| PrivateIdentity::generate())
        .collect();
    let signers = std::iter::once(owner).chain(successors.iter());
    let subjects = successors.iter().chain(std::iter::once(tail));
    let links: Vec<Entry> = signers
        .zip(subjects)
        .map(|(issuer, subject)| {
            let issuer_key = issuer.public().sign_pub_bytes();
            let subject_key = subject.public().sign_pub_bytes();
            let subject_dest = subject.public().hash();
            let unsigned = Entry::heir(subject_key, subject_dest, since, issuer_key, [0u8; 64]);
            let signature = issuer.sign(&unsigned.signed_message(&group_id));
            Entry::heir(subject_key, subject_dest, since, issuer_key, signature)
        })
        .collect();
    let registry = Registry::new(links).expect("distinct subjects");
    session
        .install_role_registry_for_test(&registry)
        .expect("install");
    // `tail` has no leaf yet, so F reads no heir until the first Add; the
    // walk checks F once the tail is in the tree.
    assert_eq!(
        session.role_registry().map(|r| r.entries().len()),
        Some(MAX_HEIR_CHAIN_DEPTH),
        "control: the chain is installed",
    );
}

/// The largest group size (owner included) whose Welcome is still `<= cap`,
/// plus the Welcome at that size and at the size after it.
fn ceiling_for(walk: &[usize], cap: u64) -> (usize, usize, usize) {
    let last = walk
        .iter()
        .rposition(|&len| (len as u64) <= cap)
        .expect("some size fits the cap");
    assert!(
        last + 1 < walk.len(),
        "the run did not reach the ceiling {cap} — the number would be 'not visible', not 'none'"
    );
    (last + 2, walk[last], walk[last + 1])
}

#[test]
#[ignore = "walks a group member by member; run by name"]
fn probe_welcome_cap_group_size() {
    let walk = walk_group(MEMBERS_WALKED, false);
    for (i, (w, c)) in walk.welcome.iter().zip(walk.commit.iter()).enumerate() {
        println!("n={:>3} welcome={:>6} commit={:>6}", i + 2, w, c);
    }
    // Proof of execution: how many additions the arm actually performed.
    println!("adds walked: {}", walk.welcome.len());
    assert_eq!(walk.welcome.len(), MEMBERS_WALKED);

    // The previous cap — the one set by the single-packet field.
    let (n_single, at_single, over_single) =
        ceiling_for(&walk.welcome, min_lxmf::MAX_WELCOME_BYTES);
    println!(
        "CEILING single-packet cap={} largest_n={n_single} welcome_at_n={at_single} \
         welcome_at_n_plus_1={over_single}",
        min_lxmf::MAX_WELCOME_BYTES,
    );

    // Today's — the one set by the wearable form. BOTH fields are counted:
    // Welcome and Commit travel in one volley, and the group is stopped by whichever
    // cap is closer.
    let (n_w, at_w, over_w) = ceiling_for(&walk.welcome, min_lxmf::MAX_WELCOME_CARRIED_BYTES);
    let (n_c, at_c, over_c) = ceiling_for(&walk.commit, min_lxmf::MAX_COMMIT_CARRIED_BYTES);
    println!(
        "CEILING carried welcome cap={} largest_n={n_w} at={at_w} next={over_w}",
        min_lxmf::MAX_WELCOME_CARRIED_BYTES,
    );
    println!(
        "CEILING carried commit  cap={} largest_n={n_c} at={at_c} next={over_c}",
        min_lxmf::MAX_COMMIT_CARRIED_BYTES,
    );
    println!("CEILING carried group size = {}", n_w.min(n_c));

    // Pins: the numbers are named by measurement and turn red when they drift.
    assert_eq!(
        (n_single, at_single, over_single),
        (35, 8168, 8377),
        "the old ceiling (single-packet cap)",
    );
    assert_eq!(
        (n_w, at_w, over_w),
        (621, 130_922, 131_131),
        "the ceiling of a portable Welcome",
    );
    assert_eq!(
        (n_c, at_c, over_c),
        (588, 49_126, 49_208),
        "the ceiling of a portable Commit",
    );
    // The task verdict in one number: how many members the group holds today.
    // `GROUP-CEILING-STOPS-AT-THE-FRAGMENT-INDEX` (2026-09-25): the wall is held by
    // Commit, not Welcome and not the fragment index.
    assert_eq!(n_w.min(n_c), 588, "the group ceiling by portable form");
    assert!(
        n_w.min(n_c) > n_single * 4,
        "step 2 must raise the ceiling by a multiple, not by a few members",
    );
}

/// The same walk with a heir chain of the full depth in the group
/// state. Each link rides in every Welcome, so the chain is paid in members:
/// design §13.3 guessed about 1288 B and 6 members before this ran, and the
/// walk measured 1289–1291 B and 6.
#[test]
#[ignore = "walks a group member by member; run by name"]
fn probe_welcome_cap_group_size_with_a_heir_chain() {
    let plain = walk_group(MEMBERS_WALKED, false);
    let chained = walk_group(MEMBERS_WALKED, true);
    println!(
        "adds walked: {} and {}",
        plain.welcome.len(),
        chained.welcome.len()
    );
    assert_eq!(chained.welcome.len(), MEMBERS_WALKED);

    let cost: Vec<i64> = plain
        .welcome
        .iter()
        .zip(chained.welcome.iter())
        .map(|(p, c)| *c as i64 - *p as i64)
        .collect();
    println!(
        "CHAIN welcome cost min={} max={}",
        cost.iter().min().expect("walked"),
        cost.iter().max().expect("walked"),
    );
    let (n_plain, _, _) = ceiling_for(&plain.welcome, min_lxmf::MAX_WELCOME_CARRIED_BYTES);
    let (n_w, at_w, over_w) = ceiling_for(&chained.welcome, min_lxmf::MAX_WELCOME_CARRIED_BYTES);
    let (n_c, _, _) = ceiling_for(&chained.commit, min_lxmf::MAX_COMMIT_CARRIED_BYTES);
    println!(
        "CEILING chained welcome largest_n={n_w} at={at_w} next={over_w}; plain {n_plain}; \
         chained commit {n_c}"
    );
    println!("CEILING chained group size = {}", n_w.min(n_c));

    // Pins: the numbers are named by measurement and turn red when they drift.
    assert_eq!(
        (cost.iter().min().copied(), cost.iter().max().copied()),
        (Some(1289), Some(1291)),
        "the cost of the chain in every Welcome",
    );
    assert_eq!(
        (n_w, at_w, over_w),
        (615, 130_957, 131_166),
        "the Welcome ceiling with the chain"
    );
    // With raised caps the group is held by Commit, and the chain that only Welcome
    // carries no longer moves the group cap.
    assert_eq!(n_w.min(n_c), 588, "the group ceiling with the chain");
    assert_eq!(n_plain - n_w, 6, "the chain costs six members");
}
