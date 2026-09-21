#![allow(clippy::print_stdout)]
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
use min_node::group_session::GroupRegistry;

/// One walk of the scene: `welcome[i]` / `commit[i]` are the artifacts the
/// owner produced when adding the (i + 2)-th member (owner included).
struct Walk {
    welcome: Vec<usize>,
    commit: Vec<usize>,
}

/// Add `members` members to a fresh owned group, one at a time, and record
/// the artifact sizes. Newcomers do **not** join: the probe measures what the
/// owner emits, which is what the field has to carry.
fn walk_group(members: usize) -> Walk {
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
    walk
}

/// The largest group size (owner included) whose Welcome is still `<= cap`.
fn ceiling_for(walk: &Walk, cap: u64) -> Option<(usize, usize, usize)> {
    let last = walk.welcome.iter().rposition(|&len| (len as u64) <= cap)?;
    Some((
        last + 2,
        walk.welcome[last],
        walk.welcome.get(last + 1).copied().unwrap_or(0),
    ))
}

#[test]
#[ignore = "walks a group member by member; run by name"]
fn probe_welcome_cap_group_size() {
    let walk = walk_group(40);
    for (i, (w, c)) in walk.welcome.iter().zip(walk.commit.iter()).enumerate() {
        println!("n={:>3} welcome={:>6} commit={:>6}", i + 2, w, c);
    }
    let cap = min_lxmf::MAX_WELCOME_BYTES;
    let (n, at, over) = ceiling_for(&walk, cap).expect("some size fits the cap");
    println!("CEILING cap={cap} largest_n={n} welcome_at_n={at} welcome_at_n_plus_1={over}");
}
