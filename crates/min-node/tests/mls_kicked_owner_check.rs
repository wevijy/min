// SPDX-License-Identifier: Apache-2.0
//! SEC-1 P1: the `min:mls_kicked` handler in `node.rs` (arm `(4d)`
//! `handle_incoming_group_meta`) must check that
//! `lxmf.source_hash == owner_dest_hash` of the group. Before SEC-1 P1 any verified
//! member could forge-kick another member out of the group.
//!
//! Unit-level test: we call `GroupRegistry::group_owner_dest_hash` +
//! in parallel we simulate the mls_kicked policy check that the
//! handler in node.rs performs (sender==owner OR drop). Coverage:
//! - happy-path: owner-as-sender → check passes;
//! - forge: non-owner-as-sender → check rejects (group state intact);
//! - a join without an inviter hint still records the owner named by the
//!   owner binding, so no join produces an owner=None entry any more.

use min_identity::ADDRESS_LEN;
use min_node::group::session::GroupRegistry;

fn make_store(tag: &str) -> min_store::Store {
    let dir = std::env::temp_dir().join(format!(
        "min-sec1-mls-kicked-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).expect("mkdir tmp");
    min_store::Store::open(dir.join("registry.db"), None).expect("open store")
}

/// Mirror of the policy check in `node.rs` (F9 S3 + SEC-1 P1) — an isolated
/// pure function. Returns `true` if the kicked hint should be applied,
/// `false` — drop.
fn mls_kicked_check_passes(
    reg: &GroupRegistry,
    group_id: &[u8],
    source_hash: [u8; ADDRESS_LEN],
) -> bool {
    if !reg.am_member_of(group_id) {
        return false; // not our group — drop (forge-protection)
    }
    match reg.group_owner_dest_hash(group_id) {
        Some(owner) if owner == source_hash => true,
        Some(_) => false, // not the owner — drop (SEC-1 P1)
        None => false,    // legacy without an owner — fail-closed drop
    }
}

/// LXMF dest_hash for `me` — a mirror of the private helper in `node.rs` for
/// producing the owner hash outside the registry.
fn owner_dest_for(me: &min_identity::PrivateIdentity) -> [u8; ADDRESS_LEN] {
    min_identity::Destination::single_input(&me.public(), "lxmf", &["delivery"])
        .map(|d| d.hash)
        .unwrap_or([0u8; ADDRESS_LEN])
}

#[test]
fn happy_path_owner_kick_accepted() {
    let owner_id = min_identity::PrivateIdentity::generate();
    let mut store = make_store("happy");
    let mut reg = GroupRegistry::new();
    let initial_members: [[u8; ADDRESS_LEN]; 0] = [];
    let gid = reg
        .create_group(&owner_id, &initial_members, &mut store, 0)
        .expect("create_group");

    let owner_dh = owner_dest_for(&owner_id);
    assert_eq!(
        reg.group_owner_dest_hash(&gid),
        Some(owner_dh),
        "create_group must record owner_dest_hash"
    );
    assert!(
        mls_kicked_check_passes(&reg, &gid, owner_dh),
        "kicked from the owner must pass check"
    );
    assert_eq!(reg.group_count(), 1, "registry intact");
}

#[test]
fn forge_path_non_owner_kick_rejected() {
    let owner_id = min_identity::PrivateIdentity::generate();
    let mut store = make_store("forge");
    let mut reg = GroupRegistry::new();
    let initial_members: [[u8; ADDRESS_LEN]; 0] = [];
    let gid = reg
        .create_group(&owner_id, &initial_members, &mut store, 0)
        .expect("create_group");

    // Attacker (any other verified member) tries to send mls_kicked.
    let attacker = [0xAAu8; ADDRESS_LEN];
    assert!(
        !mls_kicked_check_passes(&reg, &gid, attacker),
        "kicked from a non-owner must be rejected (SEC-1 P1)"
    );
    // Group state is untouched — the registry still has our group.
    assert_eq!(
        reg.group_count(),
        1,
        "registry intact after the forge attempt"
    );
    assert!(reg.am_member_of(&gid), "membership must not be touched");
}

#[test]
fn welcome_without_inviter_hint_still_records_the_bound_owner() {
    // Before GROUP-BURST-ANCHOR-FROM-RATCHET-TREE a join without
    // `inviter_dest_hash` produced an entry with owner=None, and every kick
    // was dropped fail-closed. The owner now comes from the owner binding, so
    // the same join records the real owner: his kick passes, a forged one
    // does not.
    let owner_id = min_identity::PrivateIdentity::generate();
    let bob_id = min_identity::PrivateIdentity::generate();

    // First Alice creates the group and invites Bob.
    let bob_dh = owner_dest_for(&bob_id);
    let mut alice_store = make_store("legacy-alice");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_store = make_store("legacy-bob");
    let mut bob_reg = GroupRegistry::new();

    let gid = alice_reg
        .create_group(&owner_id, &[bob_dh], &mut alice_store, 0)
        .expect("create_group");
    // Bob generates a KP in ITS OWN registry (the private init key stays in bob_reg).
    let kp = bob_reg
        .handle_kp_request(&bob_id, owner_id.public().hash(), 1_000)
        .expect("kp_request");
    let kp_out = alice_reg
        .handle_kp_response(bob_dh, &kp, &mut alice_store)
        .expect("kp_resp")
        .expect("some");

    // Bob joins with no inviter hint (None).
    bob_reg
        .handle_welcome(&bob_id, &kp_out.welcome_bytes, None, &mut bob_store)
        .expect("welcome");
    let real_owner_dh = owner_dest_for(&owner_id);
    assert_eq!(
        bob_reg.group_owner_dest_hash(&gid),
        Some(real_owner_dh),
        "the owner is taken from the owner binding, no hint needed"
    );

    assert!(
        mls_kicked_check_passes(&bob_reg, &gid, real_owner_dh),
        "kicked from the owner in the binding passes check"
    );
    let attacker = [0xBBu8; ADDRESS_LEN];
    assert!(
        !mls_kicked_check_passes(&bob_reg, &gid, attacker),
        "a forge from a non-owner is dropped"
    );

    // Bob's group state is untouched.
    assert!(bob_reg.am_member_of(&gid));
    assert_eq!(bob_reg.group_count(), 1);
}

#[test]
fn welcomed_member_records_inviter_as_owner() {
    // SEC-1 P1: handle_welcome with `Some(inviter)` records the owner. After
    // the welcome, Bob knows the real owner and the kicked check passes for it.
    let owner_id = min_identity::PrivateIdentity::generate();
    let bob_id = min_identity::PrivateIdentity::generate();
    let bob_dh = owner_dest_for(&bob_id);
    let owner_dh = owner_dest_for(&owner_id);

    let mut alice_store = make_store("welcomed-alice");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_store = make_store("welcomed-bob");
    let mut bob_reg = GroupRegistry::new();

    let gid = alice_reg
        .create_group(&owner_id, &[bob_dh], &mut alice_store, 0)
        .expect("create_group");
    let kp = bob_reg
        .handle_kp_request(&bob_id, owner_id.public().hash(), 1_000)
        .expect("kp_request");
    let kp_out = alice_reg
        .handle_kp_response(bob_dh, &kp, &mut alice_store)
        .expect("kp_resp")
        .expect("some");

    // P1 wiring: node.rs passes `Some(lxmf.source_hash)`, which equals owner_dh.
    bob_reg
        .handle_welcome(
            &bob_id,
            &kp_out.welcome_bytes,
            Some(owner_dh),
            &mut bob_store,
        )
        .expect("welcome");

    assert_eq!(
        bob_reg.group_owner_dest_hash(&gid),
        Some(owner_dh),
        "the welcomed member recorded the inviter as owner"
    );
    assert!(
        mls_kicked_check_passes(&bob_reg, &gid, owner_dh),
        "kicked from the owner passes check"
    );
    let attacker = [0xCCu8; ADDRESS_LEN];
    assert!(
        !mls_kicked_check_passes(&bob_reg, &gid, attacker),
        "kicked from the attacker is rejected"
    );
}
