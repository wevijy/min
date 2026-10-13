// SPDX-License-Identifier: Apache-2.0
//! SEC-1 F8 hardening: the `min:mls_left` handler in `node.rs` (arm `(4c)`
//! `handle_incoming_group_meta`) must
//! discard a hint from a node that is **not** a current member of the group.
//! Before the F8 hardening any verified
//! LXMF node outside group G could send `mls_left{group_id=G}` and
//! provoke a useless UI event GroupMemberLeft at the recipient
//! about a non-member.
//!
//! Unit-level test: we call `GroupRegistry::is_member` and in parallel
//! simulate the sender-membership policy check that the handler does
//! in node.rs (am_member_of && is_member OR drop). Coverage:
//! - happy path (owner side): the owner added Bob via kp_response →
//!   bob_dh ∈ map → mls_left from bob_dh is accepted.
//! - happy path (welcomed-member side): Bob was welcomed by Alice → at Bob's
//!   owner_dest_hash = alice.identity_hash (production wiring via
//!   `Some(lxmf.source_hash)` in node.rs:446) → mls_left from Alice
//!   is accepted via the identity_hash branch in is_member.
//! - forge: a stranger's dest_hash+identity_hash (not owner, not in the map) → drop.
//! - forge for an unknown group_id: am_member_of fails early → drop.

use min_identity::ADDRESS_LEN;
use min_node::group::session::GroupRegistry;

fn make_store(tag: &str) -> min_store::Store {
    let dir = std::env::temp_dir().join(format!(
        "min-sec1-mls-left-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).expect("mkdir tmp");
    min_store::Store::open(dir.join("registry.db"), None).expect("open store")
}

/// LXMF dest_hash for `me` — a mirror of the private helper in `node.rs` /
/// `group/session.rs` for producing the dest_hash outside the registry.
fn lxmf_dest_for(me: &min_identity::PrivateIdentity) -> [u8; ADDRESS_LEN] {
    min_identity::Destination::single_input(&me.public(), "lxmf", &["delivery"])
        .map(|d| d.hash)
        .unwrap_or([0u8; ADDRESS_LEN])
}

/// A mirror of the policy check from `node.rs` (F8 S2 + SEC-1 F8) — an isolated
/// pure function. Returns `true` if the mls_left should be applied,
/// (emit GroupMemberLeft), `false` — drop.
fn mls_left_check_passes(
    reg: &GroupRegistry,
    group_id: &[u8],
    sender_dest: &[u8; ADDRESS_LEN],
    sender_identity_hash: &[u8; ADDRESS_LEN],
) -> bool {
    if !reg.am_member_of(group_id) {
        return false; // not our group — drop (forge protection)
    }
    reg.is_member(group_id, sender_dest, sender_identity_hash) // SEC-1 F8
}

#[test]
fn happy_path_owner_side_mls_left_from_known_member_accepted() {
    // Alice (owner) added Bob via kp_response → Bob ∈ dest_hash_map.
    // Bob sends mls_left → Alice (owner) accepts the hint via dest_hash_map.
    let alice = min_identity::PrivateIdentity::generate();
    let bob = min_identity::PrivateIdentity::generate();
    let bob_dh = lxmf_dest_for(&bob);
    let bob_id_hash = bob.public().hash();

    let mut alice_store = make_store("owner-happy-alice");
    let mut alice_reg = GroupRegistry::new();
    // Bob uses its own registry only to generate the KP (the private
    // init key settles in bob_reg.identity.provider.storage()).
    let mut bob_reg = GroupRegistry::new();

    let gid = alice_reg
        .create_group(&alice, &[bob_dh], &mut alice_store, 0)
        .expect("create_group");

    // Bob answers the KP → Alice puts it into dest_hash_map.
    let kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .expect("kp_request");
    let _kp_out = alice_reg
        .handle_kp_response(bob_dh, &kp, &mut alice_store)
        .expect("kp_resp")
        .expect("some welcome");

    assert!(
        alice_reg.is_member(&gid, &bob_dh, &bob_id_hash),
        "Bob after kp_resp must be in dest_hash_map (owner-side roster)"
    );
    assert!(
        mls_left_check_passes(&alice_reg, &gid, &bob_dh, &bob_id_hash),
        "mls_left from Bob (known member) passes check"
    );
}

#[test]
fn happy_path_welcomed_member_accepts_mls_left_from_owner() {
    // Bob (welcomed) knows only owner_dest_hash.
    //
    // ⚠️ The scene checks the LEGACY branch, not today's production path.
    // Today the joiner stores in `owner_dest_hash` the LXMF delivery dest
    // named by the Welcome's owner binding (`GroupRegistry::handle_welcome`),
    // not `lxmf.source_hash`. The identity_hash fed here is the kind of hash
    // the old wiring wrote, and the test is green because `is_member`
    // tolerates both. The branch stays on purpose (old records), but it no
    // longer describes what production does.
    let alice = min_identity::PrivateIdentity::generate();
    let bob = min_identity::PrivateIdentity::generate();
    let alice_dh = lxmf_dest_for(&alice);
    let alice_id_hash = alice.public().hash();
    let bob_dh = lxmf_dest_for(&bob);

    let mut alice_store = make_store("welcomed-alice");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_store = make_store("welcomed-bob");
    let mut bob_reg = GroupRegistry::new();

    let gid = alice_reg
        .create_group(&alice, &[bob_dh], &mut alice_store, 0)
        .expect("create_group");
    let kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .expect("kp_request");
    let kp_out = alice_reg
        .handle_kp_response(bob_dh, &kp, &mut alice_store)
        .expect("kp_resp")
        .expect("some");

    // Legacy form of the hash (see the test header): the welcome sender's identity_hash.
    bob_reg
        .handle_welcome(
            &bob,
            &kp_out.welcome_bytes,
            Some(alice_id_hash),
            &mut bob_store,
        )
        .expect("welcome");

    assert!(
        bob_reg.is_member(&gid, &alice_dh, &alice_id_hash),
        "Bob (welcomed) must recognize Alice via the identity_hash branch"
    );
    assert!(
        mls_left_check_passes(&bob_reg, &gid, &alice_dh, &alice_id_hash),
        "mls_left from the owner (Alice) passes check at the welcomed member"
    );
}

#[test]
fn forge_path_non_member_mls_left_rejected() {
    // Alice is the group owner (no other members). An attacker (not a member) sends
    // mls_left{group_id=this_group} → MUST be dropped, without emitting a
    // GroupMemberLeft. The attacker has valid LXMF pairs (dest_hash +
    // identity_hash), but is present neither in the roster nor as owner.
    let alice = min_identity::PrivateIdentity::generate();
    let mut alice_store = make_store("forge");
    let mut alice_reg = GroupRegistry::new();

    let initial_members: [[u8; ADDRESS_LEN]; 0] = [];
    let gid = alice_reg
        .create_group(&alice, &initial_members, &mut alice_store, 0)
        .expect("create_group");

    // Attacker = a valid LXMF node, but not a group member.
    let attacker_dest = [0xAAu8; ADDRESS_LEN];
    let attacker_id = [0xBBu8; ADDRESS_LEN];
    assert!(
        !alice_reg.is_member(&gid, &attacker_dest, &attacker_id),
        "the attacker is not in the roster by dest_hash or identity_hash"
    );
    assert!(
        !mls_left_check_passes(&alice_reg, &gid, &attacker_dest, &attacker_id),
        "mls_left from a non-member must be rejected (SEC-1 F8)"
    );
    assert_eq!(
        alice_reg.group_count(),
        1,
        "registry intact after the forge attempt"
    );
    assert!(
        alice_reg.am_member_of(&gid),
        "membership must not be touched"
    );
}

#[test]
fn unknown_group_id_rejected_early() {
    // mls_left for a group_id we are not in at all — am_member_of
    // drops it (first-line forge protection, already working before the F8
    // hardening; we make sure it did not regress).
    let alice = min_identity::PrivateIdentity::generate();
    let mut alice_store = make_store("unknown");
    let mut alice_reg = GroupRegistry::new();

    let initial_members: [[u8; ADDRESS_LEN]; 0] = [];
    let _gid = alice_reg
        .create_group(&alice, &initial_members, &mut alice_store, 0)
        .expect("create_group");

    let unknown_gid = b"unknown-group-id";
    let attacker_dest = [0xBBu8; ADDRESS_LEN];
    let attacker_id = [0xCCu8; ADDRESS_LEN];
    assert!(
        !mls_left_check_passes(&alice_reg, unknown_gid, &attacker_dest, &attacker_id),
        "mls_left for an unknown group_id — dropped (am_member_of fails early)"
    );
}
