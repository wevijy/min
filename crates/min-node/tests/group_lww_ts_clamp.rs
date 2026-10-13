// SPDX-License-Identifier: Apache-2.0
//! `ROLE-LWW-TS-ATTACKER-CHOSEN`: the LWW ordering token of `min:member_block` is
//! the `timestamp` **of the sender itself**, and before the fix
//! it had no upper bound at all (`finite_or_zero` in `min-lxmf`
//! removes only NaN/±Inf).
//!
//! Consequence: Admin sets `ts = 1e18`, and no honest action of the owner —
//! whose ts is the real current time — dominates any more. The block on the address
//! becomes permanent, and `is_blocked_anywhere` silences `kp_req` from it
//! in all groups.
//!
//! The role arm is removed: the role is part of the MLS state and changes via a
//! commit; the LWW register and `min:role_change` no longer exist for it.
//!
//! The scene goes through the real receive path (`handle_incoming_group_meta`),
//! not through the registry directly: the cap sits precisely at the entrance, and a registry
//! test would not notice if the wiring were ever removed.
//!
//! The arm is red without the fix: an owner acting at second 301
//! beats the clamped `now + MAX_TS_SKEW_SECS`, but does not beat `1e18`.

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::events::LxmfOutcome;
use min_node::group::session::{GroupRegistry, MAX_TS_SKEW_SECS};
use min_node::handle_incoming_group_meta;
use min_node::roles::Role;
use min_path::{PathEntry, PathTable};
use min_transport::{Transport, TransportAddr};

/// The virtual reference point of the scene (Unix ms). The node's clock is `virtual_paused`,
/// so `now_f64` inside the handler is exactly `WALL_EPOCH_MS / 1000`.
const WALL_EPOCH_MS: u64 = 1_700_000_000_000;
const NOW_SECS: f64 = (WALL_EPOCH_MS / 1000) as f64;
/// The moment of an honest action of the owner: surely AFTER the clamp ceiling and
/// surely before `1e18`. Exactly this is what distinguishes the two branches.
const OWNER_ACTS_AT: f64 = NOW_SECS + MAX_TS_SKEW_SECS + 1.0;
/// The value the attacker sets: finite (it passes `finite_or_zero`)
/// and unreachable by honest clocks.
const ATTACKER_TS: f64 = 1e18;

struct NullTransport;

impl Transport for NullTransport {
    async fn broadcast(&self, _bytes: Vec<u8>) -> usize {
        0
    }
    async fn broadcast_except(&self, _except: TransportAddr, _bytes: Vec<u8>) -> usize {
        0
    }
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> std::io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<min_transport::TransportEvent> {
        None
    }
}

fn lxmf_dest(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&id.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
}

fn seed_path(table: &mut PathTable, target_pub: &PublicIdentity, target_dest: [u8; ADDRESS_LEN]) {
    table.seed(
        target_dest,
        PathEntry {
            public_identity: target_pub.clone(),
            hops: 1,
            transport_id: None,
            app_data: Vec::new(),
            last_seen: std::time::Instant::now(),
            announce_wire: None,
        },
    );
}

/// Alice's node: Alice is the group's owner; Bob and Carol are members invited by Alice
/// (their pairs lie in `dest_hash_map`), Bob is additionally promoted to Admin.
struct Scene {
    alice: PrivateIdentity,
    bob: PrivateIdentity,
    alice_dest: [u8; ADDRESS_LEN],
    reg: GroupRegistry,
    store: min_store::Store,
    path: PathTable,
    gid: Vec<u8>,
}

fn make_scene() -> Scene {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let alice_dest = lxmf_dest(&alice);
    let bob_dest = lxmf_dest(&bob);
    let carol_dest = lxmf_dest(&carol);

    let mut store = min_store::Store::open_in_memory().unwrap();
    let mut reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();
    let mut carol_reg = GroupRegistry::new();

    let gid = reg
        .create_group(&alice, &[bob_dest, carol_dest], &mut store, 1_000)
        .expect("create_group");
    for (who, who_reg, who_dest) in [
        (&bob, &mut bob_reg, bob_dest),
        (&carol, &mut carol_reg, carol_dest),
    ] {
        let kp = who_reg
            .handle_kp_request(who, alice_dest, 1_000)
            .expect("kp_req");
        reg.handle_kp_response(who_dest, &kp, &mut store)
            .expect("kp_resp")
            .expect("Some — the invite was registered");
    }

    // Alice (Owner) promotes Bob to Admin — an ordinary product action.
    reg.change_role(&gid, bob_dest, Role::Admin, &mut store)
        .expect("the owner may promote a member")
        .expect("the role changed");
    assert_eq!(reg.role_of(&gid, &bob_dest), Some(Role::Admin));

    let mut path = PathTable::new();
    seed_path(&mut path, &bob.public(), bob_dest);
    seed_path(&mut path, &carol.public(), carol_dest);

    Scene {
        alice,
        bob,
        alice_dest,
        reg,
        store,
        path,
        gid,
    }
}

/// Runs one verified meta-LXMF through the real receive handler.
async fn feed(scene: &mut Scene, wire: Vec<u8>, sender_pub: &PublicIdentity) {
    let parsed = min_lxmf::parse(&wire).expect("parse");
    min_lxmf::verify(&parsed, sender_pub, &wire).expect("verify");
    let outcome = LxmfOutcome::from_parsed(parsed, /* verified = */ true);
    let handled = handle_incoming_group_meta(
        min_node::Clock::virtual_paused(WALL_EPOCH_MS),
        &None,
        &mut scene.store,
        &scene.alice,
        &NullTransport,
        &scene.path,
        &mut scene.reg,
        &outcome,
        &mut Default::default(),
    )
    .await;
    assert!(handled, "the group-meta handler must absorb the message");
}

#[tokio::test(start_paused = true)]
async fn attacker_chosen_member_block_ts_is_clamped() {
    let mut scene = make_scene();
    let gid = scene.gid.clone();
    let bob_pub = scene.bob.public();
    let victim = [0x77u8; ADDRESS_LEN];

    // Bob (Admin) blocks the victim's address 'forever'.
    let wire = min_lxmf::build_member_block(
        &scene.bob,
        scene.alice_dest,
        ATTACKER_TS,
        &gid,
        &victim,
        /* blocked = */ true,
    );
    feed(&mut scene, wire, &bob_pub).await;

    assert!(
        scene.reg.is_blocked(&gid, &victim),
        "scene precondition: the block was applied (otherwise LWW is irrelevant)"
    );
    assert!(
        scene.reg.is_blocked_anywhere(&victim),
        "this very half silences the victim's kp_req in ALL groups"
    );

    // The owner lifts the block with real time.
    let unblocked = scene
        .reg
        .apply_member_block(
            &gid,
            &scene.alice_dest,
            &scene.alice_dest,
            &victim,
            /* blocked = */ false,
            OWNER_ACTS_AT,
            &mut scene.store,
        )
        .expect("the owner may lift a block");
    assert_eq!(
        unblocked,
        Some(false),
        "the owner's unblock must dominate: a foreign ts is clamped by the ceiling"
    );
    assert!(!scene.reg.is_blocked(&gid, &victim));
    assert!(!scene.reg.is_blocked_anywhere(&victim));
}

/// Positive control: an honest ts (within the cap) is not touched by the clamp —
/// ordinary LWW semantics is intact, and the 'green' above is not explained by the
/// receive path having stopped accepting anything at all.
#[tokio::test(start_paused = true)]
async fn honest_ts_within_skew_still_wins_over_older() {
    let mut scene = make_scene();
    let gid = scene.gid.clone();
    let bob_pub = scene.bob.public();
    let victim = [0x77u8; ADDRESS_LEN];
    let honest_ts = NOW_SECS + MAX_TS_SKEW_SECS / 2.0;

    let wire = min_lxmf::build_member_block(
        &scene.bob,
        scene.alice_dest,
        honest_ts,
        &gid,
        &victim,
        /* blocked = */ true,
    );
    feed(&mut scene, wire, &bob_pub).await;
    assert!(scene.reg.is_blocked(&gid, &victim));

    // An older action of the owner does NOT beat the honest fresh ts.
    let stale = scene
        .reg
        .apply_member_block(
            &gid,
            &scene.alice_dest,
            &scene.alice_dest,
            &victim,
            /* blocked = */ false,
            honest_ts - 1.0,
            &mut scene.store,
        )
        .expect("authz passes, LWW decides");
    assert_eq!(stale, None, "a stale action remains a no-op");
    assert!(scene.reg.is_blocked(&gid, &victim));
}
