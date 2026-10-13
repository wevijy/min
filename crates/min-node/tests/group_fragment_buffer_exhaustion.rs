// SPDX-License-Identifier: Apache-2.0
//! TASK-201 `GROUP-FRAGMENT-BUFFER-EXHAUSTION`: strangers cannot starve the
//! reassembly buffers of group-meta cuts.
//!
//! The pool of unfinished cuts was shared by everyone, first come first
//! served, and a buffer lives for the TTL. A set of throwaway identities, one
//! fragment each, held the whole pool, and a member's cut did not reassemble.
//! Strangers now get a share of the pool and a per-sender quota; members use
//! the rest.

use min_identity::{PrivateIdentity, ADDRESS_LEN};
use min_lxmf::{GroupMetaFragRef, GROUP_META_FRAG_ID_LEN};
use min_node::group::session::GroupRegistry;

/// More senders than any cap of the pool.
const FLOOD: usize = 200;
const NOW_MS: i64 = 1_000;

fn lxmf_dest(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    min_identity::Destination::single_input(&id.public(), "lxmf", &["delivery"])
        .expect("lxmf delivery destination")
        .hash
}

/// Alice owns a group, Bob joins it by Welcome; returns Bob's registry, in
/// which Alice's dest is a known member.
fn bob_in_alices_group(alice: &PrivateIdentity) -> GroupRegistry {
    let bob = PrivateIdentity::generate();
    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();
    let bob_source: [u8; ADDRESS_LEN] = bob.public().hash();
    let gid = alice_reg
        .create_group(alice, &[bob_source], &mut alice_store, 1_000)
        .expect("create_group");
    let kp = bob_reg
        .handle_kp_request(&bob, alice.public().hash(), 1_000)
        .expect("kp_req");
    let out = alice_reg
        .handle_kp_response(bob_source, &kp, &mut alice_store)
        .expect("kp_resp")
        .expect("Some(HandleKpRespOut)");
    bob_reg
        .handle_welcome(&bob, &out.welcome_bytes, None, &mut bob_store)
        .expect("join");
    assert!(
        bob_reg.member_credential(&gid, &lxmf_dest(alice)).is_some(),
        "execution proof: Alice is a known member to Bob"
    );
    bob_reg
}

fn stranger(i: usize) -> [u8; ADDRESS_LEN] {
    let mut source = [0xEEu8; ADDRESS_LEN];
    source[..8].copy_from_slice(&(i as u64).to_be_bytes());
    source
}

/// One fragment of a cut that never completes: part 0 of 3.
fn dangling(i: usize) -> GroupMetaFragRef {
    let mut blob_id = [0u8; GROUP_META_FRAG_ID_LEN];
    blob_id[..8].copy_from_slice(&(i as u64).to_be_bytes());
    GroupMetaFragRef {
        blob_id,
        index: 0,
        total: 3,
        chunk: vec![0xAA],
    }
}

#[test]
fn a_members_cut_reassembles_while_strangers_hold_their_share() {
    let alice = PrivateIdentity::generate();
    let mut reg = bob_in_alices_group(&alice);
    for i in 0..FLOOD {
        assert_eq!(reg.record_fragment(stranger(i), &dangling(i), NOW_MS), None);
    }
    let held = reg.frag_bufs_count();
    assert!(held > 0, "execution proof: the flood opened buffers");
    assert!(held < FLOOD, "the flood hit a cap");

    let cut = GroupMetaFragRef {
        blob_id: [0x42; GROUP_META_FRAG_ID_LEN],
        index: 0,
        total: 1,
        chunk: b"alice's group meta".to_vec(),
    };
    assert_eq!(
        reg.record_fragment(lxmf_dest(&alice), &cut, NOW_MS),
        Some(b"alice's group meta".to_vec()),
        "strangers left room for a member"
    );
}

#[test]
fn one_stranger_holds_a_few_buffers_not_the_pool() {
    let mut reg = GroupRegistry::new();
    for i in 0..FLOOD {
        reg.record_fragment(stranger(0), &dangling(i), NOW_MS);
    }
    let held = reg.frag_bufs_count();
    assert!(held > 0, "execution proof: the stranger opened buffers");
    assert!(held < 8, "one stranger holds {held} buffers");

    reg.record_fragment(stranger(1), &dangling(0), NOW_MS);
    assert_eq!(
        reg.frag_bufs_count(),
        held + 1,
        "another stranger still gets a buffer"
    );
}

#[test]
fn a_zero_part_cut_opens_no_buffer() {
    let mut reg = GroupRegistry::new();
    let zero = GroupMetaFragRef {
        total: 0,
        ..dangling(0)
    };
    assert_eq!(reg.record_fragment(stranger(0), &zero, NOW_MS), None);
    assert_eq!(reg.frag_bufs_count(), 0);
}

/// TASK-256: a member whose own unfinished cuts hold the pool still gets its
/// new cut through. On the (e) stand a hundred joins left the early members'
/// pools full of the owner's cuts missing a part, live for the TTL, and the
/// owner's next message did not reassemble at ten of them.
#[test]
fn a_members_new_cut_takes_the_place_of_its_own_oldest() {
    let alice = PrivateIdentity::generate();
    let mut reg = bob_in_alices_group(&alice);
    for i in 0..FLOOD {
        assert_eq!(
            reg.record_fragment(lxmf_dest(&alice), &dangling(i), NOW_MS + i as i64),
            None
        );
    }
    let held = reg.frag_bufs_count();
    assert!(
        held < FLOOD,
        "execution proof: Alice's cuts hit the pool's cap"
    );

    let cut = GroupMetaFragRef {
        blob_id: [0x42; GROUP_META_FRAG_ID_LEN],
        index: 0,
        total: 1,
        chunk: b"alice's message".to_vec(),
    };
    assert_eq!(
        reg.record_fragment(lxmf_dest(&alice), &cut, NOW_MS + FLOOD as i64),
        Some(b"alice's message".to_vec()),
        "her new cut took the place of her oldest"
    );
}

/// TASK-256: the place is taken from whoever holds the most, never from a
/// sender holding as few as the newcomer: the strangers' share still keeps
/// a member's single cut.
#[test]
fn a_stranger_takes_no_place_from_a_member_holding_one_cut() {
    let alice = PrivateIdentity::generate();
    let mut reg = bob_in_alices_group(&alice);
    let alices = GroupMetaFragRef {
        blob_id: [0x42; GROUP_META_FRAG_ID_LEN],
        index: 0,
        total: 3,
        chunk: vec![0xBB],
    };
    assert_eq!(
        reg.record_fragment(lxmf_dest(&alice), &alices, NOW_MS),
        None
    );
    for i in 0..FLOOD {
        reg.record_fragment(stranger(i), &dangling(i), NOW_MS);
    }
    let second = GroupMetaFragRef {
        index: 1,
        chunk: vec![0xCC],
        ..alices
    };
    assert!(
        reg.record_fragment(lxmf_dest(&alice), &second, NOW_MS)
            .is_some(),
        "Alice's cut kept both parts and reassembled with parity"
    );
}

/// TASK-258: eight strangers holding their full quota fill the strangers'
/// share, and a ninth — an honest owner whose Welcome arrives later — still
/// gets its cut through: the place comes from a stranger holding the most.
/// On the sybil scene of `min-sim` (`pair_acceptance_sim`, eight writers
/// asking without end) the late writer's Welcome was refused at a member in
/// about one debug run in twelve, and that member never got its message.
#[test]
fn a_late_stranger_gets_a_place_in_a_share_held_by_eight() {
    let mut reg = GroupRegistry::new();
    let mut at = NOW_MS;
    for sybil in 0..8 {
        for i in 0..FLOOD {
            reg.record_fragment(stranger(sybil), &dangling(i), at);
            at += 1;
        }
    }
    assert_eq!(
        reg.frag_bufs_count(),
        32,
        "execution proof: the eight hold the strangers' share"
    );
    let welcome = GroupMetaFragRef {
        blob_id: [0x42; GROUP_META_FRAG_ID_LEN],
        index: 0,
        total: 1,
        chunk: b"honest welcome".to_vec(),
    };
    assert_eq!(
        reg.record_fragment(stranger(FLOOD), &welcome, at),
        Some(b"honest welcome".to_vec()),
        "the late stranger's cut reassembled"
    );
}
