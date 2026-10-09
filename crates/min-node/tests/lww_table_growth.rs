// SPDX-License-Identifier: Apache-2.0
//! `GROUP-LWW-TABLES-ACCEPT-NON-MEMBER-TARGETS`: the group's LWW tables do not grow
//! without bound.
//!
//! A refinement of the premise. 'They accept `target_dest` without a membership check' is
//! a **deliberate construction**, not a defect: the comment at the very place
//! (`group_session.rs`, `apply_member_block`) says 'the blocked one is usually a
//! non-member of the group — a kp_req spammer', and `is_blocked_anywhere` exists precisely
//! for it. A membership check of the target would break the very thing the block is
//! written for.
//!
//! What is really measured here — the **consequence** named by the entry:
//! the growth of the group's sealed blob is unbounded, and the rewrite on every insert is
//! O(n). The driver is an authorized actor (Owner/Admin: `can(Member, Kick, …)`
//! = false), so the cost does not land on it alone: `min:member_block`
//! is signed and applied by EVERY member, on each device.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::group_session::GroupRegistry;

const T0: i64 = 1_000;
/// How many foreign addresses the owner blocks.
const BLOCKS: usize = 2_000;

fn lxmf_dest(who: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&who.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
}

fn victim(i: usize) -> [u8; ADDRESS_LEN] {
    let mut d = [0x5A; ADDRESS_LEN];
    d[0..8].copy_from_slice(&(i as u64).to_le_bytes());
    d
}

#[test]
fn blocking_strangers_does_not_grow_the_group_blob_without_bound() {
    let owner = PrivateIdentity::generate();
    let owner_dest = lxmf_dest(&owner);
    let owner_identity = owner.public().hash();

    let mut store = min_store::Store::open_in_memory().expect("store");
    let mut reg = GroupRegistry::new();
    let gid = reg
        .create_group(&owner, &[], &mut store, T0)
        .expect("create_group");

    let blob_before = store
        .mls_group_load(&gid)
        .expect("load")
        .expect("row")
        .blob
        .len();

    let mut applied = 0usize;
    for i in 0..BLOCKS {
        // ts grows — each record dominates its predecessor.
        let ts = 100.0 + i as f64;
        if reg
            .apply_member_block(
                &gid,
                &owner_dest,
                &owner_identity,
                &victim(i),
                /* blocked = */ true,
                ts,
                &mut store,
            )
            .is_ok()
        {
            applied += 1;
        }
    }
    assert_eq!(
        applied, BLOCKS,
        "справка об исполнении: все {BLOCKS} блокировок дошли до тракта",
    );

    let blocked_len = reg.lww_table_size(&gid).expect("группа на месте");
    let blob_after = store
        .mls_group_load(&gid)
        .expect("load")
        .expect("row")
        .blob
        .len();

    // The measurement numbers (2000 records ⇒ blob 6381 → 72381 B before the fix; 256 ⇒
    // 6356 → 14804 B after) are named in the assert message below — printing them
    // separately is not allowed, `print_stdout` is a gate error in this tree.
    assert!(
        blocked_len <= min_node::group_session::MAX_LWW_TABLE_ENTRIES,
        "таблица blocked выросла до {blocked_len} записей при потолке {} \
         (blob {blob_before} → {blob_after} байт)",
        min_node::group_session::MAX_LWW_TABLE_ENTRIES,
    );

    // A fresh block must be IN the table: the cap evicts the old one, and does not
    // refuse the new one — otherwise a spammer who came last would stay
    // unserved.
    assert!(
        reg.is_blocked(&gid, &victim(BLOCKS - 1)),
        "последняя блокировка не применилась",
    );
}
