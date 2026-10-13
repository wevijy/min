// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::group::session::GroupRegistry;
use min_identity::PrivateIdentity;

/// `GROUP-BLOCKLIST-NO-SNAPSHOT-FFI`. Before the fix, there was nothing to ask "who is
/// blocked" with: only predicates were exposed, so one could check only
/// a guess. A UI whose block map is live-only and empty at process start
/// did not show "Unblock" after a restart.
#[test]
fn the_snapshot_lists_exactly_those_blocked_now() {
    let owner = PrivateIdentity::generate();
    let owner_dest =
        min_identity::Destination::single_input(&owner.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
    let owner_identity = owner.public().hash();
    let mut store = min_store::Store::open_in_memory().expect("store");
    let mut reg = GroupRegistry::new();
    let gid = reg
        .create_group(&owner, &[], &mut store, 1_000)
        .expect("create_group");

    let spammer = [0x71u8; ADDRESS_LEN];
    let forgiven = [0x72u8; ADDRESS_LEN];
    for (target, blocked, ts) in [
        (spammer, true, 10.0),
        (forgiven, true, 11.0),
        (forgiven, false, 12.0),
    ] {
        reg.apply_member_block(
            &gid,
            &owner_dest,
            &owner_identity,
            &target,
            blocked,
            ts,
            &mut store,
        )
        .expect("block/unblock accepted");
    }

    let events = group_blocklist_events(&reg, &gid);
    let listed: Vec<[u8; ADDRESS_LEN]> = events
        .iter()
        .map(|ev| match ev {
            NodeEvent::GroupMemberBlocked {
                member_dest_hash, ..
            } => *member_dest_hash,
            other => panic!("wrong event variant: {other:?}"),
        })
        .collect();
    assert_eq!(
        listed,
        vec![spammer],
        "the snapshot must carry exactly the currently blocked: a lifted block keeps the \
                `(false, ts)` record for LWW replay, but is not a block",
    );

    assert!(
        group_blocklist_events(&reg, b"no such group").is_empty(),
        "unknown group ⇒ no events",
    );
}
