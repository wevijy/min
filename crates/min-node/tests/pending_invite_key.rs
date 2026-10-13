// SPDX-License-Identifier: Apache-2.0
//! `PENDING-INVITE-KEYED-BY-PEER-ONLY`: two invitations to one address in different
//! groups must coexist.
//!
//! The mechanism of the line. `pending_invites` is keyed by the `source_hash` alone, and
//! the insert is a plain `insert`. A second invitation of the same person to another
//! group within the hour TTL silently overwrites the first: the first dies without an
//! event, and the returning `kp_resp` (it carries no `group_id` on the wire) goes to the
//! **last** group, not to the one whose `kp_req` was actually served.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::group::session::GroupRegistry;

const T0: i64 = 1_000;

fn lxmf_dest(who: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&who.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
}

#[test]
fn a_second_invite_to_another_group_does_not_kill_the_first() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_dest = lxmf_dest(&alice);
    let bob_dest = lxmf_dest(&bob);

    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    // Two groups, the same invitee, both within the TTL.
    let gid_first = alice_reg
        .create_group(&alice, &[bob_dest], &mut alice_store, T0)
        .expect("group 1");
    let gid_second = alice_reg
        .create_group(&alice, &[bob_dest], &mut alice_store, T0 + 1_000)
        .expect("group 2");
    assert_ne!(
        gid_first, gid_second,
        "scene precondition: the groups are different"
    );

    assert_eq!(
        alice_reg.pending_count(),
        2,
        "the second invite overwrote the first before any answer",
    );

    // Both invitations must trigger `kp_req` — otherwise the overwritten one simply
    // does not exist, and the counter above would be the only witness.
    let mut due = alice_reg.pending_invites_due(T0 + 2_000, /* interval_ms = */ 0);
    due.sort();
    let mut want = vec![
        (bob_dest, gid_first.clone()),
        (bob_dest, gid_second.clone()),
    ];
    want.sort();
    assert_eq!(
        due, want,
        "the kp_req retry does not know about both groups"
    );

    // Bob answers once (it has one KeyPackage — memo by source).
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice_dest, T0 + 3_000)
        .expect("bob kp_req");
    let out = alice_reg
        .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
        .expect("handle_kp_response")
        .expect("pending-invite found");

    assert_eq!(
        out.group_id, gid_first,
        "the answer was consumed by the wrong invite: FIFO must hand it to the older one",
    );
    assert_eq!(
        alice_reg.pending_count(),
        1,
        "the second invite must remain pending",
    );
    let left = alice_reg.pending_invites_due(T0 + 4_000, /* interval_ms = */ 0);
    assert_eq!(
        left,
        vec![(bob_dest, gid_second)],
        "the wrong invite remained",
    );
}
