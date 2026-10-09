// SPDX-License-Identifier: Apache-2.0
//! `KP-POOL-EVICTION-KILLS-PENDING-INVITE`: a foreign `min:kp_req` flow has no
//! right to kill an already pending invitation.
//!
//! Mechanism: the issuance memory (`issued_keypackages`) makes free
//! only a repeat **from the same address**; a request from a new address always mints
//! a new KeyPackage, and minting beyond `min_ratchet::MAX_PENDING_KEY_PACKAGES`
//! evicts the oldest private init key — that is, exactly the one with which
//! the victim will decrypt the arriving Welcome. Meanwhile the inviter has already
//! advanced the epoch and counts the victim as a member, while the victim's invitation dies
//! silently.
//!
//! The comment at `group_session.rs:2113-2126` describes this same refusal in
//! its **self-inflicted** form (the inviter retrying every 5 s), and the fix
//! "memo per source" covers only that: each source has its own cap,
//! while the attacker wins by the number of sources.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::group_session::GroupRegistry;

const T0: i64 = 1_000;

/// How many foreign addresses send `kp_req`. The cap
/// `MAX_PENDING_KEY_PACKAGES` = 64, Alice's invitation sits at the head of the queue
/// ⇒ 64 foreign mints already evict it; 70 is taken with headroom so that the number
/// of evictions is clearly above zero and cannot be mistaken for noise.
const FLOOD: usize = 70;

fn lxmf_dest(who: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&who.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
}

fn stranger_dest(i: usize) -> [u8; ADDRESS_LEN] {
    let mut d = [0xEE; ADDRESS_LEN];
    d[0..8].copy_from_slice(&(i as u64).to_le_bytes());
    d
}

#[test]
fn a_flood_of_kp_requests_does_not_kill_a_pending_invite() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_dest = lxmf_dest(&alice);
    let bob_dest = lxmf_dest(&bob);

    let mut alice_store = min_store::Store::open_in_memory().expect("alice store");
    let mut bob_store = min_store::Store::open_in_memory().expect("bob store");
    let mut alice_reg = GroupRegistry::new();
    let mut bob_reg = GroupRegistry::new();

    let _gid = alice_reg
        .create_group(&alice, &[bob_dest], &mut alice_store, T0)
        .expect("create_group");

    // Bob answers Alice's `kp_req`: the private init key stays in Bob's registry.
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice_dest, T0)
        .expect("bob kp_req");
    assert_eq!(
        bob_reg.pending_keypackage_count(),
        1,
        "справка об исполнении: чеканка Алисы действительно легла в пул",
    );

    // The flood of outsiders. Refusing to serve them is a legitimate outcome, so
    // errors here are counted, not panicked on.
    let mut minted = 0usize;
    let mut refused = 0usize;
    for i in 0..FLOOD {
        match bob_reg.handle_kp_request(&bob, stranger_dest(i), T0) {
            Ok(_) => minted += 1,
            Err(_) => refused += 1,
        }
    }
    assert_eq!(
        minted + refused,
        FLOOD,
        "справка об исполнении: все {FLOOD} запросов дошли до тракта",
    );

    let evicted = bob_reg.evicted_keypackage_count();

    // Alice completes the invitation and sends the Welcome.
    let out = alice_reg
        .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
        .expect("handle_kp_response")
        .expect("pending-invite Боба найден");

    // And here the invitation is either alive, or died silently.
    let joined = bob_reg.handle_welcome(&bob, &out.welcome_bytes, Some(alice_dest), &mut bob_store);
    assert!(
        joined.is_ok(),
        "приглашение убито потоком: чеканок {minted}, отказов {refused}, \
         вытеснено {evicted}, ошибка join'а: {:?}",
        joined.err(),
    );
    assert_eq!(
        evicted, 0,
        "ни один приватный init-key не имеет права быть вытеснен чужим потоком",
    );
    // Proof of execution: a green arm must assert that the new
    // branch RAN, not merely that the test did not fail. Budget — mints per window,
    // Alice spent one of them ⇒ outsiders are left exactly one
    // fewer, and the rest must be refused.
    assert_eq!(
        minted,
        min_ratchet::MAX_PENDING_KEY_PACKAGES - 1,
        "чеканок посторонним сверх ожидаемого бюджета",
    );
    assert_eq!(
        refused,
        FLOOD - (min_ratchet::MAX_PENDING_KEY_PACKAGES - 1),
        "бюджет не сработал: отказов меньше, чем требует окно",
    );
}
