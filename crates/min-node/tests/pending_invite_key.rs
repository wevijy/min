// SPDX-License-Identifier: Apache-2.0
//! `PENDING-INVITE-KEYED-BY-PEER-ONLY`: два приглашения одному адресу в разные
//! группы обязаны сосуществовать.
//!
//! Механизм строки. `pending_invites` ключёван одним лишь `source_hash`, а
//! вставка — обычный `insert`. Второе приглашение того же человека в другую
//! группу в пределах часового TTL молча затирает первое: первое умирает без
//! события, а вернувшийся `kp_resp` (он не несёт `group_id` в wire) достаётся
//! **последней** группе, а не той, чей `kp_req` на самом деле обслужен.

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::group_session::GroupRegistry;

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

    // Две группы, один и тот же приглашённый, обе — в пределах TTL.
    let gid_first = alice_reg
        .create_group(&alice, &[bob_dest], &mut alice_store, T0)
        .expect("group 1");
    let gid_second = alice_reg
        .create_group(&alice, &[bob_dest], &mut alice_store, T0 + 1_000)
        .expect("group 2");
    assert_ne!(gid_first, gid_second, "предпосылка сцены: группы разные");

    assert_eq!(
        alice_reg.pending_count(),
        2,
        "второе приглашение затёрло первое ещё до всякого ответа",
    );

    // Оба приглашения должны звать `kp_req` — иначе затёртое просто не
    // существует, и счётчик выше был бы единственным свидетелем.
    let mut due = alice_reg.pending_invites_due(T0 + 2_000, /* interval_ms = */ 0);
    due.sort();
    let mut want = vec![
        (bob_dest, gid_first.clone()),
        (bob_dest, gid_second.clone()),
    ];
    want.sort();
    assert_eq!(due, want, "ретрай kp_req знает не про обе группы");

    // Боб отвечает один раз (KeyPackage у него один — memo по источнику).
    let bob_kp = bob_reg
        .handle_kp_request(&bob, alice_dest, T0 + 3_000)
        .expect("bob kp_req");
    let out = alice_reg
        .handle_kp_response(bob_dest, &bob_kp, &mut alice_store)
        .expect("handle_kp_response")
        .expect("pending-invite найден");

    assert_eq!(
        out.group_id, gid_first,
        "ответ потреблён не тем приглашением: FIFO обязан отдать его старшему",
    );
    assert_eq!(
        alice_reg.pending_count(),
        1,
        "второе приглашение обязано остаться висеть",
    );
    let left = alice_reg.pending_invites_due(T0 + 4_000, /* interval_ms = */ 0);
    assert_eq!(
        left,
        vec![(bob_dest, gid_second)],
        "осталось не то приглашение",
    );
}
