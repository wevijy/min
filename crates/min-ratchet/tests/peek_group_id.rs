// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F6: pre-parse group_id из commit bytes БЕЗ provider state.
//! Receiver-side router использует это чтобы направить incoming
//! `min:mls_commit` в правильную `Session` среди нескольких групп.

use min_ratchet::{peek_group_id, Identity, Session};

#[test]
fn peek_returns_group_id_for_add_commit() {
    // Alice создаёт группу, добавляет Bob → получает commit bytes для
    // existing-members fan-out. peek_group_id должен извлечь group_id
    // без provider state (никакой Session::reload, никаких ключей).
    let alice_id = Identity::new(b"alice").expect("alice");
    let bob_id = Identity::new(b"bob").expect("bob");
    let bob_kp = bob_id.keypackage().expect("bob kp");

    let mut alice = Session::create_group(alice_id).expect("alice group");
    let artifacts = alice.add_member(&bob_kp).expect("invite bob");

    let alice_gid = alice.group_id_bytes();
    let peeked = peek_group_id(&artifacts.commit).expect("peek commit gid");

    assert_eq!(peeked, alice_gid, "peeked group_id == sender group_id");
}

#[test]
fn peek_returns_group_id_for_remove_commit() {
    // Тот же контракт для Remove-commit'а. Bob и Charlie — оба в группе;
    // Alice делает remove_member_by_identity(Bob) → commit для оставшихся.
    let alice_id = Identity::new(b"alice").expect("alice");
    let bob_id = Identity::new(b"bob").expect("bob");
    let charlie_id = Identity::new(b"charlie").expect("charlie");
    let bob_kp = bob_id.keypackage().expect("bob kp");
    let charlie_kp = charlie_id.keypackage().expect("charlie kp");

    let mut alice = Session::create_group(alice_id).expect("alice group");
    let add_bob = alice.add_member(&bob_kp).expect("+bob");
    let mut _bob = Session::join_from_welcome(bob_id, &add_bob.welcome).expect("bob");
    let add_charlie = alice.add_member(&charlie_kp).expect("+charlie");
    let mut _charlie = Session::join_from_welcome(charlie_id, &add_charlie.welcome).expect("c");

    let alice_gid = alice.group_id_bytes();
    let remove_commit = alice.remove_member_by_identity(b"bob").expect("remove bob");
    let peeked = peek_group_id(&remove_commit).expect("peek remove commit");

    assert_eq!(peeked, alice_gid);
}

#[test]
fn peek_rejects_garbage_bytes() {
    // Adversarial: невалидные/обрезанные bytes ⇒ Err (caller трактует как
    // drop, не panic). Защита receiver router'а от malformed wire.
    let garbage = vec![0xFFu8; 32];
    assert!(peek_group_id(&garbage).is_err());
    assert!(peek_group_id(&[]).is_err());
}
