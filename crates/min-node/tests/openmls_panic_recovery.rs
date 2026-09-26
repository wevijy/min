// SPDX-License-Identifier: Apache-2.0
//! SEC-1 P0: openmls 0.8.1 содержит `debug_assert!(false, ...)` в
//! `private_message_in.rs:136` на failed AEAD-decrypt. Crafted PrivateMessage
//! с битым AEAD-тегом панику­ет debug-сборку в `process_message`. Без
//! catch_unwind в `min-ratchet::Session::{apply_commit,decrypt}` это валит
//! весь tokio task → cascade crash node_loop.
//!
//! Эти тесты проверяют, что paths используемые в `node.rs` (см. строки
//! ~490, ~730, плюс `GroupRegistry::apply_commit_for_group`) возвращают
//! `Err`/`Ok(None)` вместо panic'а на crafted ciphertext, и сессия
//! остаётся usable для следующего валидного сообщения.

use min_identity::{ADDRESS_LEN, ED25519_PUB_LEN};
use min_node::group_session::GroupRegistry;
use min_ratchet::{Identity, Session};

/// Tamper последний байт ciphertext'а — попадает в AEAD-tag region;
/// AEAD verify fails → openmls 0.8.1 `debug_assert!()` — раньше panic, теперь Err.
fn corrupt_aead_tag(ct: &[u8]) -> Vec<u8> {
    let mut out = ct.to_vec();
    let last = out.len() - 1;
    out[last] ^= 0xFF;
    out
}

#[test]
fn session_decrypt_recovers_from_openmls_aead_panic() {
    // Build pair Alice→Bob через стандартный flow.
    let alice_id = Identity::new(b"alice-sec1").expect("alice id");
    let bob_id = Identity::new(b"bob-sec1").expect("bob id");
    let bob_kp = bob_id.keypackage().expect("bob kp");
    let mut alice = Session::create_group(alice_id).expect("create_group");
    let artifacts = alice.add_member(&bob_kp).expect("add_member");
    let mut bob = Session::join_from_welcome(bob_id, &artifacts.welcome).expect("join");

    // Baseline: valid round-trip работает (предохранитель от регрессии build'а).
    let ct_ok = alice.encrypt(b"baseline").expect("encrypt baseline");
    assert_eq!(bob.decrypt(&ct_ok).expect("baseline decrypt"), b"baseline");

    // SEC-1 P0 hot-path: tamper AEAD-tag → openmls panic'нет внутри
    // process_message без нашего fix'а; с fix'ом — graceful Err.
    let ct_valid = alice.encrypt(b"will be tampered").expect("encrypt 2");
    let ct_bad = corrupt_aead_tag(&ct_valid);
    let res = bob.decrypt(&ct_bad);
    assert!(
        res.is_err(),
        "tampered AEAD-tag должен вернуть Err, не panic'нуть; res={res:?}",
    );

    // Liveness: после panic-recovery'а сессия Bob'а остаётся usable.
    // panic в openmls 0.8.1 происходит в AEAD-verify ДО мутации MlsGroup
    // state, поэтому AssertUnwindSafe здесь корректен.
    let ct_next = alice.encrypt(b"next valid").expect("encrypt 3");
    let pt_next = bob.decrypt(&ct_next).expect("next decrypt after recovery");
    assert_eq!(pt_next, b"next valid");
}

#[test]
fn registry_apply_commit_recovers_from_openmls_panic() {
    // GROUP-FS F6: `GroupRegistry::apply_commit_for_group` — это путь,
    // которым приходит incoming `min:mls_commit`. Любой crafted input
    // (malformed/неподписанный/битый AEAD у PrivateMessage-Commit'а) не
    // должен panic'нуть task. catch_unwind в min-ratchet'е защищает
    // process_message'ный путь; здесь мы покрываем integration по тому
    // же caller'у, что в node.rs.
    let dir = std::env::temp_dir().join(format!(
        "min-sec1-panic-recovery-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).expect("mkdir tmp");
    let mut store = min_store::Store::open(dir.join("registry.db"), None).expect("open store");
    let me = min_identity::PrivateIdentity::generate();

    let mut reg = GroupRegistry::new();
    // Owner-only группа (нулевой initial_members — pending_invites пуст).
    let initial_members: [[u8; ADDRESS_LEN]; 0] = [];
    let _gid = reg
        .create_group(&me, &initial_members, &mut store, 0)
        .expect("create_group");

    // Crafted commit-bytes (минимальный мусор). peek_group_id вернёт
    // Codec-error, apply_commit_for_group отдаст Ok(None). Главное —
    // не panic. Оборачиваем выполнение в catch_unwind, чтобы test'овый
    // harness падал именно на этом utверждении.
    let panic_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        reg.apply_commit_for_group(
            &me,
            &[0u8; 4],
            &[0u8; ADDRESS_LEN],
            &[0u8; ADDRESS_LEN],
            &[0u8; ED25519_PUB_LEN],
            &mut store,
            0,
        )
    }));
    assert!(
        panic_result.is_ok(),
        "apply_commit_for_group panic'нул на crafted bytes — SEC-1 P0 regression",
    );

    // Sanity: registry остался usable после crafted input'а.
    assert_eq!(reg.group_count(), 1, "группа не должна была быть дропнута");
}
