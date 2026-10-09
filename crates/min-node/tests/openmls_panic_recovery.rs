// SPDX-License-Identifier: Apache-2.0
//! SEC-1 P0: openmls 0.8.1 contains `debug_assert!(false, ...)` in
//! `private_message_in.rs:136` on a failed AEAD decrypt. A crafted PrivateMessage
//! with a broken AEAD tag panics the debug build in `process_message`. Without
//! catch_unwind in `min-ratchet::Session::{apply_commit,decrypt}` this brings down
//! the whole tokio task → cascade crash of node_loop.
//!
//! These tests check that the paths used in `node.rs` (see lines
//! ~490, ~730, plus `GroupRegistry::apply_commit_for_group`) return
//! `Err`/`Ok(None)` instead of panicking on crafted ciphertext, and the session
//! remains usable for the next valid message.

use min_identity::{ADDRESS_LEN, ED25519_PUB_LEN};
use min_node::group_session::GroupRegistry;
use min_ratchet::{Identity, Session};

/// Tamper the last byte of the ciphertext — it lands in the AEAD-tag region;
/// AEAD verify fails → openmls 0.8.1 `debug_assert!()` — previously a panic, now Err.
fn corrupt_aead_tag(ct: &[u8]) -> Vec<u8> {
    let mut out = ct.to_vec();
    let last = out.len() - 1;
    out[last] ^= 0xFF;
    out
}

#[test]
fn session_decrypt_recovers_from_openmls_aead_panic() {
    // Build the Alice→Bob pair via the standard flow.
    let alice_id = Identity::new(b"alice-sec1").expect("alice id");
    let bob_id = Identity::new(b"bob-sec1").expect("bob id");
    let bob_kp = bob_id.keypackage().expect("bob kp");
    let mut alice = Session::create_group(alice_id).expect("create_group");
    let artifacts = alice.add_member(&bob_kp).expect("add_member");
    let mut bob = Session::join_from_welcome(bob_id, &artifacts.welcome).expect("join");

    // Baseline: a valid round-trip works (a guard against build regressions).
    let ct_ok = alice.encrypt(b"baseline").expect("encrypt baseline");
    assert_eq!(bob.decrypt(&ct_ok).expect("baseline decrypt"), b"baseline");

    // SEC-1 P0 hot path: tamper the AEAD tag → openmls panics inside
    // process_message without our fix; with the fix — a graceful Err.
    let ct_valid = alice.encrypt(b"will be tampered").expect("encrypt 2");
    let ct_bad = corrupt_aead_tag(&ct_valid);
    let res = bob.decrypt(&ct_bad);
    assert!(
        res.is_err(),
        "tampered AEAD-tag должен вернуть Err, не panic'нуть; res={res:?}",
    );

    // Liveness: after the panic recovery Bob's session remains usable.
    // The panic in openmls 0.8.1 happens in AEAD verify BEFORE the mutation of the MlsGroup
    // state, so AssertUnwindSafe is correct here.
    let ct_next = alice.encrypt(b"next valid").expect("encrypt 3");
    let pt_next = bob.decrypt(&ct_next).expect("next decrypt after recovery");
    assert_eq!(pt_next, b"next valid");
}

#[test]
fn registry_apply_commit_recovers_from_openmls_panic() {
    // GROUP-FS F6: `GroupRegistry::apply_commit_for_group` is the path
    // by which an incoming `min:mls_commit` arrives. Any crafted input
    // (malformed / unsigned / a broken AEAD in a PrivateMessage-Commit) must
    // not panic the task. catch_unwind in min-ratchet protects
    // the process_message path; here we cover the integration via the same
    // caller as in node.rs.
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
    // Owner-only group (zero initial_members — pending_invites is empty).
    let initial_members: [[u8; ADDRESS_LEN]; 0] = [];
    let _gid = reg
        .create_group(&me, &initial_members, &mut store, 0)
        .expect("create_group");

    // Crafted commit bytes (minimal garbage). peek_group_id will return a
    // Codec error, apply_commit_for_group yields Ok(None). The main thing —
    // no panic. We wrap the execution in catch_unwind so that the test
    // harness fails exactly on this assertion.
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

    // Sanity: the registry remains usable after the crafted input.
    assert_eq!(reg.group_count(), 1, "группа не должна была быть дропнута");
}
