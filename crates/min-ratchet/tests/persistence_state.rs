// SPDX-License-Identifier: Apache-2.0
//! A-S1-persistence-shim · S1: snapshot serialize/restore on top of the openmls
//! MemoryStorage. Format: magic `b"mls-snap-v1\0"` + label + sign_pub_key +
//! map. Rollback protection (version counter) lives in the min-store layer in S2.
//!
//! These tests are failing-first for the TDD cycle: serialize_state + restore_state
//! + group_id_bytes + reload. A minimal surface for the orchestrator from S3.

use min_ratchet::{Identity, Session};

/// Round-trip pure: snapshot → restore → byte-equal storage map.
/// Without MLS operations: checks only the codec + the provider storage invariant.
#[test]
fn serialize_then_restore_yields_identical_storage_map() {
    let identity = Identity::new(b"alice-roundtrip").expect("identity new");
    let blob = identity.serialize_state().expect("serialize_state");
    let restored = Identity::restore_state(&blob).expect("restore_state");

    let again = restored.serialize_state().expect("re-serialize");
    assert_eq!(blob, again, "double round-trip должен быть detrministic");
}

/// E2E: A↔B handshake → A.serialize → drop A → restore A → a new ratchet
/// message from A is decoded at B. This is the production invariant:
/// the secure session survives a restart.
#[test]
fn restored_session_continues_message_exchange() {
    let alice = Identity::new(b"alice").expect("alice new");
    let bob = Identity::new(b"bob").expect("bob new");
    let bob_kp = bob.keypackage().expect("bob kp");

    let mut alice_session = Session::create_group(alice).expect("create group");
    let artifacts = alice_session.add_member(&bob_kp).expect("add bob");
    let mut bob_session = Session::join_from_welcome(bob, &artifacts.welcome).expect("bob join");

    // pre-restart exchange
    let ct1 = alice_session.encrypt(b"hello-1").expect("encrypt");
    assert_eq!(bob_session.decrypt(&ct1).expect("decrypt"), b"hello-1");

    // A: snapshot + drop + restore
    let blob = alice_session.identity_state().expect("snapshot");
    let gid = alice_session.group_id_bytes();
    drop(alice_session);

    let restored_identity = Identity::restore_state(&blob).expect("restore identity");
    let mut alice_resumed = Session::reload(restored_identity, &gid).expect("reload session");

    // post-restart exchange: the critical invariant
    let ct2 = alice_resumed
        .encrypt(b"hello-after-restart")
        .expect("encrypt-2");
    assert_eq!(
        bob_session.decrypt(&ct2).expect("decrypt-2"),
        b"hello-after-restart"
    );
}

/// Magic mismatch → graceful Err (not a panic, not a silent default).
#[test]
fn corrupted_magic_rejected() {
    let identity = Identity::new(b"alice").expect("identity");
    let mut blob = identity.serialize_state().expect("serialize");
    blob[0] ^= 0xff; // corrupt magic
    let err = Identity::restore_state(&blob);
    assert!(err.is_err(), "ожидался Err при искажённом magic");
}

/// Session::snapshot self-contained: the blob contains group_id + identity state
/// → it can be restored from bytes alone (no external group_id).
#[test]
fn session_self_contained_snapshot_roundtrip() {
    let alice = Identity::new(b"alice").expect("alice");
    let bob = Identity::new(b"bob").expect("bob");
    let bob_kp = bob.keypackage().expect("kp");

    let mut alice_session = Session::create_group(alice).expect("create");
    let artifacts = alice_session.add_member(&bob_kp).expect("add");
    let mut bob_session = Session::join_from_welcome(bob, &artifacts.welcome).expect("join");

    let ct1 = alice_session.encrypt(b"pre-snap").expect("enc");
    assert_eq!(bob_session.decrypt(&ct1).unwrap(), b"pre-snap");

    // Self-contained snapshot: without a separate group_id.
    let blob = alice_session.snapshot().expect("snapshot");
    drop(alice_session);

    let mut alice_resumed = Session::from_snapshot(&blob).expect("restore");
    let ct2 = alice_resumed.encrypt(b"post-snap").expect("enc-2");
    assert_eq!(bob_session.decrypt(&ct2).unwrap(), b"post-snap");
}

/// Session-snapshot magic mismatch → Err.
#[test]
fn session_snapshot_magic_mismatch_rejected() {
    let alice = Identity::new(b"alice").unwrap();
    let bob = Identity::new(b"bob").unwrap();
    let bob_kp = bob.keypackage().unwrap();
    let mut sess = Session::create_group(alice).unwrap();
    sess.add_member(&bob_kp).unwrap();

    let mut blob = sess.snapshot().unwrap();
    blob[0] ^= 0xff;
    assert!(Session::from_snapshot(&blob).is_err());
}

/// Truncated blob → graceful Err (no panic on read_exact).
#[test]
fn truncated_blob_rejected() {
    let identity = Identity::new(b"alice").expect("identity");
    let blob = identity.serialize_state().expect("serialize");
    let cutoff = blob.len() / 2;
    let truncated = &blob[..cutoff];
    let err = Identity::restore_state(truncated);
    assert!(err.is_err(), "ожидался Err при truncated blob");
}
