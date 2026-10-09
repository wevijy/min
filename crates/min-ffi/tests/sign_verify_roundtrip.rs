// SPDX-License-Identifier: Apache-2.0
//! SEC-BLE: end-to-end roundtrip of the Ed25519 auth helpers.
//!
//! The helpers are symmetric primitives; the protocol that uses them became
//! symmetric too on 2026-09-01 (`SEC-BLE-SYMMETRIC-AUTH` closed). The old
//! header here said "one-way by construction: the peripheral never
//! challenges back" — that is no longer true: `peripheralOnPeerProof` runs
//! the same verify + id-binding over the central before `Authed`.
//!
//! Covers the stateful path (`NodeApi::identity_sign_ble_auth` +
//! `NodeApi::identity_public_keys`) and the stateless verifier
//! (`identity_verify_ble_auth`). Scenarios: happy path, tampered sig,
//! wrong peer ed_pub, wrong x25519 pub (bound payload), wrong nonce,
//! wrong argument lengths, layout-invariant identity-hash.
//!
//! No BLE/Android dependencies: pure Rust, so the workspace gate catches
//! regressions before the Android build.

use min_ffi::{
    ble_ephemeral_sign, identity_verify_ble_auth, BleIdentityBinding, FfiError, NodeApi,
};
use min_identity::ADDRESS_LEN;
use std::path::PathBuf;
use std::sync::Arc;

/// A unique temp directory per test (avoids collisions under a parallel `cargo test`).
fn temp_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "min-ffi-ble-auth-{}-{}-{}",
        tag,
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// Bring up a NodeApi in a fresh tempdir + create one identity. Returns
/// (api, name, x25519_pub, ed25519_pub, tempdir).
fn fresh_api_with_identity(tag: &str) -> (Arc<NodeApi>, String, Vec<u8>, Vec<u8>, PathBuf) {
    let dir = temp_dir(tag);
    // DEK is required in the production path — a fixed 32B for the test (sealed at rest).
    let dek = vec![0xa1u8; 32];
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(dek)).unwrap();
    let name = "sec_ble_test".to_string();
    let _info = api
        .identity_create(name.clone(), false, false)
        .expect("identity_create");
    let keys = api.identity_public_keys(name.clone()).expect("public_keys");
    (api, name, keys.x25519_pub, keys.ed25519_pub, dir)
}

#[test]
fn ble_auth_happy_path() {
    let (api, name, x_pub, ed_pub, dir) = fresh_api_with_identity("happy");
    let nonce = vec![0x42u8; 32];
    let sig = api
        .identity_sign_ble_auth(name, nonce.clone())
        .expect("sign");
    assert_eq!(sig.len(), 64, "Ed25519 signature must be 64 bytes");

    let ok = identity_verify_ble_auth(ed_pub, x_pub, nonce, sig).expect("verify");
    assert!(ok, "valid sig must verify");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn ble_auth_tampered_signature_rejected() {
    let (api, name, x_pub, ed_pub, dir) = fresh_api_with_identity("tampered");
    let nonce = vec![0x42u8; 32];
    let mut sig = api.identity_sign_ble_auth(name, nonce.clone()).unwrap();
    sig[0] ^= 0x01;
    let ok = identity_verify_ble_auth(ed_pub, x_pub, nonce, sig).expect("verify");
    assert!(!ok, "tampered signature must NOT verify");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn ble_auth_wrong_ed_pub_rejected() {
    let (api, name, x_pub, _ed_pub, dir) = fresh_api_with_identity("wrong-ed");
    let nonce = vec![0x42u8; 32];
    let sig = api.identity_sign_ble_auth(name, nonce.clone()).unwrap();
    // A deliberately valid but foreign Ed25519 pub from a second identity.
    let (other_api, _, _, other_ed_pub, other_dir) = fresh_api_with_identity("wrong-ed-attacker");
    drop(other_api);
    std::fs::remove_dir_all(&other_dir).ok();
    let ok = identity_verify_ble_auth(other_ed_pub, x_pub, nonce, sig).expect("verify");
    assert!(!ok, "verify against attacker's ed_pub must fail");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn ble_auth_wrong_x25519_pub_rejected() {
    let (api, name, _x_pub, ed_pub, dir) = fresh_api_with_identity("wrong-x");
    let nonce = vec![0x42u8; 32];
    let sig = api.identity_sign_ble_auth(name, nonce.clone()).unwrap();
    // A foreign X25519 pub: the bound payload changes → sig fail.
    let (other_api, _, other_x_pub, _, other_dir) = fresh_api_with_identity("wrong-x-attacker");
    drop(other_api);
    std::fs::remove_dir_all(&other_dir).ok();
    let ok = identity_verify_ble_auth(ed_pub, other_x_pub, nonce, sig).expect("verify");
    assert!(
        !ok,
        "verify with wrong x25519_pub must fail (bound payload)"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn ble_auth_wrong_nonce_rejected() {
    let (api, name, x_pub, ed_pub, dir) = fresh_api_with_identity("wrong-nonce");
    let nonce = vec![0x42u8; 32];
    let sig = api.identity_sign_ble_auth(name, nonce.clone()).unwrap();
    let bad_nonce = vec![0x43u8; 32];
    let ok = identity_verify_ble_auth(ed_pub, x_pub, bad_nonce, sig).expect("verify");
    assert!(!ok, "replay with different nonce must fail");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn ble_auth_bad_nonce_length_errors() {
    let (api, name, _, _, dir) = fresh_api_with_identity("bad-nonce-len");
    let nonce = vec![0u8; 31];
    let err = api.identity_sign_ble_auth(name, nonce).unwrap_err();
    match err {
        FfiError::InvalidArgument(msg) => assert!(msg.contains("nonce"), "msg = {msg}"),
        other => panic!("expected InvalidArgument, got {other:?}"),
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn ble_auth_bad_key_length_errors() {
    let nonce = vec![0u8; 32];
    let x = vec![0u8; 32];
    let sig = vec![0u8; 64];

    let bad_ed = vec![0u8; 31];
    let err = identity_verify_ble_auth(bad_ed, x.clone(), nonce.clone(), sig.clone()).unwrap_err();
    assert!(matches!(err, FfiError::InvalidArgument(_)));

    let bad_x = vec![0u8; 31];
    let ed = vec![0u8; 32];
    let err = identity_verify_ble_auth(ed.clone(), bad_x, nonce.clone(), sig.clone()).unwrap_err();
    assert!(matches!(err, FfiError::InvalidArgument(_)));

    let bad_sig = vec![0u8; 63];
    let err = identity_verify_ble_auth(ed, x, nonce, bad_sig).unwrap_err();
    assert!(matches!(err, FfiError::InvalidArgument(_)));
}

#[test]
fn ble_auth_identity_hash_recompute_matches() {
    // The most important layout invariant: the identity_hash that the peer declares in
    // the Identity-char READ MUST match the binding hash recomputed from
    // AUTH_RESPONSE. S8c: hash = SHA256(x25519 ‖ ed25519 ‖ ML-DSA-65 pub)[:ADDRESS_LEN]
    // (ML-DSA is baked into the address). If the key order is mixed up, the test fails and
    // closes the identity substitution.
    use sha2::{Digest, Sha256};
    let (api, name, x_pub, ed_pub, dir) = fresh_api_with_identity("layout");
    let info = api.identity_load(name).unwrap();
    let claimed_hash_hex = info.identity_hash_hex.clone();
    // The ML-DSA pub is taken from the hybrid identity (bytes 64..2016).
    let hybrid = hex::decode(&info.hybrid_identity_hex).unwrap();
    let mldsa_pub = &hybrid[64..];

    let mut hasher = Sha256::new();
    hasher.update(&x_pub);
    hasher.update(&ed_pub);
    hasher.update(mldsa_pub);
    let digest = hasher.finalize();
    let recomputed_hex = hex::encode(&digest[..min_identity::ADDRESS_LEN]);
    assert_eq!(
        claimed_hash_hex, recomputed_hex,
        "identity_hash must be SHA256(x25519_pub || ed25519_pub || mldsa65_pub)[:ADDRESS_LEN]"
    );
    std::fs::remove_dir_all(&dir).ok();
}

// ─────────── BLE-AUTH-HASH-PQ-MISMATCH: binding of the address to the key pair ───────────
//
// The signature (above) answers "the peer owns this pair". Here is a second, independent
// question: "does the pair belong to the declared address". Previously this was answered by
// Kotlin with the formula `SHA256(x‖ed)`, which is not an address (class A1), and
// therefore central rejected ANY peer.

/// Remember a peer the way `bind_bundle_part_a` does it: a PQ-bound row in
/// `known_destinations` of the very store that the FFI method will open.
fn remember_peer(dir: &std::path::Path, identity: &str, hybrid: &[u8], hash: [u8; ADDRESS_LEN]) {
    let db = dir.join(identity).join("messages.db");
    std::fs::create_dir_all(db.parent().unwrap()).unwrap();
    let store = min_store::Store::open(&db, Some([0xa1u8; 32])).unwrap();
    store
        .known_dest_upsert(&min_store::known_dest::KnownDest {
            dest_hash: hash,
            identity_pub: hybrid.to_vec(),
            next_hop: None,
            hops: 0,
            last_seen_ms: 0,
            prekey: None,
        })
        .unwrap();
}

/// Create a second identity in the same `NodeApi` and return everything the peer
/// presents itself with over BLE: (address, hybrid bytes, x25519, ed25519).
fn peer_material(api: &NodeApi, name: &str) -> ([u8; ADDRESS_LEN], Vec<u8>, Vec<u8>, Vec<u8>) {
    api.identity_create(name.to_string(), false, false)
        .expect("peer identity");
    let info = api.identity_load(name.to_string()).unwrap();
    let keys = api.identity_public_keys(name.to_string()).unwrap();
    let hybrid = hex::decode(&info.hybrid_identity_hex).unwrap();
    let mut hash = [0u8; ADDRESS_LEN];
    hash.copy_from_slice(&hex::decode(&info.identity_hash_hex).unwrap());
    (hash, hybrid, keys.x25519_pub, keys.ed25519_pub)
}

#[test]
fn ble_binding_known_peer_with_swapped_keypair_is_rejected() {
    // The defect in pure form: the attacker presents THEIR OWN key pair under a foreign,
    // address known to us. They do hold a valid signature (the pair is their own),
    // so the `identity_verify_ble_auth` step lets it pass; it is the binding that must
    // reject it.
    let (api, me, _x, _ed, dir) = fresh_api_with_identity("swap");
    let (victim_hash, victim_hybrid, _vx, _ved) = peer_material(&api, "victim");
    let (_ahash, _ahybrid, attacker_x, attacker_ed) = peer_material(&api, "attacker");
    remember_peer(&dir, &me, &victim_hybrid, victim_hash);

    let verdict = api
        .ble_identity_binding(me, hex::encode(victim_hash), attacker_ed, attacker_x)
        .expect("binding");
    assert_eq!(
        verdict,
        BleIdentityBinding::Mismatch,
        "чужая пара под известным адресом обязана быть отвергнута"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn ble_binding_known_peer_with_own_keys_verifies() {
    // A control check for the test above. Without it `Mismatch` would prove nothing:
    // a check that rejects everyone is exactly the defect we are fixing.
    let (api, me, _x, _ed, dir) = fresh_api_with_identity("verified");
    let (peer_hash, peer_hybrid, peer_x, peer_ed) = peer_material(&api, "peer");
    remember_peer(&dir, &me, &peer_hybrid, peer_hash);

    let verdict = api
        .ble_identity_binding(me, hex::encode(peer_hash), peer_ed, peer_x)
        .expect("binding");
    assert_eq!(
        verdict,
        BleIdentityBinding::Verified,
        "своя пара под своим адресом обязана проходить"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn ble_binding_stranger_is_unknown_peer_and_never_verified() {
    // Variant B: a stranger has NOTHING to check against; that is a separate outcome. A
    // two-valued answer would let the caller read it as "ok" — the very same mistake.
    let (api, me, _x, _ed, dir) = fresh_api_with_identity("stranger");
    let (stranger_hash, _hybrid, stranger_x, stranger_ed) = peer_material(&api, "stranger");
    // Deliberately do NOT call remember_peer: the peer is not known to us.

    let verdict = api
        .ble_identity_binding(me, hex::encode(stranger_hash), stranger_ed, stranger_x)
        .expect("binding");
    assert_eq!(verdict, BleIdentityBinding::UnknownPeer);
    assert_ne!(
        verdict,
        BleIdentityBinding::Verified,
        "«сверять не с чем» не имеет права схлопываться в «проверено»"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn ble_binding_core_only_peer_is_unknown_not_verified() {
    // The card after A5 is always core-only, and such a row IS on disk, but
    // there is no ML-DSA in it ⇒ there is still nothing to check against. The boundary of
    // variant B runs not by "did we hear of the peer" but by "do we hold its PQ key".
    let (api, me, _x, _ed, dir) = fresh_api_with_identity("coreonly");
    let (peer_hash, peer_hybrid, peer_x, peer_ed) = peer_material(&api, "peer");
    remember_peer(&dir, &me, &peer_hybrid[..64], peer_hash);

    let verdict = api
        .ble_identity_binding(me, hex::encode(peer_hash), peer_ed, peer_x)
        .expect("binding");
    assert_eq!(
        verdict,
        BleIdentityBinding::UnknownPeer,
        "core-only запись PQ-ключа не даёт — проверять нечем"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn old_kotlin_formula_can_never_match_an_address() {
    // The defect mechanism, pinned by a number rather than by reasoning: Kotlin computed
    // `SHA256(x‖ed)[:ADDRESS_LEN]` and compared it with the address, into which after S8c
    // ML-DSA also goes. These values cannot match, so central
    // rejected ALL — including honest peers. The test keeps this difference visible:
    // if someone returns the unbound hash "for simplicity", it will fail here.
    use sha2::{Digest, Sha256};
    let (api, _me, _x, _ed, dir) = fresh_api_with_identity("oldformula");
    let (peer_hash, _hybrid, peer_x, peer_ed) = peer_material(&api, "peer");

    let mut hasher = Sha256::new();
    hasher.update(&peer_x);
    hasher.update(&peer_ed);
    let unbound = hasher.finalize();
    assert_ne!(
        &unbound[..ADDRESS_LEN],
        &peer_hash[..],
        "SHA256(x‖ed) выглядит адресом, но им не является (класс A1)"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// The `BLE-IDENTITY-CHAR-WORLD-READABLE` arm (b): `ble_ephemeral_sign`
/// returns a signature verifiable by the same stateless verifier as
/// the long-lived path — the bound payload does not change, only whose pair it is.
#[test]
fn ble_ephemeral_sign_produces_a_signature_that_verifies() {
    let nonce = vec![0x7au8; 32];
    let signed = ble_ephemeral_sign(nonce.clone()).expect("ephemeral sign");
    assert_eq!(signed.ed_pub.len(), 32);
    assert_eq!(signed.x25519_pub.len(), 32);
    assert_eq!(signed.sig.len(), 64);

    let ok = identity_verify_ble_auth(signed.ed_pub, signed.x25519_pub, nonce, signed.sig)
        .expect("verify");
    assert!(ok, "ephemeral sig must verify against its own pub keys");
}

/// The key property of one-timeness: N independent calls give N different
/// pairs — otherwise this would be a long-lived identity under another name.
/// Execution proof: `distinct` is counted against `N`, not "did not fail".
#[test]
fn ble_ephemeral_sign_mints_a_distinct_keypair_per_call() {
    const N: usize = 20;
    let nonce = vec![0x11u8; 32];
    let mut ed_pubs = std::collections::HashSet::new();
    let mut sigs = std::collections::HashSet::new();
    let mut calls = 0;
    for _ in 0..N {
        calls += 1;
        let signed = ble_ephemeral_sign(nonce.clone()).expect("ephemeral sign");
        ed_pubs.insert(signed.ed_pub);
        sigs.insert(signed.sig);
    }
    assert_eq!(calls, N, "справка об исполнении: вызовов ровно N");
    assert_eq!(
        ed_pubs.len(),
        N,
        "N вызовов дают N различных эфемерных ed_pub"
    );
    assert_eq!(
        sigs.len(),
        N,
        "разные пары дают разные подписи над тем же nonce"
    );
}

/// The nonce length is still checked — the same contract as for the long-lived
/// `identity_sign_ble_auth` and for `identity_verify_ble_auth`.
#[test]
fn ble_ephemeral_sign_rejects_bad_nonce_length() {
    let err = ble_ephemeral_sign(vec![0u8; 31]).unwrap_err();
    assert!(matches!(err, FfiError::InvalidArgument(_)));
}
