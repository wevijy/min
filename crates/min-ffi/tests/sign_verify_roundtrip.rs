//! SEC-BLE: end-to-end roundtrip Ed25519 mutual-auth helpers.
//!
//! Покрывает stateful path (`NodeApi::identity_sign_ble_auth` +
//! `NodeApi::identity_public_keys`) и stateless verifier
//! (`identity_verify_ble_auth`). Сценарии: happy-path, tampered sig,
//! wrong peer ed_pub, wrong x25519 pub (bound payload), wrong nonce,
//! неверные длины аргументов, layout-invariant identity-hash.
//!
//! Без BLE/Android-зависимостей — pure Rust, чтобы workspace-gate ловил
//! регрессии до Android-сборки.

use min_ffi::{identity_verify_ble_auth, FfiError, NodeApi};
use std::path::PathBuf;
use std::sync::Arc;

/// Уникальный temp-каталог per-test (избегаем коллизий при параллельном `cargo test`).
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

/// Поднять NodeApi в свежей tempdir + создать одну identity. Возвращает
/// (api, name, x25519_pub, ed25519_pub, tempdir).
fn fresh_api_with_identity(tag: &str) -> (Arc<NodeApi>, String, Vec<u8>, Vec<u8>, PathBuf) {
    let dir = temp_dir(tag);
    // DEK обязателен в продакшн-пути — фиксированный 32B для теста (sealed at-rest).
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
    // Заведомо валидный, но чужой Ed25519 pub из второй identity.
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
    // Чужой X25519 pub: bound payload изменится → sig fail.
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
    // Самый важный layout-инвариант: identity_hash, который peer объявит в
    // Identity-char READ, ДОЛЖЕН совпасть с binding-hash, пересчитанным из
    // AUTH_RESPONSE. S8c: hash = SHA256(x25519 ‖ ed25519 ‖ ML-DSA-65 pub)[:ADDRESS_LEN]
    // (ML-DSA вшит в адрес). Если перепутать порядок ключей — тест упадёт и
    // закроет identity-substitution.
    use sha2::{Digest, Sha256};
    let (api, name, x_pub, ed_pub, dir) = fresh_api_with_identity("layout");
    let info = api.identity_load(name).unwrap();
    let claimed_hash_hex = info.identity_hash_hex.clone();
    // ML-DSA pub берём из hybrid identity (байты 64..2016).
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
        "identity_hash must be SHA256(x25519_pub || ed25519_pub || mldsa65_pub)[:16]"
    );
    std::fs::remove_dir_all(&dir).ok();
}
