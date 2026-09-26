// SPDX-License-Identifier: Apache-2.0
//! SEC-BLE: end-to-end roundtrip of the Ed25519 auth helpers.
//!
//! The helpers are symmetric primitives; the protocol that uses them became
//! symmetric too on 2026-09-01 (`SEC-BLE-SYMMETRIC-AUTH` closed). The old
//! header here said "one-way by construction: the peripheral never
//! challenges back" — that is no longer true: `peripheralOnPeerProof` runs
//! the same verify + id-binding over the central before `Authed`.
//!
//! Покрывает stateful path (`NodeApi::identity_sign_ble_auth` +
//! `NodeApi::identity_public_keys`) и stateless verifier
//! (`identity_verify_ble_auth`). Сценарии: happy-path, tampered sig,
//! wrong peer ed_pub, wrong x25519 pub (bound payload), wrong nonce,
//! неверные длины аргументов, layout-invariant identity-hash.
//!
//! Без BLE/Android-зависимостей — pure Rust, чтобы workspace-gate ловил
//! регрессии до Android-сборки.

use min_ffi::{
    ble_ephemeral_sign, identity_verify_ble_auth, BleIdentityBinding, FfiError, NodeApi,
};
use min_identity::ADDRESS_LEN;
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
        "identity_hash must be SHA256(x25519_pub || ed25519_pub || mldsa65_pub)[:ADDRESS_LEN]"
    );
    std::fs::remove_dir_all(&dir).ok();
}

// ─────────── BLE-AUTH-HASH-PQ-MISMATCH: привязка адреса к паре ключей ───────────
//
// Подпись (выше) отвечает «пир владеет этой парой». Здесь — второй, независимый
// вопрос: «принадлежит ли пара объявленному адресу». Раньше на него отвечал
// Kotlin формулой `SHA256(x‖ed)`, которая адресом не является (класс A1), и
// потому central отвергал ЛЮБОГО пира.

/// Запомнить пира так, как это делает `bind_bundle_part_a`: PQ-bound строка в
/// `known_destinations` того самого store'а, который откроет FFI-метод.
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

/// Завести вторую identity в том же `NodeApi` и отдать всё, чем пир
/// представляется по BLE: (адрес, hybrid-байты, x25519, ed25519).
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
    // Дефект в чистом виде: атакующий предъявляет СВОЮ пару ключей под чужим,
    // известным нам адресом. Верной подписью он владеет (пара его собственная),
    // поэтому шаг `identity_verify_ble_auth` его пропустит — отвергнуть обязана
    // именно привязка.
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
    // Контрольная рука к тесту выше. Без неё `Mismatch` не доказывал бы ничего:
    // проверка, отвергающая всех подряд, — ровно тот дефект, который мы чиним.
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
    // Вариант B: незнакомца сверять НЕ с чем, и это отдельный исход. Двузначный
    // ответ позволил бы вызывающему прочитать его как «ок» — та самая ошибка.
    let (api, me, _x, _ed, dir) = fresh_api_with_identity("stranger");
    let (stranger_hash, _hybrid, stranger_x, stranger_ed) = peer_material(&api, "stranger");
    // Намеренно НЕ зовём remember_peer: пир нам не знаком.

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
    // Визитка после A5 всегда core-only, и такая строка на диске ЕСТЬ, но
    // ML-DSA в ней нет ⇒ сверять по-прежнему нечем. Граница варианта B проходит
    // не по «слышали ли мы пира», а по «есть ли у нас его PQ-ключ».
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
    // Механизм дефекта, запиненный числом, а не рассуждением: Kotlin считал
    // `SHA256(x‖ed)[:ADDRESS_LEN]` и сравнивал с адресом, в который после S8c
    // входит ещё и ML-DSA. Совпасть эти значения не могут, поэтому central
    // отвергал ВСЕХ — включая честных пиров. Тест держит эту разницу видимой:
    // если кто-то вернёт unbound-хеш «для простоты», он упадёт здесь.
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

/// `BLE-IDENTITY-CHAR-WORLD-READABLE` плечо (б): `ble_ephemeral_sign`
/// возвращает подпись, верифицируемую тем же stateless-verifier'ом, что и
/// долгоживущий путь — bound payload не меняется, меняется только чья пара.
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

/// Ключевое свойство одноразовости: N независимых вызовов дают N различных
/// пар — иначе это была бы долгоживущая identity под другим именем.
/// Справка об исполнении: `distinct` считается против `N`, не «не упало».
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

/// Длина nonce всё ещё проверяется — тот же контракт, что у долгоживущего
/// `identity_sign_ble_auth` и у `identity_verify_ble_auth`.
#[test]
fn ble_ephemeral_sign_rejects_bad_nonce_length() {
    let err = ble_ephemeral_sign(vec![0u8; 31]).unwrap_err();
    assert!(matches!(err, FfiError::InvalidArgument(_)));
}
