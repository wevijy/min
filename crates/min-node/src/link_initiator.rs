// SPDX-License-Identifier: Apache-2.0
//! Outbound **direct-Link initiator** (R4a-pre). Порт проверенного
//! flow `min-cli::link_initiator` в min-node как переиспользуемые
//! чистые функции. Симметрия responder'а = `handlers.rs::
//! handle_incoming_link_request`.
//!
//! Зачем: Min шлёт direct-LXMF opportunistic single-пакетом и
//! инициирует Link только к propagation-ноде. Resource = chunked
//! transfer ПОВЕРХ Link ⇒ для отправки вложения пиру нужен outbound
//! direct-Link (раньше отсутствовал). R4a свяжет это с Resource-
//! сессиями; R4a-pre = сам handshake-инициатор + node_loop-wiring.
//!
//! Крипто (как min-cli шаги 1-5): эфемерная X25519/Ed25519 →
//! `LinkRequest` → ждём `LinkProof` с нашим `link_id` → verify
//! подписи long-term Ed25519 пира → `derive_session_key(ECDH(
//! ephemeral, responder_x25519), link_id)`. Симметрично responder'у
//! ⇒ обе стороны получают идентичный 64-байт session key.

use min_identity::ADDRESS_LEN;
use min_identity::{PrivateIdentity, PublicIdentity};
use min_packet::link::{
    blind_restore_fingerprint, compute_link_id, signalling_bytes, signed_data_for_proof, LinkProof,
    LinkRequest, RestoreMarker, MODE_AES256_CBC, RNS_MTU,
};
use min_ratchet::StateFingerprint;
use rand::RngCore;

/// Pending-инициированный Link: ждём `LRPROOF` (`link_id`-match).
pub struct PendingLink {
    /// `compute_link_id(lr)` — ожидаемый id (LP должен совпасть).
    pub expected_link_id: [u8; 16],
    /// Эфемерная identity этого Link'а (ECDH с responder_x25519).
    pub ephemeral: PrivateIdentity,
    /// Long-term 64-байт pub пира (x25519‖ed25519) для verify
    /// LP-подписи. Резолвится из path-table/announce (как min-cli
    /// `--to-pub`).
    pub responder_long_term_pub: [u8; 64],
    /// Кому инициируем (для логов/маршрутизации Resource в R4a).
    pub dest_hash: [u8; ADDRESS_LEN],
}

/// Результат [`build_direct_link_request`].
pub struct BuiltLinkRequest {
    /// Wire-`LinkRequest` (caller шлёт `.to_bytes()` транспортом).
    pub lr: LinkRequest,
    /// Pending-стейт (caller кладёт в свою pending-карту по
    /// `expected_link_id`).
    pub pending: PendingLink,
}

/// Шаги 1-2 `link_initiator`: эфемерная identity + `LinkRequest`
/// к `dest_hash`. Long-term identity инициатора в handshake НЕ
/// участвует (proof валидируется pub'ом пира, сессия — эфемерным
/// ECDH) — `me` не нужен.
pub fn build_direct_link_request(
    dest_hash: [u8; ADDRESS_LEN],
    responder_long_term_pub: [u8; 64],
) -> BuiltLinkRequest {
    let ephemeral = PrivateIdentity::generate();
    let my_x25519_pub = ephemeral.public().encryption_pub_bytes();
    let mut my_ed25519_pub = [0u8; 32];
    my_ed25519_pub.copy_from_slice(&ephemeral.public().to_bytes()[32..]);

    let lr = LinkRequest {
        destination_hash: dest_hash,
        hops: 0,
        initiator_x25519_pub: my_x25519_pub,
        initiator_ed25519_pub: my_ed25519_pub,
        signalling: Some(signalling_bytes(RNS_MTU, MODE_AES256_CBC)),
        restore_marker: None,
        initiator_mlkem_ek: None, // S6-A4b: PQ-leg wiring в Link-SM
    };
    let expected_link_id = compute_link_id(&lr);
    BuiltLinkRequest {
        lr,
        pending: PendingLink {
            expected_link_id,
            ephemeral,
            responder_long_term_pub,
            dest_hash,
        },
    }
}

/// A-S1 S3a: вариант [`build_direct_link_request`] с persisted-state
/// `restore_marker`. Initiator имеет MLS-session с пиром и хочет resume'ить
/// без `BUNDLE_REQUEST` handshake; responder через [`crate::link_restore::
/// resolve_restore_marker`] ищет матчинг session'а в своём `mls_state`.
///
/// Wire-семантика: payload-размер 88/91 байт (vs 64/67 vanilla). Если у
/// responder'а нет match'а — он silent-drop'ит LR (не шлёт LP); initiator
/// поймёт по LP-timeout'у и fallback'нётся на [`build_direct_link_request`]
/// (без marker'а). Vanilla python-rns peer отвергает 88/91 как
/// `BadPayloadLen` — это идентичный путь fallback'а.
///
/// `marker.epoch` берётся из [`min_ratchet::Session::state_fingerprint`] на
/// persisted session'е; `marker.salt` — свежие 16 байт на КАЖДЫЙ вызов
/// (RESTORE-MARKER-UNLINKABLE, волна 4 рука N): без этого маркер был бы
/// детерминированной функцией одного `fingerprint` и повторялся байт-в-байт
/// на каждом реконнекте той же пары — коррелятор на неаутентифицированном
/// broadcast-LR. `marker.blinded = SHA-256(fingerprint‖salt)[:16]` — см.
/// докблок [`RestoreMarker`].
pub fn build_restore_link_request(
    dest_hash: [u8; ADDRESS_LEN],
    responder_long_term_pub: [u8; 64],
    fingerprint: StateFingerprint,
) -> BuiltLinkRequest {
    let ephemeral = PrivateIdentity::generate();
    let my_x25519_pub = ephemeral.public().encryption_pub_bytes();
    let mut my_ed25519_pub = [0u8; 32];
    my_ed25519_pub.copy_from_slice(&ephemeral.public().to_bytes()[32..]);

    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let blinded = blind_restore_fingerprint(&fingerprint.fingerprint, &salt);

    let lr = LinkRequest {
        destination_hash: dest_hash,
        hops: 0,
        initiator_x25519_pub: my_x25519_pub,
        initiator_ed25519_pub: my_ed25519_pub,
        signalling: Some(signalling_bytes(RNS_MTU, MODE_AES256_CBC)),
        restore_marker: Some(RestoreMarker {
            epoch: fingerprint.epoch,
            salt,
            blinded,
        }),
        initiator_mlkem_ek: None, // S6-A4b: PQ-leg wiring (restore-leg P2-1)
    };
    let expected_link_id = compute_link_id(&lr);
    BuiltLinkRequest {
        lr,
        pending: PendingLink {
            expected_link_id,
            ephemeral,
            responder_long_term_pub,
            dest_hash,
        },
    }
}

/// Шаги 4-5: verify `LinkProof`-подписи long-term Ed25519 пира +
/// derive 64-байт session key. `None` = LP отвергнут (чужой
/// `link_id` / нет signalling / подпись/идентичность невалидны) —
/// keep-link-семантика: caller просто игнорит (не teardown).
pub fn complete_initiated_link(pending: &PendingLink, lp: &LinkProof) -> Option<[u8; 64]> {
    if lp.link_id != pending.expected_link_id {
        return None;
    }
    let signalling = lp.signalling?;
    let mut responder_ed25519_pub = [0u8; 32];
    responder_ed25519_pub.copy_from_slice(&pending.responder_long_term_pub[32..]);

    let signed = signed_data_for_proof(
        &pending.expected_link_id,
        &lp.responder_x25519_pub,
        &responder_ed25519_pub,
        Some(&signalling),
    );
    let responder_pub = PublicIdentity::from_bytes(&pending.responder_long_term_pub).ok()?;
    if !responder_pub.verify(&signed, &lp.signature) {
        return None;
    }
    let shared = pending.ephemeral.diffie_hellman(&lp.responder_x25519_pub);
    Some(min_crypto::derive_session_key(
        &shared,
        &pending.expected_link_id,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Симулировать responder (зеркало `handle_incoming_link_request`
    /// крипто): по нашему LR построить валидный LP, подписанный
    /// long-term Ed25519 ключом пира. Возвращает `(lp,
    /// responder_derived_key)`.
    fn simulate_responder(
        lr: &LinkRequest,
        responder_long_term: &PrivateIdentity,
    ) -> (LinkProof, [u8; 64]) {
        let link_id = compute_link_id(lr);
        let resp_ephemeral = PrivateIdentity::generate();
        let resp_x25519_pub = resp_ephemeral.public().encryption_pub_bytes();
        let mut resp_lt_ed25519 = [0u8; 32];
        resp_lt_ed25519.copy_from_slice(&responder_long_term.public().to_bytes()[32..]);

        let shared = resp_ephemeral.diffie_hellman(&lr.initiator_x25519_pub);
        let derived = min_crypto::derive_session_key(&shared, &link_id);

        let signalling = signalling_bytes(RNS_MTU, MODE_AES256_CBC);
        let signed = signed_data_for_proof(
            &link_id,
            &resp_x25519_pub,
            &resp_lt_ed25519,
            Some(&signalling),
        );
        let signature = responder_long_term.sign(&signed);

        (
            LinkProof {
                link_id,
                hops: 0,
                signature,
                responder_x25519_pub: resp_x25519_pub,
                signalling: Some(signalling),
                responder_mlkem_ct: None,
                responder_mldsa_sig: None, // S8c-6: classical Link-path (PQ-proof в pq_link.rs)
            },
            derived,
        )
    }

    #[test]
    fn handshake_crypto_symmetric_session_key() {
        let peer = PrivateIdentity::generate();
        let built = build_direct_link_request([0xAB; ADDRESS_LEN], peer.public().to_bytes());

        let (lp, responder_key) = simulate_responder(&built.lr, &peer);
        let initiator_key = complete_initiated_link(&built.pending, &lp).expect("LP must validate");

        // Обе стороны выводят ИДЕНТИЧНЫЙ session key (ECDH-симметрия) —
        // Resource part'ы шифруются им (R4a).
        assert_eq!(initiator_key, responder_key);
        assert_eq!(built.pending.dest_hash, [0xAB; ADDRESS_LEN]);
    }

    #[test]
    fn rejects_wrong_link_id() {
        let peer = PrivateIdentity::generate();
        let built = build_direct_link_request([0x01; ADDRESS_LEN], peer.public().to_bytes());
        let (mut lp, _) = simulate_responder(&built.lr, &peer);
        lp.link_id = [0xFF; 16]; // чужой
        assert!(complete_initiated_link(&built.pending, &lp).is_none());
    }

    #[test]
    fn restore_lr_carries_marker_and_link_id_independent() {
        let peer = PrivateIdentity::generate();
        let fp = StateFingerprint {
            epoch: 42,
            fingerprint: [0x7Eu8; 16],
        };
        let restore = build_restore_link_request([0x03; ADDRESS_LEN], peer.public().to_bytes(), fp);
        let marker = restore
            .lr
            .restore_marker
            .expect("restore-marker должен попасть на wire");
        assert_eq!(marker.epoch, 42);
        assert_eq!(
            marker.blinded,
            blind_restore_fingerprint(&[0x7Eu8; 16], &marker.salt),
            "blinded = SHA-256(fingerprint‖salt)[:16] над правильным fingerprint'ом и salt'ом с wire"
        );
        // Регрессия для invariant'а из A-S1 S2: marker НЕ contributes в link_id.
        let regular = build_direct_link_request([0x03; ADDRESS_LEN], peer.public().to_bytes());
        let mut without_marker = restore.lr.clone();
        without_marker.restore_marker = None;
        // Различные ephemeral'ы у двух build'ов — сравним link_id одного LR с/без marker'а.
        without_marker.initiator_x25519_pub = regular.lr.initiator_x25519_pub;
        without_marker.initiator_ed25519_pub = regular.lr.initiator_ed25519_pub;
        let mut with_marker = without_marker.clone();
        with_marker.restore_marker = restore.lr.restore_marker;
        assert_eq!(
            compute_link_id(&without_marker),
            compute_link_id(&with_marker),
            "marker НЕ contributes в link_id (mirror signalling), A-S1 S2 инвариант"
        );
        // Размер restore-LR-payload отличается от vanilla.
        let restore_bytes = restore.lr.to_bytes();
        let regular_bytes = regular.lr.to_bytes();
        assert!(
            restore_bytes.len() > regular_bytes.len(),
            "restore-LR должен быть длиннее vanilla (marker = 40B)"
        );
    }

    #[test]
    fn restore_handshake_crypto_symmetric_session_key() {
        // Доказательство: restore-LR использует тот же handshake-крипто-путь
        // что и vanilla-LR — marker = post-LP semantic, не trust-anchor.
        let peer = PrivateIdentity::generate();
        let fp = StateFingerprint {
            epoch: 7,
            fingerprint: [0x99u8; 16],
        };
        let built = build_restore_link_request([0xCD; ADDRESS_LEN], peer.public().to_bytes(), fp);
        let (lp, responder_key) = simulate_responder(&built.lr, &peer);
        let initiator_key =
            complete_initiated_link(&built.pending, &lp).expect("restore-LP must validate");
        assert_eq!(initiator_key, responder_key);
    }

    #[test]
    fn rejects_forged_signature_wrong_identity() {
        let peer = PrivateIdentity::generate();
        let attacker = PrivateIdentity::generate();
        let built = build_direct_link_request([0x02; ADDRESS_LEN], peer.public().to_bytes());
        // LP подписан НЕ тем long-term ключом, что мы ожидаем (MITM).
        let (lp, _) = simulate_responder(&built.lr, &attacker);
        assert!(complete_initiated_link(&built.pending, &lp).is_none());
    }
}
