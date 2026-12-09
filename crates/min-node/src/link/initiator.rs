// SPDX-License-Identifier: Apache-2.0
//! Outbound **direct-Link initiator** (R4a-pre). A port of the verified
//! `min-cli::link_initiator` flow into min-node as reusable
//! pure functions. The responder's counterpart = `handlers.rs::
//! handle_incoming_link_request`.
//!
//! Why: Min sends direct LXMF as an opportunistic single packet and
//! opens a Link only to a propagation node. A Resource is a chunked
//! transfer OVER a Link ⇒ sending an attachment to a peer needs an outbound
//! direct Link (previously absent). R4a will tie this to Resource
//! sessions; R4a-pre = the initiator handshake itself + node_loop wiring.
//!
//! Crypto (as min-cli steps 1-5): ephemeral X25519/Ed25519 →
//! `LinkRequest` → wait for `LinkProof` with our `link_id` → verify
//! the signature of the peer's long-term Ed25519 → `derive_session_key(ECDH(
//! ephemeral, responder_x25519), link_id)`. Symmetric to the responder
//! ⇒ both sides obtain an identical 64-byte session key.

use min_identity::ADDRESS_LEN;
use min_identity::{PrivateIdentity, PublicIdentity};
use min_packet::link::{
    blind_restore_fingerprint, compute_link_id, signalling_bytes, signed_data_for_proof, LinkProof,
    LinkRequest, RestoreMarker, LINK_ID_LEN, SIGNALLING_LEN, SIGNALLING_MODE,
};
use min_ratchet::StateFingerprint;
use rand::Rng;

/// Pending initiated Link: waiting for `LRPROOF` (`link_id` match).
pub struct PendingLink {
    /// `compute_link_id(lr)` — the expected id (the LP must match).
    pub expected_link_id: [u8; 16],
    /// This Link's ephemeral identity (ECDH with responder_x25519).
    pub ephemeral: PrivateIdentity,
    /// The peer's long-term 64-byte pub (x25519‖ed25519) for verifying
    /// the LP signature. Resolved from the path table / announce (as min-cli
    /// `--to-pub`).
    pub responder_long_term_pub: [u8; 64],
    /// Whom we initiate with (for logs / Resource routing in R4a).
    pub dest_hash: [u8; ADDRESS_LEN],
    /// TASK-604: set on a Link asked on a contact pair's rendezvous address
    /// ([`crate::rendezvous::Rendezvous::link_psk_to`]); the session key is
    /// then `min_crypto::derive_pair_session_key`. `None` on any other Link.
    pub pair_psk: Option<min_crypto::rendezvous::RendezvousLinkPsk>,
}

/// Result of [`build_direct_link_request`].
pub struct BuiltLinkRequest {
    /// Wire `LinkRequest` (the caller sends `.to_bytes()` via the transport).
    pub lr: LinkRequest,
    /// Pending state (the caller puts it into its pending map by
    /// `expected_link_id`).
    pub pending: PendingLink,
}

/// TASK-354: the MTU an initiator offers in its `LinkRequest`: the largest any
/// interface carries. Every node the request reaches clamps it to the hop
/// it heard it on, and the responder's `LinkProof` names what is left.
pub const OFFERED_MTU: u32 = min_transport::InterfaceKind::link_mtu_max();

/// TASK-354: the MTU an initiated Link settles on: the responder's signed
/// answer, never above what we offered nor under the floor.
pub fn settled_mtu(lp: &LinkProof) -> u32 {
    min_packet::negotiate_mtu(lp.mtu(), OFFERED_MTU)
}

/// Steps 1-2 of `link_initiator`: ephemeral identity + `LinkRequest`
/// to `dest_hash`. The initiator's long-term identity does NOT take part
/// in the handshake (the proof is validated with the peer's pub, the session by ephemeral
/// ECDH) — `me` is not needed.
pub fn build_direct_link_request(
    dest_hash: [u8; ADDRESS_LEN],
    responder_long_term_pub: [u8; 64],
) -> BuiltLinkRequest {
    let ephemeral = PrivateIdentity::generate();
    let my_x25519_pub = ephemeral.public().encryption_pub_bytes();
    let my_ed25519_pub = ephemeral.public().sign_pub_bytes();

    let lr = LinkRequest {
        destination_hash: dest_hash,
        hops: 0,
        initiator_x25519_pub: my_x25519_pub,
        initiator_ed25519_pub: my_ed25519_pub,
        signalling: Some(signalling_bytes(OFFERED_MTU, SIGNALLING_MODE)),
        restore_marker: None,
        initiator_mlkem_ek: None, // S6-A4b: PQ-leg wiring in the Link SM
    };
    let expected_link_id = compute_link_id(&lr);
    BuiltLinkRequest {
        lr,
        pending: PendingLink {
            expected_link_id,
            ephemeral,
            responder_long_term_pub,
            dest_hash,
            pair_psk: None,
        },
    }
}

/// A-S1 S3a: a variant of [`build_direct_link_request`] with a persisted state
/// `restore_marker`. The initiator has an MLS session with the peer and wants to resume
/// without a `BUNDLE_REQUEST` handshake; the responder, via [`crate::link::restore::
/// resolve_restore_marker`], looks for the matching session in its `mls_state`.
///
/// Wire semantics: payload size 88/91 bytes (vs 64/67 vanilla). If the
/// responder has no match, it silently drops the LR (sends no LP); the initiator
/// notices by the LP timeout and falls back to [`build_direct_link_request`]
/// (without the marker). A vanilla python-rns peer rejects 88/91 as
/// `BadPayloadLen` — this is the identical fallback path.
///
/// `marker.epoch` is taken from [`min_ratchet::Session::state_fingerprint`] on the
/// persisted session; `marker.salt` — fresh 16 bytes on EACH call
/// (RESTORE-MARKER-UNLINKABLE, wave 4 arm N): without it the marker would be a
/// deterministic function of a single `fingerprint` and would repeat byte-for-byte
/// on every reconnect of the same pair — a correlator on the unauthenticated
/// broadcast LR. `marker.blinded = SHA-256(fingerprint‖salt)[:16]` — see the
/// doc block of [`RestoreMarker`].
pub fn build_restore_link_request(
    dest_hash: [u8; ADDRESS_LEN],
    responder_long_term_pub: [u8; 64],
    fingerprint: StateFingerprint,
) -> BuiltLinkRequest {
    let ephemeral = PrivateIdentity::generate();
    let my_x25519_pub = ephemeral.public().encryption_pub_bytes();
    let my_ed25519_pub = ephemeral.public().sign_pub_bytes();

    let mut salt = [0u8; 16];
    rand::rng().fill_bytes(&mut salt);
    let blinded = blind_restore_fingerprint(&fingerprint.fingerprint, &salt);

    let lr = LinkRequest {
        destination_hash: dest_hash,
        hops: 0,
        initiator_x25519_pub: my_x25519_pub,
        initiator_ed25519_pub: my_ed25519_pub,
        signalling: Some(signalling_bytes(OFFERED_MTU, SIGNALLING_MODE)),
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
            pair_psk: None,
        },
    }
}

/// Steps 4-5: verify the `LinkProof` signature of the peer's long-term Ed25519 +
/// derive the 64-byte session key. `None` = LP rejected (foreign
/// `link_id` / no signalling / signature or identity invalid) —
/// keep-link semantics: the caller simply ignores it (not a teardown).
pub fn complete_initiated_link(pending: &PendingLink, lp: &LinkProof) -> Option<[u8; 64]> {
    complete_with(pending, lp, |link_id, x25519, ed25519, signalling| {
        signed_data_for_proof(link_id, x25519, ed25519, Some(signalling))
    })
}

/// TASK-469: [`complete_initiated_link`] for the responder's refusal of a
/// restore-LR (`link::restore::refused_proof_signed_data`). `Some` = the
/// responder, by its long-term key, came up on this Link but resumes nothing;
/// the caller runs the BUNDLE handshake on it. A plain LP is `None` here, as
/// a refusal is `None` in [`complete_initiated_link`].
pub fn complete_refused_restore_link(pending: &PendingLink, lp: &LinkProof) -> Option<[u8; 64]> {
    complete_with(pending, lp, crate::link::restore::refused_proof_signed_data)
}

fn complete_with(
    pending: &PendingLink,
    lp: &LinkProof,
    transcript: impl Fn(&[u8; LINK_ID_LEN], &[u8; 32], &[u8; 32], &[u8; SIGNALLING_LEN]) -> Vec<u8>,
) -> Option<[u8; 64]> {
    if lp.link_id != pending.expected_link_id {
        return None;
    }
    let signalling = lp.signalling?;
    let responder_pub = PublicIdentity::from_bytes(&pending.responder_long_term_pub).ok()?;
    let signed = transcript(
        &pending.expected_link_id,
        &lp.responder_x25519_pub,
        &responder_pub.sign_pub_bytes(),
        &signalling,
    );
    if !responder_pub.verify(&signed, &lp.signature) {
        return None;
    }
    let shared = pending.ephemeral.diffie_hellman(&lp.responder_x25519_pub);
    // TASK-304 HND-1: a low-order share makes a key anyone can compute.
    if !min_identity::x25519_shared_is_contributory(&shared) {
        return None;
    }
    Some(match &pending.pair_psk {
        Some(psk) => min_crypto::derive_pair_session_key(&shared, &pending.expected_link_id, psk),
        None => min_crypto::derive_session_key(&shared, &pending.expected_link_id),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Simulate the responder (a mirror of `handle_incoming_link_request`
    /// crypto): from our LR build a valid LP, signed with the
    /// peer's long-term Ed25519 key. Returns `(lp,
    /// responder_derived_key)`.
    fn simulate_responder(
        lr: &LinkRequest,
        responder_long_term: &PrivateIdentity,
    ) -> (LinkProof, [u8; 64]) {
        let link_id = compute_link_id(lr);
        let resp_ephemeral = PrivateIdentity::generate();
        let resp_x25519_pub = resp_ephemeral.public().encryption_pub_bytes();
        let resp_lt_ed25519 = responder_long_term.public().sign_pub_bytes();

        let shared = resp_ephemeral.diffie_hellman(&lr.initiator_x25519_pub);
        let derived = min_crypto::derive_session_key(&shared, &link_id);

        let signalling = signalling_bytes(min_packet::RNS_MTU, SIGNALLING_MODE);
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
                responder_mldsa_sig: None, // S8c-6: classical Link path (PQ proof in pq_link.rs)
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

        // Both sides derive an IDENTICAL session key (ECDH symmetry) —
        // Resource parts are encrypted with it (R4a).
        assert_eq!(initiator_key, responder_key);
        assert_eq!(built.pending.dest_hash, [0xAB; ADDRESS_LEN]);
    }

    #[test]
    fn rejects_wrong_link_id() {
        let peer = PrivateIdentity::generate();
        let built = build_direct_link_request([0x01; ADDRESS_LEN], peer.public().to_bytes());
        let (mut lp, _) = simulate_responder(&built.lr, &peer);
        lp.link_id = [0xFF; 16]; // foreign
        assert!(complete_initiated_link(&built.pending, &lp).is_none());
    }

    /// TASK-304 HND-1: an LP whose X25519 share is a low-order point is
    /// refused even when the responder signed it.
    #[test]
    fn a_low_order_responder_share_is_refused() {
        let peer = PrivateIdentity::generate();
        let built = build_direct_link_request([0x01; ADDRESS_LEN], peer.public().to_bytes());
        let (mut lp, _) = simulate_responder(&built.lr, &peer);
        assert!(
            complete_initiated_link(&built.pending, &lp).is_some(),
            "control: a proper LP completes"
        );
        lp.responder_x25519_pub = [0; 32];
        lp.signature = peer.sign(&signed_data_for_proof(
            &lp.link_id,
            &lp.responder_x25519_pub,
            &peer.public().sign_pub_bytes(),
            lp.signalling.as_ref(),
        ));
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
            .expect("restore-marker must reach the wire");
        assert_eq!(marker.epoch, 42);
        assert_eq!(
            marker.blinded,
            blind_restore_fingerprint(&[0x7Eu8; 16], &marker.salt),
            "blinded = SHA-256(fingerprint‖salt)[:16] over the correct fingerprint and salt from \
                the wire"
        );
        // Regression for the invariant from A-S1 S2: the marker does NOT contribute to link_id.
        let regular = build_direct_link_request([0x03; ADDRESS_LEN], peer.public().to_bytes());
        let mut without_marker = restore.lr.clone();
        without_marker.restore_marker = None;
        // Distinct ephemerals in two builds — compare link_id of one LR with and without marker.
        without_marker.initiator_x25519_pub = regular.lr.initiator_x25519_pub;
        without_marker.initiator_ed25519_pub = regular.lr.initiator_ed25519_pub;
        let mut with_marker = without_marker.clone();
        with_marker.restore_marker = restore.lr.restore_marker;
        assert_eq!(
            compute_link_id(&without_marker),
            compute_link_id(&with_marker),
            "marker does NOT contribute to link_id (mirror signalling), A-S1 S2 invariant"
        );
        // The restore-LR payload size differs from vanilla.
        let restore_bytes = restore.lr.to_bytes();
        let regular_bytes = regular.lr.to_bytes();
        assert!(
            restore_bytes.len() > regular_bytes.len(),
            "restore-LR must be longer than vanilla (marker = 40B)"
        );
    }

    #[test]
    fn restore_handshake_crypto_symmetric_session_key() {
        // Proof: restore-LR uses the same handshake-crypto path
        // as vanilla LR — the marker is a post-LP semantic, not a trust anchor.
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
        // The LP is signed NOT by the long-term key we expect (MITM).
        let (lp, _) = simulate_responder(&built.lr, &attacker);
        assert!(complete_initiated_link(&built.pending, &lp).is_none());
    }
}
